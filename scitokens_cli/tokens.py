"""Interactive OAuth token issuance and SciToken verification."""

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

import jwt

from .config import (
    CliError,
    DEFAULT_AUDIENCE,
    client_credentials,
    build_opener,
    read_json,
    read_token,
    safe_oauth_error,
    validate_issuer,
)

PRINTABLE_CLAIMS = (
    "iss", "sub", "nersc_username", "aud", "scope", "wlcg.ver", "iat", "nbf", "exp"
)
REDIRECT_URI = "http://127.0.0.1:8765/callback"


@dataclass(frozen=True)
class IssuedToken:
    claims: dict
    output: Path


@dataclass(frozen=True)
class VerificationResult:
    claims: dict
    expected_audience: str
    introspected: bool

    @property
    def expires(self):
        return datetime.fromtimestamp(self.claims["exp"], tz=timezone.utc)


class Callback(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        target = urllib.parse.urlsplit(self.path)
        if target.path != "/callback":
            self.send_error(404)
            return
        query = urllib.parse.parse_qs(target.query)
        self.server.callback_query = query
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        if "code" in query:
            self.wfile.write(b"Login complete. Return to the terminal; do not close it yet.")
        else:
            self.wfile.write(b"Login failed. Return to the terminal for details.")
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, *_args):
        pass


def exchange_code(issuer, code, verifier, *, client_id=None, client_secret=None, opener=None):
    _, authorization = client_credentials(client_id, client_secret)
    body = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier,
    }).encode()
    request = urllib.request.Request(
        issuer + "/token",
        data=body,
        headers={
            "Authorization": authorization,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with (opener or build_opener()).open(request, timeout=30) as response:
            result = read_json(response)
    except urllib.error.HTTPError as error:
        status = error.code
        try:
            details = read_json(error)
        except (ValueError, UnicodeError, json.JSONDecodeError, CliError):
            details = {}
        finally:
            error.close()
        if not isinstance(details, dict):
            details = {}
        # Discard descriptions and all other server-controlled response fields.
        error_name = safe_oauth_error(details.get("error"))
        raise CliError(
            f"Token exchange failed with HTTP status {status}; error={error_name}"
        ) from None
    except (json.JSONDecodeError, UnicodeError) as error:
        raise CliError("Token exchange returned malformed JSON") from error
    if not isinstance(result, dict) or not isinstance(result.get("access_token"), str):
        raise CliError("Token response did not contain an access_token")
    if not isinstance(result.get("token_type"), str) or result["token_type"].lower() != "bearer":
        raise CliError("Token response did not contain a Bearer token type")
    return result["access_token"]


def write_private_token(path, token):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise CliError(f"Refusing to replace a symbolic-link token path: {path}")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        # mkstemp creates the file with mode 0600 before any content is written.
        with os.fdopen(descriptor, "w", encoding="ascii") as output:
            output.write(token + "\n")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def issue_token(
    issuer,
    output,
    *,
    ca_file=None,
    expected_audience=None,
    client_id=None,
    client_secret=None,
    no_browser=False,
    show_url=print,
    open_browser=webbrowser.open,
    server_factory=http.server.HTTPServer,
    opener=None,
):
    issuer = validate_issuer(issuer)
    resolved_id, _ = client_credentials(client_id, client_secret)
    expected_audience = expected_audience or os.getenv("EXPECTED_AUDIENCE", DEFAULT_AUDIENCE)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).rstrip(b"=").decode()
    query = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": resolved_id,
        "redirect_uri": REDIRECT_URI,
        "scope": "openid wlcg",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    authorization_url = f"{issuer}/authorize?{query}"
    server = server_factory(("127.0.0.1", 8765), Callback)
    server.callback_query = None
    try:
        show_url(authorization_url)
        if not no_browser:
            open_browser(authorization_url)
        server.serve_forever()
    except KeyboardInterrupt:
        raise CliError("Interrupted before the OAuth callback arrived") from None
    finally:
        server.server_close()

    response = server.callback_query or {}
    if response.get("state", [None])[0] != state:
        raise CliError("OAuth callback state did not match; no token was requested")
    if "error" in response:
        error_name = safe_oauth_error(response["error"][0])
        raise CliError(f"Authorization failed: {error_name}")
    if "code" not in response:
        raise CliError("Authorization callback had no code")

    network = opener or build_opener(ca_file)
    token = exchange_code(
        issuer,
        response["code"][0],
        verifier,
        client_id=resolved_id,
        client_secret=client_secret,
        opener=network,
    )
    verified = verify_jwt(
        issuer,
        token,
        expected_audience=expected_audience,
        opener=network,
    )
    output = Path(output)
    write_private_token(output, token)
    printable = {
        key: verified.claims.get(key)
        for key in ("iss", "sub", "nersc_username", "aud", "scope", "exp")
    }
    return IssuedToken(claims=printable, output=output)


def introspect(issuer, token, *, opener, client_id=None, client_secret=None):
    _, authorization = client_credentials(client_id, client_secret)
    body = urllib.parse.urlencode({
        "token": token,
        "token_type_hint": "access_token",
    }).encode()
    request = urllib.request.Request(
        issuer + "/introspect",
        data=body,
        headers={
            "Accept": "application/json",
            "Authorization": authorization,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with opener.open(request, timeout=30) as response:
            result = read_json(response)
    except urllib.error.HTTPError as error:
        error.close()
        raise CliError(f"Introspection failed with HTTP {error.code}") from None
    except (json.JSONDecodeError, UnicodeError) as error:
        raise CliError("Introspection returned malformed JSON") from error
    if not isinstance(result, dict) or not isinstance(result.get("active"), bool):
        raise CliError("Introspection returned an invalid response")
    if not result["active"]:
        raise CliError("The issuer reports that this token is inactive")
    # RFC 7662 permits additional metadata. Do not print any of it.


def get_jwks(issuer, opener):
    request = urllib.request.Request(issuer + "/certs", headers={"Accept": "application/json"})
    try:
        with opener.open(request, timeout=30) as response:
            result = read_json(response)
    except urllib.error.HTTPError as error:
        error.close()
        raise CliError(f"JWKS retrieval failed with HTTP {error.code}") from None
    except (json.JSONDecodeError, UnicodeError) as error:
        raise CliError("The issuer returned malformed JSON") from error
    if not isinstance(result, dict):
        raise CliError("The issuer JWKS is not a JSON object")
    return result


def verify_jwt(issuer, token, *, expected_audience, opener):
    """Verify a token's RS256 signature, registered claims, and current validity."""
    jwks = get_jwks(issuer, opener)
    try:
        header = jwt.get_unverified_header(token)
        keys = jwks.get("keys", [])
        if not isinstance(keys, list):
            raise CliError("The issuer JWKS has no valid keys array")
        matches = [
            key for key in keys
            if isinstance(key, dict) and key.get("kid") == header.get("kid")
        ]
        if len(matches) != 1:
            raise CliError("The issuer JWKS does not contain exactly one matching key ID")
        jwk = matches[0]
        if jwk.get("kty") != "RSA" or jwk.get("alg", "RS256") != "RS256":
            raise CliError("The matching issuer key is not an RS256 RSA key")
        if jwk.get("use", "sig") != "sig" or "d" in jwk:
            raise CliError("The matching issuer key is not a public signing key")
        claims = jwt.decode(
            token,
            key=jwt.PyJWK.from_dict(jwk, algorithm="RS256").key,
            algorithms=["RS256"],
            issuer=issuer,
            audience=expected_audience,
            options={
                "require": [
                    "iss", "sub", "nersc_username", "aud", "iat", "exp", "scope"
                ]
            },
        )
        if not claims["sub"] or not claims["scope"]:
            raise CliError("The token has an empty subject or scope")
        nersc_username = claims.get("nersc_username")
        if (
            not isinstance(nersc_username, str)
            or re.fullmatch(r"[A-Za-z0-9._-]+", nersc_username) is None
        ):
            raise CliError("The token has no valid NERSC local username")
    except (ValueError, KeyError, TypeError, jwt.PyJWTError) as error:
        raise CliError(f"Token verification failed: {error}") from None
    printable = {claim: claims[claim] for claim in PRINTABLE_CLAIMS if claim in claims}
    return VerificationResult(
        claims=printable,
        expected_audience=expected_audience,
        introspected=False,
    )


def verify_token(
    issuer,
    token_file,
    *,
    ca_file=None,
    local_only=False,
    expected_audience=None,
    client_id=None,
    client_secret=None,
    opener=None,
):
    issuer = validate_issuer(issuer)
    token = read_token(Path(token_file))
    expected_audience = expected_audience or os.getenv("EXPECTED_AUDIENCE", DEFAULT_AUDIENCE)
    opener = opener or build_opener(ca_file)
    if not local_only:
        introspect(
            issuer,
            token,
            opener=opener,
            client_id=client_id,
            client_secret=client_secret,
        )
    result = verify_jwt(
        issuer, token, expected_audience=expected_audience, opener=opener
    )
    return VerificationResult(
        claims=result.claims,
        expected_audience=result.expected_audience,
        introspected=not local_only,
    )
