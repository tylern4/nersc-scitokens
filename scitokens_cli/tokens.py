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
    DEFAULT_CLIENT_ID,
    DEFAULT_REQUESTED_SCOPES,
    build_opener,
    read_json,
    read_token,
    safe_oauth_error,
    validate_issuer,
)

PRINTABLE_CLAIMS = (
    "iss", "sub", "nersc_username", "wlcg.groups", "aud", "scope", "wlcg.ver",
    "iat", "nbf", "exp",
)
REDIRECT_URI = "http://127.0.0.1:8765/callback"
STORAGE_OPERATIONS = frozenset(("read", "create", "modify"))
GROUP_PATTERN = re.compile(
    r"/[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*\Z"
)


def validate_group(value):
    """Validate one absolute WLCG group name before putting it in OAuth scope."""
    if not isinstance(value, str) or GROUP_PATTERN.fullmatch(value) is None:
        raise CliError("The group must be an absolute name such as /collab")
    return value


def group_scope(value):
    return f"wlcg.groups:{validate_group(value)}"


def capability_satisfies(granted, required):
    """Return whether a granted signed scope covers a required capability.

    Storage capabilities use hierarchical absolute paths: a grant at the required
    path or below it is sufficient, but a different storage operation never is.
    Dot segments are rejected so lexical matching cannot hide path traversal.
    Thus storage.read:/scitokens satisfies storage.read:/ for the development
    issuer. Condor and all other capabilities require an exact string match.
    """
    if not isinstance(granted, str) or not isinstance(required, str):
        return False
    granted_operation, granted_separator, granted_path = granted.partition(":")
    required_operation, required_separator, required_path = required.partition(":")
    same_storage_operation = (
        granted_separator == ":"
        and required_separator == ":"
        and granted_operation == required_operation
        and granted_operation.startswith("storage.")
        and granted_operation.removeprefix("storage.") in STORAGE_OPERATIONS
    )
    if same_storage_operation and any(
        segment in (".", "..")
        for path in (granted_path, required_path)
        for segment in path.split("/")
    ):
        return False
    if granted == required:
        return True
    if (
        not same_storage_operation
        or not granted_path.startswith("/")
        or not required_path.startswith("/")
    ):
        return False
    # A slash boundary prevents /scitokens-other from matching /scitokens.
    return granted_path.startswith(required_path.rstrip("/") + "/")


def _expected_audiences(value):
    audiences = (value,) if isinstance(value, str) else tuple(value)
    if not audiences or any(not isinstance(item, str) or not item for item in audiences):
        raise CliError("At least one nonempty expected audience is required")
    return audiences


def _missing_capabilities(scope, required_scopes):
    if not isinstance(scope, str):
        raise CliError("The token has no valid signed scope string")
    granted = scope.split()
    return tuple(
        required for required in required_scopes
        if not any(capability_satisfies(item, required) for item in granted)
    )


@dataclass(frozen=True)
class IssuedToken:
    claims: dict
    output: Path


@dataclass(frozen=True)
class VerificationResult:
    claims: dict
    expected_audience: str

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


def hosted_redirect_uri(issuer):
    return f"{issuer}/complete"


def exchange_code(
    issuer, code, verifier, *, client_id=None, redirect_uri=REDIRECT_URI, opener=None
):
    resolved_id = client_id or DEFAULT_CLIENT_ID
    body = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "client_id": resolved_id,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }).encode()
    request = urllib.request.Request(
        issuer + "/token",
        data=body,
        headers={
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
    path = path.expanduser()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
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
    required_scopes=None,
    client_id=None,
    requested_scopes=None,
    group=None,
    no_browser=False,
    paste_code=False,
    show_url=print,
    open_browser=webbrowser.open,
    server_factory=http.server.HTTPServer,
    read_callback=input,
    opener=None,
):
    issuer = validate_issuer(issuer)
    resolved_id = client_id or DEFAULT_CLIENT_ID
    expected_audience = expected_audience or os.getenv("EXPECTED_AUDIENCE", DEFAULT_AUDIENCE)
    requested_scopes = requested_scopes or DEFAULT_REQUESTED_SCOPES
    if group is not None:
        group = validate_group(group)
        requested_scopes = f"{requested_scopes} {group_scope(group)}"
    redirect_uri = hosted_redirect_uri(issuer) if paste_code else REDIRECT_URI
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).rstrip(b"=").decode()
    query = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": resolved_id,
        "redirect_uri": redirect_uri,
        "scope": requested_scopes,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    authorization_url = f"{issuer}/authorize?{query}"
    server = None
    if not paste_code:
        server = server_factory(("127.0.0.1", 8765), Callback)
        server.callback_query = None
    response = None
    try:
        show_url(authorization_url)
        if paste_code:
            try:
                pasted = read_callback(
                    "Paste the authorization code shown on the issuer page: "
                ).strip()
            except EOFError:
                raise CliError("No authorization code was provided") from None
            if not pasted:
                raise CliError("No authorization code was provided")
            if not re.fullmatch(r"[A-Z2-7]+", pasted):
                raise CliError(
                    "Paste only the Base32 authorization code displayed on the issuer page"
                )
            response = {"code": [pasted]}
        else:
            if not no_browser:
                open_browser(authorization_url)
            server.serve_forever()
            response = server.callback_query
    except KeyboardInterrupt:
        raise CliError("Interrupted before the OAuth callback arrived") from None
    finally:
        if server is not None:
            server.server_close()

    response = response or {}
    if not paste_code and response.get("state") != [state]:
        raise CliError("OAuth callback state did not match; no token was requested")
    if "error" in response:
        error_name = safe_oauth_error(response["error"][0])
        raise CliError(f"Authorization failed: {error_name}")
    codes = response.get("code", [])
    if len(codes) != 1 or not codes[0]:
        raise CliError("Authorization callback did not have exactly one code")

    network = opener or build_opener(ca_file)
    token = exchange_code(
        issuer,
        codes[0],
        verifier,
        client_id=resolved_id,
        redirect_uri=redirect_uri,
        opener=network,
    )
    verified = verify_jwt(
        issuer,
        token,
        expected_audience=expected_audience,
        required_scopes=required_scopes,
        required_group=group,
        require_no_group=group is None,
        opener=network,
    )
    output = Path(output).expanduser()
    write_private_token(output, token)
    return IssuedToken(claims=verified.claims, output=output)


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


def verify_jwt(
    issuer, token, *, expected_audience, opener, required_scopes=None,
    required_group=None, require_no_group=False,
):
    """Verify a token's RS256 signature, registered claims, and current validity."""
    audiences = _expected_audiences(expected_audience)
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
            audience=audiences[0] if len(audiences) == 1 else audiences,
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
        groups = claims.get("wlcg.groups", [])
        if (
            not isinstance(groups, list)
            or any(GROUP_PATTERN.fullmatch(item) is None for item in groups
                   if isinstance(item, str))
            or any(not isinstance(item, str) for item in groups)
        ):
            raise CliError("The token has an invalid wlcg.groups claim")
        if require_no_group and "wlcg.groups" in claims:
            raise CliError("Default token issuance does not allow a group claim")
        if required_group is not None and groups != [validate_group(required_group)]:
            raise CliError("The token does not contain exactly the requested group")
        token_audience = claims["aud"]
        actual_audiences = (
            (token_audience,) if isinstance(token_audience, str) else token_audience
        )
        if any(expected not in actual_audiences for expected in audiences):
            raise CliError("The token does not contain every expected audience")
        if required_scopes is not None and _missing_capabilities(
            claims["scope"], required_scopes
        ):
            raise CliError("The token is missing required capabilities")
    except (ValueError, KeyError, TypeError, jwt.PyJWTError) as error:
        raise CliError(f"Token verification failed: {error}") from None
    printable = {claim: claims[claim] for claim in PRINTABLE_CLAIMS if claim in claims}
    return VerificationResult(
        claims=printable,
        expected_audience=", ".join(audiences),
    )


def verify_token(
    issuer,
    token_file,
    *,
    ca_file=None,
    expected_audience=None,
    required_scopes=None,
    required_group=None,
    require_no_group=False,
    opener=None,
):
    issuer = validate_issuer(issuer)
    token = read_token(Path(token_file))
    expected_audience = expected_audience or os.getenv("EXPECTED_AUDIENCE", DEFAULT_AUDIENCE)
    opener = opener or build_opener(ca_file)
    return verify_jwt(
        issuer,
        token,
        expected_audience=expected_audience,
        required_scopes=required_scopes,
        required_group=required_group,
        require_no_group=require_no_group,
        opener=opener,
    )
