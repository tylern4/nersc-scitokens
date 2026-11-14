"""Shared configuration and network safety helpers."""

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import ssl
import urllib.parse
import urllib.request

DEFAULT_ISSUER = "https://scitokens.nersc.gov/scitokens-server"
DEVELOPMENT_ISSUER = "https://scitokens-dev.nersc.gov/scitokens-server"
DEFAULT_CLIENT_ID = "nersc-scitokens-cli"
DEFAULT_AUDIENCE = "https://dtn14.nersc.gov"
DEVELOPMENT_XROOTD_AUDIENCE = "dtn.nersc.gov"
DEFAULT_REQUESTED_SCOPES = "openid wlcg"
HTCONDOR_CLIENT_ID = "nersc-scitokens-htcondor"
COMBINED_CLIENT_ID = "nersc-scitokens-combined"
HTCONDOR_AUDIENCE = "cech.nersc.gov"
DEVELOPMENT_HTCONDOR_AUDIENCE = "compute.nersc.gov"
XROOTD_REQUIRED_SCOPES = (
    "storage.read:/", "storage.create:/", "storage.modify:/",
)
HTCONDOR_REQUIRED_SCOPES = ("condor:/READ", "condor:/WRITE")
COMBINED_REQUIRED_SCOPES = XROOTD_REQUIRED_SCOPES + HTCONDOR_REQUIRED_SCOPES
DEFAULT_NATIVE_SERVER = "roots://dtn14.nersc.gov"
DEFAULT_TOKEN_DIR = Path.home() / ".nersc"
DEFAULT_TOKEN_FILE = DEFAULT_TOKEN_DIR / "xrootd"
HTCONDOR_TOKEN_FILE = DEFAULT_TOKEN_DIR / "condor"
COMBINED_TOKEN_FILE = DEFAULT_TOKEN_DIR / "scitoken"
MAX_RESPONSE_BYTES = 1_048_576


class CliError(RuntimeError):
    """An expected failure that is safe to show without a traceback."""


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """Never forward credentials or bearer tokens to a redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise CliError(f"Unexpected HTTP {code} redirect")


def validate_issuer(value):
    issuer = value.rstrip("/")
    parsed = urllib.parse.urlsplit(issuer)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise CliError("The issuer must be an HTTPS URL without credentials, a query, or a fragment")
    return issuer


def validate_https_directory(value):
    parsed = urllib.parse.urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or not parsed.path.startswith("/")
        or parsed.query
        or parsed.fragment
    ):
        raise CliError(
            "The HTTP destination must be an HTTPS directory URL without "
            "credentials, a query, or a fragment"
        )
    return value.rstrip("/")


def build_opener(ca_file=None):
    context = ssl.create_default_context(cafile=ca_file)
    return urllib.request.build_opener(
        NoRedirects(), urllib.request.HTTPSHandler(context=context)
    )


def read_json(response, *, limit=MAX_RESPONSE_BYTES):
    raw = response.read(limit + 1)
    if len(raw) > limit:
        raise CliError("The server response exceeded the size limit")
    charset = response.headers.get_content_charset("utf-8")
    return json.loads(raw.decode(charset))


def safe_oauth_error(value):
    """Return only a syntactically valid OAuth error code, never a description."""
    if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", value):
        return value
    return "unreported"


def read_token(path):
    path = path.expanduser()
    try:
        token = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        raise CliError(f"Token file does not exist: {path}") from None
    except (OSError, UnicodeError) as error:
        raise CliError(f"Cannot read token file {path}: {error}") from None
    if not token or any(character.isspace() for character in token):
        raise CliError(f"Token file is empty or contains whitespace: {path}")
    _check_token_expiry(token)
    return token


def _check_token_expiry(token):
    """Give a renewal hint without treating unsigned JWT claims as verified."""
    parts = token.split(".")
    if len(parts) != 3:
        return
    payload = parts[1]
    try:
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
    except (UnicodeError, ValueError, RecursionError):
        return
    if not isinstance(claims, dict):
        return
    expires = claims.get("exp")
    if (
        isinstance(expires, bool)
        or not isinstance(expires, (int, float))
        or expires > datetime.now(timezone.utc).timestamp()
    ):
        return
    try:
        timestamp = datetime.fromtimestamp(expires, timezone.utc).isoformat(
            timespec="seconds"
        )
    except (OSError, OverflowError, ValueError):
        timestamp = str(expires)
    raise CliError(
        f"The saved token expired at {timestamp}. "
        "Run 'nersc-scitokens token issue' to obtain a new token."
    )
