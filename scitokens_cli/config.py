"""Shared configuration and network safety helpers."""

import base64
import json
import os
from pathlib import Path
import re
import ssl
import urllib.parse
import urllib.request

DEFAULT_ISSUER = "https://scitokens.nersc.gov/scitokens-server"
DEFAULT_CLIENT_ID = "scitokens-test-client"
DEFAULT_AUDIENCE = "https://dtn14.nersc.gov"
DEFAULT_TOKEN_FILE = Path(".secrets/token")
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


def client_credentials(client_id=None, client_secret=None):
    resolved_id = client_id or os.getenv("TEST_CLIENT_ID", DEFAULT_CLIENT_ID)
    resolved_secret = client_secret or os.getenv("TEST_CLIENT_SECRET")
    if not resolved_secret:
        raise CliError(
            "Set TEST_CLIENT_SECRET (for example: source .secrets/test-client.env)"
        )
    encoded = base64.b64encode(f"{resolved_id}:{resolved_secret}".encode()).decode("ascii")
    return resolved_id, f"Basic {encoded}"


def read_token(path):
    try:
        token = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        raise CliError(f"Token file does not exist: {path}") from None
    except (OSError, UnicodeError) as error:
        raise CliError(f"Cannot read token file {path}: {error}") from None
    if not token or any(character.isspace() for character in token):
        raise CliError(f"Token file is empty or contains whitespace: {path}")
    return token
