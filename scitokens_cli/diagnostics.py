"""Issuer diagnostics that never exchange a usable authorization grant."""

from dataclasses import dataclass
import json
import urllib.error
import urllib.parse
import urllib.request

from .config import (
    CliError,
    build_opener,
    client_credentials,
    read_json,
    safe_oauth_error,
    validate_issuer,
)


@dataclass(frozen=True)
class AuthDiagnostic:
    status: int
    error: str


def diagnose_auth(
    issuer,
    *,
    ca_file=None,
    client_id=None,
    client_secret=None,
    opener=None,
):
    """Authenticate with an expired fake code; 400/invalid_grant is success."""
    issuer = validate_issuer(issuer)
    _, authorization = client_credentials(client_id, client_secret)
    body = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        # This OA4MP-shaped URI has an expired timestamp and cannot issue a token.
        "code": (
            "https://issuer.invalid/oauth2/00000000000000000000000000000000"
            "?type=authzGrant&ts=1&version=v2.0&lifetime=1"
        ),
        "redirect_uri": "http://127.0.0.1:8765/callback",
    }).encode()
    request = urllib.request.Request(
        issuer + "/token",
        data=body,
        headers={
            "Authorization": authorization,
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with (opener or build_opener(ca_file)).open(request, timeout=30) as response:
            status = response.status
            raise CliError(f"Invalid code unexpectedly returned HTTP {status}")
    except urllib.error.HTTPError as error:
        status = error.code
        try:
            result = read_json(error)
        except (ValueError, UnicodeError, json.JSONDecodeError, CliError):
            result = {}
        finally:
            error.close()
    if not isinstance(result, dict):
        result = {}
    # Response descriptions may reflect sensitive input and are never displayed.
    error_name = safe_oauth_error(result.get("error"))
    if status != 400 or error_name != "invalid_grant":
        raise CliError(
            f"Client authentication diagnostic failed: HTTP {status}, error={error_name}"
        )
    return AuthDiagnostic(status=status, error=error_name)
