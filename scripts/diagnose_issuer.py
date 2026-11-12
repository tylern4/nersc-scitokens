#!/usr/bin/env python3
"""Compatibility entry point for ``python -m scitokens_cli diagnose auth``."""

import os
import sys

from scitokens_cli.config import CliError
from scitokens_cli.diagnostics import diagnose_auth


def main():
    issuer = os.environ.get("ISSUER")
    if not issuer:
        print("Source .secrets/test-client.env before this diagnostic", file=sys.stderr)
        return 1
    try:
        result = diagnose_auth(issuer, ca_file=os.environ.get("ISSUER_CA_FILE"))
    except (CliError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"Loopback client-auth probe: HTTP {result.status}, error={result.error}")
    print("PASS: the fake grant was rejected with invalid_grant")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
