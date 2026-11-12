#!/usr/bin/env python3
"""Compatibility entry point for ``python -m scitokens_cli token verify``."""

import argparse
import json
import os
from pathlib import Path
import sys

from scitokens_cli.config import DEFAULT_ISSUER, CliError
from scitokens_cli.tokens import verify_token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--issuer", default=os.getenv("ISSUER", DEFAULT_ISSUER))
    parser.add_argument("--token-file", type=Path, default=Path(
        os.getenv("TOKEN_FILE", ".secrets/token")
    ))
    parser.add_argument("--ca-file", default=os.getenv("ISSUER_CA_FILE"))
    parser.add_argument("--local-only", action="store_true")
    args = parser.parse_args()
    try:
        result = verify_token(
            args.issuer,
            args.token_file,
            ca_file=args.ca_file,
            local_only=args.local_only,
        )
    except (CliError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if result.introspected:
        print("Issuer introspection: PASS (token is active)")
    print("JWT signature and registered claims: PASS")
    print(json.dumps(result.claims, indent=2))
    print(f"Expires (UTC): {result.expires.isoformat()}")
    print(f"Expected audience: {result.expected_audience}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
