#!/usr/bin/env python3
"""Compatibility entry point for ``python -m scitokens_cli token issue``."""

import argparse
import json
import os
from pathlib import Path
import sys

from scitokens_cli.config import DEFAULT_ISSUER, DEFAULT_TOKEN_FILE, CliError
from scitokens_cli.tokens import issue_token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--issuer", default=os.getenv("ISSUER", DEFAULT_ISSUER))
    parser.add_argument("--output", default=os.getenv("TOKEN_FILE", str(DEFAULT_TOKEN_FILE)))
    parser.add_argument("--ca-file", default=os.getenv("ISSUER_CA_FILE"))
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    try:
        result = issue_token(
            args.issuer,
            Path(args.output),
            ca_file=args.ca_file,
            no_browser=args.no_browser,
        )
    except (CliError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print("Received an access token; the token itself is not printed.")
    print(json.dumps(result.claims, indent=2))
    print(f"Wrote the token with mode 0600 to {result.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
