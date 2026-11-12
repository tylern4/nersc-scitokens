# NERSC SciTokens CLI

`nersc-scitokens` obtains and verifies tokens from the NERSC SciTokens issuer and tests access to NERSC storage through XRootD.

The default issuer is `https://scitokens.nersc.gov/scitokens-server`. Tokens are never printed by the CLI. New tokens are saved with mode `0600` at `~/.xrootd/nersc/token` by default.

## Install

Python 3.11 or newer is required. Install with [uv](https://docs.astral.sh/uv/):

```sh
uv tool install git+https://github.com/tylern4/nersc-scitokens.git
nersc-scitokens --help
```

To update to the latest commit:

```sh
uv tool install --force git+https://github.com/tylern4/nersc-scitokens.git
```

## Prepare a token directory

No OAuth client secret is required or accepted. The CLI uses the registered public client `nersc-scitokens-cli` with PKCE. Create a private directory for the issued token:

```sh
mkdir -p ~/.xrootd/nersc
chmod 700 ~/.xrootd/nersc
```

## Issue and verify a token

Run the interactive NERSC/Globus login:

```sh
nersc-scitokens token issue
```

The command opens a browser, completes the OAuth callback on your local machine, verifies the returned token, and prints selected claims rather than the token itself. Confirm that `nersc_username` is your NERSC login. Public-client tokens expire after one hour; run the command again to get a fresh token.

Check the token again while it remains valid:

```sh
nersc-scitokens token verify
```

This verifies the signed JWT locally using the issuer's public JWKS. It checks the signature, issuer, audience, expiry, storage scopes, and NERSC username. It does not call an introspection endpoint, so it cannot detect out-of-band revocation before the token expires.

Use `--token-file PATH` or `TOKEN_FILE` to store the token somewhere else. Use `--issuer URL` or `ISSUER` to select a different NERSC issuer, such as `https://scitokens-dev.nersc.gov/scitokens-server`.

## Test HTTPS storage access

Choose a directory where your NERSC account has write permission. This command creates a small file, reads it back, overwrites it, and deletes it:

```sh
nersc-scitokens xrootd http \
  "https://dtn14.nersc.gov:1094/global/cfs/cdirs/das/$USER"
```

To measure a larger single-stream transfer:

```sh
nersc-scitokens xrootd throughput \
  "https://dtn14.nersc.gov:1094/global/cfs/cdirs/das/$USER" \
  --size-gib 10
```

The throughput test streams 10 GiB in each direction by default, without creating a local test file. It reports elapsed seconds, MiB/s, and Mbit/s for PUT and GET, compares SHA-256 digests, and deletes the remote file. Its timing includes TLS, HTTP, and client processing overhead.

## Test native XRootD access

Native access needs the optional `xrootd` dependency. Install it in an isolated tool environment with:

```sh
uv tool install --force 'nersc-scitokens[xrootd] @ git+https://github.com/tylern4/nersc-scitokens.git'
```

### macOS CA setup for dtn14

XRootD does not use the macOS system keychain. In addition, dtn14's native TLS service currently sends only its `dtn.nersc.gov` leaf certificate, while its HTTPS service sends the required InCommon intermediate. Supply that public intermediate to the native client without disabling verification.

With Homebrew's `ca-certificates` and `openssl` packages installed, extract the intermediate from a verified HTTPS connection and append it to a separate CA bundle:

```sh
export CA_BUNDLE=/opt/homebrew/etc/ca-certificates/cert.pem
export CA_WORK="$HOME/.xrootd/nersc/native-tls"
mkdir -p "$CA_WORK"
chmod 700 "$CA_WORK"

openssl s_client \
  -connect dtn14.nersc.gov:1094 \
  -servername dtn14.nersc.gov \
  -verify_hostname dtn14.nersc.gov \
  -verify_return_error -CAfile "$CA_BUNDLE" -showcerts \
  </dev/null >"$CA_WORK/https-chain.pem" &&

python3 - "$CA_WORK/https-chain.pem" "$CA_BUNDLE" \
  "$HOME/.xrootd/nersc/native-ca-bundle.pem" <<'PY'
from pathlib import Path
import sys

chain, system_bundle, output = map(Path, sys.argv[1:])
marker = "-----END CERTIFICATE-----"
certificates = [
    part + marker + "\n"
    for part in chain.read_text().split(marker)
    if "-----BEGIN CERTIFICATE-----" in part
]
assert len(certificates) >= 2, "No intermediate certificate in HTTPS chain"
output.write_text(system_bundle.read_text().rstrip() + "\n" + certificates[1])
output.chmod(0o600)
print(f"Prepared {output} from a verified HTTPS chain")
PY

export X509_CERT_FILE="$HOME/.xrootd/nersc/native-ca-bundle.pem"
unset X509_CERT_DIR
```

The `openssl s_client` command fails if the original HTTPS chain cannot be verified. Regenerate the supplemental bundle when dtn14's certificate chain changes. These steps are only a client workaround; the proper server-side fix is for native XRootD to send the same complete chain as HTTPS.

### Run the transfer check

```sh
nersc-scitokens xrootd native "/global/cfs/cdirs/das/$USER"
```

Native mode uses `roots://dtn14.nersc.gov` by default. The command creates a random test file, reads and compares it, overwrites it, and deletes it.

Add `--keep` to retain the file for an ownership check. Confirm that its POSIX owner is your NERSC account rather than the `xrootd` service account, then delete it. XRootD's `FileSystem.stat()` reports `owner`, `group`, and `modeoctstr` when the server provides extended information, so this check does not require SSH to dtn14.

## Command reference

```text
nersc-scitokens token issue
nersc-scitokens token verify
nersc-scitokens xrootd http URL
nersc-scitokens xrootd throughput URL [--size-gib N]
nersc-scitokens xrootd native PATH [--keep]
```

All commands accept `--help`. Token issuer and transfer CA certificates can be overridden with the options shown there; do not disable TLS verification.

## Development and tests

```sh
git clone https://github.com/tylern4/nersc-scitokens.git
cd nersc-scitokens
uv sync
uv run python -m unittest discover -s tests -v
```

Tests use synthetic credentials and mocked network clients. They do not contact the issuer, open a browser, or transfer files.
