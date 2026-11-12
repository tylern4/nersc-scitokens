# NERSC SciTokens CLI

`scitokens-cli` obtains and verifies tokens from the NERSC SciTokens issuer and tests access to NERSC storage through XRootD.

The default issuer is `https://scitokens.nersc.gov/scitokens-server`. Tokens are never printed by the CLI. New tokens are saved with mode `0600` under `.secrets/token` by default.

## Install

Python 3.11 or newer is required. Install with [uv](https://docs.astral.sh/uv/):

```sh
uv tool install git+https://github.com/tylern4/nersc-scitokens.git
scitokens-cli --help
```

To update to the latest commit:

```sh
uv tool install --force git+https://github.com/tylern4/nersc-scitokens.git
```

## Configure client credentials

Token issuance requires the OAuth test-client ID and secret supplied by your SciTokens administrator. Set them without storing them in this repository:

```sh
export TEST_CLIENT_ID=scitokens-test-client
export TEST_CLIENT_SECRET='REPLACE_WITH_THE_PROVIDED_CLIENT_SECRET'
mkdir -p .secrets
chmod 700 .secrets
```

`TEST_CLIENT_ID` defaults to `scitokens-test-client` and can be omitted when using that client. The client secret has no default.

## Issue and verify a token

Run the interactive NERSC/Globus login:

```sh
scitokens-cli token issue
```

The command opens a browser, completes the OAuth callback on your local machine, verifies the returned token, and prints selected claims rather than the token itself. Confirm that `nersc_username` is your NERSC login.

Check the token again while it remains valid:

```sh
scitokens-cli token verify
scitokens-cli token verify --local-only
```

The first command checks issuer introspection and the signed JWT. The second skips introspection but still verifies the signature, issuer, audience, expiry, storage scopes, and NERSC username.

Use `--token-file PATH` or `TOKEN_FILE` to store the token somewhere else. Use `--issuer URL` or `ISSUER` to select a different NERSC issuer, such as `https://scitokens-dev.nersc.gov/scitokens-server`.

## Test HTTPS storage access

Choose a directory where your NERSC account has write permission. This command creates a small file, reads it back, overwrites it, and deletes it:

```sh
scitokens-cli xrootd http \
  "https://dtn14.nersc.gov:1094/global/cfs/cdirs/das/$USER"
```

To measure a larger single-stream transfer:

```sh
scitokens-cli xrootd throughput \
  "https://dtn14.nersc.gov:1094/global/cfs/cdirs/das/$USER" \
  --size-gib 10
```

The throughput test streams 10 GiB in each direction by default, without creating a local test file. It reports elapsed seconds, MiB/s, and Mbit/s for PUT and GET, compares SHA-256 digests, and deletes the remote file. Its timing includes TLS, HTTP, and client processing overhead.

## Test native XRootD access

Native access needs the optional `xrootd` dependency. Install it in an isolated tool environment with:

```sh
uv tool install --force 'nersc-scitokens[xrootd] @ git+https://github.com/tylern4/nersc-scitokens.git'
```

Then run:

```sh
scitokens-cli xrootd native "/global/cfs/cdirs/das/$USER"
```

Native mode uses `roots://dtn14.nersc.gov` by default. Add `--keep` to retain the test file for an ownership check, then delete it after confirming that it belongs to your NERSC account rather than the `xrootd` service account.

## Command reference

```text
scitokens-cli token issue
scitokens-cli token verify [--local-only]
scitokens-cli diagnose auth
scitokens-cli xrootd http URL
scitokens-cli xrootd throughput URL [--size-gib N]
scitokens-cli xrootd native PATH [--keep]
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
