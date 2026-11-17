# NERSC SciTokens CLI

`nersc-scitokens` obtains and verifies NERSC SciTokens for XRootD and/or HTCondor and tests access to NERSC storage through XRootD.

The default issuer is `https://scitokens.nersc.gov/scitokens-server`. Tokens are never printed by the CLI. New tokens are saved with mode `0600` at the selected profile's default path below.

## Install

Python 3.13 or newer is required, including for the automatic native TLS chain setup. Install with [uv](https://docs.astral.sh/uv/):

```sh
uv tool install git+https://github.com/tylern4/nersc-scitokens.git
nersc-scitokens --help
```

To update to the latest commit:

```sh
uv tool install --force git+https://github.com/tylern4/nersc-scitokens.git
```

## Issue and verify a token

Run the interactive NERSC/Globus login:

```sh
nersc-scitokens token issue
```

Select exactly the public-client profile needed. With no service flag, both `token issue` and `token verify` use XRootD.

| Selection | Public client | Requested OAuth scopes | Required capabilities | Audience | Default token path |
| --- | --- | --- | --- | --- | --- |
| default or `--xrootd` | `nersc-scitokens-cli` | `openid wlcg` | `storage.read:/ storage.create:/ storage.modify:/` | `dtn.nersc.gov` | `~/.nersc/xrootd` |
| `--htcondor` | `nersc-scitokens-htcondor` | `openid` | `condor:/READ condor:/WRITE` | `compute.nersc.gov` | `~/.nersc/condor` |
| `--xrootd --htcondor` | `nersc-scitokens-combined` | `openid` | All five above | `dtn.nersc.gov` and `compute.nersc.gov` | `~/.nersc/scitoken` |

Production and development use these same audiences. Audience values are exact opaque strings, not URLs that the CLI contacts; do not add `https://`. For example, `dtn.nersc.gov` is not a replacement for the `dtn14.nersc.gov` transfer endpoint in the examples below. Callers cannot select arbitrary audiences.

Issue and verify a combined token with both flags:

```sh
nersc-scitokens token issue --xrootd --htcondor
nersc-scitokens token verify --xrootd --htcondor
```

Tokens have no `wlcg.groups` claim by default. If an administrator has authorized a group for your identity, request it explicitly with the default XRootD or combined profile:

```sh
nersc-scitokens token issue --group /dasml --token-file ~/.nersc/xrootd-dasml
```

This adds the standard OAuth scope `wlcg.groups:/dasml`. The issuer checks its own allowlist and rejects an unauthorized group; the flag does not grant membership. The CLI verifies that the signed token contains exactly the requested group. Without `--group`, no group scope is requested and default issuance rejects a returned token if it contains any group claim. Standalone verification and claim output include `wlcg.groups` when it is present. `--group` is not valid for the HTCondor-only profile.

By default, the command opens a browser, starts a loopback listener on `127.0.0.1:8765`, verifies the returned token, and prints selected claims rather than the token itself. `--no-browser` prints the login URL without opening a browser but still requires the loopback listener to receive the callback.

The command creates a missing token directory with mode `0700`; existing directory permissions are left unchanged. No OAuth client secret is required or accepted. The CLI uses the selected registered public client with PKCE. Confirm that `nersc_username` is your NERSC login. Public-client tokens are configured to expire after 11 days; run the command again to get a fresh token. An already issued token keeps its original expiration. Commands detect an expired saved JWT before contacting storage and ask you to issue a new one.

For an SSH or headless session, opt in to hosted code entry:

```sh
nersc-scitokens token issue --paste-code
```

Open the printed authorization URL in a browser on any machine. After login, the browser shows one authorization code on the issuer's HTTPS page. Copy that code into the terminal prompt. The CLI exchanges it with the same hosted callback URI and the PKCE verifier kept on the remote machine. It does not open a browser, start a listener, require a failed localhost page, or need an SSH tunnel. The token is saved on the machine running the command.

The normal loopback browser flow remains the default and retains its OAuth `state` checks. `--paste-code` accepts only the displayed authorization code, not a callback URL.

Check the token again while it remains valid:

```sh
nersc-scitokens token verify
```

This verifies the signed JWT locally using the issuer's public JWKS. It checks the signature, issuer, every expected audience, expiry, all capabilities required by the selected profile, and NERSC username. `token verify` accepts the same profile flags and token paths as `token issue`. It does not call an introspection endpoint, so it cannot detect out-of-band revocation before the token expires.

The reusable `scitokens_cli.tokens.capability_satisfies(granted, required)` matcher permits a storage grant only for the same operation at the required path or a descendant path. It rejects `.` and `..` path segments rather than relying on lexical prefix matching. Development scopes such as `storage.read:/scitokens` satisfy `storage.read:/`; Condor capabilities must match exactly. Library calls to `verify_token` that omit `required_scopes` retain the previous nonempty-scope-only check, while CLI verification always enforces its selected profile.

Use `--token-file PATH` or `TOKEN_FILE` to override the selected profile's token path for both issuance and verification. Use `--issuer URL` or `ISSUER` to select a different NERSC issuer, such as `https://scitokens-dev.nersc.gov/scitokens-server`.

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

The throughput test streams 10 GiB in each direction by default, without creating a local test file. It reports elapsed seconds, MiB/s, and Mbit/s for PUT and GET, compares SHA-256 digests, and deletes the remote file. Its timing includes TLS, HTTP, and client processing overhead. Add `--decimal-rate` to report human-readable decimal byte rates instead, automatically selecting B/s, kB/s, MB/s, or GB/s.

## Test native XRootD access

Native access needs the optional `xrootd` dependency. Install it in an isolated tool environment with:

```sh
uv tool install --force 'nersc-scitokens[xrootd] @ git+https://github.com/tylern4/nersc-scitokens.git'
```

### Automatic CA setup for dtn14

No manual CA exports are needed when using the library or CLI without custom CA settings. dtn14's native TLS service currently omits its `dtn.nersc.gov` intermediate certificate, while its HTTPS service supplies it. Before each native operation, the library authenticates the HTTPS endpoint using Python's normal certificate-chain and hostname checks. It writes the CA certificates from that verified chain to a private temporary bundle and configures XRootD to use them. No token material is sent during this step, and the temporary bundle is deleted afterward.

Explicit `X509_CERT_FILE` or `X509_CERT_DIR` environment settings are left untouched. To use a custom CA bundle, configure both for your XRootD installation; the library does not disable TLS verification. Server-side delivery of a complete native certificate chain remains the proper long-term fix.

### Run the transfer check

```sh
nersc-scitokens xrootd native "/global/cfs/cdirs/das/$USER"
```

Native mode uses `roots://dtn14.nersc.gov` by default. The command creates a random test file, reads and compares it, overwrites it, and deletes it.

Add `--keep` to retain the file for an ownership check. Confirm that its POSIX owner is your NERSC account rather than the `xrootd` service account, then delete it. XRootD's `FileSystem.stat()` reports `owner`, `group`, and `modeoctstr` when the server provides extended information, so this check does not require SSH to dtn14.

### Native file operations

These commands use the same library-level default server, `roots://dtn14.nersc.gov`, and the default token file at `~/.nersc/xrootd`. Supply absolute storage paths; `--server` overrides the native endpoint when needed.

```sh
work="/global/cfs/cdirs/das/$USER/scitokens-demo"
nersc-scitokens xrootd mkdir "$work" --parents
nersc-scitokens xrootd upload local-file.bin "$work/remote-file.bin"
nersc-scitokens xrootd ls "$work"
nersc-scitokens xrootd stat "$work/remote-file.bin"
nersc-scitokens xrootd download "$work/remote-file.bin" downloaded-file.bin
nersc-scitokens xrootd download /global/cfs/cdirs/nstaff/gsharing/test-share . --recursive --jobs 4
nersc-scitokens xrootd ls "$work" --json
nersc-scitokens xrootd stat "$work/remote-file.bin" --json
nersc-scitokens xrootd du "$work" --jobs 4
nersc-scitokens xrootd rm "$work/remote-file.bin"
nersc-scitokens xrootd rm "$work" --directory
```

`ls FILE` shows the same metadata as `stat FILE`. Both metadata commands accept `--json`. Directory listings serialize as an object with `path` and `entries`; individual metadata includes numeric sizes and Unix timestamps.

`du PATH` recursively sums apparent file sizes from native metadata, rather than physical block usage. It reports known bytes, files, and directories, including the starting directory in the directory count. A single file uses its metadata directly. Directory scans use four concurrent listings by default, configurable with `--jobs 1` through `--jobs 32`. Scans show progress by default; use `--no-progress` to disable it. `du --json` emits the byte total, both counts, and `complete` without progress. If the server omits a file size, the byte total is a subtotal and `complete` is `false`. A directory that denies read permission is named in the output and skipped while the rest of the scan continues. Its path appears in `unreadable_directories`, and `complete` is also `false`. Recursive downloads still stop on unreadable directories.

Uploads stream local files and refuse to replace remote files unless `--force` is given. Forced uploads write and close a unique sibling staging file before renaming it into place. A failed non-forced upload retains its exclusive partial destination and names it in a warning, because automatic deletion could race another writer. Downloads default to the remote basename in the current directory. An existing directory argument has the same effect. Downloads use a private, mode-`0600` temporary file followed by atomic installation and also require `--force` to replace an existing destination.

`download --recursive` copies a directory into `LOCAL_PATH/NAME`, preserving nested directories. It is off by default for directory paths. The scan phase shows files, directories, and known bytes; the transfer phase shows total bytes and completed files. Both appear by default in a terminal. Use `--no-progress` to disable them and `--jobs N` to select 1 through 32 directory-scan and file-download workers, with four as the default. Each file is atomically installed independently. If a recursive transfer fails, already downloaded files and new directories remain, but partial `.part` files from active transfers are removed. Avoid recursively downloading into directories that other local users can modify.

`rm` removes one file; `rm --directory` only removes an empty directory. `mkdir --parents` (`-p`) creates missing parents. There is no recursive deletion.

## Command reference

```text
nersc-scitokens token issue [--xrootd] [--htcondor] [--group GROUP] [--token-file PATH]
nersc-scitokens token verify [--xrootd] [--htcondor] [--token-file PATH]
nersc-scitokens xrootd http URL
nersc-scitokens xrootd throughput URL [--size-gib N] [--decimal-rate]
nersc-scitokens xrootd native PATH [--keep]
nersc-scitokens xrootd ls PATH [--json]
nersc-scitokens xrootd stat PATH [--json]
nersc-scitokens xrootd du PATH [--json] [--jobs N] [--no-progress]
nersc-scitokens xrootd upload LOCAL_PATH PATH [--force]
nersc-scitokens xrootd download PATH [LOCAL_PATH] [--recursive] [--jobs N] [--force]
nersc-scitokens xrootd rm PATH [--directory]
nersc-scitokens xrootd mkdir PATH [--parents]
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
