"""Click arguments and Rich output for issuer and transfer checks."""

from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from functools import wraps
import json
from pathlib import Path
import threading

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from tqdm import tqdm

from . import __version__
from .config import (
    COMBINED_CLIENT_ID,
    COMBINED_REQUIRED_SCOPES,
    COMBINED_TOKEN_FILE,
    DEFAULT_AUDIENCE,
    DEFAULT_CLIENT_ID,
    DEFAULT_ISSUER,
    DEFAULT_NATIVE_SERVER,
    DEFAULT_REQUESTED_SCOPES,
    DEFAULT_TOKEN_FILE,
    DEVELOPMENT_HTCONDOR_AUDIENCE,
    DEVELOPMENT_ISSUER,
    DEVELOPMENT_XROOTD_AUDIENCE,
    HTCONDOR_AUDIENCE,
    HTCONDOR_CLIENT_ID,
    HTCONDOR_REQUIRED_SCOPES,
    HTCONDOR_TOKEN_FILE,
    XROOTD_REQUIRED_SCOPES,
    CliError,
    validate_issuer,
)
from .tokens import issue_token, verify_token
from .transfers import (
    native_download,
    native_du,
    native_list,
    native_mkdir,
    native_rm,
    native_stat,
    native_upload,
    test_http_throughput,
    test_http_transfer,
    test_native_transfer,
)


@dataclass(frozen=True)
class TokenProfile:
    client_id: str
    requested_scopes: str
    required_scopes: tuple[str, ...]
    expected_audiences: tuple[str, ...]
    token_file: Path


def token_profiles(issuer):
    """Return the fixed public-client profiles for a known deployment.

    Development and production use the same administrator-owned audiences.
    Other issuer URLs retain the production expectations rather than allowing
    callers to supply arbitrary audiences.
    """
    development = validate_issuer(issuer) == DEVELOPMENT_ISSUER
    xrootd_audience = (
        DEVELOPMENT_XROOTD_AUDIENCE if development else DEFAULT_AUDIENCE
    )
    htcondor_audience = (
        DEVELOPMENT_HTCONDOR_AUDIENCE if development else HTCONDOR_AUDIENCE
    )
    return (
        TokenProfile(
            client_id=DEFAULT_CLIENT_ID,
            requested_scopes=DEFAULT_REQUESTED_SCOPES,
            required_scopes=XROOTD_REQUIRED_SCOPES,
            expected_audiences=(xrootd_audience,),
            token_file=DEFAULT_TOKEN_FILE,
        ),
        TokenProfile(
            client_id=HTCONDOR_CLIENT_ID,
            requested_scopes="openid",
            required_scopes=HTCONDOR_REQUIRED_SCOPES,
            expected_audiences=(htcondor_audience,),
            token_file=HTCONDOR_TOKEN_FILE,
        ),
        TokenProfile(
            client_id=COMBINED_CLIENT_ID,
            requested_scopes="openid",
            required_scopes=COMBINED_REQUIRED_SCOPES,
            expected_audiences=(xrootd_audience, htcondor_audience),
            token_file=COMBINED_TOKEN_FILE,
        ),
    )


def select_token_profile(*, issuer=DEFAULT_ISSUER, xrootd=False, htcondor=False):
    xrootd_profile, htcondor_profile, combined_profile = token_profiles(issuer)
    if xrootd and htcondor:
        return combined_profile
    if htcondor:
        return htcondor_profile
    return xrootd_profile


def issuer_options(function):
    function = click.option(
        "--ca-file",
        envvar="ISSUER_CA_FILE",
        help="CA file for a temporary issuer certificate, or set ISSUER_CA_FILE.",
    )(function)
    return click.option(
        "--issuer",
        default=DEFAULT_ISSUER,
        envvar="ISSUER",
        show_default=True,
        help="Issuer URL, or set ISSUER.",
    )(function)


def token_file_option(function):
    return click.option(
        "--token-file",
        type=click.Path(path_type=Path),
        default=DEFAULT_TOKEN_FILE,
        envvar="TOKEN_FILE",
        show_default=True,
        help="Read or write the token without printing its value.",
    )(function)


def profile_token_file_option(function):
    return click.option(
        "--token-file",
        type=click.Path(path_type=Path),
        envvar="TOKEN_FILE",
        help="Read or write the token; defaults to the selected service profile.",
    )(function)


def token_profile_options(function):
    function = click.option(
        "--htcondor",
        is_flag=True,
        help="Use the HTCondor public client, audience, capabilities, and token path.",
    )(function)
    return click.option(
        "--xrootd",
        is_flag=True,
        help="Use XRootD explicitly; combine with --htcondor for both services.",
    )(function)


def native_options(function):
    function = click.option(
        "--server",
        default=DEFAULT_NATIVE_SERVER,
        envvar="XROOTD_SERVER_URL",
        show_default=True,
        help="Native XRootD server URL.",
    )(function)
    return token_file_option(function)


def handle_errors(function):
    @wraps(function)
    def wrapped(console, *args, **kwargs):
        try:
            return function(console, *args, **kwargs)
        except (CliError, OSError) as error:
            console.print(Panel(
                Text(str(error)), title="Check failed", border_style="red"
            ))
            raise click.exceptions.Exit(1) from None

    return wrapped


@click.group(help="Issue and verify public-client tokens and test XRootD transfers.")
@click.version_option(version=__version__)
@click.pass_context
def cli(context):
    """Operate the NERSC SciTokens test tools."""
    if context.obj is None:
        context.obj = Console()


@cli.group()
def token():
    """Issue or verify a SciToken."""


@token.command()
@issuer_options
@profile_token_file_option
@token_profile_options
@click.option(
    "--group",
    metavar="GROUP",
    help="Request one administrator-authorized group, for example /collab.",
)
@click.option(
    "--no-browser", is_flag=True, help="Print the login URL without opening a browser."
)
@click.option(
    "--paste-code",
    is_flag=True,
    help="Remote login: paste the authorization code displayed at the issuer's HTTPS page. No listener is started.",
)
@click.pass_obj
@handle_errors
def issue(
    console, issuer, ca_file, token_file, xrootd, htcondor, group, no_browser,
    paste_code,
):
    """Run the interactive Globus token flow."""
    if group is not None and htcondor and not xrootd:
        raise CliError("--group requires the default XRootD or combined profile")
    profile = select_token_profile(
        issuer=issuer, xrootd=xrootd, htcondor=htcondor
    )
    token_file = token_file or profile.token_file

    def show_url(url):
        console.print("Authenticate with Globus and your NERSC identity:")
        console.print(Text(url), soft_wrap=True)

    result = issue_token(
        issuer,
        token_file,
        ca_file=ca_file,
        expected_audience=profile.expected_audiences,
        required_scopes=profile.required_scopes,
        client_id=profile.client_id,
        requested_scopes=profile.requested_scopes,
        group=group,
        no_browser=no_browser or paste_code,
        paste_code=paste_code,
        show_url=show_url,
    )
    console.print(Panel(
        "Access token received and verified. The token was not printed.",
        title="Token issued",
        border_style="green",
    ))
    print_claims(console, result.claims)
    console.print(f"Saved with mode 0600: {result.output}")


@token.command()
@issuer_options
@profile_token_file_option
@token_profile_options
@click.pass_obj
@handle_errors
def verify(console, issuer, ca_file, token_file, xrootd, htcondor):
    """Verify the signed JWT using the issuer's public JWKS."""
    profile = select_token_profile(
        issuer=issuer, xrootd=xrootd, htcondor=htcondor
    )
    token_file = token_file or profile.token_file
    result = verify_token(
        issuer,
        token_file,
        ca_file=ca_file,
        expected_audience=profile.expected_audiences,
        required_scopes=profile.required_scopes,
    )
    checks = [
        "JWT signature and registered claims",
        "Required audiences and capabilities",
    ]
    console.print(Panel(
        "\n".join(f"PASS: {check}" for check in checks),
        title="Token verification",
        border_style="green",
    ))
    print_claims(console, result.claims)
    console.print(f"Expires (UTC): {result.expires.isoformat()}")
    console.print(f"Expected audience: {result.expected_audience}")


@cli.group()
def xrootd():
    """Operate native files and test HTTPS or native transfers."""


@xrootd.command()
@click.argument("url")
@token_file_option
@click.option(
    "--ca-file",
    envvar="XROOTD_HTTPS_CA_FILE",
    help="Optional CA file for the HTTPS endpoint.",
)
@click.pass_obj
@handle_errors
def http(console, url, token_file, ca_file):
    """Test HTTPS create/read/overwrite/delete under URL."""
    result = test_http_transfer(url, token_file, ca_file=ca_file)
    show_transfer(console, result)


def _format_decimal_rate(size_bytes, seconds):
    rate = size_bytes / seconds
    for scale, unit in (
        (1_000_000_000, "GB/s"),
        (1_000_000, "MB/s"),
        (1_000, "kB/s"),
    ):
        if rate >= scale:
            return f"{rate / scale:.2f} {unit}"
    return f"{rate:.2f} B/s"


@xrootd.command()
@click.argument("url")
@token_file_option
@click.option(
    "--size-gib",
    type=click.FloatRange(min=0.001, max=1024),
    default=10.0,
    show_default=True,
    help="Size of the streamed upload and download in GiB.",
)
@click.option(
    "--ca-file",
    envvar="XROOTD_HTTPS_CA_FILE",
    help="Optional CA file for the HTTPS endpoint.",
)
@click.option(
    "--decimal-rate",
    is_flag=True,
    help="Show B/s, kB/s, MB/s, or GB/s instead of MiB/s and Mbit/s.",
)
@click.pass_obj
@handle_errors
def throughput(console, url, token_file, size_gib, ca_file, decimal_rate):
    """Measure HTTPS PUT/GET bandwidth and verify the downloaded content."""
    console.print(
        f"Streaming {size_gib:g} GiB in each direction; no local test file is created."
    )
    result = test_http_throughput(
        url, token_file, size_gib=size_gib, ca_file=ca_file
    )
    table = Table(title="XRootD HTTPS throughput", box=None)
    table.add_column("Operation", style="cyan")
    table.add_column("Seconds", justify="right")
    table.add_column("Rate" if decimal_rate else "MiB/s", justify="right")
    if not decimal_rate:
        table.add_column("Mbit/s", justify="right")
    for operation, seconds in (
        ("PUT", result.upload_seconds),
        ("GET", result.download_seconds),
    ):
        if decimal_rate:
            table.add_row(
                operation,
                f"{seconds:.2f}",
                _format_decimal_rate(result.size_bytes, seconds),
            )
        else:
            mib_per_second = result.size_bytes / seconds / 1024**2
            mbit_per_second = result.size_bytes * 8 / seconds / 1_000_000
            table.add_row(
                operation,
                f"{seconds:.2f}",
                f"{mib_per_second:.2f}",
                f"{mbit_per_second:.2f}",
            )
    console.print(table)
    console.print(Panel(
        f"PASS: {result.size_bytes} bytes matched by SHA-256; remote file deleted",
        title="Throughput test",
        border_style="green",
    ))


@xrootd.command()
@click.argument("path")
@native_options
@click.option("--keep", is_flag=True, help="Retain the file for an ownership check.")
@click.pass_obj
@handle_errors
def native(console, path, server, token_file, keep):
    """Test native XRootD file operations under PATH."""
    result = test_native_transfer(path, token_file, server=server, keep=keep)
    show_transfer(console, result)


@xrootd.command("ls")
@click.argument("path")
@native_options
@click.option("--json", "json_output", is_flag=True, help="Emit JSON.")
@click.pass_obj
@handle_errors
def list_directory(console, path, server, token_file, json_output):
    """List a directory or show metadata for a non-directory."""
    result = native_list(path, token_file, server=server)
    if len(result.entries) == 1 and result.entries[0].path == result.path:
        show_stat(console, result.entries[0], json_output=json_output)
    elif json_output:
        console.print_json(data={
            "path": result.path,
            "entries": [asdict(entry) for entry in result.entries],
        })
    else:
        table = Table(title=result.path, box=None)
        for column in ("Mode", "Size", "Owner", "Group", "Modified (UTC)", "Name"):
            table.add_column(column)
        for entry in result.entries:
            table.add_row(
                entry.mode,
                "-" if entry.size is None else str(entry.size),
                entry.owner,
                entry.group,
                format_timestamp(entry.mtime),
                entry.path,
            )
        console.print(table)


@xrootd.command("stat")
@click.argument("path")
@native_options
@click.option("--json", "json_output", is_flag=True, help="Emit JSON.")
@click.pass_obj
@handle_errors
def stat_path(console, path, server, token_file, json_output):
    """Show file metadata and POSIX ownership."""
    result = native_stat(path, token_file, server=server)
    show_stat(console, result, json_output=json_output)


class DownloadProgress:
    """Thread-safe byte and file progress shared by recursive workers."""

    def __init__(self, console, path, *, enabled):
        self._lock = threading.Lock()
        self._completed = 0
        self._total_files = 1
        self._scan_directories = 0
        self._scan_bytes = 0
        self._label = Path(path).name
        interactive = getattr(console.file, "isatty", lambda: False)()
        self._bar = (
            tqdm(
                total=0, desc=self._label, unit="B", unit_scale=True,
                file=console.file, dynamic_ncols=True,
                disable=not interactive,
            )
            if enabled
            else None
        )

    def begin_scan(self):
        with self._lock:
            if self._bar is not None:
                self._bar.reset()
                self._bar.set_description(f"Scan {self._label}")
                self._bar.unit = " file"
                self._bar.unit_scale = False

    def scan_entry(self, size_bytes, *, is_directory):
        with self._lock:
            if is_directory:
                self._scan_directories += 1
            elif size_bytes is not None:
                self._scan_bytes += size_bytes
            if self._bar is not None:
                self._bar.update(0 if is_directory else 1)
                self._bar.set_postfix(
                    dirs=self._scan_directories,
                    size=tqdm.format_sizeof(self._scan_bytes),
                    refresh=False,
                )

    def finish_scan(self):
        with self._lock:
            if self._bar is not None:
                self._bar.set_description(f"Scanned {self._label}")
                self._bar.refresh()

    def set_total(self, size_bytes, file_count=1):
        with self._lock:
            self._total_files = file_count
            if self._bar is not None:
                self._bar.reset(total=size_bytes)
                self._bar.set_description(self._label)
                self._bar.unit = "B"
                self._bar.unit_scale = True
                if file_count != 1:
                    self._bar.set_postfix(
                        files=f"{self._completed}/{file_count}", refresh=False
                    )
                self._bar.refresh()

    def advance(self, size_bytes):
        with self._lock:
            if self._bar is not None:
                self._bar.update(size_bytes)

    def finish_file(self):
        with self._lock:
            self._completed += 1
            if self._bar is not None and self._total_files != 1:
                self._bar.set_postfix(
                    files=f"{self._completed}/{self._total_files}", refresh=False
                )

    def close(self):
        if self._bar is not None:
            self._bar.close()


def show_stat(console, result, *, json_output=False):
    if json_output:
        console.print_json(data=asdict(result))
        return
    table = Table(title=result.path, box=None)
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    for field, value in (
        ("size", result.size),
        ("mode", result.mode),
        ("owner", result.owner),
        ("group", result.group),
        ("modified (UTC)", format_timestamp(result.mtime)),
        ("changed (UTC)", format_timestamp(result.ctime)),
    ):
        table.add_row(field, "-" if value is None else str(value))
    console.print(table)


@xrootd.command("du")
@click.argument("path")
@native_options
@click.option("--json", "json_output", is_flag=True, help="Emit JSON.")
@click.option(
    "--progress/--no-progress", "progress_output", default=True, show_default=True,
    help="Show scan progress when output is a terminal.",
)
@click.option(
    "--jobs", type=click.IntRange(1, 32), default=4, show_default=True,
    help="Concurrent directory scans.",
)
@click.pass_obj
@handle_errors
def disk_usage(console, path, server, token_file, json_output, progress_output, jobs):
    """Summarize recursive apparent byte, file, and directory counts."""
    progress = DownloadProgress(
        console, path, enabled=progress_output and not json_output
    )
    try:
        result = native_du(
            path, token_file, server=server, jobs=jobs, progress=progress
        )
    finally:
        progress.close()
    if json_output:
        console.print_json(data=asdict(result))
        return
    table = Table(title=result.path, box=None)
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Path", result.path)
    table.add_row(
        "Bytes" if result.complete else "Known bytes",
        f"{result.size_bytes:,} ({tqdm.format_sizeof(result.size_bytes)})",
    )
    table.add_row("Files", str(result.file_count))
    table.add_row("Directories (including PATH)", str(result.directory_count))
    if result.unreadable_directories:
        table.add_row(
            "Unreadable directories", str(len(result.unreadable_directories))
        )
    if not result.complete:
        table.add_row(
            "Complete", "No; some file sizes or directory contents were unavailable"
        )
    console.print(table)
    if not json_output:
        for directory in result.unreadable_directories[:3]:
            console.print(Text(
                f"Permission denied: {directory}", style="yellow"
            ))
        remaining = len(result.unreadable_directories) - 3
        if remaining > 0:
            console.print(Text(
                f"Permission denied for {remaining} more directories.",
                style="yellow",
            ))


@xrootd.command("upload")
@click.argument("local_path", type=click.Path(path_type=Path))
@click.argument("path")
@native_options
@click.option("--force", is_flag=True, help="Replace an existing remote file.")
@click.pass_obj
@handle_errors
def upload_file(console, local_path, path, server, token_file, force):
    """Stream one local file to an absolute native PATH."""
    result = native_upload(
        local_path, path, token_file, server=server, force=force
    )
    console.print(Panel(
        f"Uploaded {result.size_bytes} bytes to {result.location}",
        title="Upload complete",
        border_style="green",
    ))


@xrootd.command("download")
@click.argument("path")
@click.argument("local_path", type=click.Path(path_type=Path), required=False)
@native_options
@click.option("--force", is_flag=True, help="Replace existing local files.")
@click.option(
    "--recursive", "-r", is_flag=True,
    help="Recursively download a directory as NAME beneath LOCAL_PATH.",
)
@click.option(
    "--jobs", type=click.IntRange(1, 32), default=4, show_default=True,
    help="Concurrent directory scans and files for a recursive download.",
)
@click.option(
    "--progress/--no-progress", "progress_output", default=True, show_default=True,
    help="Show progress when output is a terminal.",
)
@click.pass_obj
@handle_errors
def download_file(
    console, path, local_path, server, token_file, force, recursive, jobs,
    progress_output,
):
    """Download native PATH to LOCAL_PATH, or its basename in the current directory."""
    progress = DownloadProgress(console, path, enabled=progress_output)
    try:
        result = native_download(
            path, local_path, token_file, server=server, force=force,
            recursive=recursive, jobs=jobs, progress=progress,
        )
    finally:
        progress.close()
    console.print(Panel(
        f"Downloaded {result.size_bytes} bytes to {result.local_path}",
        title="Download complete",
        border_style="green",
    ))


@xrootd.command("rm")
@click.argument("path")
@native_options
@click.option(
    "--directory", is_flag=True, help="Remove an empty directory instead of a file."
)
@click.pass_obj
@handle_errors
def remove_path(console, path, server, token_file, directory):
    """Remove one file or one empty native directory."""
    location = native_rm(path, token_file, server=server, directory=directory)
    console.print(f"Removed: {location}")


@xrootd.command("mkdir")
@click.argument("path")
@native_options
@click.option("--parents", "-p", is_flag=True, help="Create missing parent directories.")
@click.pass_obj
@handle_errors
def make_directory(console, path, server, token_file, parents):
    """Create a native directory."""
    location = native_mkdir(path, token_file, server=server, parents=parents)
    console.print(f"Created: {location}")


def format_timestamp(value):
    if value is None:
        return "-"
    return datetime.fromtimestamp(value, timezone.utc).isoformat()


def print_claims(console, claims):
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="cyan", no_wrap=True)
    table.add_column()
    for key, value in claims.items():
        table.add_row(key, json.dumps(value))
    console.print(table)


def show_transfer(console, result):
    table = Table(title=f"XRootD {result.protocol.upper()} transfer checks", box=None)
    table.add_column("Operation", style="cyan")
    table.add_column("Result", style="green")
    for operation in result.operations:
        table.add_row(operation, "PASS")
    console.print(table)
    console.print(Text(f"Test file: {result.location}"))
    if result.retained:
        console.print("Retained for the requested ownership check. Delete it when finished.")


def main(argv: Sequence[str] | None = None, *, console=None):
    """Invoke Click without process exits for direct tests and Python callers."""
    result = cli.main(
        args=argv,
        prog_name="nersc-scitokens",
        standalone_mode=False,
        obj=console or Console(),
    )
    return 0 if result is None else result
