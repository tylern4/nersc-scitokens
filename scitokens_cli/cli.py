"""Click arguments and Rich output for issuer and transfer checks."""

from collections.abc import Sequence
from functools import wraps
import json
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .config import DEFAULT_ISSUER, DEFAULT_TOKEN_FILE, CliError
from .diagnostics import diagnose_auth
from .tokens import issue_token, verify_token
from .transfers import test_http_throughput, test_http_transfer, test_native_transfer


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


@click.group(help="Issue and verify tokens, diagnose the issuer, and test XRootD transfers.")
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
@token_file_option
@click.option(
    "--no-browser", is_flag=True, help="Print the login URL without opening a browser."
)
@click.pass_obj
@handle_errors
def issue(console, issuer, ca_file, token_file, no_browser):
    """Run the interactive Globus token flow."""
    def show_url(url):
        console.print("Authenticate with Globus and your NERSC identity:")
        console.print(Text(url))

    result = issue_token(
        issuer,
        token_file,
        ca_file=ca_file,
        no_browser=no_browser,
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
@token_file_option
@click.option(
    "--local-only",
    is_flag=True,
    help="Skip introspection; JWKS retrieval and JWT verification still use the issuer.",
)
@click.pass_obj
@handle_errors
def verify(console, issuer, ca_file, token_file, local_only):
    """Check issuer status and the signed JWT."""
    result = verify_token(
        issuer, token_file, ca_file=ca_file, local_only=local_only
    )
    checks = ["JWT signature and registered claims"]
    if result.introspected:
        checks.insert(0, "Issuer introspection")
    console.print(Panel(
        "\n".join(f"PASS: {check}" for check in checks),
        title="Token verification",
        border_style="green",
    ))
    print_claims(console, result.claims)
    console.print(f"Expires (UTC): {result.expires.isoformat()}")
    console.print(f"Expected audience: {result.expected_audience}")


@cli.group()
def diagnose():
    """Run issuer diagnostics."""


@diagnose.command()
@issuer_options
@click.pass_obj
@handle_errors
def auth(console, issuer, ca_file):
    """Check client authentication using a deliberately invalid OAuth grant."""
    result = diagnose_auth(issuer, ca_file=ca_file)
    details = (
        f"Loopback client-auth probe: HTTP {result.status}, error={result.error}\n"
        "PASS: the fake grant was rejected with invalid_grant"
    )
    console.print(Panel(details, title="Client authentication", border_style="green"))


@cli.group()
def xrootd():
    """Test an explicitly supplied remote destination."""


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
@click.pass_obj
@handle_errors
def throughput(console, url, token_file, size_gib, ca_file):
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
    table.add_column("MiB/s", justify="right")
    table.add_column("Mbit/s", justify="right")
    for operation, seconds in (
        ("PUT", result.upload_seconds),
        ("GET", result.download_seconds),
    ):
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
@click.option(
    "--server",
    default="roots://dtn14.nersc.gov",
    envvar="XROOTD_SERVER_URL",
    show_default=True,
    help="Native XRootD server URL.",
)
@token_file_option
@click.option("--keep", is_flag=True, help="Retain the file for an ownership check.")
@click.pass_obj
@handle_errors
def native(console, path, server, token_file, keep):
    """Test native XRootD file operations under PATH."""
    result = test_native_transfer(server, path, token_file, keep=keep)
    show_transfer(console, result)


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
        prog_name="scitokens",
        standalone_mode=False,
        obj=console or Console(),
    )
    return 0 if result is None else result
