"""Disposable-file transfer checks using Python HTTP and XRootD clients."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path, PurePosixPath
import random
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings

from .config import (
    CliError,
    build_opener,
    read_token,
    validate_https_directory,
)


@dataclass(frozen=True)
class TransferResult:
    protocol: str
    location: str
    operations: tuple[str, ...]
    retained: bool = False


@dataclass(frozen=True)
class ThroughputResult:
    location: str
    size_bytes: int
    upload_seconds: float
    download_seconds: float


@contextmanager
def _response(opener, request, operation):
    try:
        with opener.open(request, timeout=60) as response:
            yield response
    except urllib.error.HTTPError as error:
        error.close()
        raise CliError(f"HTTP {operation} failed with status {error.code}") from None
    except urllib.error.URLError as error:
        raise CliError(f"HTTP {operation} failed: {error.reason}") from None


def _request(opener, request, operation, *, read_bytes=None):
    with _response(opener, request, operation) as response:
        if read_bytes is None:
            response.read(1)
            return None
        data = response.read(read_bytes + 1)
        if len(data) > read_bytes:
            raise CliError(f"HTTP {operation} returned more data than expected")
        return data


def test_http_transfer(
    url, token_file, *, ca_file=None, opener=None, warn=warnings.warn
):
    """Create, read, overwrite, and delete one random file under an HTTPS URL."""
    directory = validate_https_directory(url)
    token = read_token(Path(token_file))
    opener = opener or build_opener(ca_file)
    name = f"scitokens-test-{uuid.uuid4().hex}.txt"
    location = f"{directory}/{name}"
    payload = (
        f"SciTokens HTTP test {datetime.now(timezone.utc).isoformat()}\n"
    ).encode()
    headers = {"Authorization": f"Bearer {token}"}
    operations = []
    created = False
    try:
        for operation, data in (("create", payload),):
            request = urllib.request.Request(
                location, data=data, headers=headers, method="PUT"
            )
            _request(opener, request, operation)
            created = True
            operations.append(operation)
        request = urllib.request.Request(location, headers=headers, method="GET")
        downloaded = _request(
            opener, request, "read", read_bytes=len(payload)
        )
        if downloaded != payload:
            raise CliError("HTTP read returned content that differs from the uploaded payload")
        operations.append("read")
        request = urllib.request.Request(
            location, data=b"updated\n", headers=headers, method="PUT"
        )
        _request(opener, request, "overwrite")
        operations.append("overwrite")
        request = urllib.request.Request(location, headers=headers, method="DELETE")
        _request(opener, request, "delete")
        created = False
        operations.append("delete")
    finally:
        if created:
            request = urllib.request.Request(location, headers=headers, method="DELETE")
            try:
                _request(opener, request, "cleanup")
            except CliError as cleanup_error:
                warn(f"HTTP cleanup failed for {location}: {cleanup_error}")
    return TransferResult("http", location, tuple(operations))


class _UploadPayload:
    """Repeat one incompressible block without allocating the full test file."""

    def __init__(self, size_bytes):
        self.size_bytes = size_bytes
        self.remaining = size_bytes
        self.block = random.Random(0).randbytes(1024 * 1024)
        self.offset = 0
        self.digest = hashlib.sha256()

    def read(self, size=-1):
        if size < 0:
            raise ValueError("Unbounded reads are disabled for throughput payloads")
        if self.remaining == 0 or size == 0:
            return b""
        wanted = min(size, self.remaining)
        parts = []
        while wanted:
            count = min(wanted, len(self.block) - self.offset)
            parts.append(self.block[self.offset:self.offset + count])
            self.offset = (self.offset + count) % len(self.block)
            self.remaining -= count
            wanted -= count
        data = b"".join(parts)
        self.digest.update(data)
        return data


def _upload_payload(opener, request, payload, clock):
    started = clock()
    with _response(opener, request, "throughput upload") as response:
        response.read(1)
    elapsed = clock() - started
    if payload.remaining:
        raise CliError("HTTP throughput upload did not send the complete payload")
    return elapsed


def _download_payload(opener, request, expected_size, clock):
    downloaded_size = 0
    digest = hashlib.sha256()
    started = clock()
    with _response(opener, request, "throughput download") as response:
        while True:
            data = response.read(8 * 1024 * 1024)
            if not data:
                break
            downloaded_size += len(data)
            digest.update(data)
    elapsed = clock() - started
    if downloaded_size != expected_size:
        raise CliError(
            "HTTP throughput download returned a different number of bytes"
        )
    return elapsed, digest.digest()


def test_http_throughput(
    url,
    token_file,
    *,
    size_gib=10.0,
    ca_file=None,
    opener=None,
    clock=time.perf_counter,
    warn=warnings.warn,
):
    """Measure a streamed HTTPS PUT and GET, then verify and delete the file."""
    size_bytes = int(size_gib * 1024**3)
    if size_bytes < 1:
        raise CliError("The throughput test size must be at least one byte")
    directory = validate_https_directory(url)
    token = read_token(Path(token_file))
    opener = opener or build_opener(ca_file)
    location = f"{directory}/scitokens-throughput-{uuid.uuid4().hex}.bin"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept-Encoding": "identity",
        "Content-Type": "application/octet-stream",
    }
    upload_headers = {
        **headers,
        # urllib uses chunked transfer encoding for streams unless this is set.
        "Content-Length": str(size_bytes),
    }
    payload = _UploadPayload(size_bytes)
    created = False
    try:
        request = urllib.request.Request(
            location, data=payload, headers=upload_headers, method="PUT"
        )
        upload_seconds = _upload_payload(opener, request, payload, clock)
        created = True

        request = urllib.request.Request(location, headers=headers, method="GET")
        download_seconds, downloaded_digest = _download_payload(
            opener, request, size_bytes, clock
        )
        if downloaded_digest != payload.digest.digest():
            raise CliError("HTTP throughput download failed its SHA-256 comparison")

        request = urllib.request.Request(location, headers=headers, method="DELETE")
        _request(opener, request, "throughput cleanup")
        created = False
    finally:
        if created:
            request = urllib.request.Request(location, headers=headers, method="DELETE")
            try:
                _request(opener, request, "throughput cleanup")
            except CliError as cleanup_error:
                warn(f"HTTP throughput cleanup failed for {location}: {cleanup_error}")
    return ThroughputResult(location, size_bytes, upload_seconds, download_seconds)


def validate_native_destination(server, directory):
    parsed = urllib.parse.urlsplit(server)
    if (
        parsed.scheme not in {"root", "roots"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise CliError(
            "The native server must be root[s]://host[:port] without credentials, "
            "a path, a query, or a fragment"
        )
    remote = PurePosixPath(directory)
    if not remote.is_absolute() or ".." in remote.parts:
        raise CliError("The native destination must be an absolute directory without '..'")
    return server.rstrip("/"), str(remote)


def _check_status(status, operation):
    if not getattr(status, "ok", False):
        raw_code = getattr(status, "code", None)
        code = raw_code if isinstance(raw_code, int) else "unknown"
        # Server-provided status messages can reflect request data; do not print them.
        raise CliError(f"Native XRootD {operation} failed ({code})")


def _open(file_object, url, flags, operation):
    status, _ = file_object.open(url, flags)
    _check_status(status, operation)


def _write(file_object, payload):
    status, _ = file_object.write(payload)
    _check_status(status, "write")
    status, _ = file_object.sync()
    _check_status(status, "sync")


def _load_xrootd_client():
    try:
        from XRootD import client
    except ImportError:
        raise CliError(
            "Native XRootD support is not installed. Install the optional dependency "
            "with 'uv sync --extra xrootd' on a host supported by the xrootd package."
        ) from None
    return client


def test_native_transfer(
    server,
    directory,
    token_file,
    *,
    keep=False,
    client_module=None,
    warn=warnings.warn,
):
    """Run native create/read/overwrite/delete checks through XRootD.client."""
    server, directory = validate_native_destination(server, directory)
    Path(token_file).expanduser().resolve(strict=True)
    read_token(Path(token_file))
    client = client_module or _load_xrootd_client()
    flags = client.flags.OpenFlags
    name = f"scitokens-test-{uuid.uuid4().hex}.txt"
    remote_path = f"{directory.rstrip('/')}/{name}"
    # XRootD requires exactly // before the absolute path, including for //foo.
    remote_url = f"{server}//{remote_path.lstrip('/')}"
    payload = (
        f"SciTokens native test {datetime.now(timezone.utc).isoformat()}\n"
    ).encode()
    operations = []
    created = False
    filesystem = client.FileSystem(server)
    token_path = str(Path(token_file).expanduser().resolve())
    previous_token_file = os.environ.get("BEARER_TOKEN_FILE")
    os.environ["BEARER_TOKEN_FILE"] = token_path
    try:
        with client.File() as remote_file:
            _open(remote_file, remote_url, flags.NEW | flags.UPDATE, "create")
            created = True
            _write(remote_file, payload)
        operations.append("create")

        with client.File() as remote_file:
            _open(remote_file, remote_url, flags.READ, "read")
            status, downloaded = remote_file.read(size=len(payload) + 1)
            _check_status(status, "read")
        if downloaded != payload:
            raise CliError("Native XRootD read returned different content")
        operations.append("read")

        with client.File() as remote_file:
            _open(remote_file, remote_url, flags.DELETE | flags.UPDATE, "overwrite")
            _write(remote_file, b"updated\n")
        operations.append("overwrite")

        if not keep:
            status, _ = filesystem.rm(remote_path)
            _check_status(status, "delete")
            created = False
            operations.append("delete")
    finally:
        if created and not keep:
            try:
                status, _ = filesystem.rm(remote_path)
                _check_status(status, "cleanup")
            except Exception as cleanup_error:
                # Keep the original transfer exception primary, but report leftovers.
                warn(f"Native XRootD cleanup failed for {remote_url}: {cleanup_error}")
        if previous_token_file is None:
            os.environ.pop("BEARER_TOKEN_FILE", None)
        else:
            os.environ["BEARER_TOKEN_FILE"] = previous_token_file
    return TransferResult("native", remote_url, tuple(operations), retained=keep)
