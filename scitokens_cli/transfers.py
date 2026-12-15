"""Disposable-file transfer checks using Python HTTP and XRootD clients."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path, PurePosixPath
import random
import socket
import stat
import threading
import ssl
import tempfile
import time
import urllib.parse
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings

from .config import (
    CliError,
    DEFAULT_NATIVE_SERVER,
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


@dataclass(frozen=True)
class NativeStat:
    path: str
    size: int | None
    mode: str
    owner: str
    group: str
    mtime: int | None
    ctime: int | None


@dataclass(frozen=True)
class NativeListing:
    path: str
    entries: tuple[NativeStat, ...]


@dataclass(frozen=True)
class NativeUsage:
    path: str
    size_bytes: int
    file_count: int
    directory_count: int
    complete: bool = True
    unreadable_directories: tuple[str, ...] = ()


@dataclass(frozen=True)
class NativeCopyResult:
    location: str
    local_path: Path
    size_bytes: int
    file_count: int = 1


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


_NATIVE_ENVIRONMENT_LOCK = threading.RLock()


def validate_native_destination(server, directory):
    try:
        parsed = urllib.parse.urlsplit(server)
        # Access validates a malformed or out-of-range port, even if unused below.
        parsed.port
    except ValueError:
        raise CliError(
            "The native server must be root[s]://host[:port] without credentials, "
            "a path, a query, or a fragment"
        ) from None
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
    if "?" in directory:
        raise CliError("The native destination cannot contain '?' URL parameters")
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


def _native_url(server, remote_path):
    """Build an XRootD URL with exactly two slashes before an absolute path."""
    return f"{server}//{remote_path.lstrip('/')}"


@contextmanager
def _temporary_environment(changes):
    """Apply child-library settings and restore even unset prior values."""
    previous = {name: os.environ.get(name) for name in changes}
    try:
        for name, value in changes.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        yield
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


@contextmanager
def _native_tls(
    server,
    *,
    environ=None,
    connection_factory=socket.create_connection,
    tls_context_factory=ssl.create_default_context,
):
    """Add dtn14's verified HTTPS intermediate without trusting its bare leaf."""
    environ = os.environ if environ is None else environ
    if environ.get("X509_CERT_FILE") or environ.get("X509_CERT_DIR"):
        yield None
        return
    parsed = urllib.parse.urlsplit(server)
    default = urllib.parse.urlsplit(DEFAULT_NATIVE_SERVER)
    if parsed.hostname != default.hostname:
        yield None
        return
    host = default.hostname
    try:
        with connection_factory((host, parsed.port or 1094), timeout=10) as connection:
            with tls_context_factory().wrap_socket(
                connection, server_hostname=host
            ) as tls:
                # These are public certificates, obtained only after Python has
                # authenticated the chain and hostname. No token is sent here.
                chain = tls.get_verified_chain()
    except (OSError, ssl.SSLError) as error:
        raise CliError(
            "Cannot prepare dtn14's native TLS trust automatically; "
            "set X509_CERT_FILE and X509_CERT_DIR explicitly"
        ) from error
    if len(chain) < 2:
        raise CliError("The verified dtn14 HTTPS chain has no CA certificate")
    pem = "".join(
        ssl.DER_cert_to_PEM_cert(certificate)
        for certificate in chain[1:]
    )
    with tempfile.TemporaryDirectory(prefix="nersc-native-ca-") as directory:
        bundle = Path(directory) / "chain.pem"
        with bundle.open("x", encoding="ascii") as stream:
            os.chmod(stream.fileno(), 0o600)
            stream.write(pem)
        ca_directory = ssl.get_default_verify_paths().capath
        # Do not catch errors from the native operation inside this yield.
        yield {
            "X509_CERT_FILE": str(bundle),
            # If XRootD's compiled-in CA directory is absent, prefer its
            # explicitly supplied file over that nonexistent directory.
            "X509_CERT_DIR": (
                ca_directory
                if ca_directory and Path(ca_directory).is_dir()
                else None
            ),
        }


@contextmanager
def _native_client(token_file, server, client_module=None):
    """Provide an XRootD client with scoped token and verified TLS settings."""
    with _NATIVE_ENVIRONMENT_LOCK:
        token_path = str(Path(token_file).expanduser().resolve(strict=True))
        read_token(Path(token_path))
        client = client_module or _load_xrootd_client()
        with _native_tls(server) as tls_environment:
            with _temporary_environment({
                "BEARER_TOKEN_FILE": token_path,
                "BEARER_TOKEN": None,
                **(tls_environment or {}),
            }):
                yield client


def _stat_result(path, info):
    return NativeStat(
        path=path,
        size=getattr(info, "size", None),
        mode=getattr(info, "modeoctstr", "") or "-",
        owner=getattr(info, "owner", "") or "-",
        group=getattr(info, "group", "") or "-",
        mtime=getattr(info, "mtime", None),
        ctime=getattr(info, "ctime", None),
    )


def native_list(
    path,
    token_file,
    *,
    server=DEFAULT_NATIVE_SERVER,
    client_module=None,
):
    """List a native directory, or return the metadata for a non-directory."""
    server, remote_path = validate_native_destination(server, path)
    with _native_client(token_file, server, client_module) as client:
        filesystem = client.FileSystem(server)
        status, info = filesystem.stat(remote_path)
        _check_status(status, "stat")
        if not info.flags & client.flags.StatInfoFlags.IS_DIR:
            return NativeListing(remote_path, (_stat_result(remote_path, info),))
        try:
            status, listing = filesystem.dirlist(
                remote_path, client.flags.DirListFlags.STAT
            )
        except (UnicodeDecodeError, SystemError) as error:
            # The bindings decode entry names while building the listing.
            raise CliError(
                f"Native XRootD cannot list {remote_path}: "
                "an entry name cannot be decoded"
            ) from error
        _check_status(status, "list")
        entries = tuple(sorted(
            (_stat_result(entry.name, entry.statinfo) for entry in listing),
            key=lambda entry: entry.path,
        ))
    return NativeListing(remote_path, entries)


def native_stat(
    path,
    token_file,
    *,
    server=DEFAULT_NATIVE_SERVER,
    client_module=None,
):
    """Return file metadata and POSIX ownership when the server supplies it."""
    server, remote_path = validate_native_destination(server, path)
    with _native_client(token_file, server, client_module) as client:
        filesystem = client.FileSystem(server)
        status, info = filesystem.stat(remote_path)
        _check_status(status, "stat")
        result = _stat_result(remote_path, info)
    return result


def native_du(
    path,
    token_file,
    *,
    server=DEFAULT_NATIVE_SERVER,
    jobs=4,
    progress=None,
    client_module=None,
):
    """Sum apparent file sizes using parallel native directory listings."""
    server, remote_path = validate_native_destination(server, path)
    with _native_client(token_file, server, client_module) as client:
        filesystem = client.FileSystem(server)
        status, info = filesystem.stat(remote_path)
        _check_status(status, "stat")
        if not info.flags & client.flags.StatInfoFlags.IS_DIR:
            if progress is not None:
                progress.set_total(info.size)
                progress.advance(info.size or 0)
                progress.finish_file()
            return NativeUsage(
                remote_path, info.size or 0, 1, 0,
                complete=info.size is not None,
            )
        if progress is not None:
            progress.begin_scan()
        file_count = 0
        directory_count = 1
        size_bytes = 0
        complete = True
        unreadable = []
        for directory, name, size, is_directory in _walk_directory(
            client, server, remote_path, jobs=jobs,
            on_unreadable=unreadable.append,
        ):
            if progress is not None:
                progress.scan_entry(size, is_directory=is_directory)
            if is_directory:
                directory_count += 1
            else:
                file_count += 1
                if size is None:
                    complete = False
                else:
                    size_bytes += size
    if progress is not None:
        progress.finish_scan()
    return NativeUsage(
        remote_path, size_bytes, file_count, directory_count,
        complete=complete and not unreadable,
        unreadable_directories=tuple(unreadable),
    )


def native_rm(
    path,
    token_file,
    *,
    server=DEFAULT_NATIVE_SERVER,
    directory=False,
    client_module=None,
):
    """Remove one file or, when requested, one empty directory."""
    server, remote_path = validate_native_destination(server, path)
    with _native_client(token_file, server, client_module) as client:
        filesystem = client.FileSystem(server)
        operation = filesystem.rmdir if directory else filesystem.rm
        status, _ = operation(remote_path)
        _check_status(status, "directory removal" if directory else "removal")
    return _native_url(server, remote_path)


def native_mkdir(
    path,
    token_file,
    *,
    server=DEFAULT_NATIVE_SERVER,
    parents=False,
    client_module=None,
):
    """Create a native directory, optionally including missing parents."""
    server, remote_path = validate_native_destination(server, path)
    with _native_client(token_file, server, client_module) as client:
        filesystem = client.FileSystem(server)
        flags = client.flags.MkDirFlags.MAKEPATH if parents else 0
        status, _ = filesystem.mkdir(remote_path, flags=flags)
        _check_status(status, "directory creation")
    return _native_url(server, remote_path)


def native_upload(
    local_path,
    path,
    token_file,
    *,
    server=DEFAULT_NATIVE_SERVER,
    force=False,
    chunk_size=1024 * 1024,
    client_module=None,
    warn=warnings.warn,
):
    """Upload one local file without reading it all into memory."""
    if chunk_size < 1:
        raise CliError("The native transfer chunk size must be positive")
    source = Path(local_path).expanduser().resolve(strict=True)
    server, remote_path = validate_native_destination(server, path)
    remote_url = _native_url(server, remote_path)
    with source.open("rb") as local_file:
        if not stat.S_ISREG(os.fstat(local_file.fileno()).st_mode):
            raise CliError(f"The upload source is not a regular file: {source}")
        with _native_client(token_file, server, client_module) as client:
            filesystem = client.FileSystem(server)
            staging_path = remote_path
            if force:
                parent, _, name = remote_path.rpartition("/")
                staging_path = (
                    f"{parent}/.{name}.nersc-upload-{uuid.uuid4().hex}.part"
                )
            staging_url = _native_url(server, staging_path)
            created = False
            try:
                remote_file = client.File()
                _open(
                    remote_file, staging_url,
                    client.flags.OpenFlags.NEW | client.flags.OpenFlags.UPDATE,
                    "upload",
                )
                created = True
                offset = _stream_upload(remote_file, local_file, chunk_size=chunk_size)
                if force:
                    status, _ = filesystem.mv(staging_path, remote_path)
                    _check_status(status, "upload publication")
                created = False
            finally:
                if created and not force:
                    # NEW guarantees this did not overwrite an existing object.
                    # After close, deletion could remove another writer's replacement.
                    # Without conditional delete-by-identity, retain the partial file.
                    warn(
                        "Native XRootD upload was not completed. The exclusive "
                        f"destination was retained for inspection: {staging_url}"
                    )
                elif created:
                    try:
                        status, _ = filesystem.rm(staging_path)
                        _check_status(status, "upload cleanup")
                    except Exception as cleanup_error:
                        warn(
                            f"Native XRootD cleanup failed for {staging_url}: "
                            f"{cleanup_error}"
                        )
    return NativeCopyResult(remote_url, source, offset)


def _stream_upload(remote_file, local_file, *, chunk_size):
    """Upload to an exclusive path and check delayed close failures."""
    try:
        offset = 0
        while chunk := local_file.read(chunk_size):
            status, _ = remote_file.write(chunk, offset=offset)
            _check_status(status, "upload write")
            offset += len(chunk)
        status, _ = remote_file.sync()
        _check_status(status, "upload sync")
        status, _ = remote_file.close()
        _check_status(status, "upload close")
        remote_file = None
        return offset
    finally:
        if remote_file is not None:
            try:
                remote_file.close()
            except Exception:
                pass


def native_download(
    path,
    local_path,
    token_file,
    *,
    server=DEFAULT_NATIVE_SERVER,
    force=False,
    recursive=False,
    jobs=4,
    progress=None,
    chunk_size=1024 * 1024,
    client_module=None,
):
    """Download a file or an explicitly recursive directory tree."""
    if chunk_size < 1:
        raise CliError("The native transfer chunk size must be positive")
    server, remote_path = validate_native_destination(server, path)
    destination = Path(local_path or ".").expanduser()
    with _native_client(token_file, server, client_module) as client:
        filesystem = client.FileSystem(server)
        status, info = filesystem.stat(remote_path)
        _check_status(status, "stat")
        is_directory = info.flags & client.flags.StatInfoFlags.IS_DIR
        if is_directory:
            if not recursive:
                raise CliError(
                    "Remote path is a directory; use --recursive to download it"
                )
            name = Path(remote_path).name
            if not name:
                raise CliError("A directory download needs a non-root remote path")
            return _download_directory(
                client, server, remote_path, destination / name,
                force=force, chunk_size=chunk_size, jobs=jobs, progress=progress,
            )
        if destination.is_dir():
            destination /= Path(remote_path).name
        if progress is not None:
            progress.set_total(info.size)
        return _download_file(
            client, server, remote_path, destination,
            force=force, chunk_size=chunk_size, progress=progress,
        )


def _download_file(
    client, server, remote_path, destination, *, force, chunk_size, progress=None,
):
    """Stream one file and atomically install it without trusting partial data."""
    if os.path.lexists(destination) and not force:
        raise CliError(f"Local destination exists; use --force to replace it: {destination}")
    try:
        parent = destination.parent.resolve(strict=True)
    except OSError:
        raise CliError(
            f"Cannot open local destination directory: {destination.parent}"
        ) from None
    destination = parent / destination.name
    if destination.exists() and not destination.is_file():
        raise CliError(f"Local destination is not a regular file: {destination}")
    remote_url = _native_url(server, remote_path)
    temporary = None
    installed = False
    try:
        offset = 0
        with client.File() as remote_file:
            _open(remote_file, remote_url, client.flags.OpenFlags.READ, "download")
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=parent,
                prefix=f".{destination.name}.",
                suffix=".part",
                delete=False,
            ) as local_file:
                temporary = Path(local_file.name)
                while True:
                    status, chunk = remote_file.read(offset=offset, size=chunk_size)
                    _check_status(status, "download read")
                    if not chunk:
                        break
                    local_file.write(chunk)
                    offset += len(chunk)
                    if progress is not None:
                        progress.advance(len(chunk))
                local_file.flush()
                os.fsync(local_file.fileno())
        if force:
            os.replace(temporary, destination)
        else:
            try:
                os.link(temporary, destination)
            except FileExistsError:
                raise CliError(
                    f"Local destination exists; use --force to replace it: {destination}"
                ) from None
            installed = True
            try:
                temporary.unlink()
            except OSError:
                # The destination is already installed; leave a private temp file
                # rather than reporting an uninstalled download.
                pass
        installed = True
        if progress is not None:
            progress.finish_file()
    finally:
        if temporary is not None and not installed:
            temporary.unlink(missing_ok=True)
    return NativeCopyResult(remote_url, destination, offset)


def _checked_native_entry_name(name):
    """Keep server-provided entry names within one directory."""
    if (
        name in ("", ".", "..")
        or any(character in name for character in ("/", "\x00", "?"))
        or (os.sep == "\\" and "\\" in name)
    ):
        raise CliError("The native server returned an unsafe entry name")
    return name


class _DirectoryListError(CliError):
    def __init__(self, directory, status, undecodable_names=False):
        self.path = directory
        self.undecodable_names = undecodable_names
        message = str(getattr(status, "message", "")).casefold()
        self.permission_denied = any(
            phrase in message for phrase in ("permission denied", "not authorized")
        )
        raw_code = getattr(status, "code", None)
        code = raw_code if isinstance(raw_code, int) else "unknown"
        if self.undecodable_names:
            detail = "entry names the XRootD client cannot decode"
        elif self.permission_denied:
            detail = "permission denied"
        else:
            detail = f"error ({code})"
        super().__init__(
            f"Native XRootD directory list failed for {directory}: {detail}"
        )

    @property
    def skippable(self):
        """Whether a whole-tree scan should record and continue past this."""
        return self.permission_denied or self.undecodable_names


def _list_directory_entries(client, server, directory):
    """List with one filesystem handle per worker."""
    filesystem = client.FileSystem(server)
    try:
        status, listing = filesystem.dirlist(
            directory, client.flags.DirListFlags.STAT
        )
    except (UnicodeDecodeError, SystemError) as error:
        # The bindings decode entry names while building the listing, so one
        # legacy non-UTF-8 name fails the entire directory response.
        raise _DirectoryListError(directory, None, undecodable_names=True) from error
    if not getattr(status, "ok", False):
        raise _DirectoryListError(directory, status)
    entries = []
    for entry in listing:
        name = _checked_native_entry_name(entry.name)
        is_directory = bool(
            entry.statinfo.flags & client.flags.StatInfoFlags.IS_DIR
        )
        entries.append((directory, name, entry.statinfo.size, is_directory))
    return entries


def _walk_directory(client, server, remote_path, *, jobs, on_unreadable=None):
    """Walk with bounded directory-listing concurrency and named workers."""
    if not 1 <= jobs <= 32:
        raise CliError("The native directory worker count must be between 1 and 32")
    pool = ThreadPoolExecutor(
        max_workers=jobs, thread_name_prefix="nersc-scan"
    )
    pending = {}
    try:
        pending[
            pool.submit(_list_directory_entries, client, server, remote_path)
        ] = remote_path
        visited = {remote_path}
        while pending:
            ready, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in ready:
                directory = pending.pop(future)
                try:
                    entries = future.result()
                except _DirectoryListError as error:
                    if on_unreadable is None or not error.skippable:
                        raise
                    on_unreadable(directory)
                    continue
                for parent, name, size, is_directory in entries:
                    yield parent, name, size, is_directory
                    if is_directory:
                        child = f"{parent.rstrip('/')}/{name}"
                        if child not in visited:
                            visited.add(child)
                            pending[
                                pool.submit(_list_directory_entries, client, server, child)
                            ] = child
    finally:
        # Exit paths include consumer errors, interrupts, and generator closure.
        # Running XRootD calls must finish before the environment lock is released.
        pool.shutdown(wait=True, cancel_futures=True)


def _download_directory(
    client, server, remote_path, destination, *, force, chunk_size,
    jobs, progress,
):
    """Enumerate once, then download files concurrently beneath one local tree."""
    if not 1 <= jobs <= 32:
        raise CliError("The native download worker count must be between 1 and 32")
    destination.mkdir(parents=True, exist_ok=True)
    if not destination.is_dir() or destination.is_symlink():
        raise CliError(f"Local destination is not a directory: {destination}")
    if progress is not None:
        progress.begin_scan()
    local_directories = {remote_path: destination}
    downloads = []
    expected_total = 0
    unknown_sizes = set()
    for parent, name, size, is_directory in _walk_directory(
        client, server, remote_path, jobs=jobs
    ):
        child_remote = f"{parent.rstrip('/')}/{name}"
        child_local = local_directories[parent] / name
        if progress is not None:
            progress.scan_entry(size, is_directory=is_directory)
        if is_directory:
            if child_local.is_symlink():
                raise CliError(
                    f"Refusing to download through a local symlink: {child_local}"
                )
            child_local.mkdir(exist_ok=True)
            if not child_local.is_dir():
                raise CliError(f"Local destination is not a directory: {child_local}")
            local_directories[child_remote] = child_local
        else:
            downloads.append((child_remote, child_local))
            if size is not None:
                expected_total += size
            else:
                unknown_sizes.add(child_remote)
    if progress is not None:
        progress.set_total(
            None if unknown_sizes else expected_total, len(downloads)
        )

    def download(remote_file, local_file):
        return _download_file(
            client, server, remote_file, local_file,
            force=force, chunk_size=chunk_size, progress=progress,
        )

    if not downloads:
        # Empty trees still produce the requested directory.
        return NativeCopyResult(
            _native_url(server, remote_path), destination.resolve(), 0, file_count=0
        )
    with ThreadPoolExecutor(
        max_workers=min(jobs, len(downloads)), thread_name_prefix="nersc-download"
    ) as pool:
        futures = [pool.submit(download, *item) for item in downloads]
        results = []
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except BaseException:
                for remaining in futures:
                    remaining.cancel()
                raise
    return NativeCopyResult(
        _native_url(server, remote_path), destination.resolve(),
        sum(result.size_bytes for result in results), file_count=len(results),
    )


def test_native_transfer(
    directory,
    token_file,
    *,
    server=DEFAULT_NATIVE_SERVER,
    keep=False,
    client_module=None,
    warn=warnings.warn,
):
    """Run native create/read/overwrite/delete checks through XRootD.client."""
    server, directory = validate_native_destination(server, directory)
    name = f"scitokens-test-{uuid.uuid4().hex}.txt"
    remote_path = f"{directory.rstrip('/')}/{name}"
    remote_url = _native_url(server, remote_path)
    payload = (
        f"SciTokens native test {datetime.now(timezone.utc).isoformat()}\n"
    ).encode()
    operations = []
    created = False
    with _native_client(token_file, server, client_module) as client:
        flags = client.flags.OpenFlags
        filesystem = client.FileSystem(server)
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
                    # Keep the transfer exception primary, but report leftovers.
                    warn(f"Native XRootD cleanup failed for {remote_url}: {cleanup_error}")
    return TransferResult("native", remote_url, tuple(operations), retained=keep)
