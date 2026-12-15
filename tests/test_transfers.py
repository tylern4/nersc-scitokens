from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir
import enum
import io
import os
from pathlib import Path
import ssl
from types import SimpleNamespace
import tempfile
import unittest
import urllib.parse

from scitokens_cli import transfers
from scitokens_cli.config import CliError, DEFAULT_NATIVE_SERVER
from scitokens_cli.transfers import (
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


class FakeResponse:
    def __init__(self, body=b""):
        self.body = io.BytesIO(body)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def read(self, limit=-1):
        return self.body.read(limit)


class RecordingOpener:
    def __init__(self):
        self.requests = []
        self.upload = b""

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        if request.get_method() == "PUT":
            if hasattr(request.data, "read"):
                chunks = []
                while True:
                    data = request.data.read(17_003)
                    if not data:
                        break
                    chunks.append(data)
                self.upload = b"".join(chunks)
            else:
                self.upload = request.data
            return FakeResponse()
        if request.get_method() == "GET":
            return FakeResponse(self.upload)
        return FakeResponse()


class FakeFlags(enum.IntFlag):
    NONE = 0
    NEW = 1
    UPDATE = 2
    READ = 4
    DELETE = 8


class FakeXRootDClient:
    def __init__(self):
        self.flags = SimpleNamespace(
            OpenFlags=FakeFlags,
            DirListFlags=SimpleNamespace(STAT=1),
            StatInfoFlags=SimpleNamespace(IS_DIR=1),
            MkDirFlags=SimpleNamespace(MAKEPATH=1),
        )
        self.files = []
        self.removed = []
        self.removed_directories = []
        self.created_directories = []
        self.moved = []
        self.inline_tokens = []
        self.content = b""
        self.token_paths = []
        self.writes = []
        self.info = SimpleNamespace(
            size=12, modeoctstr="rw-------", owner="synthetic-user", flags=0,
            group="synthetic-group", mtime=123, ctime=124,
        )
        self.entries = [
            SimpleNamespace(name="z-last", statinfo=self.info),
            SimpleNamespace(name="a-first", statinfo=self.info),
        ]
        self.filesystem = SimpleNamespace(
            rm=self.rm,
            rmdir=self.rmdir,
            mkdir=self.mkdir,
            stat=self.stat,
            dirlist=self.dirlist,
            mv=self.mv,
        )

    def FileSystem(self, server):
        self.server = server
        return self.filesystem

    def File(self):
        file = FakeXRootDFile(self)
        self.files.append(file)
        return file

    def rm(self, path):
        self.removed.append(path)
        return SimpleNamespace(ok=True, code=0, message=""), None

    def rmdir(self, path):
        self.removed_directories.append(path)
        return SimpleNamespace(ok=True, code=0), None

    def mkdir(self, path, flags=0):
        self.created_directories.append((path, flags))
        return SimpleNamespace(ok=True, code=0), None

    def mv(self, source, destination):
        self.moved.append((source, destination))
        return SimpleNamespace(ok=True, code=0), None

    def stat(self, path):
        self.stat_path = path
        return SimpleNamespace(ok=True, code=0), self.info

    def dirlist(self, path, flags=0):
        self.list_path = path
        self.list_flags = flags
        return SimpleNamespace(ok=True, code=0), self.entries


class FakeXRootDFile:
    def __init__(self, owner):
        self.owner = owner
        self.operations = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def open(self, url, flags):
        self.url = url
        self.flags = flags
        self.owner.token_paths.append(os.environ.get("BEARER_TOKEN_FILE"))
        self.owner.inline_tokens.append(os.environ.get("BEARER_TOKEN"))
        self.operations.append("open")
        return SimpleNamespace(ok=True, code=0, message=""), None

    def write(self, payload, offset=0):
        if offset == 0:
            self.owner.content = payload
        else:
            self.owner.content = self.owner.content[:offset] + payload
        self.owner.writes.append((offset, payload))
        self.operations.append("write")
        return getattr(
            self.owner, "write_status", SimpleNamespace(ok=True, code=0, message="")
        ), None

    def sync(self):
        self.operations.append("sync")
        return SimpleNamespace(ok=True, code=0, message=""), None

    def close(self):
        self.operations.append("close")
        return getattr(
            self.owner, "close_status", SimpleNamespace(ok=True, code=0)
        ), None

    def read(self, offset=0, size=0):
        self.operations.append("read")
        end = None if size == 0 else offset + size
        return (
            SimpleNamespace(ok=True, code=0, message=""),
            self.owner.content[offset:end],
        )


class FakeXRootDTreeClient(FakeXRootDClient):
    def __init__(self):
        super().__init__()
        file_info = SimpleNamespace(**vars(self.info))
        directory = SimpleNamespace(**vars(self.info))
        directory.flags = 1
        self.info = directory
        self.contents = {"/tree/child/data.bin": b"nested", "/tree/root.bin": b"root"}
        self.listings = {
            "/tree": [
                SimpleNamespace(name="child", statinfo=directory),
                SimpleNamespace(name="empty", statinfo=directory),
                SimpleNamespace(name="root.bin", statinfo=file_info),
            ],
            "/tree/child": [
                SimpleNamespace(name="data.bin", statinfo=file_info),
            ],
            "/tree/empty": [],
        }

    def dirlist(self, path, flags=0):
        self.list_path = path
        return SimpleNamespace(ok=True, code=0), self.listings[path]

    def File(self):
        file = FakeXRootDTreeFile(self)
        self.files.append(file)
        return file


class FakeXRootDTreeFile(FakeXRootDFile):
    def open(self, url, flags):
        path = "/" + urllib.parse.urlsplit(url).path.lstrip("/")
        self.content = self.owner.contents[path]
        return super().open(url, flags)

    def read(self, offset=0, size=0):
        end = None if size == 0 else offset + size
        return SimpleNamespace(ok=True, code=0), self.content[offset:end]


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.token_file = Path(self.temporary.name) / "token"
        self.token_file.write_text("synthetic-token-value\n", encoding="ascii")
        self.native_tls = unittest.mock.patch(
            "scitokens_cli.transfers._native_tls",
            return_value=unittest.mock.MagicMock(
                __enter__=unittest.mock.Mock(return_value={}),
                __exit__=unittest.mock.Mock(return_value=None),
            ),
        )
        self.native_tls.start()

    def tearDown(self):
        self.native_tls.stop()
        self.temporary.cleanup()

    def test_http_create_read_overwrite_delete_uses_bearer_header(self):
        opener = RecordingOpener()
        result = test_http_transfer(
            "https://server.invalid/synthetic/", self.token_file, opener=opener
        )
        self.assertEqual(result.operations, ("create", "read", "overwrite", "delete"))
        self.assertEqual([request.get_method() for request, _ in opener.requests], [
            "PUT", "GET", "PUT", "DELETE",
        ])
        for request, timeout in opener.requests:
            self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-token-value")
            self.assertEqual(timeout, 60)
        self.assertIn(b"SciTokens HTTP test", opener.requests[0][0].data)
        self.assertEqual(opener.requests[2][0].data, b"updated\n")

    def test_http_mismatch_attempts_cleanup(self):
        class WrongContentOpener(RecordingOpener):
            def open(self, request, timeout):
                self.requests.append((request, timeout))
                if request.get_method() == "GET":
                    return FakeResponse(b"wrong content")
                return super().open(request, timeout)

        opener = WrongContentOpener()
        with self.assertRaisesRegex(CliError, "differs"):
            test_http_transfer(
                "https://server.invalid/synthetic", self.token_file, opener=opener
            )
        self.assertEqual(opener.requests[-1][0].get_method(), "DELETE")

    def test_http_throughput_streams_both_directions_and_reports_times(self):
        opener = RecordingOpener()
        size_bytes = 2 * 1024 * 1024 + 17
        result = test_http_throughput(
            "https://server.invalid/synthetic/",
            self.token_file,
            size_gib=size_bytes / 1024**3,
            opener=opener,
            clock=iter([10.0, 12.5, 20.0, 25.0]).__next__,
        )
        self.assertEqual(result.size_bytes, size_bytes)
        self.assertEqual(result.upload_seconds, 2.5)
        self.assertEqual(result.download_seconds, 5.0)
        self.assertEqual(len(opener.upload), size_bytes)
        self.assertEqual(
            [request.get_method() for request, _ in opener.requests],
            ["PUT", "GET", "DELETE"],
        )
        upload = opener.requests[0][0]
        self.assertEqual(upload.get_header("Content-length"), str(size_bytes))
        self.assertFalse(upload.has_header("Transfer-encoding"))
        for request, _ in opener.requests:
            self.assertEqual(
                request.get_header("Authorization"), "Bearer synthetic-token-value"
            )
        self.assertFalse(opener.requests[1][0].has_header("Content-length"))

    def test_http_throughput_checksum_mismatch_still_deletes_remote_file(self):
        class WrongContentOpener(RecordingOpener):
            def open(self, request, timeout):
                self.requests.append((request, timeout))
                if request.get_method() == "GET":
                    return FakeResponse(b"bad!")
                return super().open(request, timeout)

        opener = WrongContentOpener()
        with self.assertRaisesRegex(CliError, "SHA-256"):
            test_http_throughput(
                "https://server.invalid/synthetic",
                self.token_file,
                size_gib=4 / 1024**3,
                opener=opener,
                clock=iter([10.0, 11.0, 20.0, 21.0]).__next__,
            )
        self.assertEqual(opener.requests[-1][0].get_method(), "DELETE")

    def test_cleartext_http_destination_is_rejected_before_token_read(self):
        with self.assertRaisesRegex(CliError, "HTTPS"):
            test_http_transfer("http://server.invalid/path", Path("does-not-exist"))

    def test_native_uses_official_client_objects_and_restores_environment(self):
        client = FakeXRootDClient()
        with unittest.mock.patch.dict(os.environ, {"BEARER_TOKEN_FILE": "previous", "BEARER_TOKEN": "stale"}, clear=False):
            result = test_native_transfer(
                "/synthetic", self.token_file, server="root://server.invalid",
                client_module=client,
            )
            self.assertEqual(os.environ["BEARER_TOKEN_FILE"], "previous")
            self.assertEqual(os.environ["BEARER_TOKEN"], "stale")
        self.assertEqual(client.token_paths, [str(self.token_file.resolve())] * 3)
        self.assertEqual(client.inline_tokens, [None] * 3)
        self.assertEqual(result.operations, ("create", "read", "overwrite", "delete"))
        self.assertFalse(result.retained)
        self.assertEqual(client.server, "root://server.invalid")
        for file in client.files:
            self.assertTrue(
                file.url.startswith(
                    "root://server.invalid//synthetic/scitokens-test-"
                ),
                file.url,
            )
        self.assertEqual(result.location, client.files[0].url)
        self.assertEqual(client.files[0].flags, FakeFlags.NEW | FakeFlags.UPDATE)
        self.assertEqual(client.files[1].flags, FakeFlags.READ)
        self.assertEqual(client.files[2].flags, FakeFlags.DELETE | FakeFlags.UPDATE)
        self.assertEqual(len(client.removed), 1)
        self.assertNotIn("synthetic-token-value", str(client.files))

    def test_native_normalizes_double_leading_slash_only_in_url(self):
        client = FakeXRootDClient()
        result = test_native_transfer(
            "//synthetic", self.token_file, server="roots://server.invalid:1094",
            client_module=client,
        )
        self.assertTrue(
            result.location.startswith(
                "roots://server.invalid:1094//synthetic/scitokens-test-"
            ),
            result.location,
        )
        self.assertNotIn("///synthetic", result.location)
        self.assertEqual(
            client.removed,
            [f"//{result.location.split('1094//', 1)[1]}"],
        )

    def test_native_keep_skips_delete(self):
        client = FakeXRootDClient()
        result = test_native_transfer(
            "/synthetic", self.token_file, server="roots://server.invalid:1094",
            keep=True, client_module=client,
        )
        self.assertTrue(result.retained)
        self.assertEqual(client.removed, [])
        self.assertEqual(result.operations, ("create", "read", "overwrite"))

    def test_native_failed_cleanup_is_reported_without_suppressing_read_error(self):
        client = FakeXRootDClient()
        client.filesystem.rm = lambda _path: (
            SimpleNamespace(ok=False, code=3010, message="server controlled"), None
        )
        warning = unittest.mock.Mock()
        with unittest.mock.patch.object(
            FakeXRootDFile, "read",
            return_value=(SimpleNamespace(ok=True, code=0), b"wrong content"),
        ):
            with self.assertRaisesRegex(CliError, "different content"):
                test_native_transfer(
                    "/synthetic", self.token_file, server="root://server.invalid",
                    client_module=client, warn=warning,
                )
        warning.assert_called_once()
        self.assertIn("cleanup failed", warning.call_args.args[0])
        self.assertNotIn("server controlled", warning.call_args.args[0])

    def test_native_list_and_stat_default_to_dtn14(self):
        client = FakeXRootDClient()
        client.info.flags = 1
        listing = native_list(
            "/synthetic", self.token_file, client_module=client
        )
        self.assertEqual(client.server, DEFAULT_NATIVE_SERVER)
        self.assertEqual(client.list_path, "/synthetic")
        self.assertEqual(client.list_flags, 1)
        self.assertEqual(
            [entry.path for entry in listing.entries], ["a-first", "z-last"]
        )
        self.assertEqual(listing.entries[0].owner, "synthetic-user")
        self.assertEqual(listing.entries[0].mode, "rw-------")

        result = native_stat(
            "/synthetic/file", self.token_file, client_module=client
        )
        self.assertEqual(result.path, "/synthetic/file")
        self.assertEqual(result.size, 12)
        self.assertEqual(result.group, "synthetic-group")
        self.assertEqual(result.mtime, 123)
        self.assertEqual(result.ctime, 124)

    def test_native_du_defaults_to_dtn14_and_reports_scan_progress(self):
        client = FakeXRootDTreeClient()
        result = native_du("/tree", self.token_file, client_module=client)
        self.assertEqual(client.server, DEFAULT_NATIVE_SERVER)
        self.assertEqual(result.path, "/tree")
        self.assertEqual(result.size_bytes, 24)
        self.assertEqual(result.file_count, 2)
        self.assertEqual(result.directory_count, 3)
        self.assertTrue(result.complete)

        progress = unittest.mock.Mock()
        native_du(
            "/tree", self.token_file, progress=progress, client_module=client
        )
        progress.begin_scan.assert_called_once_with()
        self.assertEqual(progress.scan_entry.call_count, 4)
        progress.finish_scan.assert_called_once_with()

    def test_native_du_uses_parallel_scans_and_rejects_unsafe_names(self):
        client = FakeXRootDTreeClient()
        with unittest.mock.patch(
            "scitokens_cli.transfers.ThreadPoolExecutor", wraps=ThreadPoolExecutor
        ) as pool:
            native_du(
                "/tree", self.token_file, jobs=3, client_module=client
            )
        pool.assert_called_once_with(max_workers=3, thread_name_prefix="nersc-scan")

        unsafe_names = ["../escape", "nested/name", "unsafe\x00name"]
        if os.sep == "\\":
            unsafe_names.append("nested\\name")
        for name in unsafe_names:
            with self.subTest(name=name):
                client.listings["/tree"] = [
                    SimpleNamespace(name=name,
                        statinfo=SimpleNamespace(**vars(client.info))),
                ]
                with self.assertRaisesRegex(CliError, "unsafe entry name"):
                    native_du("/tree", self.token_file, client_module=client)
                self.assertEqual(client.list_path, "/tree")

    def test_shared_walk_cancels_pending_listings_on_early_exit(self):
        pools = []

        def make_pool(*args, **kwargs):
            pool = ThreadPoolExecutor(*args, **kwargs)
            pool.shutdown = unittest.mock.Mock(wraps=pool.shutdown)
            pools.append(pool)
            return pool

        for interruption in (False, True):
            with self.subTest(interruption=interruption):
                client = FakeXRootDTreeClient()
                with (
                    unittest.mock.patch(
                        "scitokens_cli.transfers.ThreadPoolExecutor",
                        side_effect=make_pool,
                    ),
                    unittest.mock.patch(
                        "scitokens_cli.transfers.wait",
                        side_effect=KeyboardInterrupt if interruption else transfers.wait,
                    ),
                ):
                    walker = transfers._walk_directory(
                        client, DEFAULT_NATIVE_SERVER, "/tree", jobs=2
                    )
                    if interruption:
                        with self.assertRaises(KeyboardInterrupt):
                            next(walker)
                    else:
                        self.assertTrue(next(walker)[3])
                        self.assertTrue(next(walker)[3])
                        walker.close()
                pools.pop().shutdown.assert_called_once_with(
                    wait=True, cancel_futures=True
                )

    def test_native_du_handles_files_and_unknown_sizes(self):
        client = FakeXRootDClient()
        result = native_du("/synthetic/file", self.token_file, client_module=client)
        self.assertEqual(result.size_bytes, 12)
        self.assertEqual(result.file_count, 1)
        self.assertEqual(result.directory_count, 0)
        self.assertFalse(hasattr(client, "list_path"))

        client.info.size = None
        result = native_du("/synthetic/file", self.token_file, client_module=client)
        self.assertFalse(result.complete)
        self.assertEqual(result.size_bytes, 0)

        tree = FakeXRootDTreeClient()
        file_info = tree.listings["/tree"][2].statinfo
        tree.listings["/tree"][2].statinfo = SimpleNamespace(
            **{**vars(file_info), "size": None}
        )
        result = native_du("/tree", self.token_file, client_module=tree)
        self.assertEqual(result.size_bytes, 12)
        self.assertEqual(result.file_count, 2)
        self.assertFalse(result.complete)

    @unittest.skipIf(os.sep == "\\", "Backslash is a separator on Windows")
    def test_posix_backslash_names_are_safe_for_du_and_download(self):
        client = FakeXRootDTreeClient()
        name = r"input\x2fby-path"
        file_info = client.listings["/tree"][2].statinfo
        client.listings["/tree"].append(
            SimpleNamespace(name=name, statinfo=file_info)
        )
        client.contents[f"/tree/{name}"] = b"literal"
        usage = native_du("/tree", self.token_file, client_module=client)
        self.assertEqual(usage.size_bytes, 36)
        self.assertEqual(usage.file_count, 3)
        self.assertTrue(usage.complete)

        destination = Path(self.temporary.name) / "posix-names"
        native_download(
            "/tree", destination, self.token_file,
            recursive=True, jobs=2, client_module=client,
        )
        self.assertEqual(
            (destination / "tree" / name).read_bytes(), b"literal"
        )

    def test_native_du_reports_unreadable_directories_and_keeps_scanning(self):
        client = FakeXRootDTreeClient()
        directory = SimpleNamespace(**vars(client.info))
        locked = "/tree/locked"
        client.listings["/tree"].append(
            SimpleNamespace(name="locked", statinfo=directory)
        )
        original_dirlist = client.dirlist

        def dirlist(path, flags=0):
            if path == locked:
                return SimpleNamespace(
                    ok=False, code=400,
                    message="[ERROR] permission denied; synthetic-canary",
                ), None
            return original_dirlist(path, flags)

        client.dirlist = client.filesystem.dirlist = dirlist
        result = native_du("/tree", self.token_file, jobs=2, client_module=client)
        self.assertEqual(result.size_bytes, 24)
        self.assertEqual(result.file_count, 2)
        self.assertEqual(result.directory_count, 4)
        self.assertFalse(result.complete)
        self.assertEqual(result.unreadable_directories, (locked,))

        with self.assertRaisesRegex(CliError, "permission denied") as caught:
            native_download(
                "/tree", Path(self.temporary.name) / "partial", self.token_file,
                recursive=True, client_module=client,
            )
        self.assertIn(locked, str(caught.exception))
        self.assertNotIn("synthetic-canary", str(caught.exception))

    def test_native_du_skips_directories_with_undecodable_names(self):
        client = FakeXRootDTreeClient()
        directory = SimpleNamespace(**vars(client.info))
        legacy = "/tree/legacy"
        client.listings["/tree"].append(
            SimpleNamespace(name="legacy", statinfo=directory)
        )
        original_dirlist = client.dirlist

        def dirlist(path, flags=0):
            if path == legacy:
                raise UnicodeDecodeError(
                    "utf-8", b"\xf6name", 0, 1, "invalid start byte"
                )
            return original_dirlist(path, flags)

        client.dirlist = client.filesystem.dirlist = dirlist
        result = native_du("/tree", self.token_file, jobs=2, client_module=client)
        self.assertEqual(result.size_bytes, 24)
        self.assertEqual(result.file_count, 2)
        self.assertEqual(result.directory_count, 4)
        self.assertFalse(result.complete)
        self.assertEqual(result.unreadable_directories, (legacy,))

        with self.assertRaisesRegex(CliError, "cannot decode") as caught:
            native_download(
                "/tree", Path(self.temporary.name) / "partial", self.token_file,
                recursive=True, client_module=client,
            )
        self.assertIn(legacy, str(caught.exception))

    def test_native_list_reports_undecodable_names_as_cli_error(self):
        client = FakeXRootDTreeClient()
        original_dirlist = client.dirlist

        def dirlist(path, flags=0):
            raise UnicodeDecodeError(
                "utf-8", b"\xf6name", 0, 1, "invalid start byte"
            )

        client.dirlist = client.filesystem.dirlist = dirlist
        with self.assertRaisesRegex(CliError, "cannot be decoded") as caught:
            native_list("/tree", self.token_file, client_module=client)
        self.assertNotIn("\xf6", str(caught.exception))

    def test_native_upload_streams_and_defaults_to_exclusive_create(self):
        client = FakeXRootDClient()
        source = Path(self.temporary.name) / "source.bin"
        source.write_bytes(b"abcdefghij")
        result = native_upload(
            source, "/synthetic/upload.bin", self.token_file,
            chunk_size=3, client_module=client,
        )
        self.assertEqual(result.size_bytes, 10)
        self.assertEqual(result.local_path, source.resolve())
        self.assertTrue(
            result.location.startswith(f"{DEFAULT_NATIVE_SERVER}//synthetic/")
        )
        self.assertEqual(client.content, b"abcdefghij")
        self.assertEqual(client.writes[-1][0], 9)
        self.assertEqual(client.files[0].flags, FakeFlags.NEW | FakeFlags.UPDATE)
        self.assertEqual(client.removed, [])

    def test_native_upload_force_replaces_and_download_is_atomic(self):
        client = FakeXRootDClient()
        source = Path(self.temporary.name) / "source.bin"
        source.write_bytes(b"replacement")
        native_upload(
            source, "/synthetic/upload.bin", self.token_file,
            force=True, client_module=client,
        )
        self.assertEqual(
            client.files[0].flags, FakeFlags.NEW | FakeFlags.UPDATE
        )
        self.assertIn(".nersc-upload-", client.files[0].url)
        self.assertNotIn("://", client.moved[0][0])
        self.assertIn(".nersc-upload-", client.moved[0][0])
        self.assertEqual(client.moved[0][1], "/synthetic/upload.bin")
        self.assertNotIn("/synthetic/upload.bin", client.removed)

        client.content = b"download-content"
        destination = Path(self.temporary.name) / "nested" / "result.bin"
        destination.parent.mkdir()
        result = native_download(
            "/synthetic/source.bin", destination, self.token_file,
            chunk_size=5, client_module=client,
        )
        self.assertEqual(destination.read_bytes(), b"download-content")
        self.assertEqual(result.size_bytes, 16)
        self.assertEqual(result.local_path, destination.resolve())
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(destination.parent.glob("*.part")), [])

    def test_failed_forced_upload_only_removes_its_staging_file(self):
        client = FakeXRootDClient()
        client.close_status = SimpleNamespace(ok=False, code=999)
        source = Path(self.temporary.name) / "source.bin"
        source.write_bytes(b"new contents")
        with self.assertRaisesRegex(CliError, "upload close"):
            native_upload(
                source, "/synthetic/existing.bin", self.token_file,
                force=True, client_module=client,
            )
        self.assertEqual(client.moved, [])
        self.assertNotEqual(
            client.files[0].flags, FakeFlags.DELETE | FakeFlags.UPDATE
        )
        self.assertEqual(len(client.removed), 1)
        self.assertIn(".nersc-upload-", client.removed[0])
        self.assertNotEqual(client.removed[0], "/synthetic/existing.bin")

    def test_failed_exclusive_upload_retains_and_reports_its_partial_path(self):
        client = FakeXRootDClient()
        client.write_status = SimpleNamespace(ok=False, code=999, message="")
        source = Path(self.temporary.name) / "source.bin"
        source.write_bytes(b"synthetic upload")
        warning = unittest.mock.Mock()
        with self.assertRaisesRegex(CliError, "upload write"):
            native_upload(
                source, "/synthetic/exclusive.bin", self.token_file,
                client_module=client, warn=warning,
            )
        self.assertEqual(client.removed, [])
        self.assertIn("retained for inspection", warning.call_args.args[0])
        self.assertTrue(warning.call_args.args[0].endswith("//synthetic/exclusive.bin"))

    def test_native_url_parameter_paths_are_rejected_before_client_use(self):
        client = FakeXRootDClient()
        with self.assertRaisesRegex(CliError, "URL parameters"):
            native_download(
                "/synthetic/file?unexpected=1", "ignored", self.token_file,
                client_module=client,
            )
        self.assertFalse(hasattr(client, "server"))

    def test_native_list_file_behaves_like_stat(self):
        client = FakeXRootDClient()
        listing = native_list(
            "/synthetic/file.root", self.token_file, client_module=client
        )
        stat = native_stat(
            "/synthetic/file.root", self.token_file, client_module=client
        )
        self.assertEqual(listing.path, "/synthetic/file.root")
        self.assertEqual(listing.entries, (stat,))
        self.assertFalse(hasattr(client, "list_path"))

    def test_native_download_refuses_existing_destination_before_remote_open(self):
        client = FakeXRootDClient()
        destination = Path(self.temporary.name) / "existing.bin"
        destination.write_bytes(b"keep me")
        with self.assertRaisesRegex(CliError, "use --force"):
            native_download(
                "/synthetic/source.bin", destination, self.token_file,
                client_module=client,
            )
        self.assertEqual(destination.read_bytes(), b"keep me")
        self.assertEqual(client.files, [])

    def test_native_download_defaults_to_remote_basename_in_directory(self):
        client = FakeXRootDClient()
        client.content = b"synthetic-download"
        with chdir(self.temporary.name):
            result = native_download(
                "/synthetic/file.root", None, self.token_file,
                client_module=client,
            )
            destination = Path("file.root")
            self.assertEqual(destination.read_bytes(), b"synthetic-download")
            self.assertEqual(result.local_path.name, "file.root")
            with self.assertRaisesRegex(CliError, "use --force"):
                native_download(
                    "/synthetic/file.root", ".", self.token_file,
                    client_module=client,
                )

    def test_native_recursive_download_requires_directory_flag_and_mirrors_tree(self):
        client = FakeXRootDTreeClient()
        destination = Path(self.temporary.name) / "downloads"
        destination.mkdir()
        with self.assertRaisesRegex(CliError, "--recursive"):
            native_download(
                "/tree", destination, self.token_file, client_module=client,
            )
        progress = unittest.mock.Mock()
        with unittest.mock.patch(
            "scitokens_cli.transfers.ThreadPoolExecutor", wraps=ThreadPoolExecutor
        ) as pool:
            result = native_download(
                "/tree", destination, self.token_file,
                recursive=True, jobs=2, progress=progress, client_module=client,
            )
        self.assertEqual(pool.call_count, 2)
        pool.assert_any_call(max_workers=2, thread_name_prefix="nersc-scan")
        pool.assert_any_call(max_workers=2, thread_name_prefix="nersc-download")
        progress.begin_scan.assert_called_once_with()
        self.assertEqual(progress.scan_entry.call_count, 4)
        progress.set_total.assert_called_once_with(24, 2)
        self.assertEqual(
            sum(call.args[0] for call in progress.advance.call_args_list), 10
        )
        self.assertEqual(progress.finish_file.call_count, 2)
        self.assertEqual((result.size_bytes, result.file_count), (10, 2))
        self.assertEqual(
            (destination / "tree" / "root.bin").read_bytes(), b"root"
        )
        self.assertEqual(
            (destination / "tree" / "child" / "data.bin").read_bytes(), b"nested"
        )
        self.assertTrue((destination / "tree" / "empty").is_dir())
        self.assertEqual(list(destination.rglob("*.part")), [])

    def test_native_recursive_download_rejects_unsafe_entry_name(self):
        client = FakeXRootDTreeClient()
        client.listings["/tree"] = [
            SimpleNamespace(name="../escape", statinfo=client.info),
        ]
        with self.assertRaisesRegex(CliError, "unsafe entry name"):
            native_download(
                "/tree", self.temporary.name, self.token_file,
                recursive=True, client_module=client,
            )
        self.assertEqual(client.files, [])
        self.assertFalse((Path(self.temporary.name).parent / "escape").exists())

    def test_native_remove_and_mkdir_do_not_open_files(self):
        client = FakeXRootDClient()
        location = native_rm(
            "/synthetic/old", self.token_file, client_module=client
        )
        self.assertTrue(location.endswith("//synthetic/old"))
        self.assertEqual(client.removed, ["/synthetic/old"])

        native_rm(
            "/synthetic/empty", self.token_file, directory=True,
            client_module=client,
        )
        self.assertEqual(client.removed_directories, ["/synthetic/empty"])

        native_mkdir(
            "/synthetic/new/child", self.token_file, parents=True,
            client_module=client,
        )
        self.assertEqual(client.created_directories, [("/synthetic/new/child", 1)])
        self.assertEqual(client.files, [])

    def test_native_rejects_malformed_server_authority_before_client_use(self):
        for server in (
            "roots://dtn14.nersc.gov:not-a-port",
            "roots://dtn14.nersc.gov:65536",
            "roots://[::1",
        ):
            with self.subTest(server=server):
                with self.assertRaisesRegex(CliError, "native server"):
                    transfers.validate_native_destination(server, "/synthetic")

    def test_native_rejects_path_traversal_before_loading_client(self):
        with self.assertRaisesRegex(CliError, "absolute directory"):
            test_native_transfer(
                "/synthetic/../other", self.token_file, server="root://server.invalid",
                client_module=FakeXRootDClient(),
            )


class NativeTlsTests(unittest.TestCase):
    def test_dtn14_uses_verified_chain_and_restores_environment(self):
        class Tls:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                pass

            def get_verified_chain(self):
                return b"public-certificate-bytes", b"public-ca-bytes"

        context = unittest.mock.Mock()
        context.wrap_socket.return_value = Tls()
        connection_factory = unittest.mock.Mock(return_value=FakeResponse())
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            with transfers._native_tls(
                DEFAULT_NATIVE_SERVER,
                connection_factory=connection_factory,
                tls_context_factory=unittest.mock.Mock(return_value=context),
            ) as trust:
                with transfers._temporary_environment(trust):
                    bundle = Path(os.environ["X509_CERT_FILE"])
                    self.assertEqual(
                        bundle.read_text(),
                        ssl.DER_cert_to_PEM_cert(b"public-ca-bytes"),
                    )
                    self.assertEqual(bundle.stat().st_mode & 0o777, 0o600)
                    self.assertIn("X509_CERT_DIR", os.environ)
            self.assertNotIn("X509_CERT_FILE", os.environ)
            self.assertFalse(bundle.exists())
        connection_factory.assert_called_once_with(
            ("dtn14.nersc.gov", 1094), timeout=10
        )
        self.assertEqual(
            context.wrap_socket.call_args.kwargs["server_hostname"],
            "dtn14.nersc.gov",
        )

    def test_operation_errors_are_not_misreported_as_tls_errors(self):
        class Tls(FakeResponse):
            def get_verified_chain(self):
                return b"leaf", b"ca"

        context = unittest.mock.Mock()
        context.wrap_socket.return_value = Tls()
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(FileNotFoundError, "local operation"):
                with transfers._native_tls(
                    DEFAULT_NATIVE_SERVER,
                    connection_factory=unittest.mock.Mock(return_value=FakeResponse()),
                    tls_context_factory=unittest.mock.Mock(return_value=context),
                ):
                    raise FileNotFoundError("local operation")

    def test_explicit_ca_settings_and_other_servers_do_not_bootstrap(self):
        for environment, server in (
            ({"X509_CERT_FILE": "/custom/ca.pem"}, DEFAULT_NATIVE_SERVER),
            ({"X509_CERT_DIR": "/custom/certificates"}, DEFAULT_NATIVE_SERVER),
            ({}, "roots://other.invalid"),
        ):
            with self.subTest(server=server, environment=environment):
                with unittest.mock.patch.dict(os.environ, environment, clear=True):
                    with transfers._native_tls(
                        server,
                        connection_factory=unittest.mock.Mock(
                            side_effect=AssertionError("Unexpected network access")
                        ),
                    ) as changes:
                        self.assertIsNone(changes)
                    self.assertEqual(dict(os.environ), environment)

    def test_verified_chain_must_include_a_ca_certificate(self):
        class Tls:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                pass

            def get_verified_chain(self):
                return ()

        context = unittest.mock.Mock()
        context.wrap_socket.return_value = Tls()
        with self.assertRaisesRegex(CliError, "has no CA certificate"):
            with transfers._native_tls(
                DEFAULT_NATIVE_SERVER,
                connection_factory=unittest.mock.Mock(return_value=FakeResponse()),
                tls_context_factory=unittest.mock.Mock(return_value=context),
            ):
                pass


if __name__ == "__main__":
    unittest.main()
