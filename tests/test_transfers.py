import enum
import io
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from scitokens_cli.config import CliError
from scitokens_cli.transfers import (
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
        self.flags = SimpleNamespace(OpenFlags=FakeFlags)
        self.files = []
        self.removed = []
        self.content = b""
        self.token_paths = []
        self.filesystem = SimpleNamespace(rm=self.rm)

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
        self.operations.append("open")
        return SimpleNamespace(ok=True, code=0, message=""), None

    def write(self, payload):
        self.owner.content = payload
        self.operations.append("write")
        return SimpleNamespace(ok=True, code=0, message=""), None

    def sync(self):
        self.operations.append("sync")
        return SimpleNamespace(ok=True, code=0, message=""), None

    def read(self, size):
        self.operations.append("read")
        return SimpleNamespace(ok=True, code=0, message=""), self.owner.content[:size]


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.token_file = Path(self.temporary.name) / "token"
        self.token_file.write_text("synthetic-token-value\n", encoding="ascii")

    def tearDown(self):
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
        with unittest.mock.patch.dict(os.environ, {"BEARER_TOKEN_FILE": "previous"}, clear=False):
            result = test_native_transfer(
                "root://server.invalid", "/synthetic", self.token_file,
                client_module=client,
            )
            self.assertEqual(os.environ["BEARER_TOKEN_FILE"], "previous")
        self.assertEqual(client.token_paths, [str(self.token_file.resolve())] * 3)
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
            "roots://server.invalid:1094", "//synthetic", self.token_file,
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
            "roots://server.invalid:1094", "/synthetic", self.token_file,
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
                    "root://server.invalid", "/synthetic", self.token_file,
                    client_module=client, warn=warning,
                )
        warning.assert_called_once()
        self.assertIn("cleanup failed", warning.call_args.args[0])
        self.assertNotIn("server controlled", warning.call_args.args[0])

    def test_native_rejects_path_traversal_before_loading_client(self):
        with self.assertRaisesRegex(CliError, "absolute directory"):
            test_native_transfer(
                "root://server.invalid", "/synthetic/../other", self.token_file,
                client_module=FakeXRootDClient(),
            )


if __name__ == "__main__":
    unittest.main()
