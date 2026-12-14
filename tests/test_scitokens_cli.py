import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib
import unittest
from unittest.mock import ANY, patch

from rich.console import Console

from scitokens_cli.cli import DownloadProgress, main
from scitokens_cli.config import DEFAULT_NATIVE_SERVER
from scitokens_cli.tokens import IssuedToken, VerificationResult
from scitokens_cli.transfers import (
    NativeCopyResult,
    NativeListing,
    NativeStat,
    NativeUsage,
    ThroughputResult,
    TransferResult,
)


class CliTests(unittest.TestCase):
    def test_console_entry_point_matches_repository_name(self):
        project_file = Path(__file__).parents[1] / "pyproject.toml"
        with project_file.open("rb") as stream:
            scripts = tomllib.load(stream)["project"]["scripts"]
        self.assertEqual(
            scripts, {"nersc-scitokens": "scitokens_cli.cli:cli"}
        )

    def test_module_invocation_uses_repository_command_name(self):
        result = subprocess.run(
            [sys.executable, "-m", "scitokens_cli", "--help"],
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertTrue(
            result.stdout.startswith("Usage: nersc-scitokens "),
            result.stdout,
        )

    def setUp(self):
        self.stream = io.StringIO()
        self.console = Console(
            file=self.stream, force_terminal=False, color_system=None, width=100
        )

    def invoke_issue(self, *options):
        issued = IssuedToken(claims={}, output=Path("synthetic-token"))
        with patch("scitokens_cli.cli.issue_token", return_value=issued) as issue:
            status = main(
                ["token", "issue", *options, "--no-browser"],
                console=self.console,
            )
        self.assertEqual(status, 0)
        return issue.call_args

    def invoke_verify(self, *options):
        verified = VerificationResult(
            claims={"exp": 123},
            expected_audience="dtn.nersc.gov",
        )
        with patch("scitokens_cli.cli.verify_token", return_value=verified) as verify:
            status = main(
                ["token", "verify", *options], console=self.console
            )
        self.assertEqual(status, 0)
        return verify.call_args

    @staticmethod
    def profile_arguments(call):
        return {
            "token_file": call.args[1],
            **{
                key: call.kwargs[key]
                for key in (
                    "client_id", "requested_scopes", "required_scopes",
                    "expected_audience",
                )
            },
        }

    def test_issue_calls_library_directly_and_prints_no_token(self):
        issued = IssuedToken(
            claims={"iss": "https://issuer.invalid", "sub": "synthetic-user", "exp": 123},
            output=Path(".secrets/synthetic-token"),
        )
        with patch("scitokens_cli.cli.issue_token", return_value=issued) as issue:
            status = main([
                "token", "issue", "--issuer", "https://issuer.invalid",
                "--token-file", ".secrets/synthetic-token", "--no-browser",
            ], console=self.console)
        self.assertEqual(status, 0)
        issue.assert_called_once()
        self.assertEqual(issue.call_args.args[:2], (
            "https://issuer.invalid", Path(".secrets/synthetic-token")
        ))
        self.assertTrue(issue.call_args.kwargs["no_browser"])
        self.assertFalse(issue.call_args.kwargs["paste_code"])
        self.assertNotIn("synthetic-secret", self.stream.getvalue())
        self.assertIn("Token issued", self.stream.getvalue())

    def test_issue_prints_unwrapped_copyable_authorization_url(self):
        issued = IssuedToken(
            claims={"iss": "https://issuer.invalid", "sub": "synthetic-user", "exp": 123},
            output=Path("synthetic-token"),
        )
        with patch("scitokens_cli.cli.issue_token", return_value=issued) as issue:
            status = main([
                "token", "issue", "--token-file", "synthetic-token", "--no-browser",
            ], console=self.console)
        self.assertEqual(status, 0)
        url = (
            "https://issuer.invalid/authorize?response_type=code"
            "&client_id=nersc-scitokens-cli&state=synthetic-state"
        )
        self.assertGreater(len(url), self.console.width)
        issue.call_args.kwargs["show_url"](url)
        self.assertIn(url + "\n", self.stream.getvalue())

    def test_issue_paste_code_is_explicit_and_disables_browser(self):
        issued = IssuedToken(
            claims={"iss": "https://issuer.invalid", "sub": "synthetic-user", "exp": 123},
            output=Path("synthetic-token"),
        )
        with patch("scitokens_cli.cli.issue_token", return_value=issued) as issue:
            status = main([
                "token", "issue", "--token-file", "synthetic-token", "--paste-code",
            ], console=self.console)
        self.assertEqual(status, 0)
        self.assertTrue(issue.call_args.kwargs["no_browser"])
        self.assertTrue(issue.call_args.kwargs["paste_code"])

    def test_default_and_explicit_xrootd_issue_profiles_are_equivalent(self):
        default = self.profile_arguments(self.invoke_issue())
        explicit = self.profile_arguments(self.invoke_issue("--xrootd"))
        expected = {
            "client_id": "nersc-scitokens-cli",
            "requested_scopes": "openid wlcg",
            "required_scopes": (
                "storage.read:/", "storage.create:/", "storage.modify:/",
            ),
            "expected_audience": ("dtn.nersc.gov",),
            "token_file": Path.home() / ".nersc" / "xrootd",
        }
        self.assertEqual(default, expected)
        self.assertEqual(explicit, expected)
        self.assertIsNone(self.invoke_issue().kwargs["group"])

    def test_issue_group_opts_into_one_authorized_group(self):
        call = self.invoke_issue("--group", "/collab")
        self.assertEqual(call.kwargs["requested_scopes"], "openid wlcg")
        self.assertEqual(call.kwargs["group"], "/collab")
        combined = self.invoke_issue("--xrootd", "--htcondor", "--group", "/collab")
        self.assertEqual(combined.kwargs["requested_scopes"], "openid")
        self.assertEqual(combined.kwargs["group"], "/collab")

    def test_issue_group_rejects_htcondor_only_profile(self):
        status = main([
            "token", "issue", "--htcondor", "--group", "/collab", "--no-browser",
        ], console=self.console)
        self.assertEqual(status, 1)
        self.assertIn("--group requires", self.stream.getvalue())

    def test_htcondor_and_combined_issue_profiles(self):
        cases = (
            (
                ("--htcondor",),
                {
                    "client_id": "nersc-scitokens-htcondor",
                    "requested_scopes": "openid",
                    "required_scopes": ("condor:/READ", "condor:/WRITE"),
                    "expected_audience": ("compute.nersc.gov",),
                    "token_file": Path.home() / ".nersc" / "condor",
                },
            ),
            (
                ("--xrootd", "--htcondor"),
                {
                    "client_id": "nersc-scitokens-combined",
                    "requested_scopes": "openid",
                    "required_scopes": (
                        "storage.read:/", "storage.create:/", "storage.modify:/",
                        "condor:/READ", "condor:/WRITE",
                    ),
                    "expected_audience": (
                        "dtn.nersc.gov", "compute.nersc.gov",
                    ),
                    "token_file": Path.home() / ".nersc" / "scitoken",
                },
            ),
        )
        for flags, expected in cases:
            with self.subTest(flags=flags):
                self.assertEqual(
                    self.profile_arguments(self.invoke_issue(*flags)), expected
                )

    def test_development_issuer_uses_only_fixed_development_audiences(self):
        issuer = "https://scitokens-dev.nersc.gov/scitokens-server"
        cases = (
            ((), ("dtn.nersc.gov",)),
            (("--xrootd",), ("dtn.nersc.gov",)),
            (("--htcondor",), ("compute.nersc.gov",)),
            (
                ("--xrootd", "--htcondor"),
                ("dtn.nersc.gov", "compute.nersc.gov"),
            ),
        )
        for flags, expected_audience in cases:
            with self.subTest(flags=flags, operation="issue"):
                call = self.invoke_issue(*flags, "--issuer", issuer)
                self.assertEqual(call.args[0], issuer)
                self.assertEqual(
                    call.kwargs["expected_audience"], expected_audience
                )
            with self.subTest(flags=flags, operation="verify"):
                call = self.invoke_verify(*flags, "--issuer", issuer)
                self.assertEqual(call.args[0], issuer)
                self.assertEqual(
                    call.kwargs["expected_audience"], expected_audience
                )

    def test_verify_flags_select_matching_profiles_and_default_to_xrootd(self):
        default = self.invoke_verify()
        explicit = self.invoke_verify("--xrootd")
        htcondor = self.invoke_verify("--htcondor")
        combined = self.invoke_verify("--htcondor", "--xrootd")
        self.assertEqual(default.args[1], Path.home() / ".nersc/xrootd")
        self.assertEqual(default.kwargs["expected_audience"], (
            "dtn.nersc.gov",
        ))
        self.assertEqual(default.kwargs["required_scopes"], (
            "storage.read:/", "storage.create:/", "storage.modify:/",
        ))
        self.assertEqual(default, explicit)
        self.assertEqual(htcondor.args[1], Path.home() / ".nersc/condor")
        self.assertEqual(htcondor.kwargs["expected_audience"], ("compute.nersc.gov",))
        self.assertEqual(htcondor.kwargs["required_scopes"], (
            "condor:/READ", "condor:/WRITE",
        ))
        self.assertEqual(combined.args[1], Path.home() / ".nersc/scitoken")
        self.assertEqual(combined.kwargs["expected_audience"], (
            "dtn.nersc.gov", "compute.nersc.gov",
        ))
        self.assertEqual(combined.kwargs["required_scopes"], (
            "storage.read:/", "storage.create:/", "storage.modify:/",
            "condor:/READ", "condor:/WRITE",
        ))

    def test_token_file_environment_and_explicit_options_override_profile(self):
        with patch.dict(os.environ, {"TOKEN_FILE": "environment-token"}):
            issue = self.invoke_issue("--htcondor", "--xrootd")
            verify = self.invoke_verify("--htcondor", "--xrootd")
            explicit_issue = self.invoke_issue(
                "--htcondor", "--token-file", "explicit-token"
            )
            explicit_verify = self.invoke_verify(
                "--htcondor", "--token-file", "explicit-token"
            )
        self.assertEqual(issue.args[1], Path("environment-token"))
        self.assertEqual(verify.args[1], Path("environment-token"))
        self.assertEqual(explicit_issue.args[1], Path("explicit-token"))
        self.assertEqual(explicit_verify.args[1], Path("explicit-token"))

    def test_verify_uses_direct_function_for_local_jwt_verification(self):
        verified = VerificationResult(
            claims={
                "iss": "https://issuer.invalid", "sub": "synthetic-user",
                "scope": "read:/synthetic", "exp": 123,
            },
            expected_audience="dtn.nersc.gov",
        )
        with patch("scitokens_cli.cli.verify_token", return_value=verified) as verify:
            status = main([
                "token", "verify", "--token-file", "synthetic-token",
                "--issuer", "https://issuer.invalid", "--ca-file", "synthetic-ca.pem",
            ], console=self.console)
        self.assertEqual(status, 0)
        verify.assert_called_once_with(
            "https://issuer.invalid", Path("synthetic-token"),
            ca_file="synthetic-ca.pem",
            expected_audience=("dtn.nersc.gov",),
            required_scopes=(
                "storage.read:/", "storage.create:/", "storage.modify:/",
            ),
        )
        output = self.stream.getvalue()
        self.assertIn("JWT signature and registered claims", output)

    def test_http_requires_explicit_destination_and_calls_python_transfer(self):
        url = "https://dtn14.nersc.gov/global/cfs/cdirs/m0000/scitokens-test"
        result = TransferResult("http", url + "/random.txt", ("create", "read", "overwrite", "delete"))
        with patch("scitokens_cli.cli.test_http_transfer", return_value=result) as transfer:
            status = main([
                "xrootd", "http", url, "--token-file", "synthetic-token"
            ], console=self.console)
        self.assertEqual(status, 0)
        transfer.assert_called_once_with(url, Path("synthetic-token"), ca_file=None)
        self.assertIn("delete", self.stream.getvalue())

    def test_xrootd_transfer_uses_shared_default_token_directory(self):
        url = "https://dtn14.nersc.gov/synthetic"
        result = TransferResult("http", url + "/random.txt", ("create", "delete"))
        with patch("scitokens_cli.cli.test_http_transfer", return_value=result) as transfer:
            status = main(["xrootd", "http", url], console=self.console)
        self.assertEqual(status, 0)
        transfer.assert_called_once_with(
            url, Path.home() / ".nersc" / "xrootd", ca_file=None
        )

    def test_http_throughput_passes_size_and_reports_bandwidth(self):
        url = "https://dtn14.nersc.gov:1094/global/cfs/cdirs/m0000/scitokens-test"
        result = ThroughputResult(
            location=url + "/random.bin",
            size_bytes=10 * 1024**3,
            upload_seconds=100.0,
            download_seconds=50.0,
        )
        with patch(
            "scitokens_cli.cli.test_http_throughput", return_value=result
        ) as transfer:
            status = main([
                "xrootd", "throughput", url,
                "--size-gib", "10", "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        transfer.assert_called_once_with(
            url, Path("synthetic-token"), size_gib=10.0, ca_file=None
        )
        output = self.stream.getvalue()
        self.assertIn("102.40", output)
        self.assertIn("204.80", output)
        self.assertIn("858.99", output)
        self.assertIn("MiB/s", output)
        self.assertIn("Mbit/s", output)
        self.assertIn("SHA-256", output)
        self.assertIn("remote file deleted", output)

    def test_http_throughput_offers_human_readable_decimal_rates(self):
        url = "https://dtn14.nersc.gov/global/cfs/cdirs/m0000/scitokens-test"
        result = ThroughputResult(
            location=url + "/random.bin",
            size_bytes=10 * 1024**3,
            upload_seconds=100.0,
            download_seconds=5.0,
        )
        with patch("scitokens_cli.cli.test_http_throughput", return_value=result):
            status = main([
                "xrootd", "throughput", url, "--decimal-rate",
                "--size-gib", "10", "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        output = self.stream.getvalue()
        self.assertIn("Rate", output)
        self.assertIn("107.37 MB/s", output)
        self.assertIn("2.15 GB/s", output)
        self.assertNotIn("MiB/s", output)
        self.assertNotIn("Mbit/s", output)

    def test_native_passes_keep_to_direct_transfer(self):
        result = TransferResult(
            "native", "root://server.invalid/synthetic/random.txt",
            ("create", "read", "overwrite"), retained=True,
        )
        with patch("scitokens_cli.cli.test_native_transfer", return_value=result) as transfer:
            status = main([
                "xrootd", "native", "/synthetic", "--server", "root://server.invalid",
                "--token-file", "synthetic-token", "--keep",
            ], console=self.console)
        self.assertEqual(status, 0)
        transfer.assert_called_once_with(
            "/synthetic", Path("synthetic-token"),
            server="root://server.invalid", keep=True,
        )
        self.assertIn("ownership check", self.stream.getvalue())

    def test_native_list_and_stat_use_dtn14_and_show_posix_metadata(self):
        info = NativeStat(
            path="synthetic-file", size=12, mode="rw-------",
            owner="synthetic-user", group="synthetic-group", mtime=0, ctime=0,
        )
        with (
            patch("scitokens_cli.cli.native_list", return_value=NativeListing(
                "/synthetic", (info,)
            )) as list_files,
        ):
            status = main([
                "xrootd", "ls", "/synthetic", "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        list_files.assert_called_once_with(
            "/synthetic", Path("synthetic-token"), server=DEFAULT_NATIVE_SERVER,
        )
        output = self.stream.getvalue()
        self.assertIn("synthetic-user", output)
        self.assertIn("synthetic-group", output)
        self.assertIn("1970-01-01", output)

        self.stream.seek(0)
        self.stream.truncate()
        with patch("scitokens_cli.cli.native_stat", return_value=info) as stat:
            status = main([
                "xrootd", "stat", "/synthetic/file",
                "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        stat.assert_called_once_with(
            "/synthetic/file", Path("synthetic-token"), server=DEFAULT_NATIVE_SERVER,
        )
        self.assertIn("synthetic-user", self.stream.getvalue())

    def test_native_upload_download_and_management_commands(self):
        copied = NativeCopyResult(
            f"{DEFAULT_NATIVE_SERVER}//synthetic/file", Path("local-file"), 12,
        )
        with patch("scitokens_cli.cli.native_upload", return_value=copied) as upload:
            status = main([
                "xrootd", "upload", "local-file", "/synthetic/file",
                "--force", "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        upload.assert_called_once_with(
            Path("local-file"), "/synthetic/file", Path("synthetic-token"),
            server=DEFAULT_NATIVE_SERVER, force=True,
        )
        self.assertIn("Uploaded 12 bytes", self.stream.getvalue())

        with patch("scitokens_cli.cli.native_download", return_value=copied) as download:
            status = main([
                "xrootd", "download", "/synthetic/file",
                "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        download.assert_called_once_with(
            "/synthetic/file", None, Path("synthetic-token"),
            server=DEFAULT_NATIVE_SERVER, force=False, recursive=False,
            jobs=4, progress=ANY,
        )

        with patch("scitokens_cli.cli.native_download", return_value=copied) as download:
            status = main([
                "xrootd", "download", "/synthetic/directory", ".", "--recursive",
                "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        download.assert_called_once_with(
            "/synthetic/directory", Path("."), Path("synthetic-token"),
            server=DEFAULT_NATIVE_SERVER, force=False, recursive=True,
            jobs=4, progress=ANY,
        )

        with patch("scitokens_cli.cli.native_rm", return_value=copied.location) as remove:
            status = main([
                "xrootd", "rm", "/synthetic/empty", "--directory",
                "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        remove.assert_called_once_with(
            "/synthetic/empty", Path("synthetic-token"),
            server=DEFAULT_NATIVE_SERVER, directory=True,
        )

        with patch("scitokens_cli.cli.native_mkdir", return_value=copied.location) as mkdir:
            status = main([
                "xrootd", "mkdir", "/synthetic/new/path", "--parents",
                "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        mkdir.assert_called_once_with(
            "/synthetic/new/path", Path("synthetic-token"),
            server=DEFAULT_NATIVE_SERVER, parents=True,
        )

    def test_native_json_matches_file_ls_and_stat(self):
        info = NativeStat(
            path="/synthetic/file.root", size=12, mode="rw-------",
            owner="synthetic-user", group="synthetic-group", mtime=123, ctime=124,
        )
        outputs = []
        for command, function_name, value in (
            ("ls", "native_list", NativeListing(info.path, (info,))),
            ("stat", "native_stat", info),
        ):
            with patch(f"scitokens_cli.cli.{function_name}", return_value=value):
                status = main([
                    "xrootd", command, info.path, "--json",
                    "--token-file", "synthetic-token",
                ], console=self.console)
            self.assertEqual(status, 0)
            outputs.append(json.loads(self.stream.getvalue()))
            self.stream.seek(0)
            self.stream.truncate()
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0]["owner"], "synthetic-user")
        self.assertEqual(outputs[0]["mtime"], 123)

        with patch(
            "scitokens_cli.cli.native_list",
            return_value=NativeListing("/synthetic", (info,)),
        ):
            status = main([
                "xrootd", "ls", "/synthetic", "--json",
                "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        directory = json.loads(self.stream.getvalue())
        self.assertEqual(directory["path"], "/synthetic")
        self.assertEqual(directory["entries"], outputs[0:1])

    def test_native_du_json_suppresses_progress_and_serializes_usage(self):
        usage = NativeUsage(
            path="/synthetic/directory", size_bytes=123, file_count=2,
            directory_count=3, complete=False,
        )
        with (
            patch("scitokens_cli.cli.DownloadProgress") as tracker,
            patch("scitokens_cli.cli.native_du", return_value=usage) as du,
        ):
            status = main([
                "xrootd", "du", usage.path, "--json", "--jobs", "2",
                "--token-file", "synthetic-token",
            ], console=self.console)
        self.assertEqual(status, 0)
        du.assert_called_once_with(
            usage.path, Path("synthetic-token"), server=DEFAULT_NATIVE_SERVER,
            jobs=2, progress=tracker.return_value,
        )
        self.assertFalse(tracker.call_args.kwargs["enabled"])
        tracker.return_value.close.assert_called_once_with()
        self.assertEqual(json.loads(self.stream.getvalue()), {
            "path": usage.path, "size_bytes": 123, "file_count": 2,
            "directory_count": 3, "complete": False,
            "unreadable_directories": [],
        })

    def test_progress_switches_from_scan_to_bytes_and_files(self):
        with (
            patch.object(self.console.file, "isatty", return_value=True),
            patch("scitokens_cli.cli.tqdm") as progress_bar,
        ):
            progress = DownloadProgress(
                self.console, "/synthetic/directory", enabled=True
            )
            progress.begin_scan()
            progress.scan_entry(12, is_directory=False)
            progress.scan_entry(4096, is_directory=True)
            bar = progress_bar.return_value
            self.assertEqual(bar.unit, " file")
            self.assertIn(
                "Scan directory",
                [call.args[0] for call in bar.set_description.call_args_list],
            )
            progress.set_total(12, 1)
            self.assertEqual(bar.unit, "B")
            self.assertTrue(bar.unit_scale)
            bar.reset.assert_called_with(total=12)
            progress.advance(12)
            progress.finish_file()
            progress.close()
            bar.update.assert_called_with(12)
            bar.close.assert_called_once_with()

    def test_expected_library_error_is_rendered_without_traceback(self):
        from scitokens_cli.config import CliError
        with patch("scitokens_cli.cli.test_http_transfer", side_effect=CliError("synthetic failure [not-markup]")):
            status = main(["xrootd", "http", "https://server.invalid/path"], console=self.console)
        self.assertEqual(status, 1)
        self.assertIn("synthetic failure [not-markup]", self.stream.getvalue())
        self.assertNotIn("Traceback", self.stream.getvalue())


if __name__ == "__main__":
    unittest.main()
