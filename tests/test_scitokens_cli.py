import io
from pathlib import Path
import subprocess
import sys
import tomllib
import unittest
from unittest.mock import patch

from rich.console import Console

from scitokens_cli.cli import main
from scitokens_cli.tokens import IssuedToken, VerificationResult
from scitokens_cli.transfers import ThroughputResult, TransferResult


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
        self.assertNotIn("synthetic-secret", self.stream.getvalue())
        self.assertIn("Token issued", self.stream.getvalue())

    def test_verify_uses_direct_function_for_local_jwt_verification(self):
        verified = VerificationResult(
            claims={
                "iss": "https://issuer.invalid", "sub": "synthetic-user",
                "scope": "read:/synthetic", "exp": 123,
            },
            expected_audience="https://dtn14.nersc.gov",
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
        )
        output = self.stream.getvalue()
        self.assertIn("JWT signature and registered claims", output)

    def test_http_requires_explicit_destination_and_calls_python_transfer(self):
        url = "https://dtn14.nersc.gov/global/cfs/cdirs/das/scitokens-test"
        result = TransferResult("http", url + "/random.txt", ("create", "read", "overwrite", "delete"))
        with patch("scitokens_cli.cli.test_http_transfer", return_value=result) as transfer:
            status = main([
                "xrootd", "http", url, "--token-file", "synthetic-token"
            ], console=self.console)
        self.assertEqual(status, 0)
        transfer.assert_called_once_with(url, Path("synthetic-token"), ca_file=None)
        self.assertIn("delete", self.stream.getvalue())

    def test_http_throughput_passes_size_and_reports_bandwidth(self):
        url = "https://dtn14.nersc.gov:1094/global/cfs/cdirs/das/tylern"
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
        self.assertIn("SHA-256", output)
        self.assertIn("remote file deleted", output)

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
            "root://server.invalid", "/synthetic", Path("synthetic-token"), keep=True
        )
        self.assertIn("ownership check", self.stream.getvalue())

    def test_expected_library_error_is_rendered_without_traceback(self):
        from scitokens_cli.config import CliError
        with patch("scitokens_cli.cli.test_http_transfer", side_effect=CliError("synthetic failure [not-markup]")):
            status = main(["xrootd", "http", "https://server.invalid/path"], console=self.console)
        self.assertEqual(status, 1)
        self.assertIn("synthetic failure [not-markup]", self.stream.getvalue())
        self.assertNotIn("Traceback", self.stream.getvalue())


if __name__ == "__main__":
    unittest.main()
