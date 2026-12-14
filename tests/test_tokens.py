import base64
from email.message import Message
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.parse

from scitokens_cli.config import CliError, DEFAULT_TOKEN_FILE, read_token
from scitokens_cli.tokens import (
    VerificationResult,
    capability_satisfies,
    exchange_code,
    issue_token,
    verify_token,
    write_private_token,
)


def json_response(value):
    return FakeJsonResponse(value)


class FakeJsonResponse:
    def __init__(self, value):
        self.body = json.dumps(value).encode()
        self.headers = Message()
        self.headers["Content-Type"] = "application/json; charset=utf-8"
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.closed = True

    def read(self, _limit=-1):
        return self.body


class QueueOpener:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def unsigned_jwt(claims):
    def encode(value):
        return base64.urlsafe_b64encode(
            json.dumps(value).encode()
        ).rstrip(b"=").decode()

    return f"{encode({'alg': 'RS256'})}.{encode(claims)}.synthetic-signature"


class TokenTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.token_file = Path(self.temporary.name) / "token"
        self.token_file.write_text("synthetic-header.synthetic-payload.signature\n")

    def tearDown(self):
        self.temporary.cleanup()

    def verify_claims(
        self, claims, *, expected_audience="dtn.nersc.gov",
        required_scopes=None, required_group=None, require_no_group=False,
    ):
        jwk = {
            "kid": "synthetic-key", "kty": "RSA", "alg": "RS256",
            "use": "sig", "n": "AQAB", "e": "AQAB",
        }
        opener = QueueOpener(json_response({"keys": [jwk]}))
        pyjwk = Mock()
        pyjwk.key = "synthetic-public-key"
        with (
            patch(
                "scitokens_cli.tokens.jwt.get_unverified_header",
                return_value={"kid": "synthetic-key"},
            ),
            patch("scitokens_cli.tokens.jwt.PyJWK.from_dict", return_value=pyjwk),
            patch("scitokens_cli.tokens.jwt.decode", return_value=claims) as decode,
        ):
            result = verify_token(
                "https://issuer.invalid",
                self.token_file,
                expected_audience=expected_audience,
                required_scopes=required_scopes,
                required_group=required_group,
                require_no_group=require_no_group,
                opener=opener,
            )
        return result, decode

    @staticmethod
    def valid_claims(audience, scope):
        return {
            "iss": "https://issuer.invalid",
            "sub": "synthetic-user",
            "nersc_username": "synthetic-login",
            "aud": audience,
            "scope": scope,
            "iat": 100,
            "exp": 2_000_000_000,
        }

    def test_public_exchange_uses_pkce_without_client_authentication(self):
        opener = QueueOpener(json_response({
            "access_token": "synthetic-token", "token_type": "Bearer",
        }))
        result = exchange_code(
            "https://issuer.invalid/scitokens-server",
            "synthetic-code",
            "synthetic-verifier",
            client_id="synthetic-public-client",
            opener=opener,
        )
        self.assertEqual(result, "synthetic-token")
        request, timeout = opener.requests[0]
        self.assertEqual(timeout, 30)
        self.assertIsNone(request.get_header("Authorization"))
        form = urllib.parse.parse_qs(request.data.decode())
        self.assertEqual(form["client_id"], ["synthetic-public-client"])
        self.assertEqual(form["code"], ["synthetic-code"])
        self.assertEqual(form["code_verifier"], ["synthetic-verifier"])
        self.assertNotIn("code_challenge_method", form)
        self.assertNotIn("client_secret", form)
        self.assertEqual(form["redirect_uri"], ["http://127.0.0.1:8765/callback"])

        hosted_opener = QueueOpener(json_response({
            "access_token": "synthetic-hosted-token", "token_type": "Bearer",
        }))
        exchange_code(
            "https://issuer.invalid/scitokens-server",
            "synthetic-hosted-code",
            "synthetic-verifier",
            client_id="synthetic-public-client",
            redirect_uri="https://issuer.invalid/scitokens-server/complete",
            opener=hosted_opener,
        )
        hosted_form = urllib.parse.parse_qs(hosted_opener.requests[0][0].data.decode())
        self.assertEqual(
            hosted_form["redirect_uri"],
            ["https://issuer.invalid/scitokens-server/complete"],
        )

    def test_exchange_discards_server_error_description(self):
        headers = Message()
        headers["Content-Type"] = "application/json"
        error = urllib.error.HTTPError(
            "https://issuer.invalid/token", 400, "Bad Request", headers,
            io.BytesIO(json.dumps({
                "error": "invalid_grant",
                "error_description": "synthetic-secret-and-code-canary",
            }).encode()),
        )
        from scitokens_cli.config import CliError
        with self.assertRaises(CliError) as caught:
            exchange_code(
                "https://issuer.invalid", "synthetic-code", "synthetic-verifier",
                client_id="synthetic-client",
                opener=QueueOpener(error),
            )
        message = str(caught.exception)
        self.assertIn("invalid_grant", message)
        self.assertNotIn("canary", message)
        self.assertNotIn("synthetic-secret", message)

    def test_jwks_verification_uses_matching_public_rs256_key(self):
        jwk = {"kid": "synthetic-key", "kty": "RSA", "alg": "RS256", "use": "sig", "n": "AQAB", "e": "AQAB"}
        opener = QueueOpener(json_response({"keys": [jwk]}))
        claims = {
            "iss": "https://issuer.invalid", "sub": "synthetic-user",
            "nersc_username": "synthetic-login",
            "aud": "dtn.nersc.gov", "scope": "read:/synthetic",
            "iat": 100, "exp": 2_000_000_000,
        }
        pyjwk = Mock()
        pyjwk.key = "synthetic-public-key"
        with (
            patch("scitokens_cli.tokens.jwt.get_unverified_header", return_value={"kid": "synthetic-key"}),
            patch("scitokens_cli.tokens.jwt.PyJWK.from_dict", return_value=pyjwk) as from_dict,
            patch("scitokens_cli.tokens.jwt.decode", return_value=claims) as decode,
        ):
            result = verify_token(
                "https://issuer.invalid", self.token_file,
                opener=opener,
            )
        self.assertEqual(result.claims["sub"], "synthetic-user")
        self.assertEqual(result.claims["nersc_username"], "synthetic-login")
        self.assertEqual(result.expires.year, 2033)
        from_dict.assert_called_once_with(jwk, algorithm="RS256")
        self.assertEqual(decode.call_args.kwargs["key"], "synthetic-public-key")
        self.assertEqual(decode.call_args.kwargs["algorithms"], ["RS256"])
        self.assertIn(
            "nersc_username", decode.call_args.kwargs["options"]["require"]
        )

    def test_combined_verification_requires_all_audiences_and_capabilities(self):
        from scitokens_cli.config import CliError

        audiences = ("dtn.nersc.gov", "compute.nersc.gov")
        required = (
            "storage.read:/", "storage.create:/", "storage.modify:/",
            "condor:/READ", "condor:/WRITE",
        )
        issued = {
            "storage.read:/": "storage.read:/scitokens",
            "storage.create:/": "storage.create:/scitokens",
            "storage.modify:/": "storage.modify:/scitokens",
            "condor:/READ": "condor:/READ",
            "condor:/WRITE": "condor:/WRITE",
        }
        claims = self.valid_claims(
            list(audiences), "openid " + " ".join(issued.values())
        )
        result, decode = self.verify_claims(
            claims, expected_audience=audiences, required_scopes=required
        )
        self.assertEqual(
            result.expected_audience,
            "dtn.nersc.gov, compute.nersc.gov",
        )
        self.assertEqual(decode.call_args.kwargs["audience"], audiences)

        for audience in audiences:
            with self.subTest(only_audience=audience):
                partial = self.valid_claims(audience, claims["scope"])
                with self.assertRaisesRegex(CliError, "every expected audience"):
                    self.verify_claims(
                        partial,
                        expected_audience=audiences,
                        required_scopes=required,
                    )

        for missing in required:
            with self.subTest(missing_capability=missing):
                scope = " ".join(
                    value for key, value in issued.items() if key != missing
                )
                partial = self.valid_claims(list(audiences), scope)
                with self.assertRaisesRegex(CliError, "missing required capabilities"):
                    self.verify_claims(
                        partial,
                        expected_audience=audiences,
                        required_scopes=required,
                    )

    def test_capability_matcher_uses_paths_only_for_the_same_storage_operation(self):
        cases = (
            ("storage.read:/", "storage.read:/", True),
            ("storage.read:/scitokens", "storage.read:/", True),
            ("storage.create:/scitokens/nested", "storage.create:/", True),
            ("storage.read:/scitokens/nested", "storage.read:/scitokens", True),
            ("storage.modify:/scitokens", "storage.modify:/", True),
            ("storage.read:/scitokens/../other", "storage.read:/scitokens", False),
            ("storage.read:/../other", "storage.read:/", False),
            (
                "storage.create:/scitokens/./nested/../../other",
                "storage.create:/scitokens",
                False,
            ),
            ("storage.read:/scitokens/../other", "storage.read:/scitokens/../other", False),
            ("storage.create:/scitokens", "storage.read:/", False),
            ("condor:/read", "condor:/READ", False),
            ("condor:/READ", "condor:/READ", True),
            ("storage.read:/scitokens-other", "storage.read:/scitokens", False),
            ("storage.read:scitokens", "storage.read:/", False),
        )
        for granted, required, expected in cases:
            with self.subTest(granted=granted, required=required):
                self.assertEqual(capability_satisfies(granted, required), expected)

    def test_verification_without_required_scopes_accepts_other_nonempty_scopes(self):
        claims = self.valid_claims("dtn.nersc.gov", "read:/synthetic")
        result, _decode = self.verify_claims(claims, required_scopes=None)
        self.assertEqual(result.claims["scope"], "read:/synthetic")

    def test_group_verification_requires_exact_requested_membership(self):
        claims = self.valid_claims("dtn.nersc.gov", "read:/synthetic")
        claims["wlcg.groups"] = ["/collab"]
        result, _decode = self.verify_claims(claims, required_group="/collab")
        self.assertEqual(result.claims["wlcg.groups"], ["/collab"])
        for groups in ([], ["/other"], ["/collab", "/other"]):
            with self.subTest(groups=groups):
                claims["wlcg.groups"] = groups
                with self.assertRaisesRegex(CliError, "exactly the requested group"):
                    self.verify_claims(claims, required_group="/collab")

    def test_default_issuance_rejects_any_group_claim(self):
        claims = self.valid_claims("dtn.nersc.gov", "read:/synthetic")
        result, _decode = self.verify_claims(claims, require_no_group=True)
        self.assertNotIn("wlcg.groups", result.claims)
        for groups in ([], ["/collab"], ["/collab", "/other"]):
            with self.subTest(groups=groups):
                claims["wlcg.groups"] = groups
                with self.assertRaisesRegex(CliError, "does not allow a group claim"):
                    self.verify_claims(claims, require_no_group=True)

    def test_standalone_verification_accepts_valid_group_claims(self):
        claims = self.valid_claims("dtn.nersc.gov", "read:/synthetic")
        claims["wlcg.groups"] = ["/collab", "/other"]
        result, _decode = self.verify_claims(claims)
        self.assertEqual(result.claims["wlcg.groups"], ["/collab", "/other"])

    def test_group_verification_rejects_malformed_claims(self):
        for groups in ("/collab", ["/bad group"], [1], [None]):
            with self.subTest(groups=groups):
                claims = self.valid_claims("dtn.nersc.gov", "read:/synthetic")
                claims["wlcg.groups"] = groups
                with self.assertRaisesRegex(CliError, "invalid wlcg.groups"):
                    self.verify_claims(claims)

    def test_jwks_verification_rejects_missing_or_unsafe_nersc_username(self):
        from scitokens_cli.config import CliError

        jwk = {
            "kid": "synthetic-key", "kty": "RSA", "alg": "RS256",
            "use": "sig", "n": "AQAB", "e": "AQAB",
        }
        pyjwk = Mock()
        pyjwk.key = "synthetic-public-key"
        missing = object()
        invalid_usernames = (
            missing, None, "", "../root", "alice/root", "alice smith",
            "alice\nroot", ["alice"],
        )
        for username in invalid_usernames:
            with self.subTest(username=repr(username)):
                claims = {
                    "iss": "https://issuer.invalid", "sub": "synthetic-user",
                    "aud": "dtn.nersc.gov", "scope": "read:/synthetic",
                    "iat": 100, "exp": 2_000_000_000,
                }
                if username is not missing:
                    claims["nersc_username"] = username
                opener = QueueOpener(json_response({"keys": [jwk]}))
                with (
                    patch(
                        "scitokens_cli.tokens.jwt.get_unverified_header",
                        return_value={"kid": "synthetic-key"},
                    ),
                    patch(
                        "scitokens_cli.tokens.jwt.PyJWK.from_dict",
                        return_value=pyjwk,
                    ),
                    patch(
                        "scitokens_cli.tokens.jwt.decode", return_value=claims
                    ),
                    self.assertRaisesRegex(
                        CliError, "no valid NERSC local username"
                    ),
                ):
                    verify_token(
                        "https://issuer.invalid", self.token_file,
                        opener=opener,
                    )

    def test_interactive_issue_validates_state_and_writes_mode_0600(self):
        issuer = "https://issuer.invalid"
        claims = {
            "iss": issuer, "sub": "synthetic-user",
            "aud": "dtn.nersc.gov", "scope": "read:/synthetic", "exp": 123,
        }
        token = unsigned_jwt(claims)
        shown = {}

        class FakeOAuthServer:
            def __init__(self, address, handler):
                self.address = address
                self.handler = handler
                self.callback_query = None
                self.closed = False

            def serve_forever(self):
                state = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(shown["url"]).query
                )["state"][0]
                self.callback_query = {"state": [state], "code": ["synthetic-code"]}

            def server_close(self):
                self.closed = True

        browser = Mock()
        verified = VerificationResult(
            claims={**claims, "iat": 100},
            expected_audience="dtn.nersc.gov",
        )
        with (
            patch("scitokens_cli.tokens.exchange_code", return_value=token) as exchange,
            patch("scitokens_cli.tokens.verify_jwt", return_value=verified) as verify,
        ):
            result = issue_token(
                issuer,
                self.token_file,
                client_id="synthetic-client",
                show_url=lambda url: shown.update(url=url),
                open_browser=browser,
                server_factory=FakeOAuthServer,
            )
        self.assertEqual(result.output, self.token_file)
        self.assertEqual(self.token_file.read_text().strip(), token)
        self.assertEqual(stat.S_IMODE(self.token_file.stat().st_mode), 0o600)
        self.assertNotIn("synthetic-secret", shown["url"])
        exchange.assert_called_once()
        verifier = exchange.call_args.args[2]
        expected_challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()
        ).rstrip(b"=").decode()
        authorization_query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(shown["url"]).query
        )
        self.assertEqual(authorization_query["client_id"], ["synthetic-client"])
        self.assertEqual(authorization_query["scope"], ["openid wlcg"])
        self.assertEqual(
            authorization_query["redirect_uri"], ["http://127.0.0.1:8765/callback"]
        )
        self.assertEqual(authorization_query["code_challenge_method"], ["S256"])
        self.assertEqual(authorization_query["code_challenge"], [expected_challenge])
        self.assertEqual(exchange.call_args.kwargs["client_id"], "synthetic-client")
        self.assertEqual(exchange.call_args.args[1], "synthetic-code")
        self.assertEqual(verify.call_args.args[:2], (issuer, token))
        self.assertIsNone(verify.call_args.kwargs["required_group"])
        self.assertTrue(verify.call_args.kwargs["require_no_group"])
        browser.assert_called_once_with(shown["url"])

    def issue_with_pasted_input(self, read_callback, **profile_options):
        issuer = "https://issuer.invalid/scitokens-server"
        claims = {
            "iss": issuer, "sub": "synthetic-user",
            "aud": "dtn.nersc.gov", "scope": "read:/synthetic", "exp": 123,
        }
        token = unsigned_jwt(claims)
        verified = VerificationResult(
            claims={**claims, "iat": 100},
            expected_audience="dtn.nersc.gov",
        )
        shown = {}
        browser = Mock()
        server_factory = Mock()
        with (
            patch("scitokens_cli.tokens.exchange_code", return_value=token) as exchange,
            patch("scitokens_cli.tokens.verify_jwt", return_value=verified) as verify,
        ):
            issue_token(
                issuer, self.token_file,
                paste_code=True,
                show_url=lambda url: shown.update(url=url),
                open_browser=browser,
                server_factory=server_factory,
                read_callback=read_callback,
                **profile_options,
            )
        browser.assert_not_called()
        server_factory.assert_not_called()
        self.assertEqual(self.token_file.read_text().strip(), token)
        authorization_query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(shown["url"]).query
        )
        self.assertEqual(
            authorization_query["redirect_uri"],
            ["https://issuer.invalid/scitokens-server/complete"],
        )
        self.assertEqual(
            exchange.call_args.kwargs["redirect_uri"],
            "https://issuer.invalid/scitokens-server/complete",
        )
        return {**shown, "verify_kwargs": verify.call_args.kwargs}, exchange

    def test_paste_code_uses_hosted_code_without_browser_or_listener(self):
        shown, exchange = self.issue_with_pasted_input(
            lambda prompt: "JBSWY3DPEBLW64TMMQ"
        )
        self.assertEqual(exchange.call_args.args[1], "JBSWY3DPEBLW64TMMQ")
        self.assertIn("state", urllib.parse.parse_qs(
            urllib.parse.urlsplit(shown["url"]).query
        ))

    def test_authorization_requests_use_selected_public_clients_and_scopes(self):
        for client_id in (
            "nersc-scitokens-htcondor", "nersc-scitokens-combined",
        ):
            with self.subTest(client_id=client_id):
                shown, exchange = self.issue_with_pasted_input(
                    lambda prompt: "JBSWY3DPEBLW64TMMQ",
                    client_id=client_id,
                    requested_scopes="openid",
                )
                query = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(shown["url"]).query
                )
                self.assertEqual(query["client_id"], [client_id])
                self.assertEqual(query["scope"], ["openid"])
                self.assertEqual(exchange.call_args.kwargs["client_id"], client_id)

    def test_group_adds_standard_scope_and_requires_signed_group(self):
        shown, _exchange = self.issue_with_pasted_input(
            lambda prompt: "JBSWY3DPEBLW64TMMQ", group="/collab"
        )
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(shown["url"]).query)
        self.assertEqual(query["scope"], ["openid wlcg wlcg.groups:/collab"])
        self.assertEqual(shown["verify_kwargs"]["required_group"], "/collab")
        self.assertFalse(shown["verify_kwargs"]["require_no_group"])

    def test_invalid_group_is_rejected_before_authorization(self):
        for group in ("collab", "/bad group", "/collab/other value", ""):
            with (
                self.subTest(group=group),
                patch("scitokens_cli.tokens.exchange_code") as exchange,
                self.assertRaisesRegex(CliError, "absolute name"),
            ):
                issue_token(
                    "https://issuer.invalid", self.token_file, group=group,
                    show_url=Mock(), server_factory=Mock(),
                )
            exchange.assert_not_called()

    def test_paste_code_rejects_empty_input_without_token_exchange(self):
        from scitokens_cli.config import CliError
        with (
            patch("scitokens_cli.tokens.exchange_code") as exchange,
            self.assertRaisesRegex(CliError, "No authorization code"),
        ):
            issue_token(
                "https://issuer.invalid", self.token_file, paste_code=True,
                show_url=Mock(), read_callback=Mock(return_value="  "),
                server_factory=Mock(),
            )
        exchange.assert_not_called()
        self.assertEqual(
            self.token_file.read_text().strip(),
            "synthetic-header.synthetic-payload.signature",
        )

    def test_paste_code_rejects_callback_url_before_token_exchange(self):
        from scitokens_cli.config import CliError
        callback = "http://127.0.0.1:8765/callback?code=JBSWY3DPEBLW64TMMQ"
        with (
            patch("scitokens_cli.tokens.exchange_code") as exchange,
            self.assertRaisesRegex(CliError, "only the Base32 authorization code"),
        ):
            issue_token(
                "https://issuer.invalid", self.token_file, paste_code=True,
                show_url=Mock(), read_callback=Mock(return_value=callback),
                server_factory=Mock(),
            )
        exchange.assert_not_called()
        self.assertEqual(
            self.token_file.read_text().strip(),
            "synthetic-header.synthetic-payload.signature",
        )

    def test_malformed_authorization_error_is_not_echoed(self):
        shown = {}

        class FakeOAuthServer:
            def __init__(self, *_args):
                self.callback_query = None

            def serve_forever(self):
                state = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(shown["url"]).query
                )["state"][0]
                self.callback_query = {
                    "state": [state], "error": ["bad\x1b]0;terminal-control\x07"]
                }

            def server_close(self):
                pass

        from scitokens_cli.config import CliError
        with self.assertRaises(CliError) as caught:
            issue_token(
                "https://issuer.invalid", self.token_file,
                client_id="synthetic-client",
                no_browser=True, show_url=lambda url: shown.update(url=url),
                server_factory=FakeOAuthServer,
            )
        self.assertIn("Authorization failed: unreported", str(caught.exception))
        self.assertNotIn("\x1b", str(caught.exception))
        self.assertNotIn("terminal-control", str(caught.exception))

    def test_failed_signature_verification_does_not_save_issued_token(self):
        issuer = "https://issuer.invalid"
        claims = {
            "iss": issuer, "sub": "synthetic-user",
            "aud": "dtn.nersc.gov", "scope": "read:/synthetic",
            "iat": 100, "exp": 123,
        }
        shown = {}

        class FakeOAuthServer:
            def __init__(self, *_args):
                self.callback_query = None

            def serve_forever(self):
                state = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(shown["url"]).query
                )["state"][0]
                self.callback_query = {"state": [state], "code": ["synthetic-code"]}

            def server_close(self):
                pass

        self.token_file.write_text("original-token\n", encoding="ascii")
        from scitokens_cli.config import CliError
        with (
            patch("scitokens_cli.tokens.exchange_code", return_value=unsigned_jwt(claims)),
            patch("scitokens_cli.tokens.verify_jwt", side_effect=CliError("invalid signature")),
            self.assertRaisesRegex(CliError, "invalid signature"),
        ):
            issue_token(
                issuer, self.token_file,
                client_id="synthetic-client",
                no_browser=True, show_url=lambda url: shown.update(url=url),
                server_factory=FakeOAuthServer,
            )
        self.assertEqual(self.token_file.read_text().strip(), "original-token")

    def test_missing_required_capability_does_not_save_issued_token(self):
        from scitokens_cli.config import CliError

        claims = self.valid_claims(
            "dtn.nersc.gov",
            "storage.read:/scitokens storage.create:/scitokens",
        )
        jwk = {
            "kid": "synthetic-key", "kty": "RSA", "alg": "RS256",
            "use": "sig", "n": "AQAB", "e": "AQAB",
        }
        pyjwk = Mock()
        pyjwk.key = "synthetic-public-key"
        opener = QueueOpener(json_response({"keys": [jwk]}))
        self.token_file.write_text("original-token\n", encoding="ascii")
        with (
            patch(
                "scitokens_cli.tokens.exchange_code",
                return_value="synthetic-access-token",
            ),
            patch(
                "scitokens_cli.tokens.jwt.get_unverified_header",
                return_value={"kid": "synthetic-key"},
            ),
            patch("scitokens_cli.tokens.jwt.PyJWK.from_dict", return_value=pyjwk),
            patch("scitokens_cli.tokens.jwt.decode", return_value=claims),
            self.assertRaisesRegex(CliError, "missing required capabilities"),
        ):
            issue_token(
                "https://issuer.invalid",
                self.token_file,
                expected_audience="dtn.nersc.gov",
                required_scopes=(
                    "storage.read:/", "storage.create:/", "storage.modify:/",
                ),
                paste_code=True,
                show_url=Mock(),
                read_callback=Mock(return_value="JBSWY3DPEBLW64TMMQ"),
                opener=opener,
            )
        self.assertEqual(self.token_file.read_text().strip(), "original-token")

    def test_default_token_location_and_tilde_expansion(self):
        self.assertEqual(DEFAULT_TOKEN_FILE, Path.home() / ".nersc" / "xrootd")
        with patch.dict(os.environ, {"HOME": self.temporary.name}):
            token_path = Path("~/.nersc/xrootd")
            write_private_token(token_path, "synthetic-home-token")
            self.assertEqual(read_token(token_path), "synthetic-home-token")
            resolved = Path(self.temporary.name) / ".nersc" / "xrootd"
            self.assertEqual(resolved.read_text().strip(), "synthetic-home-token")
            self.assertEqual(stat.S_IMODE(resolved.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(resolved.parent.stat().st_mode), 0o700)

    def test_expired_saved_jwt_gets_renewal_instruction(self):
        from scitokens_cli.config import CliError

        token = unsigned_jwt({"exp": 1_700_000_000, "scope": "synthetic"})
        self.token_file.write_text(token)
        with self.assertRaisesRegex(CliError, "nersc-scitokens token issue") as caught:
            read_token(self.token_file)
        self.assertNotIn(token, str(caught.exception))
        self.assertIn("2023-11-14T22:13:20+00:00", str(caught.exception))

        token = unsigned_jwt({"exp": 2_000_000_000})
        self.token_file.write_text(token)
        self.assertEqual(read_token(self.token_file), token)

        nested_claims = base64.urlsafe_b64encode(
            b"[" * 1100 + b"]" * 1100
        ).rstrip(b"=").decode()
        token = f"synthetic-header.{nested_claims}.synthetic-signature"
        self.token_file.write_text(token)
        self.assertEqual(read_token(self.token_file), token)

    def test_private_token_write_rejects_symlink_destination(self):
        canary = Path(self.temporary.name) / "canary"
        canary.write_text("do not overwrite", encoding="ascii")
        destination = Path(self.temporary.name) / "token-link"
        destination.symlink_to(canary)
        from scitokens_cli.config import CliError
        with self.assertRaisesRegex(CliError, "symbolic-link"):
            write_private_token(destination, "sensitive-token")
        self.assertEqual(canary.read_text(encoding="ascii"), "do not overwrite")
        self.assertEqual(list(Path(self.temporary.name).glob(".token-link.*")), [])


if __name__ == "__main__":
    unittest.main()
