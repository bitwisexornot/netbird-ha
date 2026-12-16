# test_convert_identity.py|infrastructure_files/native/test_convert_identity.py|rev 4.0.0

"""Guest-only tests for the offline identity configuration planner."""

import base64
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("planner", Path(__file__).with_name("convert_identity.py"))
planner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(planner)


class Conversion(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.config = self.root / "service"
        self.profile = self.root / "identity"
        self.ha = self.root / "cluster"
        self.output = self.root / "review.patch.json"
        self.credential = "private-fixture-marker"
        self.key = base64.b64encode(bytes(range(32))).decode()
        self.ca = self.root / "trust.pem"
        bundle = Path("/etc/ssl/certs/ca-certificates.crt").read_text()
        self.put(self.ca, bundle.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")
        self.put(self.ha, "clusterID: demo\npostgresDSNFile: /private/main\n"
                          "eventPostgresDSNFile: /private/events\nredisURLFile: /private/cache\n")
        self.identity = dict(version=1, issuer="https://issuer.example",
                             dashboardOrigin="https://console.example",
                             clientOrigin="https://clients.example", tenant="internal-tenant-label",
                             jwksURL="https://console.example/.well-known/jwks.json",
                             caFile=str(self.ca), refreshSeconds=240, maxStaleSeconds=300,
                             peerLeaseSeconds=900)
        self.put(self.profile, json.dumps(self.identity))
        self.original = (
            f"server:\n  store:\n    engine: postgres\n    encryptionKey: {self.key}\n"
            f"  auth:\n    sessionCookieEncryptionKey: {self.credential}\n"
            f"  authStore:\n    dsn: {self.credential}\n  authSecret: {self.credential}\n"
        )
        self.put(self.config, self.original)

    @staticmethod
    def put(path, text):
        path.write_text(text)
        path.chmod(0o600)

    def run_cli(self, kind="combined", *, candidate=False, success=True, ha=True):
        argv = ["convert_identity.py", "--kind", kind, "--config", str(self.config),
                "--profile", str(self.profile)]
        if ha:
            argv += ["--management-ha", str(self.ha)]
        if candidate:
            argv += ["--candidate", str(self.output)]
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors), \
                mock.patch.object(sys, "argv", argv):
            result = planner.main()
        self.assertEqual(result, 0 if success else 2, output.getvalue())
        self.assertEqual(errors.getvalue(), "")
        for value in (self.credential, self.key, self.identity["tenant"], str(self.root)):
            self.assertNotIn(value, output.getvalue())
        report = json.loads(output.getvalue())
        self.assertFalse(report["activationApproved"])
        self.assertFalse(report["automaticMappings"])
        return report

    def test_deployment_reference(self):
        for value, expected in (("/private/deployment.json", True), (str(self.ha), False),
                                (self.identity["caFile"], False), ("relative", False)):
            self.put(self.config, self.original + f"  deploymentFile: {value}\n")
            report = self.run_cli(success=expected)
            self.assertIn("generation_two_deployment_and_listener", report["manualReview"])

    def test_mcp_private_listener_reference(self):
        initial = self.ha.read_text()
        for value, expected in (("/private/mcp.json", True), ("/private/cache", False),
                                ("relative.json", False), ("/a/../b", False)):
            self.put(self.ha, initial + f"mcpConfigFile: {value}\n")
            self.run_cli(success=expected)

    def test_combined_dry_run_and_exclusive_candidate(self):
        self.run_cli()
        self.assertFalse(self.output.exists())
        self.run_cli(candidate=True)
        self.assertEqual(self.config.read_text(), self.original)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        before = self.output.read_text()
        self.assertNotIn(self.credential, before)
        self.assertNotIn(self.key, before)
        patch = json.loads(before)
        self.assertEqual([op["path"] for op in patch], [
            "/server/auth", "/server/authStore", "/server/managementHAConfigFile", "/server/identity"])
        self.assertEqual(patch[-1]["value"], self.identity)
        self.assertEqual(self.run_cli(candidate=True, success=False)["blocked"], "destination_exists")
        self.assertEqual(before, self.output.read_text())

    def test_standalone_removes_only_retired_settings(self):
        self.put(self.config, json.dumps({
            "StoreConfig": {"Engine": "postgres"}, "DataStoreEncryptionKey": self.key,
            "EmbeddedIdP": {"Enabled": True}, "IdpManagerConfig": {"Secret": self.credential},
            "DeviceAuthorizationFlow": {}, "PKCEAuthorizationFlow": {},
            "ManagementHAConfigFile": str(self.ha),
            "HttpConfig": {"CertFile": "/protected/tls.pem", "AuthAudience": self.credential,
                           "AuthIssuer": self.credential, "OIDCConfigEndpoint": self.credential}
        }))
        self.run_cli("standalone", ha=False, candidate=True)
        patch = self.output.read_text()
        self.assertNotIn(self.credential, patch)
        self.assertNotIn(self.key, patch)
        self.assertNotIn("CertFile", patch)
        ops = json.loads(patch)
        self.assertEqual(ops[-1]["path"], "/Identity")
        self.assertEqual(len(ops), 8)
        self.assertTrue(all(op["op"] == "remove" for op in ops[:-1]))

    def test_no_aliases_duplicates_unknown_keys_or_invalid_backend(self):
        for invalid in (
            self.original + "  auth: {}\n", self.original + "---\n{}\n",
            self.original + "  unsupported: 1\n",
            self.original + "  cacheRedisURLFile: /private/old\n",
            self.original.replace("postgres", "sqlite"),
            self.original.replace("auth:", "auth: &alias"),
            self.original + "  auth: [\n",
        ):
            self.put(self.config, invalid)
            self.run_cli(candidate=True, success=False)
            self.assertFalse(self.output.exists())

    def test_private_inputs_and_trust_required(self):
        self.run_cli(success=False, ha=False)
        self.config.chmod(0o644)
        self.run_cli(success=False)
        self.config.chmod(0o600)
        self.ha.unlink()
        self.ha.symlink_to(self.profile)
        self.run_cli(success=False)

    def test_profile_conflicts(self):
        for edit in ({"version": True}, {"clientOrigin": self.identity["dashboardOrigin"]},
                     {"issuer": "space forbidden"}, {"clientOrigin": "https://bad.example/"},
                     {"tenant": ""}, {"maxStaleSeconds": 301}, {"jwksURL": "https://bad.example/"},
                     {"private": self.credential}):
            self.put(self.profile, json.dumps(self.identity | edit))
            self.run_cli(success=False)
        self.put(self.profile, '{"tenant":"extra",' + json.dumps(self.identity)[1:])
        self.run_cli(success=False)
        self.put(self.profile, json.dumps(self.identity))
        self.put(self.ca, "no trust")
        self.run_cli(success=False)

    def test_paired_issuer(self):
        maximum = "https://" + "a" * 63 + "." + "b" * 56
        for issuer in (maximum, "https://auth.example:443", "https://a1.b-c.example:65535"):
            planner.check_profile(dict(self.identity, issuer=issuer))
        for issuer in (maximum + "b", "opaque", "https://AUTH.example", "https://localhost", "https://127.0.0.1",
                       "https://id.example/path", "https://id.example/", "https://a.b1", "https://id.example:0",
                       "https://id.example:0443", "https://id.example:65536", "https://id.example?key"):
            with self.subTest(issuer=issuer), self.assertRaises(planner.Blocked):
                planner.check_profile(dict(self.identity, issuer=issuer))

    def test_candidate_cannot_replace_or_follow_link(self):
        self.output.symlink_to(self.config)
        self.run_cli(candidate=True, success=False)
        self.assertEqual(self.config.read_text(), self.original)
        self.output.unlink()
        self.root.chmod(0o755)
        self.run_cli(candidate=True, success=False)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
