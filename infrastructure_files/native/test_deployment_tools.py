# test_deployment_tools.py|infrastructure_files/native/test_deployment_tools.py|rev 2.0.0
"""Run as root in a disposable Debian or Ubuntu QEMU guest. No services are started."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
import uuid

import install
import services


class DeploymentTools(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0)
        tmp = tempfile.TemporaryDirectory(dir="/root")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "site"
        self.root.mkdir()
        self.root.chmod(0o755)
        self.build = self.base / "artifacts"
        (self.build / "bin").mkdir(parents=True)
        self.install = {"schema": 1, "install_root": str(self.root), "artifact_dir": str(self.build),
                        "release": "2.0.0", "tools": sorted(install.TOOLS), "postgresql": "/root/preflight.json"}
        self.deployment = {"version": 2, "issuer": "https://issuer.example", "tenant": "test", "minimumEpoch": 1,
                           "admissionWaitMS": 500, "publicSHA256": "1" * 64, "minimumKeyset": "2" * 64}
        self.deployment.update({field: str(uuid.uuid4()) for field in
                                ("organizationID", "deploymentID", "dashboardStream", "cliStream")})

    def write(self, basename, obj):
        dest = self.base / basename
        dest.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")
        dest.chmod(0o600)
        return str(dest)

    def test_inventory_and_pins(self):
        for binary in ["netbird-server", *install.TOOLS]:
            shutil.copyfile("/usr/bin/true", self.build / "bin" / binary)
        filename = self.write("install.json", self.install)
        payloads = install.install(install.settings_from_file(filename, "inventory"), "inventory")
        self.assertEqual(len(payloads["payloads"]), 1 + len(install.TOOLS))
        self.install.update(payloads)
        filename = self.write("install.json", self.install)
        selected = install.settings_from_file(filename, "check")
        install.check_payloads(selected)
        (self.build / "bin" / "issuer-sync").write_text("invalid program")
        with self.assertRaises(install.InstallerError):
            install.check_payloads(selected)
        del self.install["payloads"]["bin/credential-gateway"]
        with self.assertRaises(install.InstallerError):
            install.settings_from_file(self.write("install.json", self.install), "prepare")
        self.install["tools"] = ["unknown"]
        with self.assertRaises(install.InstallerError):
            install.settings_from_file(self.write("install.json", self.install), "inventory")

    def test_reader_scoping(self):
        profile = {"schema": 1, "install_root": str(self.root), "postgresql": "/root/pg.json",
                   "deployment": self.write("deployment.json", self.deployment),
                   "services": {"netbird": self.write("server.yaml",
                       f"server:\n  deploymentFile: {self.root}/service-config/deployment.json\n")}}
        cfg = {"dsnFile": "/root/connection", "floorFile": "/root/reader-floor", "transport": {}, "scope": {
            "audience": "netbird-cli", "deployment_id": self.deployment["deploymentID"],
            "org_id": self.deployment["organizationID"], "issuer": self.deployment["issuer"],
            "stream_id": self.deployment["cliStream"]}}
        profile["services"]["issuer-cli"] = self.write("reader.json", cfg)
        path = self.write("services.json", profile)
        root, files, _ = services.load_profile(path)
        self.assertEqual(files["netbird"]["deployment.json"], Path(profile["deployment"]).read_bytes())
        _, user, _, _, unit = services.native_layout(root, "issuer-cli", files["issuer-cli"])
        self.assertEqual(user, "nbha-issuer-cli")
        self.assertIn(b"issuer-sync --action run --config", unit)
        self.assertNotIn(b"--action init", unit)
        cfg["scope"]["stream_id"] = self.deployment["dashboardStream"]
        self.write("reader.json", cfg)
        with self.assertRaises(services.ServiceError):
            services.load_profile(path)
        cfg["scope"]["audience"] = "netbird-dashboard"
        self.write("reader.json", cfg)
        with self.assertRaises(services.ServiceError):
            services.load_profile(path)

    def test_profiles_and_units(self):
        for name in services.GATEWAYS:
            _, user, _, _, unit = services.native_layout(self.root, name, {})
            self.assertEqual(user, f"nbha-{name}")
            self.assertIn(f"--family {name.split('-')[1]} --config".encode(), unit)
            self.assertNotIn(b"--import", unit)
            self.assertIn(b"SupplementaryGroups=nbha-credentials", unit)
        _, _, _, _, unit = services.native_layout(self.root, "proxy", {})
        self.assertIn(b"--private --health-addr 127.0.0.1:18446", unit)
        self.assertNotIn(b"CAP_NET_ADMIN", unit)
        self.assertIn(b"Requires=netbird-ha-roster.service", unit)
        _, _, _, _, helper = services.native_layout(self.root, "roster", {"roster.conf": b"wt0"})
        self.assertIn(b"--device wt0", helper)
        self.assertIn(b"RestrictAddressFamilies=AF_UNIX AF_NETLINK", helper)
        self.assertNotIn(b"proxy.token", helper)
        self.assertIn(b"--private-config", unit)
        self.assertNotIn(b"Environment=", unit)
        self.deployment["credentialFile"] = self.write("references.json", {"duties": {}})
        self.deployment["credentialSHA256"] = hashlib.sha256(Path(self.deployment["credentialFile"]).read_bytes()).hexdigest()
        raw = json.dumps(self.deployment).encode()
        services.deployment_profile(raw)
        self.write("references.json", {"duties": {"setup": {}}})
        with self.assertRaises(services.ServiceError):
            services.deployment_profile(raw)
        with self.assertRaises(services.ServiceError):
            services.deployment_profile(b'{"version":2,"version":2}')


if __name__ == "__main__":
    unittest.main()
