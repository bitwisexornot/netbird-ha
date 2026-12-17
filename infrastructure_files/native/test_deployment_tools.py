# test_deployment_tools.py|infrastructure_files/native/test_deployment_tools.py|rev 4.2.0
"""Run as root in a disposable Debian or Ubuntu QEMU guest. No services are started."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
import uuid

import activation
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
                        "release": "4.0.0", "tools": sorted(install.TOOLS), "postgresql": "/root/preflight.json"}
        self.deployment = {"version": 2, "issuer": "https://issuer.example", "tenant": "test", "minimumEpoch": 1,
                           "admissionWaitMS": 500, "publicSHA256": "1" * 64, "minimumKeyset": "2" * 64}
        self.deployment.update({field: str(uuid.uuid4()) for field in
                                ("organizationID", "deploymentID", "dashboardStream", "cliStream")})

        self.identity = dict(version=1, issuer=self.deployment["issuer"],
            jwksURL="https://issuer.example/.well-known/jwks.json",
            caFile="/etc/ssl/certs/ca-certificates.crt", dashboardOrigin="https://console.example",
            clientOrigin="https://login.example", tenant=self.deployment["tenant"],
            refreshSeconds=240, maxStaleSeconds=300, peerLeaseSeconds=900)
        self.deployment["publicSHA256"] = hashlib.sha256(
            json.dumps(self.identity, separators=(",", ":")).encode()).hexdigest()

    def server_yaml(self):
        return (f"server:\n  deploymentFile: {self.root}/service-config/deployment.json\n"
                "  listenAddress: 127.0.0.1:18080\n  healthcheckAddress: 127.0.0.1:19000\n"
                "  managementHAConfigFile: /etc/netbranch/secrets/management-ha.yaml\n"
                "  store: {engine: postgres}\n"
                f"  identity: {json.dumps(self.identity)}\n")

    def write(self, basename, obj):
        dest = self.base / basename
        dest.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")
        dest.chmod(0o600)
        return str(dest)

    def test_paired_issuer(self):
        maximum = "https://" + "a" * 63 + "." + "b" * 56
        for issuer in (maximum, "https://auth.example:443", "https://a1.b-c.example:65535"):
            profile = dict(self.deployment, issuer=issuer)
            self.assertEqual(services.deployment_profile(json.dumps(profile)), profile)
        for issuer in (maximum + "b", "opaque", "https://AUTH.example", "https://localhost", "https://127.0.0.1",
                       "https://id.example/path", "https://id.example/", "https://a.b1", "https://id.example:0",
                       "https://id.example:0443", "https://id.example:65536", "https://id.example?key"):
            with self.subTest(issuer=issuer), self.assertRaises(services.ServiceError):
                services.deployment_profile(json.dumps(dict(self.deployment, issuer=issuer)))

    def test_enrollment_examples(self):
        def example(name):
            return json.loads((Path(__file__).parent / (name + ".example.json")).read_text())

        identity = example("identity")
        self.assertTrue(services.paired_issuer(identity["issuer"]))
        self.assertEqual(identity, example("management")["Identity"])
        for name in ("deployment", "mcp-trust"):
            for key in ("issuer", "tenant"):
                self.assertEqual(example(name)[key], identity[key])
        self.assertNotEqual(identity["dashboardOrigin"], identity["clientOrigin"])
        for name in ("dashboard/portalguard", "dashboard/public"):
            self.assertEqual(example(name)["publicOrigin"], identity["dashboardOrigin"])

    def test_mcp_pins(self):
        old, new = "a" * 64, "b" * 64
        original = dict(self.deployment, minimumEpoch=3)
        live = dict(original, mcpSHA256=old, mcpEpoch=7)
        self.assertEqual(services.deployment_profile(json.dumps(original)), original)
        self.assertEqual(services.deployment_profile(json.dumps(live)), live)
        for pin in ({"mcpSHA256": old}, {"mcpEpoch": 7},
                    {"mcpSHA256": "0" * 64, "mcpEpoch": 7},
                    {"mcpSHA256": old, "mcpEpoch": 2},
                    {"mcpSHA256": old, "mcpEpoch": True},
                    {"mcpSHA256": old, "mcpEpoch": 7.0},
                    {"mcpSHA256": old, "mcpEpoch": 2**63}):
            with self.subTest(pin=pin), self.assertRaises(services.ServiceError):
                services.deployment_profile(json.dumps(dict(original, **pin)))
        folder = self.root / "service-config"
        folder.mkdir(mode=0o711)
        installed = folder / "deployment.json"
        installed.write_text(json.dumps(live))
        installed.chmod(0o640)

        def guard(candidate):
            configs = {"netbranch": {"deployment.json": json.dumps(candidate)}}
            services.guard_mcp_pin(self.root, configs)

        guard(live)
        guard(dict(live, mcpSHA256=new, mcpEpoch=8))
        for candidate in (original, dict(live, mcpSHA256=new), dict(live, mcpEpoch=8),
                          dict(live, mcpSHA256=new, mcpEpoch=6)):
            with self.subTest(candidate=candidate), self.assertRaises(services.ServiceError):
                guard(candidate)
        with self.assertRaises(services.ServiceError):
            services.guard_mcp_pin(self.root, {"netbranch": {}})

    def test_inventory_and_pins(self):
        for binary in ["netbranch-server", *install.TOOLS]:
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

    def test_local_service_readiness(self):
        for role, kind in (("issuer-dashboard", "issuer"), ("issuer-cli", "issuer"),
                           ("issuer-resource-site1", "issuer"), ("roster", "roster")):
            service = {"unit": "netbranch-" + role + ".service", "ports": [], "readiness": {"kind": kind}}
            profile = {"schema": 1, "services": [service]}
            self.assertEqual(activation.validate_runtime(profile)["services"], [service])
            service["readiness"]["command"] = "/bin/true"
            with self.assertRaises(activation.InstallerError):
                activation.validate_runtime(profile)
            service["readiness"] = {"kind": "tcp", "address": "127.0.0.1", "port": 1234}
            service["ports"] = [{"address":"127.0.0.1","port":1234,"protocol":"tcp"}]
            with self.assertRaises(activation.InstallerError):
                activation.validate_runtime(profile)

    def test_opt_in_fields(self):
        for field in ("generation", "endpointPolicy"):
            for value in (0, False, -1, 2**63):
                with self.assertRaises(services.ServiceError):
                    services.deployment_profile(json.dumps(dict(self.deployment, **{field:value})).encode())
        current = dict(self.deployment, endpointPolicy=1, generation=1)
        self.assertEqual(services.deployment_profile(json.dumps(current).encode()), current)

    def test_resource_reader_inventory(self):
        services_by_role = {}
        entries = []
        for n, name in enumerate(("docs", "help"), 1):
            role = "issuer-resource-" + name
            scope = {"stream_id": str(uuid.uuid4()), "audience": "netbranch-proxy-" + name, "epoch": 1,
                     "org_id": self.deployment["organizationID"], "deployment_id": self.deployment["deploymentID"],
                     "issuer": self.deployment["issuer"]}
            key = str(n) * 64
            reader = {"scope": scope, "dsnFile": f"/etc/{role}/dsn", "floorFile": f"/etc/{role}/floor",
                      "transport": {"clientSHA256": str(n + 2) * 64, "certFile": f"/etc/{role}/crt",
                                    "keyFile": f"/etc/{role}/key", "signingKey": key,
                                    "signingSHA256": hashlib.sha256(bytes.fromhex(key)).hexdigest(),
                                    "address": f"192.0.2.{n}:8443", "host": f"{name}.example:8443"}}
            services_by_role[role] = self.write(name + ".json", reader)
            entry = {"policy": {"mode": "resource", "audience": scope["audience"], "streamID": scope["stream_id"],
                                "resourceID": str(uuid.uuid4()), "epoch": 1, "origin": f"https://{name}.example",
                                "backendIP": f"10.22.5.{n + 10}", "backendPort": 443,
                                "backendPrefixes": ["10.22.5.0/24"],
                                "backendPlanSHA256": hashlib.sha256(b"10.22.5.0/24\n").hexdigest()}}
            entries.extend([dict(entry, arm="A"), dict(entry, arm="B")])

        def update(entries):
            ref = self.write("resource.json", {"version": 2, "entries": entries})
            return self.write("deployment.json", dict(self.deployment, resourceFile=ref,
                resourceSHA256=hashlib.sha256(Path(ref).read_bytes()).hexdigest(), mcpSHA256="f"*64, mcpEpoch=1))

        services_by_role["netbranch"] = self.write("server.yaml", self.server_yaml())
        profile = {"schema": 1, "install_root": str(self.root), "postgresql": "/root/pg.json",
                   "deployment": update(entries), "services": services_by_role}
        path = self.write("site.json", profile)
        root, configs, _ = services.load_profile(path)
        roles = [services.native_layout(root, role, configs[role]) for role in sorted(configs) if role != "netbranch"]
        for column in range(4):
            self.assertNotEqual(roles[0][column], roles[1][column])
        other = json.loads((self.base / "docs.json").read_text())
        for section, keys in (("scope", ("stream_id", "audience")),
                              ("transport", ("certFile", "keyFile", "clientSHA256", "address", "host"))):
            for key in keys:
                changed = dict(reader, **{section: dict(reader[section], **{key: other[section][key]})})
                self.write("help.json", changed)
                with self.assertRaises(services.ServiceError):
                    services.load_profile(path)
        self.write("help.json", reader)
        # A reader-only host has no local deployment inventory to catch a swapped name.
        reader_only = self.write("readers.json", {"schema": 1, "install_root": str(self.root),
            "postgresql": "/root/pg.json", "services": {"issuer-resource-help": services_by_role["issuer-resource-help"]}})
        services.load_profile(reader_only)
        for edit in ({"audience": "netbranch-proxy-docs"}, {"audience": "netbranch-proxy-help-2"},
                     {"issuer": "https://issuer.example/tenant"}):
            self.write("help.json", dict(reader, scope=dict(reader["scope"], **edit)))
            with self.subTest(edit=edit), self.assertRaises(services.ServiceError):
                services.load_profile(reader_only)
        self.write("help.json", reader)
        entries[1]["policy"] = dict(entries[0]["policy"], epoch=2)
        update(entries)
        with self.assertRaises(services.ServiceError):
            services.load_profile(path)
        for name in ("issuer-resource", "issuer-resource-bad-name", "issuer-resource-aaaaaaaaaaa"):
            with self.assertRaises(activation.InstallerError):
                activation.validate_runtime({"services": [{"unit": f"netbranch-{name}.service",
                    "ports": [{"address":"127.0.0.1","port":1234,"protocol":"tcp"}],
                    "readiness": {"kind":"tcp","address":"127.0.0.1","port":1234}}]})


    def test_server_requires_deployment(self):
        profile = {"schema": 1, "install_root": str(self.root), "postgresql": "/root/pg.json",
                   "services": {"netbranch": self.write("server.yaml", "server: {}\n")}}
        with self.assertRaisesRegex(services.ServiceError, "generation-two deployment"):
            services.load_profile(self.write("services.json", profile))

    def test_combined_contract(self):
        destination = str(self.root / "service-config" / "deployment.json")
        valid = self.server_yaml()
        services.check_combined(valid.encode(), destination, self.deployment)
        for listener in ("0.0.0.0:80", "[::]:80", "bad:7000", ":80", "127.0.0.1:018080",
                         "[::ffff:127.0.0.1]:80", "224.0.0.1:99", "127.0.0.1:9090", "127.0.0.1:19000"):
            with self.subTest(listener=listener), self.assertRaises(services.ServiceError):
                services.check_combined(valid.replace("127.0.0.1:18080", listener).encode(),
                                         destination, self.deployment)
        for extra in ("  activityStore: {dsn: other}", "  accessLogStore: {file: other}",
                      "  cacheRedisURLFile: /etc/other", "  listenAddress: 127.0.0.1:18080", "  auth: {}", "  metricsPort: false",
                      "  host: alias", "  stunPorts: [1, 1]", "  identity: &bad {}"):
            with self.subTest(extra=extra), self.assertRaises(services.ServiceError):
                services.check_combined((valid + extra).encode(), destination, self.deployment)
        with self.assertRaises(services.ServiceError):
            services.check_combined(valid.replace("login.example", "different.example").encode(),
                                     destination, self.deployment)

    def test_reader_scoping(self):
        profile = {"schema": 1, "install_root": str(self.root), "postgresql": "/root/pg.json",
                   "deployment": self.write("deployment.json", self.deployment),
                   "services": {"netbranch": self.write("server.yaml", self.server_yaml())}}
        cfg = {"dsnFile": "/root/connection", "floorFile": "/root/reader-floor", "transport": {
            "keyFile": "/root/k", "certFile": "/root/c", "clientSHA256": "a" * 64}, "scope": {
            "audience": "netbranch-cli", "deployment_id": self.deployment["deploymentID"],
            "org_id": self.deployment["organizationID"], "issuer": self.deployment["issuer"],
            "stream_id": self.deployment["cliStream"]}}
        profile["services"]["issuer-cli"] = self.write("reader.json", cfg)
        path = self.write("services.json", profile)
        root, files, _ = services.load_profile(path)
        self.assertEqual(files["netbranch"]["deployment.json"], Path(profile["deployment"]).read_bytes())
        _, user, _, _, unit = services.native_layout(root, "issuer-cli", files["issuer-cli"])
        self.assertEqual(user, "nb-issuer-cli")
        self.assertIn(b"issuer-sync --action run --config", unit)
        self.assertIn(b"RestartPreventExitStatus=2", unit)
        self.assertNotIn(b"--action init", unit)
        cfg["scope"]["stream_id"] = self.deployment["dashboardStream"]
        self.write("reader.json", cfg)
        with self.assertRaises(services.ServiceError):
            services.load_profile(path)
        cfg["scope"]["audience"] = "netbranch-dashboard"
        self.write("reader.json", cfg)
        with self.assertRaises(services.ServiceError):
            services.load_profile(path)

    def test_credential_preparation(self):
        deployment = self.write("gateway.json", self.deployment)
        profile = {"schema": 1, "install_root": str(self.root), "postgresql": "/root/preflight.json",
                   "services": {"credential-setup": deployment, "credential-machine": deployment}}
        with self.assertRaisesRegex(services.ServiceError, "only one private"):
            services.load_profile(self.write("services.json", profile))
        del profile["services"]["credential-machine"]
        with self.assertRaisesRegex(services.ServiceError, "signed site"):
            services.load_profile(self.write("services.json", profile))
        self.deployment["credentialFile"] = self.write("site.json", {"duties": {"setup": {}}})
        self.deployment["credentialSHA256"] = hashlib.sha256(Path(self.deployment["credentialFile"]).read_bytes()).hexdigest()
        self.write("gateway.json", self.deployment)
        with self.assertRaisesRegex(services.ServiceError, "immutable credential"):
            services.load_profile(self.write("services.json", profile))
        (self.root / "releases" / "one").mkdir(parents=True)
        (self.root / "releases" / "two").mkdir()
        with self.assertRaisesRegex(services.ServiceError, "unambiguous"):
            services.load_profile(self.write("services.json", profile))

    def test_profiles_and_units(self):
        for name in services.GATEWAYS:
            _, user, _, _, unit = services.native_layout(self.root, name, {})
            self.assertEqual(user, f"nb-{name}")
            self.assertIn(f"--family {name.split('-')[1]} --config".encode(), unit)
            self.assertNotIn(b"--import", unit)
            self.assertIn(b"SupplementaryGroups=nb-credentials", unit)
        _, _, _, _, unit = services.native_layout(self.root, "proxy", {})
        self.assertIn(b"--private --health-addr 127.0.0.1:18446", unit)
        self.assertNotIn(b"CAP_NET_ADMIN", unit)
        self.assertIn(b"Requires=netbranch-roster.service", unit)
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
