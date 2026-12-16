# test_export_boundary.py|infrastructure_files/native/test_export_boundary.py|rev 2.0.0
"""Run as root only in a disposable guest."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
import uuid
import export_boundary as x


class ExportTests(unittest.TestCase):
    def test_generation(self):
        base = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory(dir="/root") as d:
            root = Path(d)

            def save(name, data):
                path = root / name
                path.write_bytes(data if isinstance(data, bytes) else x.encode(data))
                path.chmod(0o600)
                return str(path)

            identity = json.loads((base / "identity.example.json").read_bytes())
            identity["caFile"] = save("ca.pem", Path("/etc/ssl/certs/ca-certificates.crt").read_bytes())
            sentinel = "private-material-stays-here"
            server = {"server": {"identity": identity, "authSecret": sentinel}}
            guard = json.loads((base / "dashboard/portalguard.example.json").read_bytes())
            guard["portal"]["address"] = "10.90.10.30:443"
            dashboard = dict(publicOrigin=identity["dashboardOrigin"])
            edge = json.loads((base / "edge.example.json").read_bytes())
            files = {"dashboard.json": x.encode(dashboard), "identity.json": x.encode(identity),
                     "portalguard.json": x.encode(guard), **x.edge.render_config(edge["edge"], root)}
            for name, data in files.items():
                save(name, data)
            assets = {k: save(k, k.encode()) for k in x.ARTIFACTS | {"dashboardManifest", "unit"}}
            release = dict(contract=x.BINDING, generation=str(uuid.uuid4()), pair="test", revision=1,
                           expires=int(time.time()) + 300, forkArchiveSha256=x.sha(b"archive"),
                           **{k: x.sha(k.encode()) for k in x.ARTIFACTS})
            cfg = dict(source=save("source", server), effective=save("effective", server), arm="A",
                       mode="combined", guard=str(root / "portalguard.json"), release=save("release", release),
                       dashboard=str(root / "dashboard.json"), edge=save("edge", edge), assets=assets,
                       evidence={k: x.sha(k.encode()) for k in x.EVIDENCE}, serviceDirectory=d,
                       expectedFiles={k: x.sha(v) for k, v in files.items()},
                       commissioning=dict(planSha256="a"*64, reviewedSha256="a"*64, signer=str(uuid.uuid4())),
                       issuerEndpoints=dict(dashboardAddress="10.90.10.30:443", cliAddress="10.90.10.31:443",
                                            orgId=str(uuid.uuid4()), dashboardLeafSha256="b"*64,
                                            cliLeafSha256="c"*64))
            profile = save("config", cfg)
            out = root / "review"
            self.assertEqual(x.export(profile, str(out)), x.sha((out / "boundary.json").read_bytes()))
            self.assertEqual(len(list(out.iterdir())), 6)
            for f in out.iterdir():
                self.assertNotIn(sentinel.encode(), f.read_bytes())
                self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
            for filename in ("source", "managementBinary", "traefik.routes.yml", "dashboard.json", "portalguard.json"):
                original = (root / filename).read_bytes()
                save(filename, original + b" ")
                with self.assertRaises(ValueError):
                    x.export(profile, str(root / "bad"))
                save(filename, original)
            self.assertFalse((root / "bad").exists())


if __name__ == "__main__":
    unittest.main()
