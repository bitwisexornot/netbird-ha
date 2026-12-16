# test_site_networks.py|infrastructure_files/native/test_site_networks.py|rev 4.1.0
# SPDX-License-Identifier: BSD-3-Clause
"""Offline format tests and an optional disposable-guest PG integration exercise."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import site_networks as sn


class InventoryTests(unittest.TestCase):
    def test_persistence_encoding(self):
        row = {"IP": "100.80.0.0", "Mask": "//8AAA=="}
        self.assertEqual(sn.prefix(row, 4), "100.80.0.0/16")
        for ip in ("1.1.0.0", "100.80.1.0", "100.80.0.0/16", "100.080.0.0", "::1"):
            with self.assertRaises(ValueError):
                sn.prefix(dict(row, IP=ip), 4)
        for mask in ("AA==", "/wD/AA==", "/////w==", "//8AAB=="):
            with self.assertRaises(ValueError):
                sn.prefix(dict(row, Mask=mask), 4)
        row = {"IP": "fd12:abcd:1::", "Mask": "//////////8AAAAAAAAAAA=="}
        self.assertEqual(sn.prefix(row, 6), "fd12:abcd:1::/64")
        for ip in ("fe80::", "fd12:abcd:1::1", "fd12:abcd:1::%eth0", "2001:db8::"):
            with self.assertRaises(ValueError):
                sn.prefix(dict(row, IP=ip), 6)

    def test_contract(self):
        for raw in (b'{"site":1,"site":2}', b'{"n":NaN}'):
            with self.assertRaises(ValueError):
                sn.decode(raw)
        self.assertFalse(sn.integer(True, 1, 2))
        for hostname in ("127.0.0.1", "db sslmode=disable", "/tmp", "localhost"):
            with self.assertRaises(ValueError):
                sn.connection(dict(host=hostname, user="reader", port=5432, database="management",
                                   caFile="/etc/server.crt", passFile="/etc/passfile"))
        with self.assertRaises(ValueError):
            sn.observe(dict(accountID="a'--", deploymentID="", organizationID="", tenant="a",
                            configSHA256="", connection={}, locations=[]))

    def test_collisions(self):
        a = dict(accountID="first", deploymentID="deployment", organizationID="org", tenant="tenant",
                 networks=["10.10.0.0/16", "fd10::/64"], serial=55)
        b = dict(a, accountID="second", networks=["10.11.0.0/16", "fd11::/64"])
        one = dict(locations=["east", "west"], configSHA256="pin")
        two = dict(one, locations=["central"])
        for second in (a, dict(b, tenant="different"),
                       dict(b, networks=["10.10.1.0/24", "fd11::/64"]),
                       dict(b, networks=["10.11.0.0/16", "fd10::/56"])):
            with patch.object(sn, "observe", side_effect=[a, second]), self.assertRaises(ValueError):
                sn.collect([one, two], time.monotonic() + 10)
        with patch.object(sn, "observe", side_effect=[a, b]):
            rows = sn.collect([one, two], time.monotonic() + 10)
        self.assertEqual([r["site"] for r in rows], ["central", "east", "west"])


def live(config, second_account):
    """Only SELECTs against enrolled guest DB. Write private disposable copies in /run."""
    if os.geteuid() or subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() != b"qemu":
        raise RuntimeError("requires a disposable QEMU guest")
    role = pwd.getpwnam("nb_site")
    profile = sn.decode(sn.read_file(config, 262144))
    src, = profile["sources"]
    assert src["connection"]["user"] == "nb_site" and second_account != src["accountID"]
    src["locations"] = [f"site{i:03}" for i in range(1, 65)]
    with tempfile.TemporaryDirectory(dir="/run", prefix="network-test-") as tmp:
        directory = Path(tmp)
        os.chown(directory, 0, role.pw_gid)
        directory.chmod(0o750)
        out = directory / "out"
        out.mkdir()
        os.chown(out, role.pw_uid, role.pw_gid)
        out.chmod(0o750)
        dest = out / "snapshot"
        seed = os.urandom(32)
        verifier = Ed25519PrivateKey.from_private_bytes(seed).public_key()
        secret = directory / "seed"
        secret.write_bytes(seed)
        secret.chmod(0o400)
        os.chown(secret, role.pw_uid, role.pw_gid)
        profile.update(revision=1, previousSHA256=None, destination=str(dest), keyFile=str(secret))
        staged = directory / "profile.json"
        exe = directory / "site_networks.py"
        exe.write_bytes(Path(sn.__file__).read_bytes())
        os.chown(exe, 0, role.pw_gid)
        exe.chmod(0o640)

        def attempt(plan, count):
            before = dest.read_bytes() if dest.exists() else None
            staged.write_text(json.dumps(plan))
            os.chown(staged, 0, role.pw_gid)
            staged.chmod(0o640)
            result = subprocess.run(["runuser", "-u", role.pw_name, "--", "/usr/bin/python3", "-IB",
                                     str(exe), "--config", str(staged)], capture_output=True, cwd="/",
                                    timeout=60, check=False)
            now = dest.read_bytes() if dest.exists() else None
            if not count:
                assert result.returncode == 1 and now == before and b"publication unconfirmed" in result.stderr
                return
            assert result.returncode == 0 and now and now != before
            envelope = json.loads(now)
            body = envelope["payload"]
            assert body["revision"] == plan["revision"] and len(body["sites"]) == count
            assert body["issued"] <= time.time() < body["expires"]
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
            verifier.verify(bytes.fromhex(envelope["signature"]), b"netbranch/site-networks\x00" + canonical)
            return hashlib.sha256(now).hexdigest()

        first = attempt(profile, 64)
        attempt(profile, 0)
        profile.update(revision=2, previousSHA256=first)
        attempt(dict(profile, previousSHA256="f"*64), 0)
        attempt(dict(profile, revision=3), 0)
        for change in (dict(tenant="wrong-tenant"), dict(configSHA256="e"*64),
                       dict(locations=src["locations"][:-1]), dict(locations=["east", "east"])):
            attempt(dict(profile, sources=[dict(src, **change)]), 0)
        attempt(dict(profile, sources=[src, dict(src, locations=["other"])]), 0)
        extended = copy.deepcopy(profile)
        extended["sources"].append(dict(src, locations=["site065"], accountID=second_account))
        assert attempt(extended, 65) != first
        attempt(extended, 0)
        print("PASS 64 sites, two accounts, append, signature, eight refusal cases and replay")


if __name__ == "__main__":
    if "--config" in sys.argv:
        parser = argparse.ArgumentParser()
        parser.add_argument("--config", required=True)
        parser.add_argument("--second-account", required=True)
        args = parser.parse_args()
        live(args.config, args.second_account)
    else:
        unittest.main()
