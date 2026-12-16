# placement_test.py|infrastructure_files/native/placement_test.py|rev 2.0.0
"""Synthetic independent-owner placement tests. No site credentials."""
from copy import deepcopy
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import placement as p


def identifier():
    return str(uuid.uuid4())


def allocation():
    now = int(time.time())
    result = dict(contract="peer.test.v1", pair="cluster", owner="network", generation=identifier(), revision=1,
                  not_before=now - 90, expires=now + 1800, topology="isolated-guests", arms={})
    for i, label in enumerate("AB"):
        first = f"172.20.{i}"
        own = dict(guest=identifier(), machine=uuid.uuid4().hex, namespace=35, firewall="netbranch", dns_owner="one",
                   interfaces=["ens9", "wt0"], tables=[7120], priorities=[105, 110],
                   marks=[{"value": 0x1bd00, "mask": 0xffffff00}], zones=["peer.example.org"], dhcp=[],
                   networks=[str(x) for x in p.POOLS], routes=[])
        other = dict(guest=identifier(), machine=uuid.uuid4().hex, namespace=36, firewall="foreign", dns_owner="two",
                     interfaces=["ens8"], tables=[254], priorities=[201], marks=[dict(value=0x200, mask=0xff00)],
                     zones=["inner.example.org"], dhcp=[], networks=[first + ".0/24"], routes=[])
        endpoints = []
        for j, role in enumerate(["edge", "gateway", "gateway-management", "maintenance", "readiness", "authority"]):
            endpoints.append(dict(owner="netbranch" if not j else "peer", role=role, interface="ens8" if j else "wt0",
                                  namespace=36 if j else 35, uid=490, protocol="tcp",
                                  address=first + ".2" if j else "100.66.0.1", dual=False, first=5550+j,
                                  last=5550+j, advertised="", advertised_first=0))
        paths = [dict(role=r, interface="ens8", source=first+".10", destination=first+".11", protocol="tcp",
                      port=443, mark=0, table=254, next_hop="") for r in sorted(p.REQUIRED)]
        arm = dict(station="station-"+label.lower(), station_uuid=identifier(), physical=identifier(),
                   peer=other, netbranch=own, paths=paths, sockets=endpoints, destinations=[first+".0/24"],
                   tools={k: "b"*64 for k in "ip ss nft firewall decoder".split()})
        for key in "site_profile resolver firewall cold_inventory inventory refresh integration".split():
            arm[key+"_sha256"] = "a"*64
        result["arms"][label] = arm
    return result


class Placement(unittest.TestCase):
    def test_exact_signatures(self):
        keys = {k: Ed25519PrivateKey.generate() for k in p.DUTIES}
        public = {k: v.public_key().public_bytes_raw() for k,v in keys.items()}
        public = {k: bytes.fromhex("302a300506032b6570032100")+v for k,v in public.items()}
        raw = b"revision = 1\r\n"
        sig = {k: keys[k].sign(b"peer.test.v1/"+k.encode()+b"\0"+raw) for k in p.DUTIES}
        p.verify(raw, "peer.test.v1", public, sig)
        for changed in (raw.replace(b"\r", b""), raw+b" ", raw[:-1]):
            with self.assertRaises(p.InvalidSignature):
                p.verify(changed, "peer.test.v1", public, sig)
        with self.assertRaises(p.Refusal):
            p.verify(raw, "peer.test.v1", dict(public, network=public["security"]), sig)
        with self.assertRaises(p.InvalidSignature):
            p.verify(raw, "peer.test.v1", public, dict(sig, network=sig["security"]))

    @patch.object(p, "SCHEMA_ID_SHA256", p.checksum(b"peer.test.v1"))
    def test_ownership_and_collisions(self):
        original = allocation()
        p.validate(original, int(time.time()))
        with self.assertRaises(p.Refusal):
            p.validate(original, original["expires"])
        invalid = [
            lambda d: d["netbranch"]["routes"].append("10.64.0.0/24"),
            lambda d: d["netbranch"]["routes"].append("10.255.12.0/24"),
            lambda d: d["netbranch"]["routes"].append("10.240.0.1/32"),
            lambda d: d["netbranch"]["routes"].append("0.0.0.0/0"),
            lambda d: d["peer"].update(guest=d["netbranch"]["guest"]),
            lambda d: d["peer"]["zones"].append("test.peer.example.org"),
            lambda d: d["peer"]["marks"].append(dict(value=0x1bd00, mask=0xffffff00)),
            lambda d: d["sockets"][0].update(namespace=36),
            lambda d: d["sockets"][0].update(address="::", dual=True, first=5551, last=5551),
            lambda d: d["sockets"][0].update(advertised="172.20.0.2", advertised_first=5551),
            lambda d: d["paths"][0].update(destination="100.64.1.2"),
            lambda d: d["paths"].pop(),
            lambda d: d.update(unexpected=1),
        ]
        for n, change in enumerate(invalid):
            with self.subTest(index=n):
                plan = deepcopy(original)
                change(plan["arms"]["A"])
                with self.assertRaises(p.Refusal):
                    p.validate(plan, int(time.time()))

    def test_projection_and_receipt(self):
        plan = allocation()
        aa = plan["arms"]["A"]
        paths = [dict(r,interface="ens9",source="192.168.10.1",destination="192.168.10.2") for r in aa["paths"]]
        intent = dict(arm="A", operation=identifier(), sequence=1, state="disabled", applicationGeneration=identifier(),
                      tunnel="wt0", tenantNetworks=["100.69.0.0/16", "fd31:2::/64"], paths=paths,
                      coldSHA256="a"*64, runningSHA256="b"*64, refreshSHA256="b"*64)
        record = p.project(plan, b"site bytes", intent)
        first = p.receipt(record)
        p.transition(None, first)
        second = dict(first, state="active", sequence=2, operation=identifier())
        p.transition(first, second)
        p.transition(second, second)
        for candidate in (first, dict(second, state="disabled"), dict(second, sequence=3, operation=identifier(),
                          allocationSHA256="d"*64, state="disabled", generation=identifier(), revision=2)):
            with self.assertRaises(p.Refusal):
                p.transition(second, candidate)
        with self.assertRaises(p.Refusal):
            p.compare(record, {}, "running")
        with self.assertRaises(p.Refusal):
            p.project(plan, b"site bytes", dict(intent, tenantNetworks=["100.69.1.0/24"]))
        boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        receipt = p.witness(record, time.time_ns(), boot)
        self.assertEqual(receipt["expiresMS"] - receipt["observedMS"], 5000)
        with self.assertRaises(p.Refusal):
            p.witness(record, time.time_ns(), boot - 6_000_000_000)

    def test_custody_and_alias_rejection(self):
        with tempfile.TemporaryDirectory(dir="/run") as temp:
            target = Path(temp)/"current"
            p.publish(target, {"healthy": False})
            self.assertFalse(p.strict_json(p.read(target))["healthy"])
            os.link(target, target.with_suffix(".linked"))
            with self.assertRaises(p.Refusal):
                p.read(target)
            with self.assertRaises(p.Refusal):
                p.strict_json(b'{"owner":1,"owner":2}')

    def test_listener_normalization(self):
        line=b"tcp LISTEN 0 1 [::]:443 [::]:* uid:105 v6only:0\n"
        sock = p.listeners(line, 42)[0]
        self.assertTrue(sock["dual"])
        self.assertEqual(sock["uid"], 105)
        with self.assertRaises(p.Refusal):
            p.listeners(line.replace(b"v6only:0",b"ino:20"), 42)


if __name__ == "__main__":
    unittest.main()
