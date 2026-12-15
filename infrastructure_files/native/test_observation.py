# test_observation.py|infrastructure_files/native/test_observation.py|rev 2.1.0
import json
import time
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
import placement as p


def fixture():
    seed = bytes(range(32))
    now = time.time_ns() // 1_000_000
    owner = dict(generation="cf214d50-5ad1-4439-9baf-43aa7579a1bb", allocationSHA256="a"*64,
                 intent=dict(arm="A", state="active"), notBefore=now//1000-5, expires=now//1000+60)
    policy = dict(version=1, arm="A", allocationSHA256="a"*64,
                  deploymentID="99832e6e-22a5-44a3-a2f1-f58bcb611c33", generation=owner["generation"],
                  publicKey=Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw().hex())
    latest = dict(healthy=True, observedMS=now, expiresMS=now+4900, allocationSHA256="a"*64)
    return owner, latest, policy, seed


class TestObservation(unittest.TestCase):
    def test_signature(self):
        owner, latest, policy, seed = fixture()
        signed = p.signed_observation(owner, latest, policy, seed)
        signature = bytes.fromhex(signed.pop("signature"))
        raw = json.dumps(signed, sort_keys=True, separators=(",", ":")).encode("ascii")
        key = Ed25519PrivateKey.from_private_bytes(seed).public_key()
        key.verify(signature, b"netbird-ha/site-observation/v1\0"+raw)
        with self.assertRaises(InvalidSignature):
            key.verify(signature, b"netbird-ha/site-observation/v1\0"+raw+b"\n")

    def test_refusals(self):
        owner, latest, policy, seed = fixture()
        for bad in [dict(arm="B"), dict(version=True), dict(publicKey="b"*64), dict(allocationSHA256="b"*64),
                    dict(generation=policy["deploymentID"]), dict(extra=1)]:
            with self.assertRaises((p.Refusal, InvalidSignature)):
                p.signed_observation(owner, latest, policy | bad, seed)
        for bad in [dict(healthy=False), dict(expiresMS=latest["observedMS"]+5001),
                    dict(observedMS=latest["expiresMS"]), dict(expiresMS=latest["observedMS"])]:
            with self.assertRaises(p.Refusal):
                p.signed_observation(owner, latest | bad, policy, seed)
