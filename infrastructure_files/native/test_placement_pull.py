# test_placement_pull.py|infrastructure_files/native/test_placement_pull.py|rev 4.1.0
"""Synthetic export controls. Run only in an isolated root-owned guest."""
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import placement_pull as pull
from test_observation import fixture


class TestEndpoint(unittest.TestCase):
    def test_filtered_export(self):
        p = pull.p
        with tempfile.TemporaryDirectory(dir="/run") as directory, patch.object(p, "STATE", Path(directory)):
            owner, latest, policy, seed = fixture()
            current = p.signed_observation(owner, latest, policy, seed)
            endpoint = pull.Export(dict(port=7444,host="observe.internal.test"),policy,owner["expires"])
            self.assertEqual(endpoint.request, b"GET /placement/A HTTP/1.1\r\nHost: observe.internal.test:7444\r\nConnection: close\r\n\r\n")
            path = p.STATE / "A.json"
            p.publish(path,current)
            self.assertEqual(endpoint.current(),p.encode(current))
            with self.assertRaises(p.Refusal):
                pull.Export(endpoint.cfg, policy, int(time.time())-1).current()
            for changed in (dict(healthy=False),dict(healthy=1),dict(version=True),dict(arm="B"),
                            dict(deploymentID=owner["generation"]),dict(allocationSHA256="b"*64),
                            dict(extra=0),dict(signature="b"*128),dict(observedMS=latest["observedMS"]-1)):
                p.publish(path, current | changed)
                with self.assertRaises(pull.FAILURES):
                    endpoint.current()
            p.publish(path,current)
            path.chmod(0o644)
            with self.assertRaises(p.Refusal):
                endpoint.current()
            path.unlink()
            path.symlink_to(p.STATE / "B.json")
            with self.assertRaises(pull.FAILURES):
                endpoint.current()

    def test_validation_before_privilege_change(self):
        p = pull.p
        default = dict(version=1, host="pull.example.test", address="172.18.18.8", port=8184,
                       observationSHA256="a"*64, clients=["b"*64])
        for changes in (dict(host="*"),dict(port=True),dict(port=22),dict(port=65536),
                        dict(address="0.0.0.0"),dict(address="1.1.1.1"),dict(extra=0),
                        dict(clients=[]),dict(clients=["b"*64]*2),dict(clients=["b"*63])):
            with patch.object(p,"signed_file",return_value=p.encode(default | changes)), \
                    patch.object(p,"read",side_effect=AssertionError), self.assertRaises(pull.FAILURES):
                pull.setup()
