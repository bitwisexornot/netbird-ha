# test_cut_marker.py|tests/integration/qemu/test_cut_marker.py|rev 4.2.0
"""Use a disposable directory without a live VM controller."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cut_marker import commitment, prepare


class MarkerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.old = Path(temp.name) / "marker"
        self.saved = self.old.with_name("saved")
        self.identity = dict(boot="8d001b8b-a73b-43ac-b582-47767ee6d9df", pid=411, dev=8, inode=17)

    def test_reconciled_same_process(self):
        self.old.write_bytes(b"previous evidence\n")
        self.assertTrue(prepare(self.old, self.saved, self.identity))
        self.assertFalse(prepare(self.old, self.saved, self.identity, retired_attempt=dict(self.identity, prior_marker=commitment(self.saved))))
        self.assertEqual(self.saved.read_bytes(), b"previous evidence\n")
        self.assertEqual(self.old.read_text(), self.identity["boot"] + "\n")
        with self.assertRaises(FileExistsError):
            prepare(self.old, self.saved, self.identity)

    def test_prior_backup_is_required(self):
        self.old.write_bytes(b"old evidence")
        prepare(self.old, self.saved, self.identity)
        retired = dict(self.identity, prior_marker=commitment(self.saved))
        self.saved.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            prepare(self.old, self.saved, self.identity, retired_attempt=retired)
        self.saved.unlink()
        with self.assertRaises(ValueError):
            prepare(self.old, self.saved, self.identity, retired_attempt=retired)

    def test_invalid_identity(self):
        for patch in (dict(inode=0), dict(pid=1), dict(boot="00000000-0000-0000-0000-000000000000")):
            with self.assertRaises(ValueError):
                prepare(self.old, self.saved, dict(self.identity, **patch))
        self.assertFalse(self.old.exists())

    def test_changed_guest_or_media(self):
        prepare(self.old, self.saved, self.identity)
        for key, value in (("pid", 412), ("dev", 9), ("inode", 33),
                           ("boot", "71196eab-6400-4379-b018-65735925cd2c")):
            with self.subTest(key), self.assertRaises(ValueError):
                prepare(self.old, self.saved, dict(self.identity, **{key: value}), retired_attempt=dict(self.identity, prior_marker="absent"))

    def test_changed_marker(self):
        self.old.write_bytes(b"another boot\n")
        with self.assertRaises(ValueError):
            prepare(self.old, self.saved, self.identity, retired_attempt=dict(self.identity, prior_marker="absent"))
        self.assertFalse(self.saved.exists())

    def test_refuse_indirection(self):
        self.saved.write_bytes(b"private\n")
        self.old.symlink_to(self.saved)
        with self.assertRaises(ValueError):
            prepare(self.old, self.saved, self.identity)
        self.assertEqual(self.saved.read_bytes(), b"private\n")


if __name__ == "__main__":
    unittest.main()
