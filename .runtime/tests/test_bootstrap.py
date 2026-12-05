import hashlib
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch


class BootstrapTests(unittest.TestCase):
    def test_bad_site_id_rejected_before_creating(self):
        from guardlib import bootstrap
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(Exception):
                bootstrap.source_layout("../private", root, root / "upstream")
            self.assertEqual(list(root.iterdir()), [])

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "Requires Linux root ownership")
    def test_first_and_second_boot_and_wrong_owner(self):
        from guardlib import bootstrap
        from guardlib.ha import GuardError
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            binary = Path(tmp) / "engine"
            binary.write_bytes(b"example image binary")
            binary.chmod(0o755)
            bootstrap.source_layout("source-a", data, binary)
            installed = data / "transport/bin/syncthing"
            self.assertEqual(installed.read_bytes(), binary.read_bytes())
            ino = installed.stat().st_ino
            inbox = data / "transport/source-a/incoming"
            self.assertEqual(stat.S_IMODE(inbox.stat().st_mode), 0o3770)
            bootstrap.source_layout("source-a", data, binary)
            self.assertEqual(ino, installed.stat().st_ino)
            os.chown(inbox, 1000, 1000)
            with self.assertRaises(GuardError):
                bootstrap.source_layout("source-a", data, binary)
            self.assertEqual(inbox.stat().st_uid, 1000)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "Requires Linux root ownership")
    def test_symlink_or_foreign_executable_never_overwritten(self):
        from guardlib import bootstrap
        from guardlib.ha import GuardError
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            binary = Path(tmp) / "image"
            binary.write_bytes(b"trusted sample")
            binary.chmod(0o755)
            (data / "transport").symlink_to(Path(tmp), target_is_directory=True)
            with self.assertRaises(GuardError):
                bootstrap.source_layout("source-a", data, binary)
            (data / "transport").unlink()
            (data / "transport/bin").mkdir(parents=True)
            foreign = data / "transport/bin/syncthing"
            foreign.write_bytes(b"unknown content")
            with self.assertRaises(GuardError):
                bootstrap.source_layout("source-a", data, binary)
            self.assertEqual(foreign.read_bytes(), b"unknown content")
