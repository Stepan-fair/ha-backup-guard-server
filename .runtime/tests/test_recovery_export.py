import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from guardlib import recovery_export
from guardlib.protocol import Signer
from test_storage import archive_record
from test_transport import DEVICE


class ExportTests(unittest.TestCase):
    def test_receiver_export_rejects_alternate_paths_even_when_unpaired(self):
        from unittest.mock import patch
        from guardlib.ha import GuardError
        with TemporaryDirectory() as directory:
            data = Path(directory)
            identity = '{"role":"receiver"}'
            (data / "recovery.json").write_text(identity)
            for config in ({"archive_root": str(data / "other")}, {"jail": str(data / "other")}):
                with self.subTest(config=config), patch.object(recovery_export, "trusted_json", return_value=config), \
                        patch.object(recovery_export, "Volume") as volume, \
                        self.assertRaisesRegex(GuardError, "untrusted_provisioning"):
                    recovery_export.export(data)
                volume.assert_not_called()
                self.assertEqual((data / "recovery.json").read_text(), identity)

    def test_export_contains_only_recovery_inventory(self):
        with TemporaryDirectory() as directory:
            data = Path(directory)
            (data / "private").mkdir()
            key = Signer.generate()
            identity = {"role": "source", "schema": 1, "local_public_key": key.public_key,
                        "epoch": "a" * 32, "device_id": DEVICE}
            (data / "recovery.json").write_text(json.dumps(identity))
            _, r = archive_record()
            r["name"] = "Backup Guard " + "b" * 32
            sensitive = key.private_bytes().hex()
            current = {"version": 1, "key": sensitive, "epoch": "a" * 32, "lease": {"session": sensitive},
                       "owned": [{"record": r, "job": {"secret_field": sensitive}}],
                       "pending": {"phase": "create", "job": {"name": "Backup Guard " + "c" * 32}},
                       "accepted": sensitive, "delete": {"challenge": sensitive}, "sent": {"job": 12}}
            source = data / "private/journal.json"
            raw = json.dumps(current)
            source.write_text(raw)
            recovery_export.export(data)
            result = (data / "recovery.json").read_text()
            self.assertNotIn(sensitive, result)
            self.assertEqual(json.loads(result)["receipts"], [r])
            self.assertEqual(json.loads(result)["pending"], {"name": "Backup Guard " + "c" * 32, "state": "create"})
            self.assertEqual(source.read_text(), raw)
            self.assertEqual(json.loads(result).keys(), identity.keys() | {"receipts", "pending"})
