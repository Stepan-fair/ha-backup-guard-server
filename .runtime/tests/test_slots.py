import os,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock
from guardlib.slots import Slots


@unittest.skipUnless(os.name=='posix','Pinned directory descriptors require Linux')
class SlotTests(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ('incoming','ack'):(self.root/name).mkdir(mode=0o700)
        self.scan=Mock()
        self.slots=Slots(self.root,self.scan)
        self.addCleanup(self.slots.close)

    def test_fixed_slot_roundtrip_and_bounded_receipt(self):
        self.slots.send(b'{"synthetic":true}',b'payload')
        self.assertEqual(self.slots.receive(),(b'{"synthetic":true}',b'payload'))
        self.scan.assert_called_once_with('incoming')
        self.slots.receipt(b'{"receipt":true}')
        self.assertEqual(self.slots.read_receipt(),b'{"receipt":true}')
        self.assertEqual(sorted(p.name for p in (self.root/'incoming').iterdir()),['slot.bin','slot.json'])

    def test_identical_receipt_is_not_rewritten_while_peer_is_downloading(self):
        self.slots.receipt(b'{"receipt":true}')
        path=self.root/'ack/chunk.json'
        before=path.stat()
        self.scan.reset_mock()
        self.slots.receipt(b'{"receipt":true}')
        after=path.stat()
        self.assertEqual((before.st_ino,before.st_mtime_ns),(after.st_ino,after.st_mtime_ns))
        self.scan.assert_not_called()

    def test_replaced_directory_and_symlink_are_not_followed(self):
        (self.root/'incoming').rename(self.root/'old')
        (self.root/'incoming').mkdir()
        with self.assertRaises(ValueError):self.slots.send(b'{}',b'payload')
        self.assertEqual(list((self.root/'incoming').iterdir()),[])

    def test_oversized_input_and_symlink_payload_are_rejected(self):
        with self.assertRaises(ValueError):self.slots.send(b'{}',b'X'*(8*1024**2+1))
        self.slots.send(b'{}',b'payload')
        outside=self.root/'owner-file';outside.write_bytes(b'preserve')
        (self.root/'incoming/slot.bin').unlink()
        (self.root/'incoming/slot.bin').symlink_to(outside)
        with self.assertRaises((ValueError,OSError)):self.slots.receive()
        self.assertEqual(outside.read_bytes(),b'preserve')
