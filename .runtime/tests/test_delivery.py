import io, os, tempfile, unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock,patch
import errno

from guardlib.delivery import SourcePump, ReceiverPump
from guardlib.native_transport import NativeTransport
from guardlib.protocol import LEASE_SECONDS, open_message
from guardlib.service import SourceChannel, ReceiverChannel
from guardlib.state import Journal
from guardlib.slots import Slots
from guardlib.ha import GuardError
from test_chunks import record
from test_storage import archive_record
from guardlib.storage import ArchiveStore


@unittest.skipUnless(os.name == 'posix', 'Descriptor-pinned transfer requires Linux')
class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.now = 100
        self.data = b'A' * 4096 + b'B' * 4096 + b'C' * 4096
        self.record = record(self.data)
        journals = []
        for name in ('client', 'server'):
            path = self.root / name
            path.mkdir(mode=0o700)
            journals.append(self.enterContext(Journal(path, '')))
        self.src, self.dst = journals
        self.scope = dict(pair_id='pair-a', source_instance='1'*64, receiver_id='server-a',
                          volume_uuid='volume', epoch=self.src.epoch)
        self.rc = ReceiverChannel(self.dst, self.scope, self.src.signer.public_key, lambda: self.now)
        self.sc = SourceChannel(self.src, self.scope, self.dst.signer.public_key,
            lambda lane, raw, timeout: self.rc.respond(lane, raw, lambda *_: {}), lambda: self.now)
        self.sc.heartbeat()
        self.dst.put(active=self.record)
        self.slots = []
        self.transports = []
        for name in ('out', 'in'):
            path = self.root / name
            path.mkdir()
            for lane in ('incoming', 'ack'):(path/lane).mkdir(mode=0o700)
            api = Mock()
            transport = NativeTransport(api, 'pair-a')
            transport.allow(self.record)
            self.transports.append(transport)
            slot = Slots(path, lambda lane: None)
            self.addCleanup(slot.close)
            self.slots.append(slot)
        self.incoming = self.root / 'assembly'
        self.incoming.mkdir(mode=0o700)
        self.store = Mock(incoming=self.incoming)
        self.store.confirm_admitted = Mock()
        self.volume = Mock()
        self.source = SourcePump(self.sc, self.transports[0], self.slots[0], chunk_bytes=4096)
        self.addCleanup(self.source.close)
        @contextmanager
        def reader(record):yield io.BytesIO(self.data)
        self.reader = reader
        self.source.select(self.record, reader)
        self.receiver = self.make_receiver()
        self.addCleanup(lambda:self.receiver.close())

    def make_receiver(self):
        return ReceiverPump(self.rc, self.store, self.volume, self.transports[1], self.slots[1],
                            chunk_bytes=4096)

    def test_partial_write_enospc_reopens_from_last_durable_chunk(self):
        self.source.step();self.transmit()
        original=os.pwrite
        def partial(fd,data,offset):
            if len(data)!=4096:return original(fd,data,offset)
            original(fd,data[:97],offset)
            raise OSError(errno.ENOSPC,'synthetic full')
        with patch('guardlib.chunks.os.pwrite',partial):
            with self.assertRaises(OSError):self.receiver.step()
        self.assertIsNone(self.receiver.pipeline)
        self.receiver.step();self.acknowledge()
        for _ in range(2):
            self.source.step();self.transmit();self.receiver.step();self.acknowledge()
        self.assertEqual(self.source.step(),'delivered')
        self.assertEqual(self.receiver.pipeline.complete_path.read_bytes(),self.data)

    def transmit(self):
        raw, data = self.slots[0].receive()
        self.slots[1].send(raw, data)

    def acknowledge(self):
        self.slots[0].receipt(self.slots[1].read_receipt())

    def test_delivery_lost_ack_restart_and_no_rewriting_unchanged_slot(self):
        self.assertEqual(self.source.step(), 'transferring')
        before = (self.slots[0].site/'incoming/slot.bin').stat().st_ino
        self.source.step()
        self.assertEqual((self.slots[0].site/'incoming/slot.bin').stat().st_ino, before)
        self.transmit();self.receiver.step()
        self.receiver.close();self.receiver = self.make_receiver()
        self.receiver.step();self.acknowledge()
        for _ in range(2):
            self.source.step();self.transmit();self.receiver.step();self.acknowledge()
        self.assertEqual(self.source.step(), 'delivered')
        self.assertEqual(self.receiver.pipeline.complete_path.read_bytes(), self.data)
        self.store.finish_transfer.assert_not_called()
        self.source.withdraw(self.record)
        self.assertFalse((self.slots[0].site/'incoming/slot.bin').exists())
        self.assertEqual(self.receiver.pipeline.complete_path.read_bytes(), self.data)

    def test_lease_expiry_after_slow_read_prevents_publication(self):
        @contextmanager
        def slow(record):
            self.now += LEASE_SECONDS + 1
            yield io.BytesIO(self.data)
        self.source.withdraw(self.record)
        self.source.select(self.record, slow)
        self.transports[0].allow(self.record)
        with self.assertRaises(GuardError):self.source.step()
        self.assertFalse((self.slots[0].site/'incoming/slot.bin').exists())

    def test_receiver_pause_and_wrong_boot_cannot_issue_ack(self):
        self.source.step();self.transmit()
        self.dst.put(paused=True)
        with self.assertRaises(GuardError):self.receiver.step()
        self.assertFalse((self.slots[1].site/'ack/chunk.json').exists())
        self.dst.put(paused=False)
        self.rc.boot = '0'*32
        with self.assertRaises(GuardError):self.receiver.step()
        self.assertFalse((self.slots[1].site/'ack/chunk.json').exists())

    def test_expired_after_fsync_keeps_data_but_never_publishes_ack(self):
        self.source.step();self.transmit();self.receiver.step()
        self.acknowledge();self.source.step();self.transmit()
        previous = self.slots[1].read_receipt()
        save = self.receiver.pipeline.assembly._save
        def expire(index, digest):
            save(index, digest)
            self.now += LEASE_SECONDS + 1
        self.receiver.pipeline.assembly._save = expire
        with self.assertRaises((ValueError, GuardError)):self.receiver.step()
        self.assertEqual(self.slots[1].read_receipt(), previous)
        self.assertEqual(self.receiver.pipeline.assembly.next_index, 2)

    def test_stale_ack_does_not_skip_data_after_lease_changes(self):
        self.source.step();self.transmit();self.receiver.step();self.acknowledge()
        self.now += LEASE_SECONDS + 1
        self.sc.heartbeat()
        self.source.step()
        self.assertEqual(self.source.sender.index, 0)
        self.transmit();self.receiver.step();self.acknowledge();self.source.step()
        self.assertEqual(self.source.sender.index, 1)

    def test_out_of_order_descriptor_and_payload_retries_safely(self):
        self.source.step();self.transmit();self.receiver.step();self.acknowledge()
        old_request, old_data = self.slots[0].receive()
        self.source.step()
        new_request, new_data = self.slots[0].receive()
        self.slots[1].send(new_request, old_data)
        with self.assertRaises(ValueError):self.receiver.step()
        self.assertEqual(self.receiver.pipeline.assembly.next_index, 1)
        self.slots[1].send(new_request, new_data);self.receiver.step();self.acknowledge()
        self.source.step()
        self.assertEqual(self.source.sender.index, 2)


class NativeTransportPermissionTests(unittest.TestCase):
    def test_fixed_ignores_and_failed_pause_revoke_controller_permission(self):
        api = Mock()
        transport = NativeTransport(api, 'pair-a')
        value = record(b'A'*4096)
        transport.allow(value)
        api.set_archive_allowlist.assert_not_called()
        with transport.permission(value):pass
        api.set_paused.side_effect = OSError('synthetic unavailable engine')
        with self.assertRaises(OSError):transport.set_block('operator', True)
        with self.assertRaises(GuardError):
            with transport.permission(value):self.fail('Permission survived failed pause')
        self.assertIn('operator', transport.blocks)

    def test_changed_record_cannot_use_existing_permission(self):
        transport = NativeTransport(Mock(), 'pair-a')
        value = record(b'A'*4096)
        transport.allow(value)
        with self.assertRaises(GuardError):
            with transport.permission(dict(value, name='Changed policy')):pass


@unittest.skipUnless(os.name == 'posix', 'Private staging ownership requires Linux')
class NativeStagingTests(unittest.TestCase):
    def test_native_store_creates_private_staging_and_rejects_changed_permissions(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        _, value = archive_record()
        store = ArchiveStore(root, 'client-a', value['instance_sha256'], 1024**3, 1024,
                             private_staging=True)
        self.assertEqual(store.incoming.stat().st_mode & 0o777, 0o700)
        store.admit(value)
        os.chmod(store.incoming, 0o770)
        with self.assertRaises(ValueError):store.confirm_admitted(value)
        with self.assertRaises(ValueError):
            ArchiveStore(root, 'client-a', value['instance_sha256'], 1024**3, 1024,
                         private_staging=True)
