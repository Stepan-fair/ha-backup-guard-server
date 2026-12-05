import io,os,tempfile,unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch
from guardlib.pipeline import ChunkSender,ChunkReceiver
from guardlib.protocol import Signer
from test_chunks import record


@unittest.skipUnless(os.name=='posix','Durable assembly requires Linux')
class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data=b'A'*4096+b'B'*4096+b'C'*4096
        self.record=record(self.data)
        self.client,self.server=Signer.generate(),Signer.generate()
        self.scope=dict(pair_id='pair-a',source_instance='1'*64,receiver_id='server-a',volume_uuid='volume',epoch='a'*32)
        self.grant=dict(receiver_boot='b'*32,session='c'*32,fence=1)
        self.authorized=True
        self.healthy=True
        def volume():
            if not self.healthy:raise OSError('disk missing')
        def authorize(request):
            if not self.authorized or any(request[k]!=v for k,v in self.grant.items()):raise ValueError('lease revoked')
        self.volume,self.authorize=volume,authorize
        self.admit=Mock()
        self.sender=ChunkSender(self.client,self.server.public_key,self.scope,chunk_bytes=4096)
        self.addCleanup(self.sender.close)
        @contextmanager
        def reader(record):yield io.BytesIO(self.data)
        self.reader=reader
        self.sender.select(self.record,reader)
        self.receiver=self.make_receiver()
        self.addCleanup(lambda:self.receiver.close())

    def make_receiver(self):
        return ChunkReceiver(self.root,self.server,self.client.public_key,self.scope,self.record,
            check_volume=self.volume,authorize=self.authorize,admitted=self.admit,chunk_bytes=4096)

    def test_loss_duplicate_and_receiver_restart_resume_with_full_hash(self):
        raw,payload=self.sender.next(self.grant)
        ack=self.receiver.accept(raw,payload)
        self.assertEqual(self.sender.next(self.grant),(raw,payload))
        self.receiver.close();self.receiver=self.make_receiver()
        self.assertEqual(self.receiver.accept(raw,payload),ack)
        self.sender.ack(ack,self.grant)
        while not self.sender.done:
            raw,payload=self.sender.next(self.grant)
            self.sender.ack(self.receiver.accept(raw,payload),self.grant)
        self.assertEqual(self.receiver.complete_path.read_bytes(),self.data)
        self.assertIsNone(self.sender.next(self.grant))

    def test_disk_failure_and_revocation_never_return_receipt(self):
        raw,payload=self.sender.next(self.grant)
        self.healthy=False
        with self.assertRaises(OSError):self.receiver.accept(raw,payload)
        self.healthy=True;self.authorized=False
        with self.assertRaises(ValueError):self.receiver.accept(raw,payload)
        self.assertFalse(self.sender.done)

    def test_old_lease_receipt_cannot_advance_new_lease(self):
        raw,payload=self.sender.next(self.grant)
        ack=self.receiver.accept(raw,payload)
        self.grant['fence']=2
        with self.assertRaises(ValueError):self.sender.ack(ack,self.grant)
        newer,new_payload=self.sender.next(self.grant)
        self.assertNotEqual(raw,newer)
        self.assertEqual(payload,new_payload)
        self.sender.ack(self.receiver.accept(newer,new_payload),self.grant)

    def test_payload_mismatch_and_unadmitted_record_are_rejected(self):
        raw,payload=self.sender.next(self.grant)
        with self.assertRaises(ValueError):self.receiver.accept(raw,b'Z'*len(payload))
        self.admit.side_effect=ValueError('not admitted')
        with self.assertRaises(ValueError):self.receiver.accept(raw,payload)

    def test_revocation_during_flush_blocks_ack_but_preserves_durable_data(self):
        raw,payload=self.sender.next(self.grant)
        save=self.receiver.assembly._save
        def revoke(index,digest):
            save(index,digest)
            self.authorized=False
        self.receiver.assembly._save=revoke
        with self.assertRaises(ValueError):self.receiver.accept(raw,payload)
        self.assertEqual(self.receiver.assembly.next_index,1)
        self.assertFalse(self.sender.done)

    def test_sender_restart_resumes_from_receiver_durable_position(self):
        for _ in range(2):
            raw,payload=self.sender.next(self.grant)
            self.sender.ack(self.receiver.accept(raw,payload),self.grant)
        self.sender.close()
        self.sender.select(self.record,self.reader)
        raw,payload=self.sender.next(self.grant)
        self.sender.ack(self.receiver.accept(raw,payload),self.grant)
        self.assertEqual(self.sender.index,2)
        raw,payload=self.sender.next(self.grant)
        self.sender.ack(self.receiver.accept(raw,payload),self.grant)
        self.assertTrue(self.sender.done)
        self.assertEqual(self.receiver.complete_path.read_bytes(),self.data)

    def test_completed_retry_does_not_repeat_whole_archive_hash_and_detects_rewrite(self):
        while not self.sender.done:
            raw,payload=self.sender.next(self.grant)
            self.sender.ack(self.receiver.accept(raw,payload),self.grant)
        with patch.object(self.receiver.assembly,'complete',side_effect=AssertionError('rehashed completed archive')):
            self.receiver.accept(raw,payload)
        with self.receiver.complete_path.open('r+b') as handle:handle.write(b'X')
        with self.assertRaises(ValueError):self.receiver.accept(raw,payload)
