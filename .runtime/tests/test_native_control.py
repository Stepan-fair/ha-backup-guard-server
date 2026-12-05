from copy import deepcopy
from unittest.mock import Mock
import unittest
from guardlib.orchestration import RequestLane
from guardlib.approval import make_approval,read_approval
from guardlib.ha import GuardError
from guardlib.protocol import Signer
from test_storage import archive_record

class ControlTests(unittest.TestCase):
    def test_failed_reply_write_retries_same_reply_without_repeating_mutation(self):
        box,channel=Mock(),Mock();box.read.return_value=b'request';channel.respond.return_value=b'reply'
        box.write.side_effect=[OSError('synthetic full'),None]
        lane=RequestLane('job',box,channel,Mock())
        with self.assertRaises(OSError):lane.step()
        lane.step()
        self.assertEqual(channel.respond.call_count,1)
        self.assertEqual(box.write.call_count,2)
        self.assertIsNone(lane.pending)
    def test_restore_statement_is_bound_to_sender_pair_archive_and_key_fingerprint(self):
        signer=Signer.generate();_,r=archive_record()
        binding=dict(pair_id='pair-a',source_instance=r['instance_sha256'],receiver_id='server-a',volume_uuid='example',epoch='a'*32)
        raw=make_approval(signer,binding,r,'b'*64)
        self.assertEqual(read_approval(raw,signer.public_key,binding)['record'],r)
        with self.assertRaises((ValueError,GuardError)):read_approval(raw,Signer.generate().public_key,binding)
        with self.assertRaises((ValueError,GuardError)):read_approval(raw,signer.public_key,dict(binding,pair_id='pair-b'))
        with self.assertRaises((ValueError,GuardError)):make_approval(signer,binding,r,'not-a-key-fingerprint')
