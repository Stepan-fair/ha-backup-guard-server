import json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from guardlib.registry import ClientRegistry
from guardlib.pairing import accept_invitation
import test_pairing


@unittest.skipUnless(os.name=='posix','Registry ownership requires Linux')
class RegistryTests(unittest.TestCase):
    def setUp(self):
        test_pairing.PairingTests.setUp(self)
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.clock=1000
        self.registry=ClientRegistry(self.root,self.kw['receiver_id'],10**12,clock=lambda:self.clock)
        self.addCleanup(lambda:self.registry.close())

    def make(self):return test_pairing.PairingTests.make(self)

    def enroll(self):
        raw=self.make();self.registry.offer(raw)
        reply,pair=accept_invitation(raw,self.client,self.client_identity,now=1001)
        self.clock=1002
        return reply,pair

    def test_raise_limit_persists_without_rebinding(self):
        reply,pair=self.enroll()
        old=self.registry.confirm(reply)
        pid=pair['binding']['pair_id']
        self.registry.raise_maximum(pid,20*10**9)
        self.registry.close()
        self.registry=ClientRegistry(self.root,self.kw['receiver_id'],10**12,clock=lambda:self.clock)
        self.assertEqual(self.registry.active(),[dict(old,max_backup_bytes=20*10**9)])
        for size in (10**9,51*10**9):
            with self.assertRaises(ValueError):self.registry.raise_maximum(pid,size)
        self.registry.revoke(pid)
        with self.assertRaises(ValueError):self.registry.raise_maximum(pid,21*10**9)

    def test_settings_transition_revokes_all_capabilities_and_survives_split_commit(self):
        reply,pair=self.enroll();self.registry.confirm(reply)
        previous=self.registry.history()
        self.registry.reset_connections(2*10**12)
        self.assertEqual(self.registry.active(),[])
        self.assertTrue(self.registry.history()[pair['binding']['pair_id']]['revoked'])
        self.assertEqual(self.registry.history()[pair['binding']['pair_id']]['pair'],previous[pair['binding']['pair_id']]['pair'])
        self.registry.close()
        # Config write was interrupted: previous budget still starts with ALL
        # old peers revoked. No stale invite or key regains authority.
        self.registry=ClientRegistry(self.root,self.kw['receiver_id'],10**12,clock=lambda:self.clock)
        self.assertEqual(self.registry.active(),[])
        with self.assertRaises(ValueError):self.registry.confirm(reply)

    def test_consumption_is_atomic_persistent_and_replay_is_rejected(self):
        reply,pair=self.enroll()
        saved=self.registry.confirm(reply)
        self.assertEqual(saved['binding'],pair['binding'])
        with self.assertRaises(ValueError):self.registry.confirm(reply)
        self.registry.close()
        self.registry=ClientRegistry(self.root,self.kw['receiver_id'],10**12,clock=lambda:self.clock)
        self.assertEqual(len(self.registry.active()),1)
        with self.assertRaises(ValueError):self.registry.confirm(reply)
        self.registry.revoke(pair['binding']['pair_id'])
        self.assertEqual(self.registry.active(),[])
        self.assertEqual(len(self.registry.history()),1)

    def test_failed_commit_keeps_invitation_and_does_not_activate_client(self):
        reply,_=self.enroll()
        with patch('guardlib.registry.atomic_file',side_effect=OSError('synthetic disk full')):
            with self.assertRaises(OSError):self.registry.confirm(reply)
        self.assertEqual(self.registry.active(),[])
        self.registry.confirm(reply)
        self.assertEqual(len(self.registry.active()),1)

    def test_expired_invitation_clock_rollback_and_changed_server_are_rejected(self):
        reply,_=self.enroll()
        self.clock=1900
        with self.assertRaises(ValueError):self.registry.confirm(reply)
        self.clock=1002
        with self.assertRaises(ValueError):self.registry.confirm(reply)
        self.clock=999
        with self.assertRaises(ValueError):self.registry.confirm(reply)
        self.registry.close()
        with self.assertRaises(ValueError):ClientRegistry(self.root,'foreign-server',10**12)

    def test_duplicate_identity_and_quota_rejected_without_erasing_history(self):
        reply,_=self.enroll();self.registry.confirm(reply)
        self.kw['pair_id']='pair-'+'c'*32
        raw=self.make();self.registry.offer(raw)
        reply,_=accept_invitation(raw,self.client,self.client_identity,now=1002)
        with self.assertRaises(ValueError):self.registry.confirm(reply)
        self.kw['quota_bytes']=10**12
        self.kw['pair_id']='pair-'+'d'*32
        with self.assertRaises(ValueError):self.registry.offer(self.make())
        self.assertEqual(len(self.registry.history()),1)

    def test_replaced_directory_and_symlink_state_are_refused(self):
        original=self.root/'registry.json'
        self.registry.close()
        other=self.root/'preserve';other.write_bytes(original.read_bytes())
        original.unlink();original.symlink_to(other)
        with self.assertRaises((ValueError,OSError,RuntimeError)):
            ClientRegistry(self.root,self.kw['receiver_id'],10**12)
        self.assertTrue(other.exists())

    def test_different_volume_or_network_cannot_mix_active_clients(self):
        reply,_=self.enroll();self.registry.confirm(reply)
        self.kw['pair_id']='pair-'+'d'*32
        self.kw['volume_uuid']='99999999-2222-4333-8444-555555555555'
        with self.assertRaises(ValueError):self.registry.offer(self.make())
        self.assertEqual(len(self.registry.active()),1)

    def test_saved_pair_fields_are_revalidated(self):
        reply,_=self.enroll();self.registry.confirm(reply)
        data=json.loads((self.root/'registry.json').read_text())
        pair=next(iter(data['clients'].values()))['pair']
        for field,value in [('client_address','10.0.0.2'),('label','\n'),('peer_wg_public','unexpected')]:
            old=pair[field];pair[field]=value
            with self.assertRaises(ValueError):self.registry._validate(data)
            pair[field]=old
