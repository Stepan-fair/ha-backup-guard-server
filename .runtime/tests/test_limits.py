import unittest
from guardlib.pairing import accept_invitation,confirm_response
from guardlib.protocol import Signer
import test_pairing


class LimitTests(unittest.TestCase):
    def setUp(self):
        fixture=test_pairing.PairingTests()
        fixture.setUp()
        raw=fixture.make()
        reply,self.client=accept_invitation(raw,fixture.client,fixture.client_identity,now=1001)
        self.signer=fixture.server
        self.server=confirm_response(raw,reply,self.signer.public_key,now=1002)

    def test_admin_changes_both_sides_without_repairing(self):
        import threading
        from unittest.mock import Mock
        from guardlib.admin import Admin
        from guardlib.configuration import initial
        from test_admin import MemoryConfig
        from types import SimpleNamespace
        pid=self.client['binding']['pair_id']
        sc=initial('server')
        sc['server']=dict(mount='ArchiveDisk',budget_bytes=10**12,network={'mode':'direct'},backend='location')
        reg=Mock()
        reg.history.return_value={pid:dict(pair=self.server,revoked=False)}
        sa=Admin(MemoryConfig(sc),{},Mock(),Mock(),threading.Event(),registry=reg)
        journal=Mock(signer=self.signer)
        journal.get.return_value=None
        sa.runtime=SimpleNamespace(peers={pid:dict(journal=journal,worker=SimpleNamespace(work_lock=threading.Lock()))},progress=lambda _:None)
        self.assertIn('raise_limit',[item['action'] for item in sa.status()['forms']])
        body=sa.action('a'*32,dict(action='raise_limit',pair_id=pid,max_gb=20))
        reg.raise_maximum.assert_called_once_with(pid,20*10**9)
        cc=initial('client');cc['pair']=self.client;cc['enrollment']=dict(instance_sha256='1'*64)
        cc['policy']['max_backup_bytes']=10**10
        cfg=MemoryConfig(cc)
        ca=Admin(cfg,{},Mock(),Mock(),threading.Event(),journal=journal)
        ca.action('a'*32,dict(action='settings'))
        self.assertIn('apply_limit',[item['action'] for item in ca.status()['forms']])
        ca.action('a'*32,dict(action='apply_limit',code=body['code'],max_gb=20))
        self.assertEqual(cfg.get(),dict(cc,pair=dict(self.client,max_backup_bytes=20*10**9),
                                        policy=dict(cc['policy'],max_backup_bytes=20*10**9)))
        self.assertNotIn(body['code'],str(ca.status()))

    def test_client_explains_remaining_space_and_size(self):
        import threading
        from unittest.mock import Mock
        from guardlib.admin import Admin
        from guardlib.configuration import initial
        from test_admin import MemoryConfig
        from types import SimpleNamespace
        cfg=initial('client')
        cfg['pair']=self.client
        cfg['enrollment']=dict(instance_sha256='1'*64)
        cfg['policy'].update(max_backup_bytes=10**10,enable_pruning=False)
        j=Mock()
        items=[dict(record=dict(bytes=8*10**9,date='2026-01-01',slug='12345678',sha256='a'*64))]
        j.get.side_effect=dict(owned=items).get
        ca=Admin(MemoryConfig(cfg),{},Mock(),Mock(),threading.Event(),journal=j)
        ca.runtime=SimpleNamespace(peers={self.client['binding']['pair_id']:dict(journal=j)},progress=lambda _:None)
        msg=ca.status()['message']
        self.assertIn('80%',msg)
        self.assertIn('До остановки без удаления осталось заданий: 2',msg)
        items[0]['record']['bytes']-=1
        self.assertNotIn('80%',ca.status()['message'])

    def test_raise_without_repair(self):
        from guardlib.limits import issue,apply
        code=issue(self.signer,self.server,20*10**9,1003)
        new=apply(self.client,code,1004)
        self.assertEqual(new,dict(self.client,max_backup_bytes=20*10**9))
        self.assertEqual(self.client['max_backup_bytes'],10**10)
        self.assertEqual(apply(new,code,1004),new)

    def test_wrong_pair_forgery_expiry_and_downgrade(self):
        from guardlib.limits import issue,apply
        code=issue(self.signer,self.server,20*10**9,1003)
        other=dict(self.client,binding=dict(self.client['binding'],epoch='f'*32))
        for pair,now in ((other,1004),(self.client,2004),(self.client,1002),
                         (dict(self.client,max_backup_bytes=21*10**9),1005)):
            with self.assertRaises(ValueError):apply(pair,code,now)
        with self.assertRaises(ValueError):issue(Signer.generate(),self.server,20*10**9,1003)
        for size in (True,9*10**9,51*10**9):
            with self.assertRaises(ValueError):issue(self.signer,self.server,size,1003)
        with self.assertRaises(ValueError):apply(self.client,code.replace('20000000000','21000000000'),1004)
