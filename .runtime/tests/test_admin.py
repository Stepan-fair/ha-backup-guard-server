from copy import deepcopy
from datetime import datetime,timezone
import json,threading,unittest
from unittest.mock import Mock
from guardlib.admin import Admin
from guardlib.configuration import initial
from guardlib.network import validate_network
from guardlib.pairing import invitation,confirm_response
from guardlib.protocol import Signer
from test_transport import DEVICE,PEER


class MemoryConfig:
    def __init__(self,value):self.value=deepcopy(value)
    def get(self):return deepcopy(self.value)
    def update(self,**changes):self.value.update(deepcopy(changes))


class AdminTests(unittest.TestCase):
    def test_expired_pair_can_restart_onboarding_without_reusing_authority(self):
        admin,config,_=self.client()
        config.value['enrollment']['job']['key_sha256']='2'*64
        old=config.get();admin.runtime=Mock();admin.runtime.peers={}
        admin.action('a'*32,dict(action='reset_client',confirmed=True,fresh=True,recovery_saved=True))
        current=config.get()
        self.assertNotEqual(current['journal_id'],old['journal_id'])
        self.assertIsNone(current['pair']);self.assertIsNone(current['enrollment'])
        self.assertFalse(current['policy']['enable_pruning']);self.assertFalse(current['policy']['enable_creation'])
        self.assertTrue(admin.configuration_changed)
        admin.ha.create_exact_job.assert_not_called();admin.ha.delete_local.assert_not_called()
        with self.assertRaises(RuntimeError):admin.action('a'*32,{'action':'refresh'})
    def test_failed_disk_inventory_keeps_status_and_other_clients_visible(self):
        c=initial('server');c['server']=dict(mount='ArchiveDisk',budget_bytes=10**12,network={'mode':'direct'})
        a=Admin(MemoryConfig(c),{},Mock(),Mock(),threading.Event(),registry=Mock())
        a.registry.history.return_value={x:dict(pair={'label':x},revoked=True) for x in ('first','second')}
        bad=Mock();bad.receipts.side_effect=OSError('synthetic disconnected disk')
        good=Mock();good.receipts.return_value=[dict(date='2026-12-05',slug='abcd1234',sha256='a'*64)]
        a.stores={'first':bad,'second':good}
        state=a.status()
        self.assertEqual(len(state['clients']),2)
        self.assertIn('prepare_download',[f['action'] for f in state['forms']])
        self.assertNotIn('synthetic',json.dumps(state))
        self.assertIn('недоступ',state['clients'][0]['message'].lower())
    def client(self):
        value=initial('client')
        value['enrollment']=dict(instance_sha256='1'*64,job={'synthetic':True})
        value['recovery_sha256']='2'*64
        config=MemoryConfig(value);signer=Signer.generate()
        journal=Mock(signer=signer,epoch='a'*32)
        ha=Mock();ha.find_job.return_value={'bytes':1024}
        admin=Admin(config,dict(device_id=PEER,wg_public=None),Mock(),ha,threading.Event(),journal=journal)
        return admin,config,signer

    def test_pair_response_can_be_retrieved_after_lost_http_response(self):
        admin,config,signer=self.client();server=Signer.generate();now=int(datetime.now(timezone.utc).timestamp())
        raw=invitation(server,dict(public_key=server.public_key,device_id=DEVICE,wg_public=None),
            validate_network({'mode':'direct','server_host':'backup.example.org'},'server'),
            pair_id='pair-'+'b'*32,receiver_id='server-'+'c'*32,
            volume_uuid='11111111-2222-4333-8444-555555555555',label='Test client',
            quota_bytes=100*10**9,max_backup_bytes=32*10**9,now=now)
        result=admin.action('a'*32,dict(action='pair',code=raw.decode()))
        reopened=Admin(config,admin.identity,Mock(),admin.ha,threading.Event(),journal=admin.journal)
        again=reopened.action('a'*32,{'action':'pair_response'})
        self.assertEqual(again['code'],result['code'])
        confirmed=confirm_response(raw,again['code'].encode(),server.public_key,now=now)
        self.assertEqual(confirmed['peer_public_key'],signer.public_key)
        state=json.dumps(reopened.status())
        self.assertNotIn(result['code'],state)
        self.assertNotIn(config.value['recovery_sha256'],state)
        self.assertIn('pair_response',state)

    def test_failed_configuration_write_never_returns_pair_response(self):
        admin,config,signer=self.client()
        config.update=Mock(side_effect=OSError('synthetic full'))
        # Schema rejection must also precede all persistence/long-running actions.
        with self.assertRaises(ValueError):admin.action('a'*32,{'action':'pair','code':'{}','extra':True})
        config.update.assert_not_called();admin.ha.create_exact_job.assert_not_called()

    def test_unknown_actions_and_unchecked_recovery_never_create_backup(self):
        admin,config,signer=self.client();config.value['enrollment']=None
        for body in ({'action':'prepare','recovery_saved':False},{'action':'unknown'},
                     {'action':'prepare','recovery_saved':True,'extra':'value'}):
            with self.assertRaises((ValueError,RuntimeError)):admin.action('a'*32,body)
        admin.ha.create_exact_job.assert_not_called()
