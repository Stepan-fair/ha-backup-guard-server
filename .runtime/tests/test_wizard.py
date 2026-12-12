import json
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch
from guardlib.admin import Admin
from guardlib.configuration import initial
from guardlib.ha import GuardError
from guardlib.policy import validate_policy, DEFAULT_POLICY
from guardlib.service import SourceWorker,ReceiverWorker
from guardlib.storage import _calendar
from test_admin import MemoryConfig


class WizardTests(unittest.TestCase):
    def test_calendar_has_no_duplicate_files(self):
        day=datetime(2026,1,1,tzinfo=timezone.utc)
        rows=[dict(date=(day+timedelta(days=i)).isoformat(),slug=str(i)) for i in range(365)]
        self.assertEqual(len(set(_calendar(rows[:1],timezone.utc,3).values())),1)
        plan=_calendar(rows,timezone.utc,3)
        for key,count in [('latest',3),('weekly',4),('monthly',3),('quarterly',4)]:
            group=[s for k,s in plan.items() if k.startswith(key)]
            self.assertEqual(len(group),count)
            if key=='weekly':self.assertTrue(all((day+timedelta(days=int(s))).weekday()==0 for s in group))
            if key in ('monthly','quarterly'):self.assertTrue(all((day+timedelta(days=int(s))).day==1 for s in group))
        self.assertEqual(_calendar(rows),_calendar(rows,timezone.utc,2))
        self.assertLessEqual(len(set(plan.values())),14)

    def test_limits_strict(self):
        for bad in [dict(hold=True,enable_pruning=True),dict(hold=1),dict(keep_local=4)]:
            with self.assertRaises(ValueError):validate_policy(dict(DEFAULT_POLICY,**bad))
        validate_policy(dict(DEFAULT_POLICY,keep_local=3))
        validate_policy(dict(DEFAULT_POLICY,hold=True))

    def test_fourteenth_blocks_without_deletion(self):
        j=Mock()
        st=dict(wall=0,owned=[{}]*14)
        j.get.side_effect=st.get
        w=SourceWorker(j,Mock(),Mock(),Mock(),instance='a'*64,max_bytes=10**9,creation=True,
                       acceptance=Mock(),policy=dict(DEFAULT_POLICY,hold=True))
        self.assertEqual(w.tick(manual=True),'local_limit')
        w.ha.delete_local.assert_not_called()
        w.ha.create_exact_job.assert_not_called()

    def test_append_only_needs_matching_server(self):
        from guardlib.location_store import LocationStore
        for location in [True,False]:
            store=Mock(spec=LocationStore) if location else Mock()
            store.pinned_records.return_value=[]
            j=Mock()
            j.get.return_value=None
            w=ReceiverWorker(j,store,Mock(),Mock(),1000,Mock())
            plan=dict(max_bytes=1000,owned=[],hold=True)
            if location:
                self.assertEqual(w._handle('READY',plan,None),plan)
                store.pin_identities.assert_called_once_with([])
                for op in ('FINAL','RELEASE'):
                    with self.assertRaises(GuardError):w._handle(op,{},None)
            else:
                with self.assertRaises(GuardError):w._handle('READY',plan,None)
                store.preflight.assert_not_called()

    def test_health_is_allowlisted(self):
        cfg=MemoryConfig(initial('client'))
        ha=Mock()
        ha.config.return_value='private-dummy'
        ha.readiness.return_value={'encrypted':True,'scope':True,'schedule':True,'retention':True}
        admin=Admin(cfg,{},Mock(),ha,threading.Event())
        with patch('guardlib.admin.shutil.disk_usage',return_value=Mock(free=100*10**9)):
            result=admin.action('a'*32,dict(action='diagnose'))
        self.assertIn('checks',result)
        self.assertNotIn('private-dummy',json.dumps(result))
        self.assertIn('guide',admin.status())
        ha.create_exact_job.assert_not_called()

    def test_quick_start_requires_confirmation(self):
        cfg=MemoryConfig(initial('client'))
        admin=Admin(cfg,{},Mock(),Mock(),threading.Event())
        body=dict(action='quick_start',timezone='UTC',recovery_saved=False,automatic=True)
        with self.assertRaises(GuardError):admin.action('a'*32,body)
        self.assertIsNone(cfg.get()['enrollment'])
        with patch('guardlib.admin.shutil.disk_usage',return_value=Mock(free=100*10**9)):
            admin.ha.config.return_value='synthetic'
            admin.ha.expected_components.return_value=['homeassistant']
            admin.ha.historical_inventory.return_value={}
            admin.action('a'*32,dict(body,recovery_saved=True))
        self.assertTrue(cfg.get()['policy']['enable_creation'])
        self.assertFalse(cfg.get()['policy']['enable_pruning'])
        self.assertTrue(admin.busy)
        with self.assertRaises(GuardError):admin.action('a'*32,dict(body,recovery_saved=True))
        self.assertEqual(admin.tasks.qsize(),1)

    def test_verify_fourteen_but_never_final_fourteen(self):
        from guardlib.service import _job_args
        from test_storage import archive_record, INSTANCE
        recs=[archive_record(slug=f'{i:08x}')[1] for i in range(14)]
        challenge='a'*32
        _job_args('VERIFY',dict(records=recs,challenge=challenge),INSTANCE)
        _job_args('READY',dict(owned=recs[:-1],max_bytes=1000,hold=True),INSTANCE)
        for op,body in [('FINAL',dict(records=recs,challenge=challenge,verification_id='b'*32)),
                        ('READY',dict(owned=recs,max_bytes=1000,hold=True)),
                        ('READY',dict(owned=recs[:-1],max_bytes=1000))]:
            with self.assertRaises(GuardError):_job_args(op,body,INSTANCE)

    def test_readiness_does_not_disclose_a_key(self):
        import test_ha
        from guardlib.ha import HomeAssistant
        import copy
        c=copy.deepcopy(test_ha.CONFIG)
        api=HomeAssistant(lambda _:dict(config=c),Mock())
        self.assertEqual(list(api.readiness().values()),[True]*4)
        c['schedule']['recurrence']='daily'
        self.assertFalse(api.readiness()['schedule'])
        with self.assertRaises(GuardError):api.config()
        self.assertNotIn(c['create_backup']['password'],str(api.readiness()))

    def test_ui_provides_diagnostics_transfer_and_recovery(self):
        from pathlib import Path
        web=Path(__file__).resolve().parents[1]/'guardlib'/'web'
        js=(web/'app.js').read_text('utf-8')
        page=(web/'index.html').read_text('utf-8')
        for feature in ('Скачать отчёт','Сохранить код в файл','profile','quick_start','guide'):
            self.assertIn(feature,js)
        self.assertIn('Восстановление',page)
        for forbidden in ('innerHTML','eval(','localStorage','sessionStorage'):
            self.assertNotIn(forbidden,js)

    def test_expanded_profile_keeps_four_pins_and_rotates(self):
        import tempfile
        from pathlib import Path
        from test_storage import archive_record,ingest,INSTANCE,ArchiveStore
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        store=ArchiveStore(root,'example',INSTANCE,10**9,1024,profile=3)
        records=[]
        for i in range(1,7):
            data,record=archive_record(f'{i:08x}',f'2026-06-0{i}T05:00:00+00:00')
            ingest(store,data,record)
            records.append(record)
            if i>=4:
                self.assertEqual(len(store.pinned_records()),4)
                old=records[i-4]
                store.release(old['slug'],old['sha256'])
                store.prune(True)
        self.assertEqual([r['slug'] for r in store.receipts()],[f'{i:08x}' for i in (1,4,5,6)])
        store.verify(store.receipts())

    def test_existing_pair_upgrade_does_not_change_permissions(self):
        from guardlib.configuration import Configuration
        from guardlib.pairing import accept_invitation
        import test_pairing,tempfile
        from pathlib import Path
        f=test_pairing.PairingTests()
        f.setUp()
        raw=f.make()
        reply,pair=accept_invitation(raw,f.client,f.client_identity,now=1001)
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg=Configuration(root,'client')
        job=dict(name='Backup Guard '+'a'*32,started='2026-01-01T05:00:00+00:00',
                 instance_sha256='1'*64,components=['homeassistant','ssl'],key_sha256='e'*64)
        cfg.update(pair=pair,pair_response=reply.decode(),enrollment=dict(job=job,instance_sha256='1'*64),
                   policy=dict(DEFAULT_POLICY,enable_creation=True),recovery_sha256='e'*64)
        old=cfg.get()
        del old['policy']['hold']
        (root/'configuration.json').write_text(json.dumps(old))
        current=Configuration(root,'client')
        self.assertEqual(current.get(),cfg.get())
        self.assertFalse(current.get()['policy']['hold'])
        self.assertFalse(current.get()['policy']['enable_pruning'])

    def test_location_hold_stops_before_fifteenth(self):
        import test_location_store
        from test_storage import archive_record,basename,INSTANCE
        from guardlib.location_store import LocationStore,Location,locations
        from pathlib import Path
        import tempfile,os
        api=test_location_store.Fake()
        api.payloads={}
        import io
        api.read_archive=lambda name,slug:io.BytesIO(api.payloads[slug])
        vol=Location(api,'Archive',locations(api)['Archive'])
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        records=[]
        for i in range(1,15):
            store=LocationStore(root,'site',INSTANCE,vol,10**9,10**6,10**8)
            j=Mock()
            j.get.return_value=None
            w=ReceiverWorker(j,store,vol,Mock(),10**6,Mock())
            plan=dict(max_bytes=10**6,owned=list(records),hold=True)
            self.assertEqual(w._handle('READY',plan,None),plan)
            body,r=archive_record(f'{i:08x}',f'2027-01-{i:02}T00:00:00+00:00',name='Backup Guard '+f'{i:032x}')
            r['name']='Backup Guard '+f'{i:032x}'
            api.payloads[r['slug']]=body
            path=store.incoming/basename(r)
            path.write_bytes(body)
            path.chmod(0o600)
            link=path.with_name('.syncthing.'+path.name+'.tmp')
            os.link(path,link)
            store.admit(r)
            store.receive(path,r)
            link.unlink()
            path.unlink()
            store.finish_transfer(r)
            records.append(r)
        self.assertEqual(store.receipts(),records)
        store.verify(records)
        with self.assertRaises(GuardError):
            w._handle('READY',dict(max_bytes=10**6,owned=records,hold=True),None)
        self.assertEqual(api.sent,14)
        api.payloads[records[0]['slug']]=b'bad'
        with self.assertRaises(ValueError):store.verify(records)
        self.assertEqual(store.receipts(),records)
