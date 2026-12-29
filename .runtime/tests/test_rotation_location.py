import io
import tempfile
import unittest
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest.mock import Mock
from guardlib.ha import GuardError, LocalAPI
from guardlib.location_store import Location, LocationStore, locations
from guardlib.service import ReceiverWorker
from test_location_store import Fake
from test_storage import archive_record, INSTANCE


class Retention(unittest.TestCase):
    def setUp(self):
        self.api = Fake()
        self.api.items[0]['date']='2025-01-01T00:00:00+00:00'
        self.payload={}
        self.api.read_archive=lambda name,slug:io.BytesIO(self.payload[slug])
        self.api.delete_archive=self.drop
        self.api.deletes=[]
        self.vol=Location(self.api,'Archive',locations(self.api)['Archive'])
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.open=lambda:LocationStore(root,'peer',INSTANCE,self.vol,10**9,10**6,10**8)
        self.store=self.open()
        self.rows=[]
        for i in range(1,6):
            name='Backup Guard '+f'{i:032x}'
            data,r=archive_record(f'{i:08x}',f'2027-02-{i:02}T00:00:00+00:00',name=name)
            r['name']=name
            self.rows.append(r)
            self.payload[r['slug']]=data
            self.api.send_archive('Archive',r,io.BytesIO(data))
        self.store._save(ready=self.rows)
        self.a,self.b,self.c,self.d,self.e=self.rows

    def drop(self,name,r,authorize):
        self.assertEqual(name,'Archive')
        with authorize():
            self.api.deletes.append(r['slug'])
            self.api.items[:]=[x for x in self.api.items if x['slug']!=r['slug']]

    def release(self,r):
        self.store.release(r['slug'],r['sha256'],authorization=nullcontext)
        self.store.prune(enabled=True,authorization=nullcontext)

    def test_calendar_and_siblings_survive_restart_and_duplicate_release(self):
        for r in self.rows[:3]:
            self.release(r)
            self.store=self.open()
            self.release(r)
        self.assertEqual(self.store.pinned_records(),[self.d,self.e])
        self.assertEqual(self.store.receipts(),[self.a,self.d,self.e])
        self.assertEqual(self.api.deletes,[self.b['slug'],self.c['slug']])
        self.assertEqual(self.api.items[0]['name'],'Earlier')

    def test_corrupted_survivor_blocks(self):
        self.release(self.a)
        self.payload[self.e['slug']]=b'bad'
        with self.assertRaises((ValueError,GuardError)):self.release(self.b)
        self.assertFalse(self.api.deletes)

    def test_no_prune_for_disappeared_anchor_or_replaced_archive(self):
        self.release(self.a)
        self.api.items[2]['name']='changed'
        with self.assertRaises((ValueError,GuardError)):self.release(self.b)
        self.api.items.pop(0)
        with self.assertRaises((ValueError,GuardError)):self.release(self.b)
        self.assertFalse(self.api.deletes)

    def test_unknown_outcome_after_delete_reconciles_without_second_delete(self):
        self.release(self.a)
        def lost(*args):
            self.drop(*args)
            raise TimeoutError()
        self.api.delete_archive=lost
        with self.assertRaises(TimeoutError):self.release(self.b)
        self.store=self.open()
        self.release(self.b)
        self.assertEqual(self.api.deletes,[self.b['slug']])
        self.assertNotIn(self.b,self.store.receipts())

    def test_incomplete_upload_or_out_of_order_release_blocks(self):
        with self.assertRaises((ValueError,GuardError)):self.release(self.e)
        self.store._save(pending=self.e)
        with self.assertRaises((ValueError,GuardError)):self.release(self.a)
        self.assertFalse(self.api.deletes)

    def test_fence_required(self):
        @contextmanager
        def denied():
            raise ValueError('lease lost')
            yield
        with self.assertRaises(ValueError):
            self.store.release(self.a['slug'],self.a['sha256'],authorization=denied)
        self.assertEqual(self.store.pinned_records(),self.rows)

    def test_location_route_narrow(self):
        api=LocalAPI('secret')
        for loc in ('.local','../Archive','', 'Archive&x'):
            with self.assertRaises(GuardError):api.delete_archive(loc,self.a,nullcontext)
        with self.assertRaises(GuardError):api.http('DELETE','/backups/'+self.a['slug'],{'location':['Archive']},authorize=lambda:None)

    def test_no_final_without_restore_or_survivors(self):
        self.store._save(ready=self.rows[:3])
        j=Mock()
        j.get.return_value=None
        worker=ReceiverWorker(j,self.store,self.vol,Mock(),10**6,lambda rows:None)
        def proof(rows):
            p=worker.handle('VERIFY',dict(records=rows,challenge='a'*32))
            return dict(records=rows,challenge='b'*32,verification_id=p['verification_id'])
        with self.assertRaises(GuardError):worker.handle('FINAL',proof(self.rows[:3]))
        worker.acceptance=lambda rows:'restore_accepted'
        worker.handle('FINAL',proof(self.rows[:3]))
        worker.keep_local=1
        self.store._save(ready=[self.a])
        with self.assertRaises(GuardError):worker.handle('FINAL',proof([self.a]))


    def test_scoped_supervisor_delete_on_verified_location(self):
        api=LocalAPI('test')
        row=self.api.items[1]
        api.http=Mock(return_value=row)
        @contextmanager
        def request(method,path,body,cb):
            self.assertEqual((method,path,body),('DELETE','/backups/'+self.a['slug'],{'location':['Archive']}))
            cb()
            yield io.BytesIO(b'{"result":"ok","data":{}}')
        api._request=request
        api.delete_archive('Archive',self.a,nullcontext)
        row['location_attributes']['.local']={}
        with self.assertRaises(GuardError):api.delete_archive('Archive',self.a,nullcontext)

    def test_migration_of_five_signed_pins_requires_explicit_drain(self):
        from guardlib.service import _job_args
        j=Mock()
        j.get.return_value=None
        worker=ReceiverWorker(j,self.store,self.vol,Mock(),10**6,lambda rows:'restore_accepted')
        p=worker.handle('VERIFY',dict(records=self.rows,challenge='a'*32))
        req=dict(records=self.rows,challenge='b'*32,verification_id=p['verification_id'])
        with self.assertRaises(GuardError):_job_args('FINAL',req,INSTANCE)
        req['drain']=True
        _job_args('FINAL',req,INSTANCE)
        worker.handle('FINAL',req)
        j.get.side_effect=lambda k:dict(record=self.a,challenge='b'*32) if k=='release' else None
        worker.handle('RELEASE',dict(record=self.a,challenge='b'*32),authorization=nullcontext)
        self.assertEqual(self.store.pinned_records(),self.rows[1:])


    def test_signed_pair_drains_then_accepts_next_day(self):
        from guardlib import state,service
        from guardlib.approval import RestoreApproval,make_approval
        import hashlib
        roots=[]
        for _ in range(2):
            roots.append(Path(self.enterContext(tempfile.TemporaryDirectory())))
        cj,sj=[self.enterContext(state.Journal(r,'')) for r in roots]
        scope=dict(pair_id="peer",source_instance=INSTANCE,receiver_id="receiver",
                   volume_uuid="archive",epoch=cj.epoch)
        key=hashlib.sha256(b"example-only").hexdigest()
        ca=RestoreApproval(roots[0],cj.signer.public_key,scope,lambda:key)
        sa=RestoreApproval(roots[1],cj.signer.public_key,scope)
        proof=make_approval(cj.signer,scope,self.e,key)
        for obj in [ca,sa]:obj.install(proof,self.rows,lambda r:self.store.verify([r]))
        receiver=service.ReceiverChannel(sj,scope,cj.signer.public_key)
        worker=ReceiverWorker(sj,self.store,self.vol,Mock(),10**6,sa)
        ch=service.SourceChannel(cj,scope,sj.signer.public_key,
            lambda lane,raw,_:receiver.respond(lane,raw,worker.handle))
        ch.heartbeat()
        api=Mock()
        api.config.return_value='example-only'
        records=list(self.rows)
        api.local_inventory.side_effect=lambda:list(records)
        api.find_job.side_effect=lambda job,**kw:next(r for r in records if r['name']==job['name'])
        def delete(job,r,authorize):
            self.assertEqual(r,records[0])
            authorize()
            records.pop(0)
        api.delete_local.side_effect=delete
        api.expected_components.return_value=['homeassistant','ssl']
        api.create_exact_job.return_value='a'*32
        cj.put(owned=[dict(job=dict(name=r['name'],key_sha256=key),record=r) for r in records])
        files=Mock()
        files.absent.side_effect=lambda r:r not in records
        src=service.SourceWorker(cj,api,ch,files,instance=INSTANCE,max_bytes=10**6,creation=True,
                                 pruning=True,acceptance=ca,wall=lambda:1800000000)
        for count in (4,3,2):
            self.assertEqual(src.tick(),'HDD_readback')
            self.assertEqual(len(records),count)
            self.assertEqual(records,self.store.pinned_records())
        self.assertEqual([self.a,self.d,self.e],self.store.receipts())
        self.assertEqual(src.tick(manual=True),'creating')
        self.assertEqual(api.create_exact_job.call_count,1)
