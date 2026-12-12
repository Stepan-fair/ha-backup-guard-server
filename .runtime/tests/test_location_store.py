import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_storage import archive_record, INSTANCE, basename
from guardlib.location_store import Location, LocationStore, locations
from guardlib.ha import GuardError


class Fake:
    def __init__(self):
        self.items=[dict(slug='ffffff01',name='Earlier',date='2026',location_attributes={
            'Archive':dict(protected=True,size_bytes=500),'.local':{}})]
        self.payload=None
        self.sent=0

    def http(self,method,path):
        assert (method,path)==('GET','/backups/info')
        return dict(backups=self.items)

    def send_archive(self,name,record,stream):
        assert name=='Archive'
        self.sent+=1
        self.payload=stream.read()
        self.items.append(dict(slug=record['slug'],name=record['name'],date=record['date'],
                               location_attributes={name:dict(protected=True,size_bytes=record['bytes'])}))

    def read_archive(self,name,slug):
        assert name=='Archive'
        return io.BytesIO(self.payload)


class LocationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.api=Fake()
        self.assertEqual(list(locations(self.api)),['Archive'])
        self.vol=Location(self.api,'Archive',locations(self.api)['Archive'])
        self.store=LocationStore(Path(tmp.name).resolve(),'pair-a',INSTANCE,self.vol,10**9,10**6,10**8)
        name='Backup Guard '+'a'*32
        self.data,self.record=archive_record(name=name)
        self.record['name']=name
        self.path=self.store.incoming/basename(self.record)
        self.path.write_bytes(self.data)
        self.path.chmod(0o600)
        os.link(self.path,self.path.with_name('.syncthing.'+self.path.name+'.tmp'))

    def test_roundtrip_and_replay(self):
        s,r=self.store,self.record
        s.admit(r)
        s.receive(self.path,r)
        s.receive(self.path,r)
        s.verify([r])
        self.assertEqual(self.api.sent,1)
        self.assertEqual(s.receipts(),[r])
        self.api.payload=b'x'+self.data[1:]
        with self.assertRaises(ValueError):s.verify([r])

    def test_wrong_volume(self):
        self.api.items=[]
        with self.assertRaises((ValueError,GuardError)):self.store.admit(self.record)
        self.assertEqual(self.api.sent,0)

    def test_collision(self):
        self.api.items.append(dict(self.api.items[0],slug=self.record['slug']))
        with self.assertRaises((ValueError,GuardError)):self.store.admit(self.record)
        self.assertEqual(self.api.sent,0)

    def test_no_receipt_for_bad_readback(self):
        self.store.admit(self.record)
        with patch.object(self.api,'read_archive',return_value=io.BytesIO(b'bad')):
            with self.assertRaises(ValueError):self.store.receive(self.path,self.record)
        self.assertEqual(self.store.receipts(),[])
        self.assertTrue(self.path.exists())

    def test_no_send_after_staging_change(self):
        self.store.admit(self.record)
        self.path.write_bytes(b'changed')
        with self.assertRaises(ValueError):self.store.receive(self.path,self.record)
        self.assertEqual(self.api.sent,0)

    def test_quota_and_local_reserve(self):
        with self.assertRaises(OSError):self.store.preflight(2*10**9)
        with patch('shutil.disk_usage',return_value=type('Disk',(),{'free':1})()):
            with self.assertRaises(OSError):self.store.preflight(1000)

    def test_ambiguous_upload_is_not_replayed(self):
        self.store.admit(self.record)
        with patch.object(self.api,'send_archive',side_effect=TimeoutError) as send:
            with self.assertRaises(TimeoutError):self.store.receive(self.path,self.record)
            with self.assertRaises((ValueError,GuardError)):self.store.receive(self.path,self.record)
            self.assertEqual(send.call_count,1)
            self.assertFalse(self.store.receipts())

    def test_upload_path_is_scoped_and_headers_are_bounded(self):
        from guardlib.ha import LocalAPI
        api=LocalAPI('fixture')
        with patch('http.client.HTTPConnection') as conn:
            with self.assertRaises(GuardError):
                api.send_archive('bad&location=.local',self.record,io.BytesIO(self.data))
            conn.assert_not_called()
            client=conn.return_value
            response=client.getresponse.return_value
            response.status=200
            response.read.return_value=b'{"result":"ok","data":{"slug":"0123abcd"}}'
            api.send_archive('Archive',self.record,io.BytesIO(self.data))
            method,path=client.putrequest.call_args.args
            self.assertEqual(method,'POST')
            self.assertRegex(path,r'^/backups/new/upload\?location=Archive&filename=guard-[a-f0-9]{48}\.tar$')
            headers=dict(c.args for c in client.putheader.call_args_list)
            body=b''.join(c.args[0] for c in client.send.call_args_list)
            self.assertEqual(len(body),int(headers['Content-Length']))
            self.assertIn(self.data,body)
