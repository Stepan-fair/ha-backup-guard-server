import errno,os,tempfile,unittest
from pathlib import Path
from guardlib.storage import ArchiveStore
from test_storage import archive_record,ingest,INSTANCE,OTHER_INSTANCE


@unittest.skipUnless(os.name=='posix','Capacity tests require Linux')
class ClientQuotaTests(unittest.TestCase):
    def setUp(self):self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))

    def store(self,source='client-a',instance=INSTANCE,limit=40000):
        return ArchiveStore(self.root,source,instance,1024**3,1024,
                            private_staging=True,client_budget_bytes=limit)

    def test_one_client_cannot_consume_another_clients_allocation(self):
        a=self.store(limit=15000)
        b=self.store('client-b',OTHER_INSTANCE,limit=100000)
        payload,record=archive_record()
        with self.assertRaises(OSError) as caught:a.admit(record)
        self.assertEqual(caught.exception.errno,errno.ENOSPC)
        other=dict(record,instance_sha256=OTHER_INSTANCE)
        b.admit(other)
        self.assertEqual(a.receipts(),[])

    def test_completed_and_unmanaged_bytes_count_and_history_is_preserved(self):
        a=self.store(limit=100000)
        payload,record=archive_record()
        ingest(a,payload,record)
        extra=a.incoming/'owner-file'
        extra.write_bytes(b'X'*80000)
        with self.assertRaises(OSError):a.preflight(10000)
        self.assertEqual(a.receipts(),[record])
        self.assertEqual(extra.stat().st_size,80000)

    def test_quota_change_does_not_delete_already_verified_archives(self):
        a=self.store(limit=100000)
        payload,record=archive_record();ingest(a,payload,record)
        a=self.store(limit=1000)
        with self.assertRaises(OSError):a.preflight(1000)
        a.verify([record])
        self.assertEqual(a.receipts(),[record])
