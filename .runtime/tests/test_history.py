import os,tempfile,unittest,hashlib
from pathlib import Path
from unittest.mock import Mock
from guardlib.storage import ArchiveStore
from guardlib.history import historical_stores
from test_storage import archive_record,INSTANCE,ingest

@unittest.skipUnless(os.name=='posix','Native historical vaults')
class HistoryTests(unittest.TestCase):
    def test_fresh_server_discovers_old_archives_without_writing_or_restoring_authority(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp);old=base/('server-'+'a'*32);old.mkdir(mode=0o700)
            current=base/('server-'+'b'*32);current.mkdir(mode=0o700)
            store=ArchiveStore(old,'pair-test',INSTANCE,10**9,1024,private_staging=True)
            payload,record=archive_record();ingest(store,payload,record)
            def snapshot():return {str(p.relative_to(base)):hashlib.sha256(p.read_bytes()).hexdigest()
                                  for p in base.rglob('*') if p.is_file()}
            before=snapshot()
            stores,labels,errors=historical_stores(current,Mock(),dict(budget_bytes=10**9,reserve_bytes=1024,timezone='UTC'))
            self.assertEqual(errors,0);self.assertEqual(len(stores),1)
            recovered=next(iter(stores.values()));self.assertEqual(recovered.receipts(),[record])
            with recovered.open_verified(record) as (stream,check):
                self.assertEqual(stream.read(),payload);check()
            with self.assertRaises(ValueError):recovered.admit(record)
            self.assertEqual(snapshot(),before)
