import os,tempfile,unittest
from pathlib import Path
from guardlib.pinned_tree import PinnedTree,check_path
from guardlib.storage import ArchiveStore
from test_storage import archive_record,INSTANCE

@unittest.skipUnless(os.name=='posix','Linux descriptor anchors')
class PinnedTreeTests(unittest.TestCase):
    def test_replaced_visible_root_never_receives_any_vault_write(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)/'disk';root.mkdir();fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            tree=PinnedTree(fd);os.close(fd)
            try:
                root.rename(Path(temp)/'detached');root.mkdir()
                vault=tree.private(('.backup-guard-v1','server-test'),os.geteuid(),os.getegid())
                store=ArchiveStore(vault,'client-a',INSTANCE,10**9,0,private_staging=True)
                raw,record=archive_record();store.admit(record)
                path=store.incoming/(record['slug']+'-'+record['sha256']+'.tar')
                path.write_bytes(raw);store.receive(path,record);store.verify([record])
                self.assertEqual(list(root.iterdir()),[])
                self.assertEqual(store.receipts(),[record])
                alias=vault/'alias';alias.symlink_to(root,target_is_directory=True)
                with self.assertRaises((ValueError,OSError)):check_path(alias)
            finally:tree.close()
            with self.assertRaises(ValueError):check_path(vault)
