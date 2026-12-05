import os, tempfile, unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from guardlib.chunk_cleanup import retire_chunks
from guardlib.chunks import ChunkAssembly, chunk_digest
from guardlib.storage import ArchiveStore
from test_storage import archive_record


@unittest.skipUnless(os.name == 'posix', 'Retirement needs Linux descriptor/lock semantics')
class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data, self.record = archive_record()
        self.store = ArchiveStore(self.root, 'client-a', self.record['instance_sha256'],
                                  1024**3, 1024, private_staging=True)
        self.store.admit(self.record)
        with ChunkAssembly(self.store.incoming, self.record, chunk_bytes=4096,
                           check_volume=lambda:None) as assembly:
            for index in range(assembly.count):
                payload = self.data[index*4096:(index+1)*4096]
                assembly.accept(index, payload, chunk_digest(payload))
            self.path = assembly.complete()
            self.partial = assembly.partial
            self.journal = self.store.incoming / assembly._journal_name
        self.allowed = True
        self.healthy = True
        self.ingest()

    def ingest(self):
        self.store.receive(self.path, self.record)
        self.store.verify([self.record])

    @contextmanager
    def authorize(self):
        if not self.allowed:raise ValueError('lease expired')
        yield

    def volume(self):
        if not self.healthy:raise OSError('disk missing')

    def retire(self, authorize=None):
        return retire_chunks(self.store, self.record, check_volume=self.volume,
                             authorization=authorize or self.authorize, chunk_bytes=4096)

    def test_only_staging_removed_after_independent_verification_and_retry_is_safe(self):
        self.retire()
        self.assertFalse(any(path.exists() for path in (self.path,self.partial,self.journal)))
        self.store.verify([self.record])
        self.store.finish_transfer(self.record)
        self.retire()
        self.assertEqual(self.store.pinned_records(), [self.record])

    def test_corrupt_independent_archive_or_missing_volume_prevents_cleanup(self):
        final = self.store.archive/self.path.name
        with final.open('r+b') as handle:handle.write(b'X')
        with self.assertRaises(ValueError):self.retire()
        self.assertTrue(all(path.exists() for path in (self.path,self.partial,self.journal)))
        self.healthy = False
        with self.assertRaises(OSError):self.retire()

    def test_crash_after_each_unlink_resumes_without_recreating_data(self):
        original = os.unlink
        for fail_after in (1, 2):
            count = 0
            def interrupted(name, *args, **kwargs):
                nonlocal count
                original(name, *args, **kwargs)
                count += 1
                if count == fail_after:raise OSError('synthetic power failure')
            with patch('guardlib.chunk_cleanup.os.unlink', side_effect=interrupted):
                with self.assertRaises(OSError):self.retire()
            self.store.verify([self.record])
        self.retire()
        self.assertFalse(self.journal.exists())
        self.store.finish_transfer(self.record)

    def test_replaced_file_during_authorization_is_preserved(self):
        foreign = self.store.incoming/'foreign'
        foreign.write_bytes(b'preserve owner data')
        @contextmanager
        def replace():
            if foreign.exists():foreign.replace(self.path)
            yield
        with self.assertRaises(ValueError):self.retire(replace)
        self.assertEqual(self.path.read_bytes(), b'preserve owner data')
        self.assertTrue(self.partial.exists())

    def test_revocation_after_first_unlink_preserves_witness_and_retry(self):
        original = os.unlink
        def revoke(name, *args, **kwargs):
            original(name, *args, **kwargs)
            self.allowed = False
        with patch('guardlib.chunk_cleanup.os.unlink', side_effect=revoke):
            with self.assertRaises(ValueError):self.retire()
        self.assertFalse(self.path.exists())
        self.assertTrue(self.partial.exists() and self.journal.exists())
        self.allowed = True
        self.retire()
        self.store.verify([self.record])

    def test_foreign_or_missing_journal_never_authorizes_deletion(self):
        self.journal.unlink()
        with self.assertRaises(ValueError):self.retire()
        self.assertTrue(self.path.exists() and self.partial.exists())
