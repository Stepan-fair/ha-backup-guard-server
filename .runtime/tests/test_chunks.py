import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from guardlib.chunks import ChunkAssembly, chunk_digest


def record(data):
    return {'slug':'a1234567','date':'2026-01-05T05:00:00+00:00','bytes':len(data),
            'sha256':hashlib.sha256(data).hexdigest(),'instance_sha256':'1'*64,
            'components':['homeassistant','ssl'],'type':'partial','name':'Synthetic system backup'}


@unittest.skipUnless(os.name == 'posix', 'Directory FD and fsync require Linux')
class ChunkTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.data=b'0123456789abcdef'*1024
        self.record=record(self.data)
        self.chunk=4096

    def tearDown(self):
        self.tmp.cleanup()

    def create(self, check=lambda:None):
        return ChunkAssembly(self.root,self.record,chunk_bytes=self.chunk,check_volume=check)

    def test_partial_initial_header_is_resumed_without_accepting_other_header(self):
        write=os.pwrite
        def partial(fd,data,offset):
            write(fd,data[:29],offset);raise OSError('synthetic full')
        with patch('guardlib.chunks.os.pwrite',partial):
            with self.assertRaises(OSError):self.create()
        with self.create() as assembly:
            self.assertEqual(assembly.next_index,0)
            assembly.accept(0,self.data[:4096],chunk_digest(self.data[:4096]))

    def test_resume_duplicate_and_final_independent_hash(self):
        with self.create() as assembly:
            assembly.accept(0,self.data[:self.chunk],chunk_digest(self.data[:self.chunk]))
        with self.create() as assembly:
            self.assertEqual(assembly.next_index,1)
            assembly.accept(0,self.data[:self.chunk],chunk_digest(self.data[:self.chunk]))
            for index in range(1,4):
                payload=self.data[index*self.chunk:(index+1)*self.chunk]
                assembly.accept(index,payload,chunk_digest(payload))
            path=assembly.complete()
            self.assertEqual(path.read_bytes(),self.data)
            self.assertEqual(assembly.complete(),path)

    def test_crash_after_data_before_receipt_does_not_acknowledge_uncommitted_chunk(self):
        with self.create() as assembly:
            payload=self.data[:self.chunk]
            with patch.object(assembly,'_save',side_effect=OSError('synthetic interrupted journal')):
                with self.assertRaises(OSError):assembly.accept(0,payload,chunk_digest(payload))
        with self.create() as assembly:
            self.assertEqual(assembly.next_index,0)
            self.assertEqual(assembly.partial.stat().st_size,0)

    def test_changed_disk_and_corruption_block_receipts(self):
        healthy=True
        def check():
            if not healthy:raise OSError('synthetic missing disk')
        payload=self.data[:self.chunk]
        with self.create(check) as assembly:
            assembly.accept(0,payload,chunk_digest(payload))
            healthy=False
            with self.assertRaises(OSError):assembly.accept(0,payload,chunk_digest(payload))
        healthy=True
        with self.create() as assembly:
            with assembly.partial.open('r+b') as handle:handle.write(b'X')
            with self.assertRaises(ValueError):assembly.accept(0,payload,chunk_digest(payload))

    def test_wrong_order_size_digest_and_final_mismatch(self):
        payload=self.data[:self.chunk]
        with self.create() as assembly:
            for index,raw,digest in ((1,payload,chunk_digest(payload)),(True,payload,chunk_digest(payload)),
                                     (0,payload[:-1],chunk_digest(payload[:-1])),(0,payload,'0'*64)):
                with self.assertRaises(ValueError):assembly.accept(index,raw,digest)
            with self.assertRaises(ValueError):assembly.complete()
            for index in range(4):
                wrong=b'X'*self.chunk
                assembly.accept(index,wrong,chunk_digest(wrong))
            with self.assertRaises(ValueError):assembly.complete()
            self.assertFalse((self.root/(self.record['slug']+'-'+self.record['sha256']+'.tar')).exists())

    def test_symlink_and_existing_final_are_never_overwritten(self):
        outside=self.root/'owner-file'
        outside.write_bytes(b'preserve')
        name=self.record['slug']+'-'+self.record['sha256']+'.tar'
        (self.root/name).symlink_to(outside)
        with self.create() as assembly:
            for index in range(4):
                part=self.data[index*self.chunk:(index+1)*self.chunk]
                assembly.accept(index,part,chunk_digest(part))
            with self.assertRaises(ValueError):assembly.complete()
        self.assertEqual(outside.read_bytes(),b'preserve')

    def test_second_writer_and_replaced_directory_cannot_acknowledge(self):
        payload=self.data[:self.chunk]
        with self.create() as assembly:
            with self.assertRaises(BlockingIOError):self.create()
            displaced=self.root.with_name(self.root.name+'-old')
            self.root.rename(displaced)
            self.root.mkdir(mode=0o700)
            try:
                with self.assertRaises(ValueError):assembly.accept(0,payload,chunk_digest(payload))
                self.assertEqual(list(self.root.iterdir()),[])
            finally:
                self.root.rmdir()
                displaced.rename(self.root)

    def test_reopen_complete_and_reject_record_or_chunk_policy_change(self):
        with self.create() as assembly:
            for index in range(4):
                part=self.data[index*self.chunk:(index+1)*self.chunk]
                assembly.accept(index,part,chunk_digest(part))
            final=assembly.complete()
        with self.create() as assembly:
            self.assertEqual(assembly.next_index,4)
            self.assertEqual(assembly.complete(),final)
        with self.assertRaises(ValueError):
            ChunkAssembly(self.root,self.record,chunk_bytes=8192,check_volume=lambda:None)
        changed=dict(self.record,name='Different scope')
        with self.assertRaises(ValueError):
            ChunkAssembly(self.root,changed,chunk_bytes=self.chunk,check_volume=lambda:None)

    def test_partial_hardlink_cannot_damage_foreign_file(self):
        outside=self.root/'owner-file'
        outside.write_bytes(b'preserve')
        name='.syncthing.'+self.record['slug']+'-'+self.record['sha256']+'.tar.tmp'
        os.link(outside,self.root/name)
        with self.assertRaises((ValueError,FileNotFoundError)):self.create()
        self.assertEqual(outside.read_bytes(),b'preserve')
