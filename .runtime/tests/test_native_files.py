from contextlib import contextmanager
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from guardlib.native_files import NativeSourceFiles
from guardlib.ha import GuardError
from test_storage import archive_record


class NativeFilesTests(unittest.TestCase):
    def setUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory())
        self.root=Path(self.tmp)
        name='Backup Guard '+'a'*32
        self.data,self.record=archive_record(name=name)
        self.record['name']=name
        self.path=self.root/(self.record['slug']+'.tar')
        self.path.write_bytes(self.data)
        @contextmanager
        def download(slug):yield io.BytesIO(self.data)
        self.api=Mock()
        self.api.download=download
        self.api.download_range=lambda slug,start,size,total:self.data[start:start+size]
        self.pipeline=Mock()
        self.files=NativeSourceFiles(Mock(),self.root,self.api,Mock(),self.pipeline,1024)

    def test_snapshot_and_random_reads_create_no_full_ssd_copy(self):
        pending={'phase':'create'}
        metadata={key:value for key,value in self.record.items() if key!='sha256'}
        result=self.files.snapshot(metadata,pending)
        self.assertEqual(result,self.record)
        self.assertEqual(list(self.root.iterdir()),[self.path])
        with self.files.reader(result) as reader:
            reader.seek(4096)
            self.assertEqual(reader.read(4096),self.data[4096:8192])
        self.files.publish(result,pending)
        self.pipeline.select.assert_called_once_with(result,self.files.reader)

    def test_original_replacement_or_change_during_download_blocks_snapshot(self):
        @contextmanager
        def download(slug):
            yield io.BytesIO(self.data)
            self.path.write_bytes(b'changed')
        self.api.download=download
        metadata={key:value for key,value in self.record.items() if key!='sha256'}
        with self.assertRaises(GuardError):self.files.snapshot(metadata,{'phase':'create'})

    def test_change_after_reader_is_open_blocks_cached_bytes(self):
        with self.assertRaises(GuardError):
            with self.files.reader(self.record) as reader:
                reader.read(1)
                self.path.write_bytes(b'changed')
                with self.assertRaises(GuardError):reader.read(1)

    def test_capacity_needs_one_archive_plus_reserve(self):
        usage=Mock(free=10000+1024)
        with patch('guardlib.native_files.shutil.disk_usage',return_value=usage):
            self.files.preflight(10000)
            usage.free-=1
            with self.assertRaises(GuardError):self.files.preflight(10000)
