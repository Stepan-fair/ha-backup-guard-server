import hashlib,importlib.util,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('source_bundle',Path(__file__).resolve().parents[1]/'tools/source_bundle.py')
bundle=importlib.util.module_from_spec(spec);spec.loader.exec_module(bundle)

class SourceBundleTests(unittest.TestCase):
    def test_cached_source_must_match_size_and_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            cache=Path(temp).resolve();path=cache/'source';path.write_bytes(b'public')
            entry=dict(path='source',url='https://example.invalid/source',bytes=6,sha256=hashlib.sha256(b'public').hexdigest())
            with patch.object(bundle.urllib.request,'urlopen',side_effect=AssertionError('No network needed')):
                self.assertEqual(bundle.checked(entry,cache),path)
                path.write_bytes(b'broken')
                with self.assertRaises(ValueError):bundle.checked(entry,cache)

    def test_escape_and_insecure_sources_are_rejected_before_fetch(self):
        with tempfile.TemporaryDirectory() as temp:
            entry=dict(path='source',url='https://example.invalid/source',bytes=1,sha256='a'*64)
            with patch.object(bundle.urllib.request,'urlopen',side_effect=AssertionError('Must reject before network')):
                for bad in ('../secret','/secret','C:secret','x\\secret',''):
                    with self.assertRaises(ValueError):bundle.checked(dict(entry,path=bad),Path(temp).resolve())
                for bad in ('http://example.invalid/source','https://user:password@example.invalid/source'):
                    with self.assertRaises(ValueError):bundle.checked(dict(entry,url=bad),Path(temp).resolve())

    @unittest.skipUnless(os.name=='posix','Linux symlink aliases')
    def test_cached_parent_alias_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();cache=root/'cache';cache.mkdir();external=root/'external';external.mkdir()
            (external/'source').write_bytes(b'x');(cache/'alias').symlink_to(external,target_is_directory=True)
            entry=dict(path='alias/source',url='https://example.invalid/source',bytes=1,sha256=hashlib.sha256(b'x').hexdigest())
            with self.assertRaises(ValueError):bundle.checked(entry,cache)
