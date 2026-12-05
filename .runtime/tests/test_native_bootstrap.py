import os
from pathlib import Path
import unittest
import subprocess
from unittest.mock import patch

from guardlib.native_bootstrap import validate_mount, stage_identity, open_engine
from guardlib.launcher import _child_process


LINE = '54 25 0:42 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k'


class NativeStageTests(unittest.TestCase):
    def test_only_bounded_non_executable_tmpfs_is_accepted(self):
        self.assertEqual(validate_mount(LINE, 64 * 1024**2), (0, 42))

    def test_rejects_regular_disk_wrong_root_and_changed_mount(self):
        for line in (LINE.replace('tmpfs', 'ext4'), LINE.replace('/dev/shm', '/tmp'),
                     LINE.replace(' / /dev/shm', ' /sub /dev/shm'), LINE + '\n' + LINE):
            with self.subTest(line=line), self.assertRaises(ValueError):
                validate_mount(line, 64 * 1024**2)

    def test_rejects_unbounded_or_oversized_memory(self):
        for size in (0, 16 * 1024**2, 1024**3, True):
            with self.subTest(size=size), self.assertRaises(ValueError):
                validate_mount(LINE, size)

    def test_requires_existing_safety_flags(self):
        for flag in ('nosuid', 'nodev', 'noexec'):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                validate_mount(LINE.replace(',' + flag, ''), 64 * 1024**2)

    def test_arbitrary_paths_not_accepted(self):
        for path in (Path('/tmp'), Path('/data'), Path('/dev/shm/../shm')):
            with self.subTest(path=path), self.assertRaises(ValueError):
                stage_identity(path)

    def test_native_spawn_inherits_only_explicit_readonly_engine_fd(self):
        with patch('guardlib.launcher.subprocess.Popen') as popen:
            _child_process(Path('/dev/shm/guard'),(4,12),'serve',engine_fd=7)
        args,settings=popen.call_args
        self.assertIn('_child_fd',args[0])
        self.assertEqual(args[0][-1],'7')
        self.assertEqual(settings['pass_fds'],(7,))
        self.assertEqual(settings['env'],{'HOME':'/home','PATH':'/bin','TMPDIR':'/tmp'})
        self.assertTrue(settings['close_fds'])
        self.assertNotIn('preexec_fn',settings)

    @unittest.skipUnless(os.name=='posix','Linux descriptor validation required')
    def test_executable_descriptor_rejects_symlink_and_wrong_hash(self):
        import hashlib,tempfile
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'engine'
            data=b'\x7fELF'+b'synthetic executable fixture'
            path.write_bytes(data);path.chmod(0o755)
            digest=hashlib.sha256(data).hexdigest()
            # Test runner bootstrap is root; deployed worker can never replace it.
            fd=open_engine(path,digest)
            try:self.assertFalse(os.get_inheritable(fd))
            finally:os.close(fd)
            with self.assertRaises(ValueError):open_engine(path,'0'*64)
            link=Path(directory)/'alias';link.symlink_to(path)
            with self.assertRaises((ValueError,OSError)):open_engine(link,digest)
            path.chmod(0o777)
            with self.assertRaises(ValueError):open_engine(path,digest)

    @unittest.skipUnless(os.name == 'posix', 'Linux kernel mount identity required')
    def test_real_native_container_stage(self):
        identity = stage_identity()
        self.assertEqual(identity.path, Path('/dev/shm'))
        self.assertGreaterEqual(identity.capacity, 32 * 1024**2)
        self.assertLessEqual(identity.capacity, 128 * 1024**2)
        self.assertNotEqual(identity.device, Path('/data' if Path('/data').exists() else '/').stat().st_dev)
