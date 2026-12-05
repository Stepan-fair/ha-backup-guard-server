import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from guardlib.native_volume import mount_selection, validate_kernel_mount, NativeVolume


UUID='01234567-89ab-cdef-0123-456789abcdef'
MOUNT={'name':'ArchiveDisk','type':'disk','usage':'share','uuid':UUID,
       'filesystem':'ext4','state':'active','user_path':'/share/ArchiveDisk','device':'/dev/sdb1'}
LINE='55 42 8:17 / /share/ArchiveDisk rw,relatime - ext4 /dev/sdb1 rw'


class VolumeSelectionTests(unittest.TestCase):
    def test_selects_only_registered_local_share(self):
        self.assertEqual(mount_selection({'mounts':[MOUNT]},'ArchiveDisk',UUID),Path('/share/ArchiveDisk'))
        for key,value in [('usage','backup'),('type','cifs'),('filesystem','btrfs'),
                          ('uuid','ffffffff-ffff-ffff-ffff-ffffffffffff'),
                          ('user_path','/share/ArchiveDisk/other'),('name','../ArchiveDisk')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                mount_selection({'mounts':[dict(MOUNT,**{key:value})]},'ArchiveDisk',UUID)
        with self.assertRaises(ValueError):mount_selection({'mounts':[MOUNT,MOUNT]},'ArchiveDisk',UUID)

    def test_kernel_identity_requires_exact_root_ext4_and_writable(self):
        validate_kernel_mount(LINE,55,'8:17',Path('/share/ArchiveDisk'))
        for text in (LINE.replace('rw,relatime','ro,relatime'),LINE.replace('ext4','overlay'),
                     LINE.replace('8:17','8:1'),LINE.replace(' / /share',' /directory /share'),
                     LINE.replace('55 42','56 42'),LINE+'\n'+LINE):
            with self.subTest(text=text),self.assertRaises(ValueError):
                validate_kernel_mount(text,55,'8:17',Path('/share/ArchiveDisk'))

    @unittest.skipUnless(os.name=='posix','Linux mount IDs required')
    def test_plain_directory_is_never_accepted_as_disk(self):
        with tempfile.TemporaryDirectory() as directory:
            # Selection cannot be bypassed by presenting an arbitrary pathname.
            with self.assertRaises(ValueError):
                NativeVolume(Path(directory),UUID)
