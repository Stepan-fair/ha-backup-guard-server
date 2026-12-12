import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from guardlib import native_bootstrap as stage

class SupervisorRuntimeTests(unittest.TestCase):
    def test_ui_default_preserves_exact_capacity(self):
        from guardlib.policy import DEFAULT_POLICY
        for field in ('max_backup_bytes','source_reserve_bytes'):
            self.assertEqual(DEFAULT_POLICY[field] % 10**9,0)

    def test_supervisor_stacked_tmpfs(self):
        lower='20 10 0:21 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw'
        upper='44 20 0:217 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw'
        for rows in ([lower,upper],[upper,lower]):
            table=chr(10).join(rows)
            self.assertEqual(stage.validate_mount(table,16*1024**3,44),(0,217))
            for unsafe in (20,45,None):
                with self.assertRaises(ValueError):
                    stage.validate_mount(table,16*1024**3,unsafe)

    def test_supervisor_default_tmpfs(self):
        line='44 10 0:217 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw'
        self.assertEqual(stage.validate_mount(line, 16*1024**3), (0,217))
        for bad in (line.replace('noexec,',''),line.replace('tmpfs tmpfs','ext4 tmpfs'),
                    line.replace('tmpfs tmpfs','tmpfs shm'),line.replace('relatime','shared:24')):
            with self.assertRaises(ValueError):
                stage.validate_mount(bad,16*1024**3)

    def test_stage_pressure_stops_work(self):
        with patch.object(stage.os,'statvfs',create=True,return_value=SimpleNamespace(
                f_blocks=1024**2,f_bfree=1024**2-32768,f_frsize=4096,f_bavail=200000)):
            self.assertFalse(stage.stage_healthy())

    def test_setup_ui_handles_pairing_and_ports(self):
        ui=(Path(stage.__file__).parent/'web/app.js').read_text('utf-8')
        for feature in ('clipboard.writeText','updateMode','checkValidity','next.forms','Из браузера'):
            self.assertIn(feature,ui)
