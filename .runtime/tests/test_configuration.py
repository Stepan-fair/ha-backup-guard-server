from copy import deepcopy
import json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from guardlib.configuration import Configuration,initial,validate_configuration

class ConfigurationSchemaTests(unittest.TestCase):
    def test_roles_types_and_unknown_fields_are_rejected(self):
        value=initial('client');validate_configuration(value,'client')
        for change in ({'role':'server'},{'version':True},{'other':'x'},{'recovery_sha256':'key'}):
            with self.assertRaises(ValueError):validate_configuration(dict(value,**change),'client')
        value['pair']={}
        with self.assertRaises(ValueError):validate_configuration(value,'client')

@unittest.skipUnless(os.name=='posix','Private file ownership requires Linux')
class ConfigurationTests(unittest.TestCase):
    def setUp(self):self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
    def test_failed_write_does_not_change_live_configuration(self):
        c=Configuration(self.root,'client');before=c.get()
        changed=deepcopy(before);changed['policy']['hour']=9
        with patch('guardlib.configuration.atomic_file',side_effect=OSError('synthetic full')):
            with self.assertRaises(OSError):c.save(changed)
        self.assertEqual(c.get(),before)
        self.assertEqual(Configuration(self.root,'client').get(),before)
        c.save(changed);self.assertEqual(Configuration(self.root,'client').get(),changed)
    def test_wrong_role_and_unsafe_permissions_are_not_silently_reset(self):
        c=Configuration(self.root,'client')
        with self.assertRaises(ValueError):Configuration(self.root,'server')
        os.chmod(self.root/'configuration.json',0o644)
        with self.assertRaises(ValueError):Configuration(self.root,'client')
        self.assertTrue((self.root/'configuration.json').exists())
