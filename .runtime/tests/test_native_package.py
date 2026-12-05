import json,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

class PackageTests(unittest.TestCase):
    def test_apps_expose_only_transfer_and_minimal_mounts(self):
        # In installed-image tests these catalog files are not present; CI also
        # runs this contract against the checkout before building the image.
        for folder,role in [('backup_source','client'),('backup_server','server')]:
            path=ROOT/folder/'config.json'
            if not path.exists():self.skipTest('Catalog contract is checked separately against the checkout')
            c=json.loads(path.read_text())
            self.assertEqual(c['environment'],{'GUARD_ROLE':role})
            self.assertTrue(c['ingress']);self.assertTrue(c['panel_admin'])
            self.assertEqual(c['privileged'],['NET_ADMIN'])
            for key in ('host_network','host_pid','host_dbus','docker_api'):self.assertFalse(c[key])
            self.assertIn('native',c['backup_exclude']);self.assertNotIn('backup_pre',c)
            self.assertEqual(c['options'],{})
            if role=='client':
                self.assertNotIn('ports',c);self.assertEqual(c['map'],[{'type':'backup','read_only':True}])
            else:
                self.assertEqual(c['ports'],{'22000/tcp':None,'51820/udp':None})
                self.assertEqual(c['map'],[{'type':'share','read_only':False}]);self.assertEqual(c['hassio_role'],'default')
