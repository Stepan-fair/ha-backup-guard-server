from pathlib import Path
import tempfile,unittest
from unittest.mock import Mock,patch
from guardlib.recovery import Rebootstrap,EndpointWatch

class RecoveryTests(unittest.TestCase):
    def test_restart_failure_and_clock_rollback_cannot_loop(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()));now=[1000];restart=Mock(side_effect=OSError('synthetic unavailable'))
        r=Rebootstrap(root,restart,clock=lambda:now[0])
        with self.assertRaises(OSError):r.request()
        again=Rebootstrap(root,restart,clock=lambda:now[0])
        self.assertFalse(again.request());now[0]=900;self.assertFalse(again.request())
        self.assertEqual(restart.call_count,1)
        now[0]=1600;restart.side_effect=None;self.assertTrue(again.request())
    def test_only_wireguard_client_dns_change_requests_rebootstrap(self):
        restart=Mock();network=dict(mode='wireguard',role='client',server_host='backup.example.org',port=51820)
        responses=[[('','', '', '',('203.0.113.1',51820))],[('','', '', '',('203.0.113.2',51820))]]
        watcher=EndpointWatch(network,restart,lookup=Mock(side_effect=responses))
        watcher.tick();watcher.thread.join(1);watcher.tick();watcher.thread.join(1);watcher.tick()
        restart.request.assert_called_once()
        for changed in (dict(network,mode='direct'),dict(network,role='server'),dict(network,server_host='203.0.113.1')):
            watcher=EndpointWatch(changed,restart);self.assertFalse(watcher.enabled)

    def test_changed_ipv4_with_unchanged_ipv6_still_rebuilds_endpoint(self):
        restart=Mock();network=dict(mode='wireguard',role='client',server_host='backup.example.org',port=51820)
        def result(ip):return [('', '', '', '',(ip,51820)),('', '', '', '',('2001:db8::1',51820))]
        watcher=EndpointWatch(network,restart,lookup=Mock(side_effect=[result('203.0.113.1'),result('203.0.113.2')]))
        watcher.tick();watcher.thread.join(1);watcher.tick();watcher.thread.join(1);watcher.tick()
        restart.request.assert_called_once()
