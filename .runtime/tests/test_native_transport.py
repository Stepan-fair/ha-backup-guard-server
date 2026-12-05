import unittest

from guardlib.native_transport import native_transport_config, native_ignores
from guardlib.network import validate_network
from test_transport import DEVICE,PEER,KEY


class NativeTransportTests(unittest.TestCase):
    def test_direct_client_uses_only_explicit_public_endpoint(self):
        network=validate_network({'mode':'direct','server_host':'backup.example.org','port':23456},'client')
        cfg=native_transport_config(DEVICE,KEY,network,[{'pair_id':'pair-a','device_id':PEER}])
        self.assertEqual(cfg['options']['listenAddresses'],['tcp://127.0.0.1:0'])
        self.assertEqual(cfg['devices'][1]['addresses'],['tcp://backup.example.org:23456'])
        self.assertFalse(any(cfg['options'][k] for k in ('relaysEnabled','natEnabled','globalAnnounceEnabled')))
        self.assertTrue(all(f['path'].startswith('/pair-a/') for f in cfg['folders']))
        self.assertEqual(native_ignores('incoming'),['/*/**','!/slot.bin','!/slot.json','*'])
        self.assertIn('!/chunk.json',native_ignores('ack'))

    def test_wg_server_never_listens_on_ordinary_network(self):
        network=validate_network({'mode':'wireguard','server_host':'backup.example.org'},'server')
        cfg=native_transport_config(DEVICE,KEY,network,[{'pair_id':'pair-a','device_id':PEER}])
        self.assertEqual(cfg['options']['listenAddresses'],['tcp://10.203.248.1:22000'])
        self.assertEqual(cfg['devices'][1]['addresses'],['tcp://127.0.0.1:0'])
        self.assertEqual(cfg['folders'][0]['type'],'receiveonly')
        self.assertTrue(cfg['folders'][0]['paused'])

    def test_pair_collision_and_tampered_network_are_rejected(self):
        network=validate_network({'mode':'direct','server_host':'backup.example.org'},'server')
        pair={'pair_id':'pair-a','device_id':PEER}
        for peers in ([pair,pair],[dict(pair,pair_id='../escape')],[dict(pair,secret='forbidden')]):
            with self.assertRaises(ValueError):native_transport_config(DEVICE,KEY,network,peers)
        changed=dict(network,listener='tcp://0.0.0.0:8384')
        with self.assertRaises(ValueError):native_transport_config(DEVICE,KEY,changed,[pair])
        empty=native_transport_config(DEVICE,KEY,network,[])
        self.assertEqual(empty['options']['listenAddresses'],['tcp://127.0.0.1:0'])
