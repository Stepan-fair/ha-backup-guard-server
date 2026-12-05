import base64
import unittest

from guardlib.network import validate_network, wireguard_plan, new_wireguard_keypair


class NetworkTests(unittest.TestCase):
    def test_explicit_direct_host_and_port(self):
        value = validate_network({'mode': 'direct', 'server_host': 'backup.example.com', 'port': 22001}, 'client')
        self.assertEqual(value['peer_address'], 'tcp://backup.example.com:22001')
        self.assertEqual(value['listener'], 'tcp://127.0.0.1:0')

    def test_requires_explicit_mode_and_rejects_relay(self):
        for mode in ('', 'auto', 'relay', None):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                validate_network({'mode': mode, 'server_host': 'backup.example.com'}, 'client')

    def test_rejects_endpoint_injection_and_local_special_addresses(self):
        for host in ('https://backup.example.com/', 'u@backup.example.com', 'a\nPostUp=bad',
                     'a;bad', '127.0.0.1', '169.254.169.254', '0.0.0.0', '::1', '[::1]', 'a..b'):
            with self.subTest(host=host), self.assertRaises(ValueError):
                validate_network({'mode':'direct', 'server_host':host}, 'client')
        for port in (0, 65536, True, '22000'):
            with self.subTest(port=port), self.assertRaises(ValueError):
                validate_network({'mode':'direct', 'server_host':'backup.example.com', 'port':port}, 'client')

    def test_wg_only_routes_single_server_and_listens_inside_tunnel(self):
        server = validate_network({'mode':'wireguard','server_host':'backup.example.com'}, 'server')
        self.assertEqual(server['listener'], 'tcp://10.203.248.1:22000')
        client = validate_network({'mode':'wireguard','server_host':'backup.example.com',
                                  'client_address':'10.203.248.2'}, 'client')
        self.assertEqual(client['peer_address'], 'tcp://10.203.248.1:22000')
        self.assertEqual(client['keepalive'], 25)
        self.assertEqual(client['mtu'], 1420)
        self.assertEqual(client['allowed_ips'], ['10.203.248.1/32'])

    def test_rejects_unknown_options_conflicts_and_invalid_ranges(self):
        cases = ({'subnet':'0.0.0.0/0'}, {'subnet':'203.0.113.0/24'}, {'mtu':9000},
                 {'keepalive':-1}, {'PostUp':'bad'}, {'allowed_ips':['0.0.0.0/0']},
                 {'client_address':'10.203.248.1'}, {'client_address':'10.203.248.255'})
        for extra in cases:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                validate_network({'mode':'wireguard','server_host':'backup.example.com',
                                  'client_address':'10.203.248.2', **extra}, 'client')
        with self.assertRaises(ValueError):
            validate_network({'mode':'wireguard','server_host':'backup.example.com'}, 'server',
                             occupied_networks=['10.203.248.0/24'])
        with self.assertRaises(ValueError):
            validate_network({'mode':'direct','server_host':'backup.example.com','mtu':1280}, 'client')

    def test_real_keys_and_restricted_firewall_plan(self):
        private, public = new_wireguard_keypair()
        self.assertEqual(len(base64.b64decode(private, validate=True)), 32)
        peer_private, peer_public = new_wireguard_keypair()
        self.assertNotEqual(private, peer_private)
        options = validate_network({'mode':'wireguard','server_host':'backup.example.com'}, 'server')
        plan = wireguard_plan(options, private, [{'address':'10.203.248.2','public_key':peer_public}])
        self.assertIn('AllowedIPs = 10.203.248.2/32', plan.config)
        self.assertNotIn(private, repr(plan))
        self.assertFalse(any(private in item for command in plan.commands for item in command))
        self.assertIn(('iptables','-w','5','-I','FORWARD','1','-i','bgwg0','-j','DROP'), plan.commands)
        self.assertIn(('ip','link','set','dev','bgwg0','mtu','1420','up'), plan.commands)
        self.assertFalse(any('default' in command or '0.0.0.0/0' in command for command in plan.commands))

    def test_rejects_duplicate_peers_or_server_key_as_peer(self):
        private, public = new_wireguard_keypair()
        _, peer = new_wireguard_keypair()
        options = validate_network({'mode':'wireguard','server_host':'backup.example.com'}, 'server')
        for peers in ([{'address':'10.203.248.2','public_key':public}],
                      [{'address':'10.203.248.2','public_key':peer}]*2,
                      [{'address':'10.203.248.2','public_key':peer}, {'address':'10.203.248.3','public_key':peer}],
                      [{'address':'10.203.248.2','public_key':peer,'PostUp':'bad'}]):
            with self.subTest(peers=peers), self.assertRaises(ValueError):
                wireguard_plan(options, private, peers)

    def test_client_endpoint_and_no_forwarding(self):
        private, _ = new_wireguard_keypair()
        _, server = new_wireguard_keypair()
        options = validate_network({'mode':'wireguard','server_host':'backup.example.com',
                                    'client_address':'10.203.248.2'}, 'client')
        plan = wireguard_plan(options, private, [{'address':'10.203.248.1','public_key':server}])
        self.assertIn('Endpoint = backup.example.com:51820', plan.config)
        self.assertIn('PersistentKeepalive = 25', plan.config)
        self.assertIn(('ip','route','add','10.203.248.1/32','dev','bgwg0'), plan.commands)
        self.assertFalse(any('--dport' in command for command in plan.commands))

    def test_external_port_does_not_change_fixed_app_listener(self):
        private, _ = new_wireguard_keypair()
        options = validate_network({'mode':'wireguard','server_host':'backup.example.com','port':51821}, 'server')
        plan = wireguard_plan(options, private, [])
        self.assertTrue('ListenPort = 51820\n' in plan.config, 'Container listener must remain 51820')

    def test_firewall_before_link_up_and_routes_after_link_up(self):
        private, _ = new_wireguard_keypair()
        _, peer = new_wireguard_keypair()
        options = validate_network({'mode':'wireguard','server_host':'backup.example.com'}, 'server')
        commands = wireguard_plan(options, private, [{'address':'10.203.248.2','public_key':peer}]).commands
        up = next(i for i, c in enumerate(commands) if c[:3] == ('ip','link','set'))
        routes = [i for i, c in enumerate(commands) if c[:2] == ('ip','route')]
        firewall = [i for i, c in enumerate(commands) if c[0] in ('iptables','ip6tables')]
        self.assertLess(max(firewall), up)
        self.assertLess(up, min(routes))
