import os
import subprocess
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from guardlib.network import validate_network,new_wireguard_keypair
from guardlib.network_bootstrap import bootstrap_network,NetworkBootstrapError


class NetworkBootstrapTests(unittest.TestCase):
    def test_conflicting_live_network_never_mutates_namespace(self):
        private,_=new_wireguard_keypair()
        for role in ('client','server'):
            for occupied in ('172.30.32.0/23','10.203.248.1/32'):
                subnet='172.30.32.0/24' if occupied.startswith('172.') else '10.203.248.0/24'
                options=dict(mode='wireguard',server_host='backup.example.org',subnet=subnet)
                if role=='client':options['client_address']=subnet.split('/')[0][:-1]+'2'
                value=validate_network(options,role)
                _,peer=new_wireguard_keypair()
                peers=[dict(address=value['server_address'],public_key=peer)] if role=='client' else []
                with patch('guardlib.network_bootstrap.os.getpid',return_value=1), \
                     patch('guardlib.network_bootstrap.os.geteuid',return_value=0,create=True), \
                     patch('guardlib.network_bootstrap.occupied_networks',return_value=[occupied],create=True), \
                     patch('guardlib.network_bootstrap._execute') as command, \
                     patch('guardlib.network_bootstrap._secret') as secret:
                    with self.assertRaises(NetworkBootstrapError):bootstrap_network(value,private_key=private,peers=peers)
                    command.assert_not_called();secret.assert_not_called()

    def test_direct_mode_runs_no_network_commands_or_key_file(self):
        value=validate_network({'mode':'direct','server_host':'backup.example.org'},'client')
        with patch('guardlib.network_bootstrap._execute') as command:
            self.assertEqual(bootstrap_network(value),value)
        command.assert_not_called()

    def test_failure_removes_secret_and_shuts_interface_without_direct_fallback(self):
        value=validate_network({'mode':'wireguard','server_host':'backup.example.org'},'server')
        private,_=new_wireguard_keypair()
        events=[]
        @contextmanager
        def secret(text):
            self.assertIn(private,text)
            events.append('created')
            try:yield
            finally:events.append('removed')
        calls=[]
        def execute(command):
            calls.append(command)
            if command[:3]==('wg','setconf','bgwg0'):
                raise subprocess.CalledProcessError(1,'wg')
        with patch('guardlib.network_bootstrap.os.getpid',return_value=1), \
             patch('guardlib.network_bootstrap.os.geteuid',return_value=0,create=True), \
             patch('guardlib.network_bootstrap.occupied_networks',return_value=[],create=True), \
             patch('guardlib.network_bootstrap._secret',secret), \
             patch('guardlib.network_bootstrap._execute',execute):
            with self.assertRaises(NetworkBootstrapError) as error:
                bootstrap_network(value,private_key=private,peers=[])
        self.assertEqual(events,['created','removed'])
        self.assertNotIn(private,str(error.exception))
        self.assertEqual(calls[-1],('ip','link','delete','dev','bgwg0'))
        self.assertFalse(any(c[:3]==('ip','link','set') for c in calls))

    def test_no_privileged_side_effect_on_invalid_configuration(self):
        config=validate_network({'mode':'wireguard','server_host':'backup.example.org'},'server')
        with patch('guardlib.network_bootstrap._execute') as command:
            with self.assertRaises(ValueError):
                bootstrap_network(dict(config,listener='tcp://0.0.0.0:22000'),private_key='invalid',peers=[])
        command.assert_not_called()

    def test_unprivileged_or_non_init_invocation_is_rejected(self):
        value=validate_network({'mode':'wireguard','server_host':'backup.example.org'},'server')
        private,_=new_wireguard_keypair()
        for pid,uid in ((20,0),(1,65531)):
            with patch('guardlib.network_bootstrap.os.getpid',return_value=pid), \
                 patch('guardlib.network_bootstrap.os.geteuid',return_value=uid,create=True), \
                 patch('guardlib.network_bootstrap._execute') as command:
                with self.assertRaises(NetworkBootstrapError):bootstrap_network(value,private_key=private,peers=[])
                command.assert_not_called()
