import json, unittest
from guardlib.pairing import invitation, accept_invitation, confirm_response, read_invitation
from guardlib.network import validate_network, new_wireguard_keypair
from guardlib.protocol import Signer, open_message
from test_transport import DEVICE, PEER


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.server, self.client = Signer.generate(), Signer.generate()
        self.network = validate_network({'mode':'direct','server_host':'backup.example.org'}, 'server')
        self.server_identity = dict(public_key=self.server.public_key,device_id=DEVICE,wg_public=None)
        self.client_identity = dict(public_key=self.client.public_key,device_id=PEER,wg_public=None,
                                    instance_sha256='1'*64,epoch='a'*32)
        self.kw = dict(pair_id='pair-'+'a'*32, receiver_id='server-'+'b'*32,
                       volume_uuid='11111111-2222-4333-8444-555555555555',
                       label='Living room',quota_bytes=10**11,max_backup_bytes=10**10)

    def make(self):
        return invitation(self.server,self.server_identity,self.network,now=1000,**self.kw)

    def test_roundtrip_requires_exact_invitation_and_excludes_private_keys_from_response(self):
        raw=self.make()
        reply,client_pair=accept_invitation(raw,self.client,self.client_identity,now=1001)
        server_pair=confirm_response(raw,reply,self.server.public_key,now=1002)
        self.assertEqual(server_pair['binding'],client_pair['binding'])
        self.assertEqual(server_pair['peer_public_key'],self.client.public_key)
        self.assertEqual(client_pair['peer_public_key'],self.server.public_key)
        self.assertEqual(client_pair['network']['role'],'client')
        body=open_message(raw,self.server.public_key)
        self.assertNotIn(body['secret'].encode(),reply)
        for key in (self.server,self.client):self.assertNotIn(key.private_bytes().hex().encode(),raw+reply)

    def test_expiry_clock_rollback_extra_fields_and_wrong_server_are_rejected(self):
        raw=self.make()
        for now in (999,1900,False):
            with self.assertRaises(ValueError):accept_invitation(raw,self.client,self.client_identity,now=now)
        reply,_=accept_invitation(raw,self.client,self.client_identity,now=1001)
        with self.assertRaises(ValueError):confirm_response(raw,reply,Signer.generate().public_key,now=1002)
        body=open_message(raw,self.server.public_key)
        for changed in (dict(body,expires=1000+901),dict(body,secret='0'*63),dict(body,extra='forbidden')):
            with self.assertRaises(ValueError):read_invitation(self.server.seal(changed),now=1001)

    def test_reply_for_another_invitation_and_forged_mac_are_rejected(self):
        first,second=self.make(),self.make()
        reply,_=accept_invitation(first,self.client,self.client_identity,now=1001)
        with self.assertRaises(ValueError):confirm_response(second,reply,self.server.public_key,now=1002)
        changed=open_message(reply,self.client.public_key)
        changed['mac']='0'*64
        with self.assertRaises(ValueError):confirm_response(first,self.client.seal(changed),self.server.public_key,now=1002)

    def test_identity_swap_and_network_tampering_are_rejected(self):
        raw=self.make()
        with self.assertRaises(ValueError):
            accept_invitation(raw,self.client,dict(self.client_identity,public_key=Signer.generate().public_key),now=1001)
        body=open_message(raw,self.server.public_key)
        body['network']['listener']='tcp://0.0.0.0:8123'
        with self.assertRaises(ValueError):read_invitation(self.server.seal(body),now=1001)

    def test_wireguard_reply_binds_distinct_keys_and_assigned_address(self):
        _,server_wg=new_wireguard_keypair();_,client_wg=new_wireguard_keypair()
        network=validate_network({'mode':'wireguard','server_host':'backup.example.org','port':51821},'server')
        raw=invitation(self.server,dict(self.server_identity,wg_public=server_wg),network,
                       client_address='10.203.248.2',now=1000,**self.kw)
        reply,pair=accept_invitation(raw,self.client,dict(self.client_identity,wg_public=client_wg),now=1001)
        confirmed=confirm_response(raw,reply,self.server.public_key,now=1002)
        self.assertEqual(pair['network']['port'],51821)
        self.assertEqual(pair['network']['address'],'10.203.248.2')
        self.assertEqual(confirmed['peer_wg_public'],client_wg)
        with self.assertRaises(ValueError):
            accept_invitation(raw,self.client,dict(self.client_identity,wg_public=server_wg),now=1001)

    def test_oversized_or_noncanonical_invitation_and_bad_quota_are_rejected(self):
        raw=self.make()
        for value in (b' '*20000,b' '+raw,raw+b'\n',b'{"body":{},"body":{}}'):
            with self.assertRaises(ValueError):read_invitation(value,now=1001)
        with self.assertRaises(ValueError):
            invitation(self.server,self.server_identity,self.network,now=1000,**dict(self.kw,quota_bytes=1))
