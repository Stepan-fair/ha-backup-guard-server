"""Bounded copy/paste pairing; no public enrollment listener.

An invitation is a secret capability copied through the authenticated admin UI.
Its self-signature detects damage; trust in its initial server identity comes
from that trusted copy, not from an unverified signature alone. The registry
must consume the invitation transactionally after explicit server confirmation.
"""
from copy import deepcopy
import hashlib
import hmac
import json
import re
import secrets

from .network import validate_network, _key
from .native_transport import canonical_network
from .protocol import _canonical, open_message
from .transport import _device_id, folder_ids


MAX_PAIRING_BYTES = 16 * 1024
TTL = 900
DOMAIN = b'backup-guard/pairing/v1\0'
INVITE = {'version','kind','id','issued','expires','secret','server','network',
          'client_address','pair_id','receiver_id','volume_uuid','label','quota_bytes','max_backup_bytes','keep_local'}
RESPONSE = {'version','kind','invitation_id','invitation_sha256','client','nonce','mac'}


def _hex(value, size):
    return type(value) is str and re.fullmatch('[a-f0-9]{%d}' % size, value) is not None


def _integer(value, low=0, high=2**53):
    if type(value) is not int or not low <= value < high:
        raise ValueError('Invalid pairing number')
    return value


def label(value):
    if type(value) is not str or not 1 <= len(value.strip()) <= 64 or not value.isprintable():
        raise ValueError('Invalid client label')
    return value.strip()


def identity(value, *, client=False, mode):
    fields = {'public_key','device_id','wg_public'} | ({'instance_sha256','epoch'} if client else set())
    if type(value) is not dict or value.keys() != fields or not _hex(value['public_key'],64):
        raise ValueError('Invalid pairing identity')
    _device_id(value['device_id'])
    if client and (not _hex(value['instance_sha256'],64) or not _hex(value['epoch'],32)):
        raise ValueError('Invalid client installation identity')
    if mode == 'wireguard':_key(value['wg_public'])
    elif value['wg_public'] is not None:raise ValueError('Unexpected WireGuard identity')
    return value


def _wire(raw, key_field):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_PAIRING_BYTES:
        raise ValueError('Invalid pairing message size')
    # This first bounded parse selects a candidate key only. No value is trusted
    # until open_message checks canonical encoding, depth, duplicates and signature.
    try:
        candidate = json.loads(raw)['body'][key_field]['public_key']
        return open_message(raw,candidate)
    except (ValueError,TypeError,KeyError,RecursionError):
        raise ValueError('Invalid pairing message') from None


def _client_network(body):
    server = body['network']
    canonical_network(server)
    if server['role'] != 'server':raise ValueError('Invitation must identify a server')
    keys = ('mode','server_host','port')
    options = {key:server[key] for key in keys}
    if server['mode'] == 'wireguard':
        options.update({key:server[key] for key in ('subnet','mtu','keepalive')})
        options['client_address'] = body['client_address']
    elif body['client_address'] is not None:
        raise ValueError('Unexpected tunnel address')
    return validate_network(options,'client')


def read_invitation(raw, *, now):
    _integer(now)
    body = _wire(raw,'server')
    return _validate_invitation_body(body,now=now)


def _validate_invitation_body(body, *, now):
    if (body.keys() != INVITE or type(body['version']) is not int or body['version'] != 1
            or body['kind'] != 'pair_invitation' or not _hex(body['id'],32)
            or not _hex(body['secret'],64)):
        raise ValueError('Invalid invitation fields')
    _integer(body['issued']);_integer(body['expires'])
    if body['expires']-body['issued'] != TTL or not body['issued'] <= now < body['expires']:
        raise ValueError('Invitation expired or clock differs')
    folder_ids(body['pair_id'])
    if (type(body['receiver_id']) is not str or not re.fullmatch('[a-z0-9][a-z0-9_-]{0,127}',body['receiver_id'])
            or type(body['volume_uuid']) is not str or not re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',body['volume_uuid'])):
        raise ValueError('Invalid archive binding')
    if label(body['label']) != body['label']:raise ValueError('Noncanonical client label')
    maximum = _integer(body['max_backup_bytes'],1,2**63)
    _integer(body['keep_local'],1,3)
    if _integer(body['quota_bytes'],1,2**63) < 2*maximum:
        raise ValueError('Client quota cannot hold staging and an independent archive')
    network = _client_network(body)
    identity(body['server'],mode=network['mode'])
    return body


def invitation(signer, server, network, *, pair_id, receiver_id, volume_uuid, label,
               quota_bytes, max_backup_bytes, now, client_address=None, keep_local=2):
    if server.get('public_key') != signer.public_key:raise ValueError('Server key mismatch')
    body = dict(version=1,kind='pair_invitation',id=secrets.token_hex(16),issued=now,expires=now+TTL,
        secret=secrets.token_hex(32),server=deepcopy(server),network=deepcopy(network),
        client_address=client_address,pair_id=pair_id,receiver_id=receiver_id,volume_uuid=volume_uuid,
        label=label,quota_bytes=quota_bytes,max_backup_bytes=max_backup_bytes,keep_local=keep_local)
    raw = signer.seal(body)
    read_invitation(raw,now=now)
    return raw


def _mac(secret, body):
    return hmac.new(bytes.fromhex(secret),DOMAIN+_canonical(body),hashlib.sha256).hexdigest()


def _distinct(server, client, mode):
    identity(client,client=True,mode=mode)
    if (server['public_key'] == client['public_key'] or server['device_id'] == client['device_id']
            or mode == 'wireguard' and server['wg_public'] == client['wg_public']):
        raise ValueError('Client and server identities must differ')


def _pair(body, client, *, role):
    server = body['server']
    local, peer = (client,server) if role == 'client' else (server,client)
    return dict(binding=dict(pair_id=body['pair_id'],source_instance=client['instance_sha256'],
        receiver_id=body['receiver_id'],volume_uuid=body['volume_uuid'],epoch=client['epoch']),
        label=body['label'],quota_bytes=body['quota_bytes'],max_backup_bytes=body['max_backup_bytes'],keep_local=body['keep_local'],
        network=_client_network(body) if role=='client' else deepcopy(body['network']),
        client_address=body['client_address'],local_public_key=local['public_key'],
        local_device_id=local['device_id'],local_wg_public=local['wg_public'],
        peer_public_key=peer['public_key'],peer_device_id=peer['device_id'],peer_wg_public=peer['wg_public'])


def validate_pair(pair, role):
    fields = {'binding','label','quota_bytes','max_backup_bytes','keep_local','network','client_address',
              'local_public_key','local_device_id','local_wg_public','peer_public_key',
              'peer_device_id','peer_wg_public'}
    if type(pair) is not dict or pair.keys()!=fields or role not in ('server','client'):
        raise ValueError('Invalid pair configuration')
    binding=pair['binding']
    if (type(binding) is not dict or binding.keys()!=
            {'pair_id','source_instance','receiver_id','volume_uuid','epoch'}
            or not _hex(binding['source_instance'],64) or not _hex(binding['epoch'],32)):
        raise ValueError('Invalid pair binding')
    canonical_network(pair['network'])
    if pair['network']['role']!=role:raise ValueError('Wrong pair role')
    network=pair['network']
    options={k:network[k] for k in ('mode','server_host','port')}
    if network['mode']=='wireguard':options.update({k:network[k] for k in ('subnet','mtu','keepalive')})
    server_network=validate_network(options,'server')
    local={k:pair['local_'+k] for k in ('public_key','device_id','wg_public')}
    peer={k:pair['peer_'+k] for k in ('public_key','device_id','wg_public')}
    server,client=(local,peer) if role=='server' else (peer,local)
    client=dict(client,instance_sha256=binding['source_instance'],epoch=binding['epoch'])
    identity(server,mode=network['mode']);_distinct(server,client,network['mode'])
    # Reuse the invitation's strict binding, quota, address and label validation.
    body=dict(version=1,kind='pair_invitation',id='0'*32,issued=0,expires=TTL,
              secret='0'*64,server=server,network=server_network,client_address=pair['client_address'],
              pair_id=binding['pair_id'],receiver_id=binding['receiver_id'],volume_uuid=binding['volume_uuid'],
              label=pair['label'],quota_bytes=pair['quota_bytes'],max_backup_bytes=pair['max_backup_bytes'],keep_local=pair['keep_local'])
    _validate_invitation_body(body,now=0)
    if role=='client' and _client_network(body)!=network:raise ValueError('Pair address mismatch')
    return pair


def accept_invitation(raw, signer, client, *, now):
    body = read_invitation(raw,now=now)
    _distinct(body['server'],client,body['network']['mode'])
    if client['public_key'] != signer.public_key:raise ValueError('Client key mismatch')
    response = dict(version=1,kind='pair_response',invitation_id=body['id'],
                    invitation_sha256=hashlib.sha256(raw).hexdigest(),client=deepcopy(client),
                    nonce=secrets.token_hex(16))
    response['mac'] = _mac(body['secret'],response)
    reply = signer.seal(response)
    if len(reply)>MAX_PAIRING_BYTES:raise ValueError('Pairing response too large')
    return reply, _pair(body,client,role='client')


def confirm_response(raw, reply, server_public_key, *, now):
    body = read_invitation(raw,now=now)
    if body['server']['public_key'] != server_public_key:raise ValueError('Invitation belongs to another server')
    response = _wire(reply,'client')
    if (response.keys() != RESPONSE or type(response['version']) is not int or response['version'] != 1
            or response['kind'] != 'pair_response' or response['invitation_id'] != body['id']
            or response['invitation_sha256'] != hashlib.sha256(raw).hexdigest()
            or not _hex(response['nonce'],32) or not _hex(response['mac'],64)):
        raise ValueError('Response does not match invitation')
    unsigned = {key:value for key,value in response.items() if key != 'mac'}
    if not hmac.compare_digest(response['mac'],_mac(body['secret'],unsigned)):
        raise ValueError('Response capability proof is invalid')
    _distinct(body['server'],response['client'],body['network']['mode'])
    return _pair(body,response['client'],role='server')
