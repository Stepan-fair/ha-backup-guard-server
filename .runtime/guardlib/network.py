"""Canonical direct/WireGuard settings and fixed container-only network plans.

This module never executes commands, resolves DNS or changes the host network.
Only a validated bootstrap may apply the plan before workers drop capabilities.
"""
import base64
from dataclasses import dataclass, field
import ipaddress
import re

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


PRIVATE = tuple(ipaddress.ip_network(value) for value in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
INTERFACE = 'bgwg0'
CONFIG_PATH = '/dev/shm/backup-guard-wg.conf'
TRANSFER_PORT = 22000
WIREGUARD_PORT = 51820


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('Invalid network number')
    return value


def _host(value):
    if type(value) is not str or len(value) > 253 or not value.isascii():
        raise ValueError('Invalid server address')
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        if not re.fullmatch(r'(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?', value):
            raise ValueError('Invalid server address') from None
        if value.replace('.', '').isdigit() or any(not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', part)
                for part in value.split('.')) or value.lower() == 'localhost':
            raise ValueError('Invalid server address') from None
        return value.lower()
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        raise ValueError('Special server address is forbidden')
    if address.version == 6 and address.ipv4_mapped is not None:
        raise ValueError('Mapped server address is forbidden')
    return str(address)


def _endpoint(host, port):
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def validate_network(options: dict, role: str, *, occupied_networks=()) -> dict:
    if type(options) is not dict or role not in ('client', 'server'):
        raise ValueError('Invalid network settings')
    mode = options.get('mode')
    if mode not in ('direct', 'wireguard'):
        raise ValueError('Select direct or WireGuard explicitly')
    allowed = {'mode', 'server_host', 'port'}
    if mode == 'wireguard':
        allowed |= {'subnet', 'mtu', 'keepalive'}
        if role == 'client':
            allowed.add('client_address')
    if options.keys() - allowed:
        raise ValueError('Unknown network setting')
    host = _host(options.get('server_host'))
    port = _integer(options.get('port', 22000 if mode == 'direct' else 51820), 1, 65535)
    result = {'mode': mode, 'role': role, 'server_host': host, 'port': port}
    if mode == 'direct':
        result.update(listener='tcp://0.0.0.0:22000' if role == 'server' else 'tcp://127.0.0.1:0',
                      peer_address='tcp://' + _endpoint(host, port))
        return result
    try:
        subnet = ipaddress.ip_network(options.get('subnet', '10.203.248.0/24'), strict=True)
        if subnet.version != 4 or not 24 <= subnet.prefixlen <= 28 or not any(subnet.subnet_of(n) for n in PRIVATE):
            raise ValueError
        for value in occupied_networks:
            existing = ipaddress.ip_network(value, strict=False)
            if existing.version == 4 and existing.prefixlen != 0 and subnet.overlaps(existing):
                raise ValueError
        server = subnet.network_address + 1
        address = server if role == 'server' else ipaddress.ip_address(options.get('client_address', ''))
        if address not in subnet or address in (subnet.network_address, subnet.broadcast_address):
            raise ValueError
        if role == 'client' and address == server:
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError('Invalid or overlapping WireGuard addresses') from None
    result.update(subnet=str(subnet), address=str(address), server_address=str(server),
                  mtu=_integer(options.get('mtu', 1420), 1280, 1420),
                  keepalive=_integer(options.get('keepalive', 25), 0, 120),
                  allowed_ips=[str(server) + '/32'] if role == 'client' else [],
                  listener=f'tcp://{server}:22000' if role == 'server' else 'tcp://127.0.0.1:0',
                  peer_address=f'tcp://{server}:22000')
    return result


def _key(value):
    try:
        if type(value) is not str or len(value) != 44:
            raise ValueError
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 32 or raw == bytes(32) or base64.b64encode(raw).decode() != value:
            raise ValueError
        return raw
    except (ValueError, TypeError):
        raise ValueError('Invalid WireGuard key') from None


def new_wireguard_keypair() -> tuple[str, str]:
    key = X25519PrivateKey.generate()
    return (base64.b64encode(key.private_bytes_raw()).decode(),
            base64.b64encode(key.public_key().public_bytes_raw()).decode())


@dataclass(frozen=True)
class WireGuardPlan:
    commands: tuple[tuple[str, ...], ...]
    config: str = field(repr=False)


def wireguard_plan(config: dict, private_key: str, peers: list[dict]) -> WireGuardPlan:
    if type(config) is not dict or config.get('mode') != 'wireguard':
        raise ValueError('WireGuard mode required')
    role = config.get('role')
    raw = {name: config.get(name) for name in ('mode', 'server_host', 'port', 'subnet', 'mtu', 'keepalive')}
    if role == 'client':
        raw['client_address'] = config.get('address')
    if validate_network(raw, role) != config:
        raise ValueError('Network settings changed after validation')
    local = X25519PrivateKey.from_private_bytes(_key(private_key))
    public = base64.b64encode(local.public_key().public_bytes_raw()).decode()
    if type(peers) is not list or len(peers) > 32 or (role == 'client' and len(peers) != 1):
        raise ValueError('Invalid peer count')
    seen_keys, seen_ips = {public}, {config['address']}
    subnet = ipaddress.ip_network(config['subnet'])
    lines = ['[Interface]', 'PrivateKey = ' + private_key,
             'ListenPort = ' + str(WIREGUARD_PORT if role == 'server' else 0)]
    addresses = []
    for peer in peers:
        if type(peer) is not dict or peer.keys() != {'address', 'public_key'}:
            raise ValueError('Invalid WireGuard peer')
        _key(peer['public_key'])
        try:
            address = ipaddress.ip_address(peer['address'])
        except (ValueError, TypeError):
            raise ValueError('Invalid peer address') from None
        if (str(address) != peer['address'] or address not in subnet or
                address in (subnet.network_address, subnet.broadcast_address) or
                str(address) in seen_ips or peer['public_key'] in seen_keys or
                (role == 'client' and str(address) != config['server_address'])):
            raise ValueError('Duplicate or invalid WireGuard peer')
        seen_ips.add(str(address)); seen_keys.add(peer['public_key'])
        addresses.append(str(address) + '/32')
        lines += ['', '[Peer]', 'PublicKey = ' + peer['public_key'], 'AllowedIPs = ' + addresses[-1]]
        if role == 'client':
            lines += ['Endpoint = ' + _endpoint(config['server_host'], config['port']),
                      'PersistentKeepalive = ' + str(config['keepalive'])]
    # Firewall before link UP: never expose an unfiltered tunnel, even briefly.
    commands = [('ip', 'link', 'add', 'dev', INTERFACE, 'type', 'wireguard'),
                ('ip', 'address', 'add', config['address'] + '/32', 'dev', INTERFACE),
                ('wg', 'setconf', INTERFACE, CONFIG_PATH),
                ('iptables', '-w', '5', '-N', 'BG_WG_IN')]
    if role == 'server':
        commands.append(('iptables', '-w', '5', '-A', 'BG_WG_IN', '-p', 'tcp', '-d',
                         config['server_address'] + '/32', '--dport', str(TRANSFER_PORT), '-j', 'ACCEPT'))
    else:
        commands.append(('iptables', '-w', '5', '-A', 'BG_WG_IN', '-m', 'conntrack',
                         '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'))
    commands += [('iptables', '-w', '5', '-A', 'BG_WG_IN', '-j', 'DROP'),
                 ('iptables', '-w', '5', '-I', 'INPUT', '1', '-i', INTERFACE, '-j', 'BG_WG_IN')]
    for tool in ('iptables', 'ip6tables'):
        for direction in ('-i', '-o'):
            commands.append((tool, '-w', '5', '-I', 'FORWARD', '1', direction, INTERFACE, '-j', 'DROP'))
    commands.append(('ip6tables', '-w', '5', '-I', 'INPUT', '1', '-i', INTERFACE, '-j', 'DROP'))
    commands.append(('ip', 'link', 'set', 'dev', INTERFACE, 'mtu', str(config['mtu']), 'up'))
    commands += [('ip', 'route', 'add', address, 'dev', INTERFACE) for address in addresses]
    return WireGuardPlan(tuple(commands), '\n'.join(lines) + '\n')
