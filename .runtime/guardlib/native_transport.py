"""Explicit endpoint and per-client folder configuration for native apps."""
from contextlib import contextmanager
from copy import deepcopy

from .ha import GuardError, require
from .network import validate_network
from .protocol import validate_record
from .runtime import Transport
from .transport import _device_id, _jail_root, folder_ids, transport_config, SOURCE_LISTENER
from .transport import TransportError


class NativeTransport(Transport):
    """Fixed slot permissions; never install the legacy archive-name allowlist."""

    def pause(self):
        with self.lock:
            # Revoke controller authority even if the engine API is unavailable.
            self.allowed = None
            self.api.set_paused(self.ids['incoming'], True)

    def set_block(self, reason, enabled):
        with self.lock:
            if enabled:
                self.blocks.add(reason)
                self.pause()
            else:
                self.blocks.discard(reason)

    def allow(self, record):
        validate_record(record)
        with self.lock:
            self.require_unblocked()
            if self.allowed == record:
                return
            self.api.set_paused(self.ids['incoming'], False)
            self.allowed = deepcopy(record)
            try:
                self.scan()
            except TransportError:
                raise GuardError('transport_scan_wait') from None

    @contextmanager
    def permission(self, record):
        with self.lock:
            self.require_unblocked()
            require(self.allowed is not None and self.allowed == record, 'transfer_paused')
            yield

    def scan_stream(self, stream):
        if stream not in self.ids:
            raise ValueError('Unknown transport stream')
        self.api.rescan(self.ids[stream])


def canonical_network(config):
    if type(config) is not dict:
        raise ValueError('Invalid network configuration')
    role = config.get('role')
    keys = ('mode', 'server_host', 'port')
    if config.get('mode') == 'wireguard':
        keys += ('subnet', 'mtu', 'keepalive')
    raw = {key: config.get(key) for key in keys}
    if role == 'client' and config.get('mode') == 'wireguard':
        raw['client_address'] = config.get('address')
    if validate_network(raw, role) != config:
        raise ValueError('Network configuration changed after validation')
    return config


def native_ignores(stream):
    allowed = {'incoming': ('slot.bin', 'slot.json'),
               'request': ('job.json', 'lease.json'),
               'ack': ('job.json', 'lease.json', 'chunk.json')}
    if stream not in allowed:
        raise ValueError('Unknown transport stream')
    return ['/*/**', *('!/' + name for name in allowed[stream]), '*']


def native_transport_config(device_id, api_key, network, peers):
    canonical_network(network)
    device_id = _device_id(device_id)
    if type(peers) is not list or len(peers) > 32 or (network['role'] == 'client' and len(peers) > 1):
        raise ValueError('Invalid paired device count')
    # Keep every conservative upstream option in the legacy tested builder;
    # only replace the explicit networking and aggregate independently scoped folders.
    result = None
    folders, devices = [], [{'deviceID': device_id, 'addresses': [SOURCE_LISTENER],
                             'introducer': False, 'autoAcceptFolders': False}]
    seen_pairs, seen_devices = set(), {device_id}
    for peer in peers:
        if type(peer) is not dict or peer.keys() != {'pair_id', 'device_id'}:
            raise ValueError('Invalid paired device')
        pair, remote = peer['pair_id'], _device_id(peer['device_id'])
        folder_ids(pair)
        _jail_root('/' + pair)
        if pair in seen_pairs or remote in seen_devices:
            raise ValueError('Duplicate paired device or namespace')
        seen_pairs.add(pair); seen_devices.add(remote)
        role = 'source' if network['role'] == 'client' else 'receiver'
        current = transport_config(device_id, remote, 'tcp://10.0.0.1:22000', role,
                                   api_key, '/' + pair, pair_id=pair)
        remote_config = current['devices'][1]
        remote_config['addresses'] = [network['peer_address'] if role == 'source' else SOURCE_LISTENER]
        devices.append(remote_config)
        folders.extend(current['folders'])
        result = current
    if result is None:
        # With no peer there is no listener or transfer. Build options from the
        # same constrained schema without inventing a usable remote identity.
        from .transport import CONFIG_VERSION, GUI_SOCKET, _api_key
        result = {'version': CONFIG_VERSION, 'gui': {'address': GUI_SOCKET,
                  'unixSocketPermissions': '0660', 'enabled': True, 'apiKey': _api_key(api_key)},
                  'options': {'keepTemporariesH': 720, 'globalAnnounceEnabled': False,
                  'localAnnounceEnabled': False, 'relaysEnabled': False, 'natEnabled': False,
                  'announceLANAddresses': False, 'crashReportingEnabled': False,
                  'startBrowser': False, 'autoUpgradeIntervalH': 0, 'urAccepted': -1}}
    result['folders'], result['devices'] = folders, devices
    result['options']['listenAddresses'] = [network['listener'] if peers else SOURCE_LISTENER]
    return result
