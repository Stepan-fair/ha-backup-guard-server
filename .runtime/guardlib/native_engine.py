"""Root bootstrap for the native bounded-memory Syncthing jail.

Only TLS identity leaves the jail, through a bounded explicit export before
privilege drop. The engine never receives an HDD, /data or Supervisor handle.
"""
import os
import ipaddress
from pathlib import Path
import stat
import time

from .launcher import (SyncthingLauncher, ENGINE_UID, CONTROLLER_UID, TRANSPORT_GID,
                       _child_process, _private_file, _write_bootstrap_file, _loaded_config)
from .native_bootstrap import stage_identity, open_engine
from .native_transport import native_transport_config, native_ignores
from .transport import SyncthingAPI, TransportError, ENGINE_VERSION, STREAMS, FOLDER_MARKER


JAIL = Path('/dev/shm/guard')
ENGINE = Path('/usr/local/bin/syncthing')
ENGINE_DIGEST = Path('/usr/local/share/backup-guard/engine.sha256')


def prepare_stage():
    identity = stage_identity()
    if os.geteuid() != 0:
        raise TransportError('Native engine requires root bootstrap')
    # Existing unrecognised contents are never recursively removed or reused.
    JAIL.mkdir(mode=0o755)
    for name in ('home', 'tmp', 'run'):
        path = JAIL / name
        path.mkdir(mode=0o710 if name == 'run' else 0o700)
        os.chown(path, ENGINE_UID, TRANSPORT_GID)
    if stage_identity() != identity:
        raise TransportError('Native staging mount changed')
    return identity


class NativeEngine(SyncthingLauncher):
    def __init__(self, *, digest=None):
        self.stage = prepare_stage()
        self.engine_fd = None
        super().__init__(JAIL)
        if digest is None:
            if not _private_file(ENGINE_DIGEST, 0) or ENGINE_DIGEST.stat().st_mode & 0o022:
                raise TransportError('Engine image digest is unavailable')
            digest = ENGINE_DIGEST.read_text(encoding='ascii').strip()
        self.engine_fd = open_engine(ENGINE, digest)
        info = os.fstat(self.engine_fd)
        self.binary_identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def _verify_binary(self):
        if stage_identity() != self.stage or self.engine_fd is None:
            raise TransportError('Native staging identity changed')
        info = os.fstat(self.engine_fd)
        if ((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                != self.binary_identity):
            raise TransportError('Native executable identity changed')

    def _spawn(self, mode):
        self._verify_binary()
        return _child_process(self._jail, self._identity, mode, engine_fd=self.engine_fd)

    def restore_identity(self, identity):
        if type(identity) is not dict or identity.keys() != {'cert.pem', 'key.pem'}:
            raise ValueError('Invalid transport identity bundle')
        if self._device is not None or any((JAIL / 'home').iterdir()):
            raise ValueError('Transport identity is already initialised')
        for value in identity.values():
            if type(value) is not bytes or not 1 <= len(value) <= 16 * 1024:
                raise ValueError('Invalid transport identity size')
        directory = os.open(JAIL / 'home', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for name, value in identity.items():
                _write_bootstrap_file(directory, name, ENGINE_UID, 0o600, value)
            _write_bootstrap_file(directory, 'config.xml', ENGINE_UID, 0o600,
                                  b'<configuration version="52"></configuration>')
        finally:
            os.close(directory)

    def export_identity(self):
        if self._device is None or self._process is not None or os.geteuid() != 0:
            raise TransportError('Identity export is limited to root bootstrap')
        result = {}
        for name in ('cert.pem', 'key.pem'):
            path = JAIL / 'home' / name
            if not _private_file(path, ENGINE_UID):
                raise TransportError('Missing transport identity')
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != ENGINE_UID
                        or info.st_nlink != 1 or not 1 <= info.st_size <= 16 * 1024):
                    raise TransportError('Unsafe transport identity')
                result[name] = os.read(fd, 16 * 1024 + 1)
                if len(result[name]) != info.st_size:
                    raise TransportError('Transport identity changed')
            finally:
                os.close(fd)
        return result

    def _create_pair(self, pair):
        site = JAIL / pair
        site.mkdir(mode=0o710)
        os.chown(site, CONTROLLER_UID, TRANSPORT_GID)
        for name in STREAMS:
            folder = site / name
            folder.mkdir(mode=0o770)
            os.chmod(folder, 0o3770)
            os.chown(folder, CONTROLLER_UID, TRANSPORT_GID)
            directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                _write_bootstrap_file(directory, FOLDER_MARKER, CONTROLLER_UID, 0o640, b'',
                                      directory_owner=CONTROLLER_UID)
                _write_bootstrap_file(directory, '.stignore', ENGINE_UID, 0o640,
                                      ('\n'.join(native_ignores(name)) + '\n').encode('ascii'),
                                      directory_owner=CONTROLLER_UID)
            finally:
                os.close(directory)

    def start_native(self, network, peers, api_key):
        if os.getpid() != 1 or self._process is not None:
            raise TransportError('Native controller must be private PID 1')
        try:
            if self._device is None:
                self.generate_identity()
            config = native_transport_config(self._device, api_key, network, peers)
            if network['role']=='client' and network['mode']=='direct':
                try:ipaddress.ip_address(network['server_host'])
                except ValueError:
                    from .resolver import install_resolver
                    install_resolver(JAIL)
            self._bootstrap()
            for peer in peers:
                self._create_pair(peer['pair_id'])
                self._check_folders('/' + peer['pair_id'])
            self._clear_stale_socket()
            self._write_config(config)
            process = self._process = self._spawn('serve')
            def api(peer=None):
                return SyncthingAPI(self._socket_path(), api_key,
                    pair_id=peer['pair_id'] if peer else None,
                    peer_id=peer['device_id'] if peer else None,
                    expected_pid=process.pid, expected_uid=ENGINE_UID,
                    peer_is_running=lambda: process.poll() is None,
                    jail_identity=(self._jail, self._identity))
            self._api = api()
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and process.poll() is None:
                try:
                    version = self._api.request('GET', '/rest/system/version')
                except TransportError:
                    time.sleep(0.1)
                    continue
                if (version.get('version') != ENGINE_VERSION
                        or not _loaded_config(self._api.request('GET', '/rest/config'), config)):
                    raise TransportError('Loaded native engine configuration differs')
                return {peer['pair_id']: api(peer) for peer in peers}
            raise TransportError('Native engine startup failed')
        except BaseException:
            self.stop()
            raise

    def stop(self):
        try:
            super().stop()
        finally:
            if self.engine_fd is not None:
                os.close(self.engine_fd)
                self.engine_fd = None
