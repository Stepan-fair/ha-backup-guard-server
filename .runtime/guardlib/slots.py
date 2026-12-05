"""Bounded fixed filenames in the transport jail; no archive paths or secrets."""
import os
from pathlib import Path
import secrets
import stat
import threading

from .chunks import CHUNK_BYTES
from .protocol import MAX_MESSAGE_BYTES
from .state import read_regular


class Slots:
    def __init__(self, site, scan):
        self.site, self.scan = Path(site), scan
        self.lock, self.dirs = threading.RLock(), {}
        self.receipt_scanned = None
        try:
            for name in ('incoming', 'ack'):
                path = self.site / name
                if not path.is_absolute() or path.resolve(strict=True) != path:
                    raise ValueError('Unsafe slot directory')
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                info = os.fstat(fd)
                self.dirs[name] = fd, path, (info.st_dev, info.st_ino)
        except BaseException:
            self.close()
            raise

    def _pin(self, name):
        fd, path, expected = self.dirs[name]
        info, opened = path.lstat(), os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != expected
                or (opened.st_dev, opened.st_ino) != expected):
            raise ValueError('Slot directory was replaced')
        return fd

    def _write(self, stream, name, data):
        fd = self._pin(stream)
        temporary = '.guard-write-' + secrets.token_hex(16)
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o640, dir_fd=fd)
        try:
            with os.fdopen(descriptor, 'wb') as output:
                os.fchmod(output.fileno(), 0o640)
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            self._pin(stream)
            os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
            self._pin(stream)
        finally:
            try:os.unlink(temporary, dir_fd=fd)
            except FileNotFoundError:pass

    def _read(self, stream, name, limit):
        fd = self._pin(stream)
        data = read_regular(Path(f'/proc/self/fd/{fd}') / name, limit)
        self._pin(stream)
        return data

    @staticmethod
    def _bounded(raw, limit):
        if type(raw) is not bytes or not 1 <= len(raw) <= limit:
            raise ValueError('Slot data exceeds bound')

    def send(self, request, payload):
        self._bounded(request, MAX_MESSAGE_BYTES)
        self._bounded(payload, CHUNK_BYTES)
        with self.lock:
            self._write('incoming', 'slot.bin', payload)
            self._write('incoming', 'slot.json', request)
            self.scan('incoming')

    def receive(self):
        with self.lock:
            request = self._read('incoming', 'slot.json', MAX_MESSAGE_BYTES)
            payload = self._read('incoming', 'slot.bin', CHUNK_BYTES)
            if request != self._read('incoming', 'slot.json', MAX_MESSAGE_BYTES):
                raise ValueError('Slot descriptor changed during read')
            return request, payload

    def receipt(self, raw):
        self._bounded(raw, MAX_MESSAGE_BYTES)
        with self.lock:
            try:
                same = self._read('ack', 'chunk.json', MAX_MESSAGE_BYTES) == raw
            except FileNotFoundError:
                same = False
            if not same:
                self._write('ack', 'chunk.json', raw)
                self.receipt_scanned = None
            # Replacing an unchanged response continuously can starve the
            # remote puller: its selected file version changes before download.
            if self.receipt_scanned != raw:
                self.scan('ack')
                self.receipt_scanned = raw

    def read_receipt(self):
        with self.lock:
            return self._read('ack', 'chunk.json', MAX_MESSAGE_BYTES)

    def clear_payload(self):
        """Remove only the sender's own two RAM files, never a backup/archive.

        Call after pausing. Receiving-side eviction needs separate scheduling
        and is deliberately not allowed by this method.
        """
        with self.lock:
            fd = self._pin('incoming')
            for name in ('slot.json', 'slot.bin'):
                try:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or info.st_nlink != 1):
                    raise ValueError('Refusing to clear an unowned slot')
                self._pin('incoming')
                os.unlink(name, dir_fd=fd)
            os.fsync(fd)
            self._pin('incoming')

    def close(self):
        for fd, *_ in self.dirs.values():os.close(fd)
        self.dirs.clear()
