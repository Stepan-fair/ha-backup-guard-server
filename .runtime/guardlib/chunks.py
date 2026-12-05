"""Durable, bounded assembly outside the untrusted transport's memory jail.

One writer owns a journal lock. Data is synced before its digest is appended and
synced. A receipt is valid only after both operations and a fresh volume check.
The caller supplies the pinned HDD checker and an already admitted signed record.
"""
import hashlib
import os
from pathlib import Path
import stat
import struct

from .protocol import _canonical, validate_record
from .pinned_tree import check_path


CHUNK_BYTES = 8 * 1024**2
_MAGIC = b'BGCHUNK1'
_FLAGS = os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)

class ChunkIntegrityError(ValueError):
    """Durable bytes differ from acknowledged or complete data."""


def chunk_digest(data: bytes) -> str:
    if type(data) is not bytes or not 0 < len(data) <= CHUNK_BYTES:
        raise ValueError('Invalid chunk payload')
    return hashlib.sha256(data).hexdigest()


def _identity(info):
    return info.st_dev, info.st_ino


def _write_at(fd, data, offset):
    view = memoryview(data)
    while view:
        written = os.pwrite(fd, view, offset)
        if written <= 0:
            raise OSError('Incomplete chunk write')
        view = view[written:]
        offset += written


class ChunkAssembly:
    """Sequential chunks, crash recovery, idempotent receipts, no overwrite.

    The private directory must be on the admitted volume and writable only by
    the controller. Journal digests are read on demand, so RAM is independent of
    archive size. This class verifies bytes; ArchiveStore verifies HA semantics.
    """

    def __init__(self, root: Path, record: dict, *, chunk_bytes=CHUNK_BYTES, check_volume):
        validate_record(record)
        if type(chunk_bytes) is not int or not 4096 <= chunk_bytes <= CHUNK_BYTES:
            raise ValueError('Invalid chunk size')
        self.root = Path(root)
        self.check_volume = check_volume
        self.chunk_bytes = chunk_bytes
        self.size = record['bytes']
        self.digest = record['sha256']
        self.count = (self.size + chunk_bytes - 1) // chunk_bytes
        self.name = record['slug'] + '-' + self.digest + '.tar'
        self.partial = self.root / ('.syncthing.' + self.name + '.tmp')
        self._journal_name = '.' + self.name + '.chunks'
        header = _canonical({'version': 1, 'record': record, 'chunk_bytes': chunk_bytes})
        self._header = _MAGIC + struct.pack('!I', len(header)) + header
        self._root_fd = self._journal_fd = self._data_fd = None
        self._failed = False
        try:
            self.check_volume()
            check_path(self.root)
            self._root_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            info = os.fstat(self._root_fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError('Unsafe assembly directory ownership')
            self._root_identity = _identity(info)
            self._journal_fd = self._open(self._journal_name, create=True)
            import fcntl
            fcntl.flock(self._journal_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._journal_identity = _identity(os.fstat(self._journal_fd))
            length = os.fstat(self._journal_fd).st_size
            if length<len(self._header):
                # Only an exact interrupted initial header can be resumed. Once
                # any payload exists, a short header indicates corruption.
                prefix=os.pread(self._journal_fd,length,0)
                if prefix!=self._header[:length] or length>0 and (self.partial.exists() or (self.root/self.name).exists()):
                    raise ValueError('Interrupted header has ambiguous ownership')
                _write_at(self._journal_fd, self._header, 0)
                os.fsync(self._journal_fd)
                length = len(self._header)
            if (length < len(self._header) or length > len(self._header) + self.count * 32
                    or os.pread(self._journal_fd, len(self._header), 0) != self._header):
                raise ValueError('Chunk journal differs from admitted record')
            self.next_index = (length - len(self._header)) // 32
            self._data_fd = self._open(self.partial.name, create=self.next_index == 0, witness=True)
            self._data_identity = _identity(os.fstat(self._data_fd))
            committed = min(self.next_index * chunk_bytes, self.size)
            if os.fstat(self._data_fd).st_size < committed:
                raise ValueError('Committed chunk data is missing')
            self._check()
            os.ftruncate(self._data_fd, committed)
            os.fsync(self._data_fd)
            os.ftruncate(self._journal_fd, len(self._header) + self.next_index * 32)
            os.fsync(self._journal_fd)
            os.fsync(self._root_fd)
            self._check()
        except BaseException:
            self.close()
            raise

    def _open(self, name, *, create=False, witness=False):
        fd = os.open(name, _FLAGS | (os.O_CREAT if create else 0), 0o600, dir_fd=self._root_fd)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077):
                raise ValueError('Unsafe assembly file')
            if info.st_nlink != 1:
                final = os.stat(self.name, dir_fd=self._root_fd, follow_symlinks=False) if witness else None
                if (info.st_nlink != 2 or final is None or not stat.S_ISREG(final.st_mode)
                        or _identity(final) != _identity(info)):
                    raise ValueError('Unexpected assembly hard link')
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _check(self):
        if self._failed or self._root_fd is None:
            raise ValueError('Assembly must be reopened after failure')
        self.check_volume()
        info = self.root.lstat()
        if not stat.S_ISDIR(info.st_mode) or _identity(info) != self._root_identity:
            raise ValueError('Assembly directory changed')
        for name, fd, identity in ((self._journal_name, self._journal_fd, self._journal_identity),
                                   (self.partial.name, self._data_fd, self._data_identity)):
            info = os.stat(name, dir_fd=self._root_fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or _identity(info) != identity or _identity(os.fstat(fd)) != identity:
                raise ValueError('Assembly file changed')

    def _save(self, index, digest):
        _write_at(self._journal_fd, bytes.fromhex(digest), len(self._header) + index * 32)
        os.fsync(self._journal_fd)

    def accept(self, index: int, payload: bytes, digest: str):
        self._check()
        if (type(index) is not int or not 0 <= index <= self.next_index or index >= self.count
                or type(digest) is not str or chunk_digest(payload) != digest
                or len(payload) != min(self.chunk_bytes, self.size - index * self.chunk_bytes)):
            raise ValueError('Invalid or out-of-order chunk')
        offset = index * self.chunk_bytes
        if index < self.next_index:
            saved = os.pread(self._journal_fd, 32, len(self._header) + index * 32)
            actual = os.pread(self._data_fd, len(payload), offset)
            if saved.hex() != digest or actual != payload:
                raise ChunkIntegrityError('Committed chunk differs from receipt')
            self._check()
            return
        try:
            _write_at(self._data_fd, payload, offset)
            os.fsync(self._data_fd)
            self._check()
            self._save(index, digest)
            self._check()
            self.next_index += 1
        except BaseException:
            self._failed = True
            raise

    def complete(self) -> Path:
        self._check()
        if self.next_index != self.count or os.fstat(self._data_fd).st_size != self.size:
            raise ValueError('Archive is incomplete')
        before = os.fstat(self._data_fd)
        digest = hashlib.sha256()
        offset = 0
        while offset < self.size:
            data = os.pread(self._data_fd, min(CHUNK_BYTES, self.size - offset), offset)
            if not data:
                raise ValueError('Archive ended during verification')
            digest.update(data)
            offset += len(data)
        after = os.fstat(self._data_fd)
        if (digest.hexdigest() != self.digest or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns):
            raise ChunkIntegrityError('Complete archive verification failed')
        self._check()
        try:
            os.link(self.partial.name, self.name, src_dir_fd=self._root_fd,
                    dst_dir_fd=self._root_fd, follow_symlinks=False)
        except FileExistsError:
            info = os.stat(self.name, dir_fd=self._root_fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or _identity(info) != self._data_identity:
                raise ValueError('Archive publication would overwrite an existing file') from None
        os.fsync(self._root_fd)
        self._check()
        return self.root / self.name

    def close(self):
        for name in ('_data_fd', '_journal_fd', '_root_fd'):
            fd = getattr(self, name, None)
            if fd is not None:
                os.close(fd)
                setattr(self, name, None)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
