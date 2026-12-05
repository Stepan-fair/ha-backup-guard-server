"""Crash-resumable retirement of controller-owned staging after HDD readback.

Order is final name, partial witness, digest journal. The journal remains the
ownership witness until both data names are gone. No archive or source backup
is removed, no directory is recursively cleared, and unknown files are kept.
"""
import hashlib
import os
import stat
import struct

from .chunks import CHUNK_BYTES, _MAGIC
from .protocol import _canonical, validate_record
from .pinned_tree import check_path


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def retire_chunks(store, record, *, check_volume, authorization, chunk_bytes=CHUNK_BYTES):
    validate_record(record)
    if not store.private_staging or type(chunk_bytes) is not int or not 4096 <= chunk_bytes <= CHUNK_BYTES:
        raise ValueError('Retirement requires native private staging')
    check_volume()
    generation = store.pin_identities([record])
    root = store.incoming
    check_path(root)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    handles = {}
    try:
        expected_root = os.fstat(directory)
        def check():
            check_volume()
            current = root.lstat()
            if (not stat.S_ISDIR(current.st_mode) or current.st_uid != os.geteuid()
                    or current.st_mode & 0o077
                    or (current.st_dev, current.st_ino) != (expected_root.st_dev, expected_root.st_ino)):
                raise ValueError('Retirement directory changed')
            if store.pin_identities([record]) != generation:
                raise ValueError('Independent archive changed before staging removal')
        check()
        name = record['slug'] + '-' + record['sha256'] + '.tar'
        partial, journal = '.syncthing.' + name + '.tmp', '.' + name + '.chunks'
        snapshots = {}
        for item in (journal, partial, name):
            try:
                fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                continue
            handles[item] = fd
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink not in (1, 2)):
                raise ValueError('Unsafe retirement file')
            snapshots[item] = _stamp(info)
        if not handles:
            with authorization():check()
            return
        store.verify([record])
        check()
        if journal not in handles or (name in handles and partial not in handles):
            raise ValueError('Retirement ownership witness is missing')
        import fcntl
        fcntl.flock(handles[journal], fcntl.LOCK_EX | fcntl.LOCK_NB)
        header = _canonical({'version': 1, 'record': record, 'chunk_bytes': chunk_bytes})
        header = _MAGIC + struct.pack('!I', len(header)) + header
        count = (record['bytes'] + chunk_bytes - 1) // chunk_bytes
        if (os.fstat(handles[journal]).st_nlink != 1
                or snapshots[journal][2] != len(header) + count * 32
                or os.pread(handles[journal], len(header), 0) != header):
            raise ValueError('Retirement journal is not a completed matching assembly')
        if partial in handles:
            info = os.fstat(handles[partial])
            if info.st_nlink != (2 if name in handles else 1):
                raise ValueError('Unexpected staging hard link')
            if name in handles and snapshots[name] != snapshots[partial]:
                raise ValueError('Final staging file lost its ownership witness')
            digest = hashlib.sha256()
            offset = 0
            while offset < record['bytes']:
                data = os.pread(handles[partial], min(CHUNK_BYTES, record['bytes']-offset), offset)
                if not data:raise ValueError('Staging ended during retirement verification')
                digest.update(data);offset += len(data)
            if info.st_size != record['bytes'] or digest.hexdigest() != record['sha256']:
                raise ValueError('Staging bytes differ from the verified archive')
        def unchanged(item):
            visible = os.stat(item, dir_fd=directory, follow_symlinks=False)
            if (not stat.S_ISREG(visible.st_mode) or _stamp(visible) != snapshots[item]
                    or _stamp(os.fstat(handles[item])) != snapshots[item]):
                raise ValueError('Retirement file changed')
        for item in handles:unchanged(item)
        for item in (name, partial, journal):
            if item not in handles:continue
            with authorization():
                check()
                unchanged(item)
                # Final and witness must still name the same private inode.
                if item == name:unchanged(partial)
                os.unlink(item, dir_fd=directory)
                os.fsync(directory)
                if item == name:
                    # Removing our own hard link changes ctime and nlink.
                    info = os.fstat(handles[partial])
                    if info.st_nlink != 1 or _stamp(info)[:4] != snapshots[partial][:4]:
                        raise ValueError('Staging witness changed during retirement')
                    snapshots[partial] = _stamp(info)
            # Lease expiry during fsync leaves the remaining witness for retry.
        check()
    finally:
        for fd in handles.values():os.close(fd)
        os.close(directory)
