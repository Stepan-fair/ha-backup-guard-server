"""Read-only inspection of HA's bounded shared-memory filesystem."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat

from .native_volume import _mount_id


@dataclass(frozen=True)
class StageIdentity:
    path: Path
    device: int
    inode: int
    capacity: int


def validate_mount(mountinfo: str, capacity: int, mount_id: int | None = None) -> tuple[int, int]:
    """Reject overlays, aliases, ordinary disk and unbounded temporary storage."""
    if type(capacity) is not int or not 32 * 1024**2 <= capacity:
        raise ValueError('Unsafe staging capacity')
    matches = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) >= 10 and fields[4] == '/dev/shm':
            # Supervisor overlays its private tmpfs on the host's /dev bind.
            # Select by the visible kernel handle, never by order or flags.
            if mount_id is None or fields[0] == str(mount_id):
                matches.append(fields)
    if len(matches) != 1:
        raise ValueError('Missing or ambiguous staging mount')
    fields = matches[0]
    try:
        separator = fields.index('-')
        major, minor = (int(value) for value in fields[2].split(':'))
        safe = {'rw', 'nosuid', 'nodev', 'noexec'} <= set(fields[5].split(','))
        # Supervisor mounts a private tmpfs without size= (kernel default).
        # Only accept this exact mount shape for the monitored large variant.
        if capacity > 128 * 1024**2 and not (
                separator == 6 and fields[separator+1:] == ['tmpfs','tmpfs','rw']
                and set(fields[5].split(',')) <= {'rw','nosuid','nodev','noexec','relatime','noatime'}):
            raise ValueError
        if fields[3] != '/' or fields[separator + 1] != 'tmpfs' or not safe or min(major, minor) < 0:
            raise ValueError
    except (ValueError, IndexError):
        raise ValueError('Unsafe staging mount') from None
    return major, minor


def stage_healthy():
    """An independent pressure tripwire, including engine journals and indexes."""
    fs = os.statvfs('/dev/shm')
    return ((fs.f_blocks - fs.f_bfree) * fs.f_frsize < 112 * 1024**2
            and fs.f_bavail * fs.f_frsize >= 4 * 1024**2)


def stage_identity(path: Path = Path('/dev/shm')) -> StageIdentity:
    if str(path) != '/dev/shm':
        raise ValueError('Staging path is fixed')
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o1777:
        raise ValueError('Unsafe staging owner or permissions')
    if path.resolve(strict=True) != path:
        raise ValueError('Staging alias is forbidden')
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not os.path.samestat(info, os.fstat(fd)):
            raise ValueError('Staging directory changed')
        stats = os.fstatvfs(fd)
        capacity = stats.f_blocks * stats.f_frsize
        mountinfo = Path('/proc/self/mountinfo').read_text(encoding='ascii')
        major, minor = validate_mount(mountinfo, capacity, _mount_id(fd))
        if not os.path.samestat(info, path.lstat()):
            raise ValueError('Staging directory changed')
    finally:
        os.close(fd)
    if info.st_dev != os.makedev(major, minor) or info.st_dev == path.parent.stat().st_dev:
        raise ValueError('Staging device changed')
    return StageIdentity(path, info.st_dev, info.st_ino, capacity)


def open_engine(path: Path, expected_digest: str) -> int:
    """Pin the image's root-owned ELF; never copy it to executable writable RAM."""
    if (type(expected_digest) is not str or not re.fullmatch(r'[0-9a-f]{64}', expected_digest)
            or not path.is_absolute() or path.resolve(strict=True) != path):
        raise ValueError('Unsafe engine image path or digest')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o7022 or not info.st_mode & 0o001
                or not 4 <= info.st_size <= 128 * 1024**2 or os.pread(fd, 4, 0) != b'\x7fELF'):
            raise ValueError('Unsafe engine image')
        with os.fdopen(os.dup(fd), 'rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = os.fstat(fd)
        if (digest != expected_digest or info.st_mtime_ns != after.st_mtime_ns
                or info.st_ctime_ns != after.st_ctime_ns or info.st_size != after.st_size):
            raise ValueError('Engine image digest mismatch')
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise
