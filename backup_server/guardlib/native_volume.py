"""Pin a Supervisor-registered local ext4 share without mounting any device."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat


_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}')
_UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')


def discover_shares():
    """The backup API role cannot enumerate /mounts. Inspect actual kernel mounts."""
    result=[]
    rows=Path('/proc/self/mountinfo').read_text(encoding='ascii').splitlines()
    for line in rows:
        fields=line.split()
        if len(fields)<10 or ' - ext4 ' not in line:continue
        path=Path(fields[4])
        if path.parent!=Path('/share') or not _NAME.fullmatch(path.name):continue
        try:
            device=fields[2]
            if not re.fullmatch('[0-9]+:[0-9]+',device):continue
            udev=(Path('/run/udev/data')/('b'+device)).read_text().splitlines()
            uuid,=[l[13:] for l in udev if l.startswith('E:ID_FS_UUID=')]
            with NativeVolume(path,uuid):pass
            result.append(dict(name=path.name,type='disk',usage='share',filesystem='ext4',
                               user_path=str(path),uuid=uuid))
        except (OSError,ValueError):continue
    return {'mounts':result}


def mount_selection(info, name, uuid) -> Path:
    if (type(name) is not str or not _NAME.fullmatch(name) or type(uuid) is not str
            or not _UUID.fullmatch(uuid) or type(info) is not dict or type(info.get('mounts')) is not list):
        raise ValueError('Invalid registered disk selection')
    matches = [item for item in info['mounts'] if type(item) is dict and item.get('name') == name]
    if len(matches) != 1:
        raise ValueError('Missing or ambiguous registered disk')
    item = matches[0]
    path = Path('/share') / name
    if (item.get('type') != 'disk' or item.get('usage') != 'share' or item.get('uuid') != uuid
            or item.get('filesystem') != 'ext4' or item.get('user_path') != path.as_posix()):
        raise ValueError('Registered disk selection changed')
    # State alone is not evidence: an autofs trigger may not be active yet.
    # NativeVolume probes statvfs, then checks the actual mounted filesystem.
    return path


def validate_kernel_mount(mountinfo, mount_id, device, path):
    rows = [line.split() for line in mountinfo.splitlines()]
    matches = [row for row in rows if row and row[0] == str(mount_id)]
    if len(matches) != 1:
        raise ValueError('Disk mount is missing or ambiguous')
    row = matches[0]
    try:
        separator = row.index('-')
        safe = (row[2] == device and row[3] == '/' and row[4] == path.as_posix()
                and 'rw' in row[5].split(',') and row[separator + 1] == 'ext4'
                and 'rw' in row[separator + 3].split(','))
    except (ValueError, IndexError):
        safe = False
    if not safe:
        raise ValueError('Disk is not the selected writable ext4 root')


def _mount_id(fd):
    rows = Path(f'/proc/self/fdinfo/{fd}').read_text(encoding='ascii').splitlines()
    ids = [row.split()[1] for row in rows if row.startswith('mnt_id:')]
    if len(ids) != 1:
        raise ValueError('Mount identity is unavailable')
    return int(ids[0])


@dataclass(frozen=True)
class VolumeIdentity:
    path: Path
    uuid: str
    device: int
    inode: int
    mount_id: int


class NativeVolume:
    def __init__(self, path: Path, uuid: str):
        self.path, self.uuid, self.fd = Path(path), uuid, None
        if (self.path.parent != Path('/share') or not _NAME.fullmatch(self.path.name)
                or type(uuid) is not str or not _UUID.fullmatch(uuid)):
            raise ValueError('Only a registered share root can be selected')
        try:
            # statvfs triggers Supervisor's automount; never create a missing root.
            os.statvfs(self.path)
            if self.path.resolve(strict=True) != self.path:
                raise ValueError('Disk aliases are forbidden')
            self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            info = os.fstat(self.fd)
            self.identity = VolumeIdentity(self.path, uuid, info.st_dev, info.st_ino, _mount_id(self.fd))
            self.check()
        except BaseException:
            self.close()
            raise

    def check(self) -> VolumeIdentity:
        if self.fd is None:
            raise ValueError('Disk checker is closed')
        info, pinned = self.path.lstat(), os.fstat(self.fd)
        expected = (self.identity.device, self.identity.inode)
        if (not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != expected
                or (pinned.st_dev, pinned.st_ino) != expected or self.path.resolve(strict=True) != self.path):
            raise ValueError('Disk directory changed')
        # Also reject the HA data filesystem and the container's ordinary roots.
        for system in (Path('/'), Path('/data'), Path('/share')):
            if system.exists() and system.stat().st_dev == info.st_dev:
                raise ValueError('System filesystem cannot be used as archive disk')
        major_minor = f'{os.major(info.st_dev)}:{os.minor(info.st_dev)}'
        validate_kernel_mount(Path('/proc/self/mountinfo').read_text(encoding='ascii'),
                              self.identity.mount_id, major_minor, self.path)
        current = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if _mount_id(current) != self.identity.mount_id:
                raise ValueError('Disk mount was replaced')
        finally:
            os.close(current)
        udev = (Path('/run/udev/data') / ('b' + major_minor)).read_text(encoding='utf-8')
        uuids = [line[13:] for line in udev.splitlines() if line.startswith('E:ID_FS_UUID=')]
        if uuids != [self.uuid] or os.fstatvfs(self.fd).f_flag & os.ST_RDONLY:
            raise ValueError('Disk UUID or writable state changed')
        return self.identity

    __call__ = check

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
