"""Controller-owned directory anchors that cannot fall through an unmount.

Only descriptors registered by bootstrap are accepted as procfs anchors. All
components below an anchor are directories opened without following links.
Closing an anchor invalidates its paths; callers must retain it for all IO.
"""
import os
from pathlib import Path
import re
import stat

_anchors={}


def _anchor(path):
    parts=Path(path).parts
    if len(parts)<5 or parts[:4]!=('/','proc','self','fd'):return None
    if not parts[4].isdigit():raise ValueError('Invalid descriptor path')
    fd=int(parts[4]);expected=_anchors.get(fd)
    if expected is None:raise ValueError('Unregistered descriptor path')
    info=os.fstat(fd)
    if (info.st_dev,info.st_ino)!=expected:raise ValueError('Descriptor anchor changed')
    return fd,parts[5:]


def anchored(path):return _anchor(path) is not None


def check_path(path):
    path=Path(path);anchor=_anchor(path)
    if anchor is None:
        if not path.is_absolute() or path.resolve(strict=True)!=path:raise ValueError('Directory alias forbidden')
        return
    fd,parts=anchor;current=os.dup(fd)
    try:
        device=os.fstat(current).st_dev
        for part in parts:
            if part in ('','.', '..'):raise ValueError('Invalid directory component')
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=current)
            os.close(current);current=child
            if os.fstat(current).st_dev!=device:raise ValueError('Directory crossed filesystem')
    finally:os.close(current)


class PinnedTree:
    def __init__(self,fd):
        self.fd=os.dup(fd);info=os.fstat(self.fd)
        if not stat.S_ISDIR(info.st_mode):
            os.close(self.fd);raise ValueError('Expected directory anchor')
        _anchors[self.fd]=(info.st_dev,info.st_ino)
        self.path=Path('/proc/self/fd')/str(self.fd)

    def private(self,parts,uid,gid):
        current=os.dup(self.fd)
        try:
            device=os.fstat(current).st_dev
            for name in parts:
                if type(name) is not str or not re.fullmatch(r'[a-zA-Z0-9._-]{1,128}',name) or name in ('.','..'):
                    raise ValueError('Invalid directory component')
                created=False
                try:os.mkdir(name,mode=0o700,dir_fd=current);created=True
                except FileExistsError:pass
                child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=current)
                os.close(current);current=child
                if os.fstat(current).st_dev!=device:raise ValueError('Directory crossed filesystem')
                if created:os.fchown(current,uid,gid)
                info=os.fstat(current)
                if info.st_dev!=device or info.st_uid!=uid or info.st_mode&0o077:
                    raise ValueError('Unsafe private directory')
            return self.path.joinpath(*parts)
        finally:os.close(current)

    def close(self):
        if self.fd is not None:
            _anchors.pop(self.fd,None);os.close(self.fd);self.fd=None
