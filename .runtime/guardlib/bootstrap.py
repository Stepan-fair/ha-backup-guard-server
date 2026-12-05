"""Prepare only the source app's private /data tree before dropping privileges."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from .ha import require
from .launcher import CONTROLLER_UID, ENGINE_UID, TRANSPORT_GID
from .state import atomic_file, read_regular
from .storage import _sync_dir
from .transport import FOLDER_MARKER, STREAMS


def _directory(path, uid, gid, mode):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_gid == gid and
                stat.S_IMODE(info.st_mode) == mode, "unsafe_source_layout")
        return
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        os.fchown(fd, uid, gid)
        # No FOWNER or FSETID capability is needed to set sticky/setgid on a
        # directory as its owning user and group.
        before_gid = os.getegid()
        os.setegid(gid)
        try:
            os.seteuid(uid)
            try:
                os.fchmod(fd, mode)
            finally:
                os.seteuid(0)
        finally:
            os.setegid(before_gid)
        os.fsync(fd)
    finally:
        os.close(fd)
    _sync_dir(path.parent)


def _engine_digest(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and not info.st_mode & 0o7022 and info.st_mode & 0o001, "untrusted_engine")
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_RDONLY), "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source_layout(source_id, data=Path("/data"), binary=Path("/usr/local/bin/syncthing")):
    # Only runtime-supplied fixed roots. No paths from HA options, stdin or wire.
    require(isinstance(source_id, str) and re.fullmatch("[a-z0-9][a-z0-9_-]{0,127}", source_id)
            and source_id not in {"bin", "home", "run", "tmp"}, "invalid_source_id")
    info = data.lstat()
    require(data == data.resolve(strict=True) and stat.S_ISDIR(info.st_mode) and info.st_uid == 0
            and not info.st_mode & 0o022, "unsafe_source_layout")
    want = _engine_digest(binary)
    jail, receipt = data / "transport", data / ".backup-guard-source.json"
    try:
        info = receipt.lstat()
    except FileNotFoundError:
        require(not os.path.lexists(jail) and not os.path.lexists(data / "private"), "unknown_source_layout")
        evidence = {"schema": 1, "source_id": source_id, "engine": want, "next_engine": want}
        atomic_file(data, receipt.name, json.dumps(evidence).encode())
    else:
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and not info.st_mode & 0o077, "unsafe_source_layout")
        evidence = json.loads(read_regular(receipt, 1024))
        require(evidence.keys() == {"schema", "source_id", "engine", "next_engine"} and evidence["schema"] == 1
                and evidence["source_id"] == source_id, "unsafe_source_layout")
    _directory(data / "private", CONTROLLER_UID, TRANSPORT_GID, 0o700)
    _directory(jail, 0, 0, 0o755)
    require(set(os.listdir(jail)) <= {"bin", "home", "tmp", "run", source_id}, "unknown_source_layout")
    _directory(jail / "bin", 0, 0, 0o755)
    require(set(os.listdir(jail / "bin")) <= {"syncthing"}, "unknown_source_layout")
    target = jail / "bin" / "syncthing"
    try:
        installed = _engine_digest(target)
    except FileNotFoundError:
        installed = None
    require(installed is None or installed in {evidence["engine"], evidence["next_engine"]}, "untrusted_engine")
    if installed != want:
        evidence["next_engine"] = want
        atomic_file(data, receipt.name, json.dumps(evidence).encode())
        fd, name = tempfile.mkstemp(dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as out, binary.open("rb") as src:
                while chunk := src.read(1024 * 1024):
                    out.write(chunk)
                out.flush()
                os.fchmod(out.fileno(), 0o555)
                os.fsync(out.fileno())
            require(_engine_digest(Path(name)) == want, "engine_copy_failed")
            os.replace(name, target)
            _sync_dir(target.parent)
        finally:
            Path(name).unlink(missing_ok=True)
    for name, mode in (("home", 0o700), ("tmp", 0o700), ("run", 0o710)):
        _directory(jail / name, ENGINE_UID, TRANSPORT_GID, mode)
    site = jail / source_id
    _directory(site, CONTROLLER_UID, TRANSPORT_GID, 0o710)
    for name in STREAMS:
        directory = site / name
        _directory(directory, CONTROLLER_UID, TRANSPORT_GID, 0o3770)
        marker = directory / FOLDER_MARKER
        try:
            fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o640)
        except FileExistsError:
            info = marker.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == CONTROLLER_UID and info.st_nlink == 1
                    and info.st_size == 0 and not info.st_mode & 0o027, "unsafe_source_marker")
        else:
            try:
                os.fchmod(fd, 0o640)
                os.fchown(fd, CONTROLLER_UID, TRANSPORT_GID)
                os.fsync(fd)
            finally:
                os.close(fd)
            _sync_dir(directory)
    if evidence["engine"] != want:
        evidence["engine"] = want
        atomic_file(data, receipt.name, json.dumps(evidence).encode())
    return jail
