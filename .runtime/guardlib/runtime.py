"""Linux filesystem boundaries, independent snapshots and Syncthing control mailboxes."""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import threading
import time

from .ha import GuardError, JOB_NAME, require
from .protocol import MAX_MESSAGE_BYTES, open_message, validate_record
from .service import basename
from .state import atomic_file, read_regular
from .storage import _assert_stable, _copy_payload, _open_regular, _snapshot, _sync_dir, _verify_manifest
from .transport import TransportError, folder_ids


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns if os.name != "nt" else 0]


class SourceFiles:
    def __init__(self, journal, incoming, backup, download, transport, reserve):
        self.j, self.incoming, self.backup = journal, Path(incoming), Path(backup)
        self.download, self.transport, self.reserve = download, transport, reserve
        self.work = self.incoming.parent / ".queue-work"
        self.work.mkdir(mode=0o700, exist_ok=True)
        info = self.work.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_dev == self.incoming.stat().st_dev, "queue_directory")
        if os.name == "posix":
            require(info.st_uid == os.geteuid() and not info.st_mode & 0o077, "queue_directory")

    def preflight(self, maximum):
        needs = {}
        for path in (self.backup, self.work):
            dev = path.stat().st_dev
            needs[dev] = needs.get(dev, self.reserve) + maximum
        for path in (self.backup, self.work):
            require(shutil.disk_usage(path).free >= needs[path.stat().st_dev], "source_full")

    def _workfile(self, p):
        name = p["work_name"]
        require(re.fullmatch(r"[0-9a-f]{32}\.part", name), "invalid_private_state")
        return self.work / name

    def snapshot(self, metadata, p):
        paths = self._originals(metadata)
        require(len(paths) == 1, "local_original_unavailable")
        original = paths[0]
        # O_PATH pins the inode even when only Supervisor may read the TAR.
        flags = getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(original, flags)
        try:
            info = os.fstat(fd)
            generation = stamp(info)
            require(stat.S_ISREG(info.st_mode) and info.st_size == metadata["bytes"]
                    and stamp(original.lstat()) == generation, "local_changed")
            result = self._copy_snapshot(metadata, p)
            require(stamp(os.fstat(fd)) == generation and stamp(original.lstat()) == generation
                    and self._originals(metadata) == paths, "local_changed")
            return result
        finally:
            os.close(fd)

    def _copy_snapshot(self, metadata, p):
        if "work_name" not in p:
            p["work_name"] = secrets.token_hex(16) + ".part"
            path = self._workfile(p)
            with path.open("xb") as f:
                info = os.fstat(f.fileno())
            _sync_dir(self.work)
            p["work_id"] = [info.st_dev, info.st_ino]
            self.j.put(pending=p)
        path = self._workfile(p)
        with _open_regular(path, "r+b") as out:
            info = os.fstat(out.fileno())
            require([info.st_dev, info.st_ino] == p["work_id"] and info.st_nlink == 1, "queue_changed")
            out.truncate(0)
            remaining = metadata["bytes"]
            digest = hashlib.sha256()
            with self.download(metadata["slug"]) as stream:
                while remaining:
                    chunk = stream.read(min(1024 * 1024, remaining))
                    require(0 < len(chunk) <= remaining, "download_incomplete")
                    out.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                require(not stream.read(1), "download_size_changed")
            out.flush()
            os.fsync(out.fileno())
            record = dict(metadata, sha256=digest.hexdigest())
            validate_record(record)
            out.seek(0)
            require(_copy_payload(out, record["bytes"]) == record["sha256"], "snapshot_readback")
            _verify_manifest(out, record)
        return record

    def _owned(self, path, p):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and [info.st_dev, info.st_ino] == p["work_id"], "queue_changed")

    def publish(self, record, p):
        work = self._workfile(p)
        self._owned(work, p)
        final = self.incoming / basename(record)
        if os.name == "posix":
            # Explicit group applies even when the private work directory has no setgid.
            os.chmod(work, 0o440)
        try:
            os.link(work, final)
        except FileExistsError:
            self._owned(final, p)
        _sync_dir(self.incoming)
        self.enable(record)

    def enable(self, record):
        self.transport.allow(record)

    def block_policy(self, blocked):
        self.transport.set_block("policy", blocked)

    def withdraw(self, record, p):
        self.enable(record)
        final = self.incoming / basename(record)
        try:
            self._owned(final, p)
        except FileNotFoundError:
            pass
        else:
            final.unlink()
            _sync_dir(self.incoming)
        self.transport.scan()

    def cleanup(self, record, p):
        self.transport.pause()
        work = self._workfile(p)
        try:
            self._owned(work, p)
        except FileNotFoundError:
            return
        work.unlink()
        _sync_dir(self.work)

    def _originals(self, record):
        require(JOB_NAME.fullmatch(record["name"]), "invalid_job_name")
        # Supervisor uses its slug or a slugified unique job name plus date.
        prefix = "backup_guard_" + record["name"].split()[-1]
        matches = []
        with os.scandir(self.backup) as items:
            for item in items:
                if item.name == record["slug"] + ".tar" or re.fullmatch(
                        prefix + r"(?:_[a-zA-Z0-9_.-]{1,150})?\.tar", item.name):
                    matches.append(self.backup / item.name)
                    require(len(matches) == 1, "local_changed")
        return matches

    def check_original(self, record):
        paths = self._originals(record)
        require(len(paths) == 1, "local_original_unavailable")
        path = paths[0]
        with _open_regular(path) as stream:
            info = os.fstat(stream.fileno())
            require(info.st_size == record["bytes"] and
                    _copy_payload(stream, info.st_size) == record["sha256"], "local_changed")
            _verify_manifest(stream, record)
            _assert_stable(path, stream, _snapshot(info))
        return (path, stamp(info))

    def recheck(self, checked):
        path, wanted = checked
        require(stamp(path.lstat()) == wanted, "local_changed")

    def absent(self, record):
        return not self._originals(record)


def _mounts():
    return [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]


def _dev(info):
    return f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"


def _mount_id(fd):
    data = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
    return int(next(line.split()[1] for line in data if line.startswith("mnt_id:")))


def receiver_paths(data, provision):
    root = data / "vault"
    jail = root / "transport"
    require(type(provision) is dict
            and provision.get("archive_root", str(root)) == str(root)
            and provision.get("jail", str(jail)) == str(jail), "untrusted_provisioning")
    require(data.is_absolute() and jail == jail.resolve(strict=True)
            and data.stat().st_dev == root.stat().st_dev, "volume_unavailable")
    return root, jail


class Volume:
    """Pin open mounts throughout the process and revalidate kernel and udev identities."""
    def __init__(self, root, stage, archive_uuid, staging_uuid, staging_dev, stage_total):
        self.root, self.stage = Path(root), Path(stage)
        self.mounts = _mounts
        self.pins = []
        self.staging_dev = staging_dev
        try:
            for path, uuid, total in [(self.root, archive_uuid, None), (self.stage, staging_uuid, stage_total)]:
                require(path == path.resolve(strict=True), "volume_unavailable")
                fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
                info = os.fstat(fd)
                self.pins.append((path, fd, info.st_dev, info.st_ino, uuid, total, _mount_id(fd)))
            require(self.pins[0][2] != self.pins[1][2] and archive_uuid and
                    type(stage_total) is int and stage_total > 0, "volume_unavailable")
            self()
        except BaseException:
            self.close()
            raise

    @property
    def staging_identity(self):
        return self.pins[1][2:4]

    def __call__(self):
        mounts = self.mounts()
        for path, fd, dev, ino, uuid, total, mount_id in self.pins:
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == (dev, ino)
                    and os.fstat(fd).st_dev == dev, "volume_unavailable")
            mounted = [m for m in mounts if m[0] == str(mount_id)]
            require(len(mounted) == 1 and mounted[0][2] == _dev(info), "volume_unavailable")
            fields = mounted[0]
            split = fields.index("-")
            require("rw" in fields[5].split(",") and "rw" in fields[split + 3].split(","),
                    "volume_unavailable")
            # Opening the current path checks for a bind replacement even on the same device.
            other = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
            try:
                require(_mount_id(other) == mount_id, "volume_unavailable")
            finally:
                os.close(other)
            fs = os.fstatvfs(fd)
            require(not fs.f_flag & os.ST_RDONLY, "volume_unavailable")
            if uuid:
                udev = Path("/run/udev/data") / ("b" + _dev(info))
                identities = [line[13:] for line in udev.read_text().splitlines() if line.startswith("E:ID_FS_UUID=")]
                require(identities == [uuid], "volume_unavailable")
            else:
                require(total and _dev(info) == self.staging_dev, "volume_unavailable")
            if total is not None:
                require(total == fs.f_blocks * fs.f_frsize, "volume_unavailable")

    def close(self):
        for _, fd, *_ in self.pins:
            os.close(fd)
        self.pins.clear()


class Transport:
    def __init__(self, api, pair):
        self.api, self.ids = api, folder_ids(pair)
        self.allowed = None
        self.blocks = set()
        self.lock = threading.RLock()

    def set_block(self, reason, enabled):
        with self.lock:
            if enabled:
                if reason not in self.blocks:
                    self.pause()
                    self.blocks.add(reason)
            else:
                self.blocks.discard(reason)

    def require_unblocked(self):
        with self.lock:
            require(not self.blocks, "transfer_paused")

    def pause(self):
        with self.lock:
            self.api.set_paused(self.ids["incoming"], True)
            self.allowed = None

    def allow(self, record):
        name = basename(record)
        with self.lock:
            self.require_unblocked()
            if self.allowed == name:
                return
            folder = self.ids["incoming"]
            self.api.set_archive_allowlist(folder, [name])
            self.api.set_paused(folder, False)
            self.allowed = name
        try:
            self.scan()
        except TransportError:
            # The policy/unpause was acknowledged. Retrying the job must not
            # repeatedly restart an already-running scan of a large file.
            raise GuardError("transport_scan_wait") from None

    def scan(self):
        self.api.rescan(self.ids["incoming"])


class Mailbox:
    def __init__(self, site, transport, peer_key, stop):
        self.site, self.transport, self.key, self.stop = Path(site), transport, peer_key, stop
        self.check_job_grant = None
        self.dirs = {}
        for name in ("request", "ack"):
            path = self.site / name
            require(path == path.resolve(strict=True), "unsafe_mailbox")
            fd = os.open(path, os.O_NOFOLLOW | os.O_DIRECTORY | os.O_RDONLY)
            self.dirs[name] = (fd, path)

    def _path(self, name):
        fd, path = self.dirs[name]
        pinned, live = os.fstat(fd), path.lstat()
        require((pinned.st_dev, pinned.st_ino) == (live.st_dev, live.st_ino), "unsafe_mailbox")
        return Path(f"/proc/self/fd/{fd}")

    def write(self, name, lane, data):
        require(lane in {"lease", "job"}, "invalid_lane")
        self._path(name)
        fd, _ = self.dirs[name]
        temporary = ".guard-write-" + secrets.token_hex(16)
        handle = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o640, dir_fd=fd)
        try:
            with os.fdopen(handle, "wb") as writer:
                os.fchmod(writer.fileno(), 0o640)
                writer.write(data)
                writer.flush()
                os.fsync(writer.fileno())
            os.replace(temporary, lane + ".json", src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=fd)
            except FileNotFoundError:
                pass
        self.transport.api.rescan(self.transport.ids[name])

    def read(self, name, lane):
        require(lane in {"lease", "job"}, "invalid_lane")
        return read_regular(self._path(name) / (lane + ".json"), MAX_MESSAGE_BYTES)

    def exchange(self, lane, raw, timeout):
        # The source generated this envelope. All replies are verified before even matching the sequence.
        request = json.loads(raw)["body"]
        deadline = time.monotonic() + timeout
        self.write("request", lane, raw)
        while not self.stop.is_set() and time.monotonic() <= deadline:
            if lane == "job" and self.check_job_grant is not None:
                grant = request["payload"]
                require(self.check_job_grant() == (grant["receiver_boot"], grant["fence"]), "lease_expired")
            try:
                reply = self.read("ack", lane)
                body = open_message(reply, self.key)
                if body.get("request_seq") == request["seq"] and body.get("session") == request["session"]:
                    return reply
            except (FileNotFoundError, ValueError, GuardError):
                pass
            self.stop.wait(0.25)
        raise GuardError("peer_timeout")

    def close(self):
        for fd, _ in self.dirs.values():
            os.close(fd)
        self.dirs.clear()


def trusted_json(path):
    path = Path(path)
    require(path == path.resolve(strict=True), "untrusted_provisioning")
    info = path.lstat()
    ancestors = [path, *path.parents]
    if os.name == "posix":
        require(all(p.lstat().st_uid == 0 and not p.lstat().st_mode & 0o022 for p in ancestors),
                "untrusted_provisioning")
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "untrusted_provisioning")
    return json.loads(read_regular(path, 16384))


class Acceptance:
    def __init__(self, path, instance, fingerprint, journal=None):
        self.path, self.instance, self.fingerprint, self.j = Path(path), instance, fingerprint, journal

    def __call__(self, records):
        try:
            doc = trusted_json(self.path)
        except FileNotFoundError:
            return None
        require(type(doc) is dict and doc.keys() == {"schema", "instance_sha256", "key_sha256", "sha256", "level"}
                and type(doc["schema"]) is int and doc["schema"] == 1
                and doc["level"] in {"restore_accepted", "decryption_accepted"}
                and doc["instance_sha256"] == self.instance and
                bool(re.fullmatch(r"[a-f0-9]{64}", doc["sha256"])), "invalid_acceptance")
        key = self.fingerprint()
        if doc["key_sha256"] != key:
            return None
        matched = any(r["sha256"] == doc["sha256"] and r["instance_sha256"] == self.instance for r in records)
        if not matched and (self.j is None or self.j.get("accepted") != doc):
            return None
        if self.j and self.j.get("accepted") != doc:
            self.j.put(accepted=doc)
        return doc["level"]
