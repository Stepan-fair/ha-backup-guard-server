"""Receiver-owned archive storage, verification, reservations and retention."""

from contextlib import contextmanager, nullcontext, ExitStack
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import tarfile
from tempfile import NamedTemporaryFile
from uuid import uuid4

from guardlib.protocol import MAX_ITEMS, validate_record
from .pinned_tree import anchored,check_path

_READ_BLOCK = 1024 * 1024
_MANIFEST_LIMIT = 4 * 1024 * 1024
_PAX_LIMIT = 16 * 1024
_TAR_BLOCK = tarfile.BLOCKSIZE
_TAR_END = bytes(_TAR_BLOCK)
_SOURCE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}")
_COMPONENT = re.compile(r"[A-Za-z0-9_-]{1,128}")
_MEMBER = re.compile(r"[A-Za-z0-9_-]{1,128}\.tar(?:\.gz)?")
_WINDOWS_RESERVED = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])")
_MOSCOW = timezone(timedelta(hours=3))
_OPEN_SAFETY = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
_PAX_KEYS = {"size", "path", "mtime", "atime", "ctime", "uid", "gid", "uname", "gname"}
_HA_FOLDERS = {
    "ssl": "ssl", "share": "share", "media": "media",
    "apps/local": "apps_local", "addons/local": "addons_local",
}
_LOGGER = logging.getLogger(__name__)


class InactiveReservation(ValueError):
    """A matching archive record no longer has an active staging reservation."""


def _authorized_commit(db, authorization):
    # SQLite requests permission for COMMIT before it starts flushing pages.
    # Releasing the lease lock here lets heartbeats continue during disk I/O.
    denied = None

    def authorize(action, operation, _table, _database, _trigger):
        nonlocal denied
        if action == sqlite3.SQLITE_TRANSACTION and operation == "COMMIT":
            try:
                with authorization():
                    pass
            except Exception as error:
                denied = error
                return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    db.set_authorizer(authorize)
    try:
        db.execute("COMMIT")
    except sqlite3.DatabaseError:
        if denied is not None:
            raise denied from None
        raise
    finally:
        db.set_authorizer(None)


def _hex(value, length):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{%d}" % length, value) is not None


def _basename(record):
    return f"{record['slug']}-{record['sha256']}.tar"


def _staging_paths(incoming, record):
    name = _basename(record)
    return incoming / name, incoming / f".syncthing.{name}.tmp", incoming / f"~syncthing~{name}.tmp"


def _is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _directory(path):
    info = path.lstat()
    if _is_link(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("Unsafe archive or transport directory")
    return info


def _file_stat(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if _is_link(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError("Archive or transport file is not a regular file")
    return info


def _identity(info):
    return info.st_dev, info.st_ino


def _snapshot(info):
    # Windows' st_ctime is not a POSIX change timestamp and can differ between
    # lstat and fstat after a rename.
    changed = info.st_ctime_ns if os.name != "nt" else None
    return _identity(info), info.st_size, info.st_mtime_ns, changed


def _sync_dir(path):
    if os.name != "nt":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | _OPEN_SAFETY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _publish_no_replace(work, final):
    # The private name remains the ownership witness for the life of
    # the archive. link() fails when any unowned file occupies final.
    os.link(work, final)


def _owned_directory(path, expected_device=None, mode=0o700):
    try:
        info = _directory(path)
    except FileNotFoundError:
        path.mkdir(mode=mode, exist_ok=True)
        info = _directory(path)
        _sync_dir(path.parent)
    if expected_device is not None and info.st_dev != expected_device:
        raise ValueError("Archive and journal must remain on the selected filesystem")
    return _identity(info)


@contextmanager
def _open_regular(path, mode="rb"):
    expected = _file_stat(path)
    if expected is None:
        raise FileNotFoundError(errno.ENOENT, "Missing archive or transport file", path)
    flags = os.O_RDONLY if mode == "rb" else os.O_RDWR
    flags |= _OPEN_SAFETY | getattr(os, "O_BINARY", 0)
    if os.open in os.supports_dir_fd:
        parent = _directory(path.parent)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | _OPEN_SAFETY)
        try:
            if _identity(os.fstat(directory)) != _identity(parent):
                raise ValueError("Archive or transport directory changed")
            descriptor = os.open(path.name, flags, dir_fd=directory)
        finally:
            os.close(directory)
    else:
        descriptor = os.open(path, flags)
    with os.fdopen(descriptor, mode) as stream:
        current = os.fstat(stream.fileno())
        if not stat.S_ISREG(current.st_mode) or _identity(expected) != _identity(current):
            raise ValueError("Archive or transport file changed while opening")
        yield stream


def _assert_stable(path, stream, snapshot):
    named_info = _file_stat(path)
    if (
        named_info is None
        or _snapshot(named_info) != snapshot
        or _snapshot(os.fstat(stream.fileno())) != snapshot
    ):
        raise ValueError("Archive or transport file changed during the read")


def _copy_payload(source, size, destination=None):
    """Read exactly the advertised bytes without copying an appended suffix."""
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        block = source.read(min(_READ_BLOCK, remaining))
        if not block:
            raise ValueError("Archive is shorter than its signed size")
        digest.update(block)
        if destination is not None:
            destination.write(block)
        remaining -= len(block)
    if source.read(1):
        raise ValueError("Archive is larger than its signed size")
    return digest.hexdigest()


def _pax_fields(data):
    fields = {}
    while data:
        length, sep, _ = data.partition(b" ")
        if not sep or not length.isdigit() or len(length) > 5:
            raise ValueError("Invalid outer TAR PAX header")
        entry_length = int(length)
        field = data[len(length) + 1:entry_length]
        if not field or entry_length > len(data) or not field.endswith(b"\n"):
            raise ValueError("Invalid outer TAR PAX field length")
        key, sep, value = field[:-1].partition(b"=")
        if not sep:
            raise ValueError("Invalid outer TAR PAX field")
        key = key.decode("ascii")
        if key not in _PAX_KEYS or key in fields:
            raise ValueError("Unsupported or duplicate outer TAR PAX field")
        fields[key] = value.decode("utf-8")
        data = data[entry_length:]
    return fields


def _tar_entries(stream, archive_size):
    """Walk plain/PAX headers without extraction or unbounded extension reads."""
    if archive_size % _TAR_BLOCK:
        raise ValueError("Outer TAR is truncated")
    pending = None
    offset = 0
    for _ in range((MAX_ITEMS + 2) * 2 + 1):
        stream.seek(offset)
        header = stream.read(_TAR_BLOCK)
        if header == _TAR_END:
            if pending is not None or stream.read(_TAR_BLOCK) != _TAR_END:
                raise ValueError("Outer TAR lacks its end marker")
            padding = archive_size - stream.tell()
            if not 0 <= padding < tarfile.RECORDSIZE or stream.read(padding) != bytes(padding):
                raise ValueError("Outer TAR has trailing data")
            return
        try:
            member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        except tarfile.HeaderError:
            raise ValueError("Invalid outer TAR header") from None
        start = offset + _TAR_BLOCK
        size = member.size
        if member.type == tarfile.XHDTYPE:
            if pending is not None or not 0 < size <= _PAX_LIMIT or start + size > archive_size:
                raise ValueError("Invalid outer TAR PAX header")
            pending = _pax_fields(stream.read(size))
        elif member.type in (tarfile.REGTYPE, tarfile.AREGTYPE):
            fields, pending = pending or {}, None
            size_text = fields.get("size")
            if size_text is not None:
                if re.fullmatch(r"[0-9]{1,19}", size_text) is None:
                    raise ValueError("Invalid outer TAR member size")
                size = int(size_text)
            name = fields.get("path", member.name).removeprefix("./")
            if size <= 0 or start + size > archive_size or (
                name != "backup.json" and _MEMBER.fullmatch(name) is None
            ):
                raise ValueError("Invalid or truncated outer TAR member")
            yield name, start, size
        else:
            raise ValueError("Unsupported outer TAR member type")
        offset = start + ((size + _TAR_BLOCK - 1) // _TAR_BLOCK) * _TAR_BLOCK
        stream.seek(start + size)
        padding = offset - (start + size)
        if stream.read(padding) != bytes(padding):
            raise ValueError("Invalid outer TAR member padding")
    raise ValueError("Too many outer TAR headers or missing end marker")


def _unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("Duplicate backup manifest field")
        fields[key] = value
    return fields


def _encrypted_component(stream, start, size):
    # SecureTar v2 and v3 put an explicit version and plaintext length in the
    # first 32 bytes. Checking framing does not require the restore password.
    stream.seek(start)
    header = stream.read(min(size, 32))
    if len(header) != 32 or header[:9] != b"SecureTar" or header[10:16] != bytes(6):
        raise ValueError("Backup component has no supported SecureTar header")
    version = header[9]
    plain = int.from_bytes(header[16:24], "big")
    if version == 2:
        expected = 48 + (plain // 16 + 1) * 16
    elif version == 3:
        chunks = (plain + _READ_BLOCK - 1) // _READ_BLOCK
        expected = 136 + plain + 17 * chunks
    else:
        raise ValueError("Unsupported SecureTar version")
    if plain == 0 or size != expected:
        raise ValueError("Backup component has an invalid encrypted length")


def _manifest_components(manifest):
    home = manifest["homeassistant"]
    extra = manifest["extra"]
    if (
        manifest["protected"] is not True
        or home["exclude_database"] is not False
        or type(extra["with_automatic_settings"]) is not bool
        or type(extra["instance_id"]) is not str
        or not extra["instance_id"]
    ):
        raise ValueError("Backup is unprotected or omits required metadata")
    folders = manifest["folders"]
    addons = manifest["addons"]
    if type(folders) is not list or type(addons) is not list:
        raise ValueError("Invalid backup components")
    if "ssl" not in folders or any(type(folder) is not str or folder not in _HA_FOLDERS for folder in folders):
        raise ValueError("Backup must contain the SSL folder and recognized HA folders")
    if any(type(addon) is not dict for addon in addons):
        raise ValueError("Invalid backup add-on metadata")
    addon_slugs = [addon["slug"] for addon in addons]
    reserved = {"homeassistant", "supervisor", *_HA_FOLDERS.values()}
    if any(
        type(slug) is not str or _COMPONENT.fullmatch(slug) is None or slug in reserved
        for slug in addon_slugs
    ):
        raise ValueError("Invalid backup add-on slug")
    components = ["homeassistant", *(_HA_FOLDERS[folder] for folder in folders), *addon_slugs]
    if len(components) != len(set(components)) or {"apps/local", "addons/local"} <= set(folders):
        raise ValueError("Duplicate backup component")
    return sorted(components), hashlib.sha256(extra["instance_id"].encode()).hexdigest()


def _verify_manifest(stream, record):
    entries = {}
    for name, start, size in _tar_entries(stream, record["bytes"]):
        if name in entries:
            raise ValueError("Duplicate outer TAR member")
        entries[name] = start, size
    manifest_entry = entries.pop("backup.json", None)
    if manifest_entry is None or manifest_entry[1] > _MANIFEST_LIMIT:
        raise ValueError("Missing or oversized backup manifest")
    stream.seek(manifest_entry[0])
    try:
        manifest = json.loads(stream.read(manifest_entry[1]), object_pairs_hook=_unique_fields)
        components, instance = _manifest_components(manifest)
        compressed = manifest.get("compressed", True)
        if type(compressed) is not bool:
            raise ValueError("Invalid backup compression flag")
        expected = dict(
            record, slug=manifest["slug"], date=manifest["date"], type=manifest["type"],
            name=manifest["name"], components=components, instance_sha256=instance,
        )
        validate_record(expected)
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ValueError("Invalid backup manifest") from None
    if expected != record:
        raise ValueError("Backup manifest does not match its signed record")
    suffix = ".tar.gz" if compressed else ".tar"
    required = {part + suffix for part in components}
    if not required <= entries.keys() <= required | {"supervisor" + suffix}:
        raise ValueError("Backup members do not match the manifest components")
    for start, size in entries.values():
        _encrypted_component(stream, start, size)


def _allocated(info):
    return getattr(info, "st_blocks", (info.st_size + 511) // 512) * 512


def _stage_credit(incoming, record, digests):
    final, unix_temp, windows_temp = _staging_paths(incoming, record)
    size = record["bytes"]
    observed = _file_stat(final)
    if observed is not None and observed.st_size == size:
        snapshot = _snapshot(observed)
        key = final, snapshot
        if key not in digests:
            try:
                with _open_regular(final) as stream:
                    if _snapshot(os.fstat(stream.fileno())) != snapshot:
                        raise OSError(errno.EAGAIN, "Staging changed while reading its digest")
                    try:
                        digest = _copy_payload(stream, size)
                        _assert_stable(final, stream, snapshot)
                    except ValueError:
                        raise OSError(errno.EAGAIN, "Staging changed while reading its digest") from None
            except FileNotFoundError:
                raise OSError(errno.EAGAIN, "Staging disappeared while reading its digest") from None
            digests[key] = digest
        if digests[key] == record["sha256"]:
            return size
    # A corrupt final stays allocated while Syncthing receives a replacement.
    # Only the platform's actual temporary slot can be resumed in place.
    temporary = _file_stat(windows_temp if os.name == "nt" else unix_temp)
    if temporary is None:
        return 0
    return min(size, temporary.st_size, _allocated(temporary))


def _private_stage_credit(incoming,record):
    # Native assembly resumes its controller-private inode in place. Crediting
    # actual allocation does not assert integrity and needs no full hash under
    # the global reservation transaction. A mismatching final receives no credit.
    final,partial,_=_staging_paths(incoming,record)
    info=_file_stat(partial)
    if info is None:return 0
    if info.st_uid!=os.geteuid() or info.st_mode&0o077:return 0
    public=_file_stat(final)
    if public is not None and _identity(public)!=_identity(info):return 0
    if info.st_nlink!=(2 if public is not None else 1):return 0
    return min(record['bytes'],info.st_size,_allocated(info))


def _walk_error(error):
    if not isinstance(error, FileNotFoundError):
        raise error


def _used_bytes(root, bounded_stage=None):
    """Count allocations, including unmanaged files and detached transport mounts."""
    seen = set()
    total = 0
    counted_stage = False
    for parent, directories, files in root.walk(follow_symlinks=False, on_error=_walk_error):
        for name in tuple(directories):
            child = parent / name
            if bounded_stage and child == bounded_stage[0]:
                if _identity(_directory(child)) != bounded_stage[1]:
                    raise ValueError("Bounded staging mount changed")
                total += shutil.disk_usage(child).used
                counted_stage = True
                directories.remove(name)
                continue
            try:
                _directory(parent / name)
            except (FileNotFoundError, ValueError):
                directories.remove(name)
        for name in files:
            try:
                info = (parent / name).lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode) and not _is_link(info) and _identity(info) not in seen:
                total += _allocated(info)
                seen.add(_identity(info))
    if bounded_stage and not counted_stage:
        raise ValueError("Bounded staging mount missing")
    return total


def _calendar(rows, calendar_zone=_MOSCOW):
    dated = sorted((datetime.fromisoformat(row["date"]), row["slug"]) for row in rows)
    if not dated:
        return {}

    def periods(when):
        day = when.astimezone(calendar_zone).date()
        return day.toordinal() - day.weekday(), (day.year, day.month), (day.year, (day.month - 1) // 3)

    latest, latest_slug = dated[-1]
    anchors = periods(latest)
    roles = {"latest": latest_slug}
    for index, role in enumerate(("weekly", "monthly", "quarterly")):
        roles[role] = next(slug for when, slug in dated if periods(when)[index] == anchors[index])
    return roles


class ArchiveStore:
    """Store a single source in a shared, pinned archive root.

    An admission reserves space for staging and an independent archive. A
    receipt represents durable ingest; verify() rereads it for a fresh check.
    release() drops the local-backup pin, while finish_transfer() frees the
    staging reservation after verified delivery and removal by the transport.
    """

    def __init__(self, root: Path, source_id: str, instance_sha256: str, budget_bytes: int, reserve_bytes: int,
                 *, staging_identity=None, recover_pruning=True, private_staging=False,
                 client_budget_bytes=None, calendar_timezone=None,read_only=False):
        from .policy import zone
        self.calendar_zone=_MOSCOW if calendar_timezone is None else zone(calendar_timezone)
        if (
            type(private_staging) is not bool or type(read_only) is not bool
            or type(budget_bytes) is not int
            or client_budget_bytes is not None and (type(client_budget_bytes) is not int
                or not 0 < client_budget_bytes <= budget_bytes)
            or private_staging and staging_identity is not None
            or type(source_id) is not str
            or _SOURCE_ID.fullmatch(source_id) is None
            or _WINDOWS_RESERVED.fullmatch(source_id) is not None
            or not _hex(instance_sha256, 64)
            or type(budget_bytes) is not int
            or type(reserve_bytes) is not int
            or not 0 <= reserve_bytes < budget_bytes
        ):
            raise ValueError("Invalid archive store configuration")
        self.root = Path(root).absolute()
        self.source_id = source_id
        self.instance_sha256 = instance_sha256
        self.budget_bytes = budget_bytes
        self.reserve_bytes = reserve_bytes
        self.private_staging = private_staging
        self.read_only=read_only
        self.client_budget_bytes = client_budget_bytes
        if anchored(self.root):check_path(self.root)
        else:
            for directory in reversed(self.root.parents):
                _directory(directory)
        root_info = _directory(self.root)
        self._device = root_info.st_dev
        self._directories = {self.root: _identity(root_info)}
        journal = self.root / ".guard"
        archive_root = self.root / "archive"
        self.archive = archive_root / source_id
        self._work = self.archive / ".work"
        self._export_dir = journal / source_id
        self._journal = journal / "archives.sqlite3"
        for directory in (journal, self._export_dir, archive_root, self.archive, self._work):
            self._directories[directory] = (_identity(_directory(directory)) if read_only
                                            else _owned_directory(directory,self._device))
            if self._directories[directory][0]!=self._device:raise ValueError('Archive directory crossed filesystem')
        transport = self.root / "transport"
        self._bounded_stage = None
        if staging_identity is not None:
            actual = _identity(_directory(transport))
            if actual != staging_identity or actual[0] == self._device:
                raise ValueError("Expected an independently verified staging filesystem")
            self._bounded_stage = (transport, actual)
        self.incoming = transport / source_id / "incoming"
        for directory in (transport, transport / source_id, self.incoming):
            self._directories[directory] = (_identity(_directory(directory)) if read_only
                else _owned_directory(directory, mode=0o700 if private_staging else 0o770))
        self._check_directories()

        if read_only:
            with self._db(write=False) as db:
                row=db.execute('SELECT instance FROM sources WHERE source=?',(source_id,)).fetchone()
                if row is None or row[0]!=instance_sha256:raise ValueError('Historical source changed')
            return

        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS sources (source TEXT PRIMARY KEY, instance TEXT NOT NULL)")
            db.execute(
                """CREATE TABLE IF NOT EXISTS archives (
                    source TEXT NOT NULL, slug TEXT NOT NULL, record TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('admitted', 'writing', 'ready', 'deleting', 'deleted')),
                    pinned INTEGER NOT NULL DEFAULT 1,
                    staging INTEGER NOT NULL DEFAULT 1,
                    work_name TEXT, file_inode TEXT,
                    PRIMARY KEY (source, slug)
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS archive_resets (
                    source TEXT NOT NULL, slug TEXT NOT NULL, PRIMARY KEY (source, slug)
                )"""
            )
            db.execute("INSERT OR IGNORE INTO sources VALUES (?, ?)", (source_id, instance_sha256))
            if db.execute("SELECT instance FROM sources WHERE source = ?", (source_id,)).fetchone()[0] != instance_sha256:
                raise ValueError("Archive source namespace is already bound to another instance")
        _sync_dir(journal)
        self._recover(recover_pruning)

    def _check_directories(self):
        if anchored(self.root):check_path(self.root)
        for directory, identity in self._directories.items():
            info = _directory(directory)
            if _identity(info) != identity:
                raise ValueError("Selected archive or transport directory changed")
            if self.private_staging and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise ValueError("Native vault directories must be controller-private")

    @contextmanager
    def _db(self, *, write=True):
        if write and self.read_only:raise ValueError('Historical archive is read-only')
        self._check_directories()
        for suffix in ("", "-journal", "-wal", "-shm"):
            info = _file_stat(self._journal.with_name(self._journal.name + suffix))
            if info is not None and info.st_dev != self._device:
                raise ValueError("Archive journal is on a different filesystem")
        if write:db = sqlite3.connect(self._journal, isolation_level=None, timeout=2)
        else:
            from urllib.parse import quote
            db=sqlite3.connect('file:'+quote(str(self._journal).replace('\\','/'),safe='/:')+'?mode=ro',uri=True,
                               isolation_level=None,timeout=2)
        try:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise ValueError("Unsupported archive journal mode")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except sqlite3.OperationalError as error:
            codes = {sqlite3.SQLITE_FULL: errno.ENOSPC, sqlite3.SQLITE_READONLY: errno.EROFS,
                     sqlite3.SQLITE_IOERR: errno.EIO, sqlite3.SQLITE_BUSY: errno.EAGAIN,
                     sqlite3.SQLITE_LOCKED: errno.EAGAIN}
            mapped = codes.get(error.sqlite_errorcode & 255)
            if mapped is not None:
                raise OSError(mapped, os.strerror(mapped)) from None
            raise
        finally:
            db.close()

    def _record(self, record):
        validate_record(record)
        try:
            datetime.fromisoformat(record["date"]).astimezone(_MOSCOW)
        except (OverflowError, ValueError):
            raise ValueError("Archive date is outside the supported calendar range") from None
        if record["instance_sha256"] != self.instance_sha256:
            raise ValueError("Archive belongs to a different Home Assistant instance")

    @contextmanager
    def _writer(self):
        # A long copy locks only this source, never the shared SQL database.
        if os.name=='nt':
            yield;return  # Windows is unit-test only; native runtime is Linux.
        import fcntl
        self._check_directories()
        fd=os.open(self._export_dir/'writer.lock',os.O_RDWR|os.O_CREAT|_OPEN_SAFETY,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
                raise ValueError('Unsafe archive writer lock')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield
        finally:os.close(fd)

    def _row(self, db, slug):
        return db.execute(
            "SELECT * FROM archives WHERE source = ? AND slug = ?", (self.source_id, slug),
        ).fetchone()

    def _same_record(self, row, record):
        if row is None or json.loads(row["record"]) != record:
            raise ValueError("Archive does not match an existing admission")

    def _rows(self, db, *states):
        placeholders = ",".join("?" for _ in states)
        return db.execute(
            f"SELECT * FROM archives WHERE source = ? AND state IN ({placeholders}) ORDER BY slug",
            (self.source_id, *states),
        ).fetchall()

    def _require_capacity(self, db, planned=0):
        client_reserved = 2 * planned
        reserve = {self._device: self.reserve_bytes}
        paths = {self._device: self.root}
        if planned:
            incoming_device = _directory(self.incoming).st_dev
            reserve[self._device] += planned
            reserve[incoming_device] = reserve.get(incoming_device, 0) + planned
            paths.setdefault(incoming_device, self.incoming)
        staged = []
        digests = {}
        credit=lambda incoming,record: (_private_stage_credit(incoming,record) if self.private_staging
                                       else _stage_credit(incoming,record,digests))
        pending = db.execute(
            """SELECT archives.*, archive_resets.slug IS NOT NULL AS reset_pending
               FROM archives LEFT JOIN archive_resets USING (source, slug)
               WHERE staging = 1 OR state IN ('admitted', 'writing')"""
        ).fetchall()
        for row in pending:
            record = json.loads(row["record"])
            size = record["bytes"]
            if row["staging"]:
                incoming = self.root / "transport" / row["source"] / "incoming"
                _directory(incoming.parent.parent)
                _directory(incoming.parent)
                initial = _directory(incoming)
                present = credit(incoming, record)
                staged.append((incoming, record, _identity(initial), present))
                device = initial.st_dev
                paths.setdefault(device, incoming)
                reserve[device] = reserve.get(device, 0) + size - present
                if row['source'] == self.source_id:client_reserved += size - present
            if row["state"] in ("admitted", "writing"):
                work = self.root / "archive" / row["source"] / ".work"
                _directory(work.parent.parent)
                _directory(work.parent)
                if _directory(work).st_dev != self._device:
                    raise ValueError("Archive work directory is on a different filesystem")
                present = 0
                if row["work_name"] is not None and not row["reset_pending"]:
                    candidate = _file_stat(work / row["work_name"])
                    if candidate is not None and self._owns(row, candidate):
                        present = _allocated(candidate)
                reserve[self._device] += max(0, size - present)
                if row['source'] == self.source_id:client_reserved += max(0, size - present)

        if self.client_budget_bytes is not None:
            client_used = sum(_used_bytes(path) for path in
                              (self.archive, self.incoming.parent, self._export_dir))
            if client_used + client_reserved > self.client_budget_bytes:
                raise OSError(errno.ENOSPC, 'Client quota cannot cover incoming and independent archive')
        if _used_bytes(self.root, self._bounded_stage) + sum(reserve.values()) > self.budget_bytes:
            raise OSError(errno.ENOSPC, "Archive budget cannot cover incoming, archive and reserve")
        for device, needed in reserve.items():
            if shutil.disk_usage(paths[device]).free < needed:
                raise OSError(errno.ENOSPC, "Filesystem cannot cover incoming, archive and reserve")
        for incoming, record, identity, present in staged:
            if _identity(_directory(incoming)) != identity or credit(incoming, record) < present:
                raise OSError(errno.EAGAIN, "Staging changed while checking archive capacity")

    def preflight(self, max_bytes: int) -> None:
        """Check two worst-case copies in addition to all current reservations."""
        if type(max_bytes) is not int or not 0 < max_bytes < 2**63:
            raise ValueError("Invalid planned backup size")
        with self._db() as db:
            self._require_capacity(db, planned=max_bytes)

    def pin_identities(self, records: list[dict]) -> tuple:
        """Cheap fingerprints for a before/after check around verify and FINAL."""
        if type(records) is not list or not 0 < len(records) <= MAX_ITEMS:
            raise ValueError("Invalid archive record set")
        result = []
        seen = set()
        with self._db(write=False) as db:
            for record in records:
                self._record(record)
                slug = record["slug"]
                row = self._row(db, slug)
                self._same_record(row, record)
                if slug in seen or row["state"] != "ready" or row["pinned"] != 1:
                    raise ValueError("Archive is not a distinct pinned receipt")
                seen.add(slug)
                info = _file_stat(self.archive / _basename(record))
                self._assert_generation(row, info)
                if info.st_size != record["bytes"]:
                    raise ValueError("Pinned archive size changed")
                result.append((slug, _snapshot(info)))
            self._check_directories()
        return tuple(result)

    def admit(self, record: dict) -> dict:
        """Reserve both copies, failing closed if files or reservations occupy the budget."""
        self._record(record)
        with self._db() as db:
            row = self._row(db, record["slug"])
            if row is not None:
                self._same_record(row, record)
                self._require_active_reservation(row)
            else:
                if _file_stat(self.archive / _basename(record)) is not None:
                    raise ValueError("Unmanaged file occupies the archive destination")
                db.execute(
                    "INSERT INTO archives (source, slug, record, state) VALUES (?, ?, ?, 'admitted')",
                    (self.source_id, record["slug"], json.dumps(record)),
                )
            if row is None or row["state"] != "ready":
                self._require_capacity(db)
        return record

    def confirm_admitted(self, record):
        """Resume the exact existing reservation without crediting any new bytes."""
        self._record(record)
        with self._db(write=False) as db:
            row = self._row(db, record["slug"])
            self._same_record(row, record)
            self._require_active_reservation(row)

    @staticmethod
    def _require_active_reservation(row):
        if not row["pinned"] or not row["staging"] or row["state"] not in {"admitted", "writing", "ready"}:
            raise InactiveReservation("Existing reservation is no longer active")

    def _owns(self, row, info):
        # st_dev can change upon reboot, even after the caller has confirmed
        # the same volume UUID. Use the current device and the durable inode.
        return info.st_dev == self._device and str(info.st_ino) == row["file_inode"]

    def _assert_owned(self, row, info):
        if info is None or not self._owns(row, info):
            raise ValueError("Archive destination is missing or is not owned by this journal")

    def _reset_pending(self, db, record):
        return db.execute(
            "SELECT 1 FROM archive_resets WHERE source = ? AND slug = ?",
            (self.source_id, record["slug"]),
        ).fetchone() is not None

    def _reset_publication(self, db, row, record):
        if row["state"] != "writing" or row["work_name"] is None:
            raise ValueError("Archive retry has no matching unpublished generation")
        witness = self._work / row["work_name"]
        self._assert_generation(row, _file_stat(witness))
        final = self.archive / _basename(record)
        final_info = _file_stat(final)
        if final_info is not None:
            self._assert_generation(row, final_info)
            final.unlink()
        _sync_dir(self.archive)
        # Keep the old private inode as evidence and prevent its reuse. The
        # capacity scan continues to count its allocation after the reset.
        key = self.source_id, record["slug"]
        db.execute(
            """UPDATE archives SET state = 'admitted', work_name = NULL, file_inode = NULL
               WHERE source = ? AND slug = ?""",
            key,
        )
        db.execute("DELETE FROM archive_resets WHERE source = ? AND slug = ?", key)

    def _prepare(self, record):
        with self._db() as db:
            row = self._row(db, record["slug"])
            self._same_record(row, record)
            if self._reset_pending(db, record):
                self._reset_publication(db, row, record)
                row = self._row(db, record["slug"])
            if row["state"] in ("writing", "ready"):
                return
            if row["state"] != "admitted":
                raise ValueError("Archive has no active admission")
            if _file_stat(self.archive / _basename(record)) is not None:
                raise ValueError("Unmanaged file occupies the archive destination")
            name = uuid4().hex + ".owned"
            path = self._work / name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _OPEN_SAFETY, 0o600)
            try:
                info = os.fstat(fd)
                if info.st_dev != self._device:
                    raise ValueError("Archive work file is on a different filesystem")
                os.fsync(fd)
            finally:
                os.close(fd)
            _sync_dir(self._work)
            db.execute(
                """UPDATE archives SET state = 'writing', work_name = ?, file_inode = ?
                   WHERE source = ? AND slug = ?""",
                (name, str(info.st_ino), self.source_id, record["slug"]),
            )

    def _assert_generation(self, row, info):
        self._assert_owned(row, info)
        name = row["work_name"]
        if name is None:
            raise ValueError("Archive lacks a durable ownership witness")
        witness = _file_stat(self._work / name)
        self._assert_owned(row, witness)
        if _identity(witness) != _identity(info):
            raise ValueError("Archive does not match its private ownership witness")

    def _read_verified(self, row, record):
        final = self.archive / _basename(record)
        with _open_regular(final) as stream:
            info = os.fstat(stream.fileno())
            self._assert_generation(row, info)
            if info.st_size != record["bytes"] or _copy_payload(stream, record["bytes"]) != record["sha256"]:
                raise ValueError("Archived size or SHA-256 does not match its signed record")
            _verify_manifest(stream, record)
            _assert_stable(final, stream, _snapshot(info))

    @contextmanager
    def open_verified(self,record):
        """Export only a journal-owned ready archive after full fresh readback.

        The descriptor remains pinned for the bounded administrative download.
        No public path is accepted and no archive is extracted or modified.
        """
        self._record(record)
        final=self.archive/_basename(record)
        with ExitStack() as stack:
            with self._db(write=False) as db:
                row=self._row(db,record['slug']);self._same_record(row,record)
                if row['state']!='ready':raise ValueError('Archive is not ready')
                stream=stack.enter_context(_open_regular(final))
                info=os.fstat(stream.fileno());self._assert_generation(row,info)
            snapshot=_snapshot(info)
            def check():
                self._check_directories()
                _assert_stable(final,stream,snapshot)
            if info.st_size!=record['bytes'] or _copy_payload(stream,record['bytes'])!=record['sha256']:
                raise ValueError('Archive readback failed')
            _verify_manifest(stream,record);check();stream.seek(0)
            yield stream,check

    def _publication_readback(self,row,record):
        final=self.archive/_basename(record)
        self._assert_generation(row,_file_stat(final));_sync_dir(self.archive)
        before=_snapshot(_file_stat(final));failure=None
        try:self._read_verified(row,record)
        except (ValueError,OSError) as error:failure=error
        if _snapshot(_file_stat(final))!=before:raise ValueError('Publication changed during readback')
        return before,failure

    def _commit_verified(self, db, row, record, readback):
        final = self.archive / _basename(record)
        self._assert_generation(row, _file_stat(final))
        before,failure=readback
        if dict(self._row(db,record['slug']))!=dict(row) or _snapshot(_file_stat(final))!=before:
            raise ValueError('Publication generation changed before commit')
        if isinstance(failure,ValueError):
            # A corrupt publication of our own file must not occupy the final
            # slot forever. Preserve its private inode and admission for retry.
            self._check_directories()
            self._assert_generation(row, _file_stat(final))
            final.unlink()
            _sync_dir(self.archive)
            return failure
        if isinstance(failure,OSError):
            if failure.errno != errno.EIO:
                raise failure
            # Record the intent before touching the names. A retry must use a
            # new inode instead of rereading or truncating this failed one.
            db.execute(
                "INSERT OR IGNORE INTO archive_resets VALUES (?, ?)",
                (self.source_id, record["slug"]),
            )
            return failure
        self._check_directories()
        db.execute(
            "UPDATE archives SET state = 'ready' WHERE source = ? AND slug = ?",
            (self.source_id, record["slug"]),
        )

    def _copy_to_archive(self, path, record, row):
        work = self._work / row["work_name"]
        with _open_regular(path) as source, _open_regular(work, "r+b") as target:
            source_info = os.fstat(source.fileno())
            target_info = os.fstat(target.fileno())
            self._assert_generation(row, target_info)
            if source_info.st_size != record["bytes"] or _identity(source_info) == _identity(target_info):
                raise ValueError("Staged archive is incomplete or aliases the archive work file")
            target.truncate(0)
            if _copy_payload(source, record["bytes"], target) != record["sha256"]:
                raise ValueError("Staged archive SHA-256 does not match its signed record")
            _assert_stable(path, source, _snapshot(source_info))
            target.flush()
            _verify_manifest(target, record)
            os.fsync(target.fileno())
        self._check_directories()
        _publish_no_replace(work, self.archive / _basename(record))

    def receive(self, path: Path, record: dict) -> dict:
        """Independently copy and verify a previously admitted transport file."""
        self._record(record)
        path = Path(path).absolute()
        if path != self.incoming / _basename(record):
            raise ValueError("Archive path is outside its canonical staging slot")
        with self._writer():
            self._prepare(record)
            failure = None
            with self._db(write=False) as db:
                row = self._row(db, record["slug"])
                if self._reset_pending(db, record):
                    raise OSError(errno.EAGAIN, "Archive retry must prepare a new inode")
                self._require_capacity(db)
            if row["state"] == "ready":
                self._read_verified(row, record)
            elif row["state"] == "writing":
                if _file_stat(self.archive / _basename(record)) is None:
                    self._copy_to_archive(path, record, row)
                readback=self._publication_readback(row,record)
                with self._db() as db:failure = self._commit_verified(db, row, record,readback)
            else:
                raise ValueError("Archive has no active admission")
        if failure is not None:
            raise failure
        self._refresh_export()
        return record

    def _refresh_export(self):
        with self._db() as db:
            rows = self._rows(db, "ready")
            self._export_receipts([json.loads(row["record"]) for row in rows])

    def _export_receipts(self, records):
        export = self._export_dir / "receipts.json"
        temporary = None
        try:
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=self._export_dir, delete=False) as stream:
                temporary = Path(stream.name)
                json.dump({"version": 1, "source": self.source_id, "receipts": records}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            _file_stat(export)
            os.replace(temporary, export)
            _sync_dir(self._export_dir)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def _recover(self, recover_pruning):
        with self._writer():
            with self._db(write=False) as db:
                rows=[r for r in self._rows(db,'writing') if not self._reset_pending(db,json.loads(r['record']))]
            for row in rows:
                record = json.loads(row["record"])
                try:
                    if _file_stat(self.archive / _basename(record)) is not None:
                        readback=self._publication_readback(row,record)
                        with self._db() as db:failure = self._commit_verified(db, row, record,readback)
                        if isinstance(failure, OSError):
                            _LOGGER.warning("Archive readback failed during recovery (errno %s)", failure.errno)
                except OSError as failure:
                    _LOGGER.warning("Archive recovery could not read a pending publication (errno %s)", failure.errno)
                except ValueError:
                    # Pending or externally replaced files do not prevent
                    # recovery of other admissions or access to old receipts.
                    _LOGGER.warning("Archive recovery could not confirm ownership of a pending publication")
        if recover_pruning:
            self._complete_pruning(recovering=True)
        self._refresh_export()

    def receipts(self) -> list[dict]:
        """Return the durable receipt inventory (fresh readback is verify())."""
        with self._db(write=False) as db:
            records=[json.loads(row["record"]) for row in self._rows(db, "ready")]
            for record in records:self._record(record)
            return records

    def verify(self, records: list[dict]) -> None:
        if type(records) is not list or not 0 < len(records) <= MAX_ITEMS:
            raise ValueError("Invalid set of archive records")
        with self._db(write=False) as db:
            seen = set()
            rows=[]
            for record in records:
                self._record(record)
                slug = record["slug"]
                row = self._row(db, slug)
                self._same_record(row, record)
                if row["state"] != "ready" or slug in seen:
                    raise ValueError("Archive is not a distinct verified receipt")
                seen.add(slug)
                rows.append(row)
        for row,record in zip(rows,records):self._read_verified(row,record)
        with self._db(write=False) as db:
            for row,record in zip(rows,records):
                if dict(self._row(db,record['slug']) or {})!=dict(row):raise ValueError('Archive changed during verification')
        self._check_directories()

    def finish_transfer(self, record: dict) -> None:
        """Release the staging reservation only after this transfer's files vanish."""
        self._record(record)
        with self._db() as db:
            row = self._row(db, record["slug"])
            self._same_record(row, record)
            if row["staging"] == 0:
                return
            if row["state"] != "ready" or any(
                _file_stat(path) is not None for path in _staging_paths(self.incoming, record)
            ):
                raise ValueError("Verified archive or transport removal has not been confirmed")
            db.execute(
                "UPDATE archives SET staging = 0 WHERE source = ? AND slug = ?",
                (self.source_id, record["slug"]),
            )

    def release(self, slug: str, digest: str, *, authorization=nullcontext) -> None:
        """Only an explicit exact release can clear a local-backup pin."""
        if not _hex(slug, 8) or not _hex(digest, 64):
            raise ValueError("Invalid archive release")
        with self._db() as db:
            row = self._row(db, slug)
            if (
                row is None
                or row["state"] not in ("ready", "deleting", "deleted")
                or json.loads(row["record"])["sha256"] != digest
            ):
                raise ValueError("Release does not match a verified archive")
            db.execute("UPDATE archives SET pinned = 0 WHERE source = ? AND slug = ?", (self.source_id, slug))
            _authorized_commit(db, authorization)

    def pinned_records(self):
        """Return all durable source obligations, including unfinished admissions."""
        with self._db(write=False) as db:
            rows = db.execute("SELECT record FROM archives WHERE source=? AND pinned=1 ORDER BY slug LIMIT 4",
                              (self.source_id,)).fetchall()
            if len(rows) > 3:
                raise ValueError("Pinned inventory exceeds the source limit")
            return [json.loads(row["record"]) for row in rows]

    def retained(self) -> dict:
        """Return the source's active calendar roles (role -> archive slug)."""
        return _calendar(self.receipts(),self.calendar_zone)

    def _finish_delete(self, db, row, record, expected, authorization):
        path = self.archive / _basename(record)
        if row["work_name"] is None:
            raise ValueError("Delete intent lacks a durable ownership witness")
        witness = self._work / row["work_name"]
        if expected is not None:
            with authorization():
                current = _file_stat(path)
                if current is None or _snapshot(current) != expected:
                    raise ValueError("Archive changed after deletion readback")
                self._assert_generation(row, current)
                path.unlink()
        elif _file_stat(path) is not None:
            raise ValueError("Archive changed after deletion readback")
        # If a crash unlinked final but left the witness, final's absence must
        # be durable before removing the last link.
        info = _file_stat(witness)
        _sync_dir(self.archive)
        if info is not None:
            with authorization():
                public_reappeared = _file_stat(path) is not None
                current = _file_stat(witness)
                if current is None or _snapshot(current) != _snapshot(info):
                    raise ValueError("Ownership witness changed before deletion")
                if public_reappeared:
                    raise ValueError("Archive name reappeared before witness deletion")
                self._assert_owned(row, current)
                witness.unlink()
        _sync_dir(self._work)
        db.execute(
            "UPDATE archives SET state = 'deleted' WHERE source = ? AND slug = ?",
            (self.source_id, record["slug"]),
        )

    def _preserve_delete_intent(self, row, record):
        path = self.archive / _basename(record)
        if _file_stat(path) is None:
            if row["work_name"] is None:
                raise ValueError("Delete intent lacks a durable ownership witness")
            witness = self._work / row["work_name"]
            self._assert_generation(row, _file_stat(witness))
            _publish_no_replace(witness, path)
            _sync_dir(self.archive)
        self._read_verified(row, record)
        with self._db() as db:
            if dict(self._row(db,record['slug']) or {})!=dict(row):raise ValueError('Delete intent changed')
            db.execute("UPDATE archives SET state = 'ready' WHERE source = ? AND slug = ?",
                       (self.source_id,record['slug']))

    def _verify_protection(self, rows, records, roles):
        if not roles:
            raise ValueError("No protected replacement for archive pruning")
        generations={}
        for row in rows:
            if row["pinned"] or row["staging"] or row["slug"] in roles:
                path=self.archive/_basename(records[row['slug']]);before=_snapshot(_file_stat(path))
                self._read_verified(row, records[row["slug"]])
                if _snapshot(_file_stat(path))!=before:raise ValueError('Protected archive changed')
                generations[row['slug']]=before
        return generations

    def _check_rows_and_generations(self,db,rows,states,generations):
        current=self._rows(db,*states)
        if [dict(r) for r in current]!=[dict(r) for r in rows]:raise ValueError('Archive inventory changed')
        for row in rows:
            if row['slug'] in generations:
                path=self.archive/_basename(json.loads(row['record']))
                if _snapshot(_file_stat(path))!=generations[row['slug']]:raise ValueError('Protected archive changed')

    def _protected_roles(self,records):
        # A smaller/different backup scope cannot displace the last protected
        # system history. Scope changes preserve each previous calendar set;
        # their eventual removal is an explicit separate owner operation.
        groups={}
        for record in records:
            groups.setdefault((record['type'],tuple(record['components'])),[]).append(record)
        return {slug for group in groups.values() for slug in _calendar(group,self.calendar_zone).values()}

    def _complete_pruning(self, *, recovering=False, authorization=nullcontext, locked=False):
        failure = None
        deleted = []
        with nullcontext() if locked else self._writer():
            with self._db(write=False) as db:
                intents = self._rows(db, "deleting")
                ready = self._rows(db, "ready")
            if not intents:
                return deleted
            records = {row["slug"]: json.loads(row["record"]) for row in ready}
            roles = self._protected_roles(records.values())
            try:
                protected=self._verify_protection(ready, records, roles)
            except (OSError, ValueError) as error:
                failure = error
                for row in intents:
                    try:
                        self._preserve_delete_intent(row, json.loads(row["record"]))
                    except (OSError, ValueError):
                        # Preserve any surviving bytes, including a private
                        # witness when the final path has been replaced.
                        continue
            else:
                prepared = []
                for row in intents:
                    try:
                        record = json.loads(row["record"])
                        info = _file_stat(self.archive / _basename(record))
                        if info is not None:
                            self._read_verified(row, record)
                        prepared.append((row, record, None if info is None else _snapshot(info)))
                    except (OSError, ValueError) as error:
                        if failure is None:
                            failure = error
                with self._db() as db:
                    self._check_rows_and_generations(db,ready,('ready',),protected)
                    self._check_rows_and_generations(db,intents,('deleting',),{})
                    for row, record, generation in prepared:
                        try:
                            self._finish_delete(db, row, record, generation, authorization)
                        except (OSError, ValueError) as error:
                            if failure is None:
                                failure = error
                        else:
                            deleted.append(row["slug"])
                    _authorized_commit(db, authorization)
        if failure is not None and not recovering:
            self._refresh_export()
            raise failure
        return deleted

    def prune(self, enabled: bool, *, authorization=nullcontext) -> list[str]:
        """Prune only owned, released records outside all present calendar roles."""
        if type(enabled) is not bool:
            raise ValueError("Invalid archive pruning switch")
        if not enabled:
            return []
        with self._writer():
            with self._db(write=False) as db:rows = self._rows(db, "ready")
            records = {row["slug"]: json.loads(row["record"]) for row in rows}
            roles = self._protected_roles(records.values())
            candidates = [
                row for row in rows if row["slug"] not in roles and not row["pinned"] and not row["staging"]
            ]
            if candidates:
                protected=self._verify_protection(rows, records, roles)
                with self._db() as db:
                    self._check_rows_and_generations(db,rows,('ready',),protected)
                    for row in candidates:
                        self._assert_generation(row, _file_stat(self.archive / _basename(records[row["slug"]])))
                        db.execute(
                            "UPDATE archives SET state = 'deleting' WHERE source = ? AND slug = ?",
                            (self.source_id, row["slug"]),
                        )
                    _authorized_commit(db, authorization)
            deleted = self._complete_pruning(authorization=authorization,locked=True)
        if deleted:
            self._refresh_export()
        return deleted
