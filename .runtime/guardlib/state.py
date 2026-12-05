"""Controller-only bounded journal, single writer and crash-durable replacement."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import date, datetime
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading

from .ha import GuardError, JOB_NAME, require
from .protocol import Signer, validate_record
from .storage import _sync_dir


def atomic_file(directory, name, payload, mode=0o600):
    fd, temporary = tempfile.mkstemp(dir=directory, prefix=".guard-write-")
    try:
        with os.fdopen(fd, "wb") as stream:
            if hasattr(os, "fchmod"):
                os.fchmod(stream.fileno(), mode)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, directory / name)
        _sync_dir(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def read_regular(path, limit):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit, "invalid_file")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        end = path.lstat()
        def stamp(info):
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                    info.st_ctime_ns if os.name != "nt" else None)
        require(stamp(before) == stamp(after) == stamp(end) and len(raw) == before.st_size, "file_changed")
        return raw


def _initial(key, epoch):
    return dict(version=1, key=key, epoch=epoch,
                binding=None, sent={"lease": 0, "job": 0}, received={"lease": 0, "job": 0},
                lease={}, pending=None, owned=[], delete=None, day="", paused=False, incident=None,
                last_good=0, scrub=0, degraded=False, accepted=None, active=None, wall=0,
                release=None, transport=None, first_seen=0)


def _check_job(job, record=None):
    required = {"name", "started", "instance_sha256", "components", "key_sha256"}
    require(type(job) is dict and required <= job.keys() <= required | {"job_id"} and
            JOB_NAME.fullmatch(job["name"]) and re.fullmatch("[0-9a-f]{64}", job["key_sha256"]) and
            datetime.fromisoformat(job["started"]).tzinfo is not None, "invalid_private_state")
    if "job_id" in job:
        require(re.fullmatch("[a-f0-9]{32}", job["job_id"]), "invalid_private_state")
    synthetic = dict(slug="00000000", date=job["started"], name=job["name"], type="partial",
                     components=job["components"], instance_sha256=job["instance_sha256"],
                     bytes=1, sha256="0" * 64)
    validate_record(synthetic)
    if record is not None:
        validate_record(record)
        require(all(record[k] == synthetic[k] for k in ("name", "type", "components", "instance_sha256")),
                "invalid_private_state")


def _check_work(current):
    for key in ("first_seen", "last_good", "wall", "scrub"):
        require(type(current[key]) is int and current[key] >= 0, "invalid_private_state")
    if current["day"]:
        date.fromisoformat(current["day"])
    require(type(current["paused"]) is bool and type(current["degraded"]) is bool, "invalid_private_state")
    owned = current["owned"]
    require(type(owned) is list and len(owned) <= 3, "invalid_private_state")
    for item in owned:
        require(type(item) is dict and item.keys() == {"job", "record"}, "invalid_private_state")
        _check_job(item["job"], item["record"])
    require(len({i["record"]["slug"] for i in owned}) == len(owned), "invalid_private_state")
    p = current["pending"]
    if p is not None:
        require(type(p) is dict and {"phase", "job"} <= p.keys() and
                p.keys() <= {"phase", "job", "work_name", "work_id", "record"} and
                p["phase"] in {"create", "snapshot", "transferring", "received"}
                and len(owned) < 3 and current["delete"] is None, "invalid_private_state")
        if p["phase"] != "create" or "work_name" in p:
            require(re.fullmatch("[a-f0-9]{32}\\.part", p.get("work_name", "")) and
                    type(p.get("work_id")) is list and len(p["work_id"]) == 2
                    and all(type(n) is int and n >= 0 for n in p["work_id"]), "invalid_private_state")
        require((p["phase"] != "create") == ("record" in p), "invalid_private_state")
        _check_job(p["job"], p.get("record"))
    if current["active"] is not None:
        validate_record(current["active"])
    for field in ("release", "delete"):
        intent = current[field]
        if intent is not None:
            fields = {"record", "challenge"} | ({"phase"} if field == "delete" else set())
            require(type(intent) is dict and intent.keys() == fields and
                    re.fullmatch("[0-9a-f]{32}", intent["challenge"]), "invalid_private_state")
            validate_record(intent["record"])
            if field == "delete":
                require(intent["phase"] == "intent" and any(i["record"] == intent["record"] for i in owned),
                        "invalid_private_state")


class Journal:
    def __init__(self, root, expected_key):
        self.root = Path(root)
        self.path = self.root / "journal.json"
        self.lock = threading.RLock()
        info = self.root.lstat()
        require(stat.S_ISDIR(info.st_mode) and not self.root.is_symlink(), "private_directory")
        if os.name != "nt":
            require(info.st_uid == os.geteuid() and not info.st_mode & 0o077, "private_directory")
        self._fd = os.open(self.root / "process.lock", os.O_RDWR | os.O_CREAT |
                           getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(self._fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise GuardError("worker_already_running") from None
            if not self.path.exists():
                require(not expected_key and not self.path.is_symlink(), "pair_state_missing")
                self._write(_initial(Signer.generate().private_bytes().hex(), secrets.token_hex(16)))
            current = json.loads(read_regular(self.path, 1024 * 1024))
            require(current.keys() == _initial(None, None).keys() and type(current["version"]) is int and
                    current["version"] == 1 and re.fullmatch("[a-f0-9]{32}", current["epoch"]),
                    "invalid_private_state")
            for key in ("sent", "received"):
                require(current[key].keys() == {"lease", "job"} and
                        all(type(n) is int and 0 <= n < 2**63 for n in current[key].values()), "invalid_private_state")
            try:
                _check_work(current)
            except (AttributeError, TypeError, KeyError, ValueError):
                raise GuardError("invalid_private_state") from None
            self.data = current
            self.signer = Signer.from_private(bytes.fromhex(current["key"]))
            self.epoch = current["epoch"]
            require(not expected_key or self.signer.public_key == expected_key, "pair_identity_changed")
        except BaseException:
            self.close()
            raise

    def _write(self, data):
        raw = json.dumps(data, separators=(",", ":"), allow_nan=False).encode()
        require(len(raw) <= 1024 * 1024, "journal_full")
        atomic_file(self.root, "journal.json", raw)

    def get(self, field):
        with self.lock:
            return deepcopy(self.data[field])

    @contextmanager
    def transaction(self):
        with self.lock:
            working = deepcopy(self.data)
            yield working
            committed = deepcopy(working)
            self._write(committed)
            self.data = committed

    def put(self, **fields):
        with self.transaction() as current:
            require(fields.keys() <= current.keys(), "invalid_private_state")
            current.update(deepcopy(fields))

    def next_seq(self, lane):
        with self.transaction() as current:
            n = current["sent"][lane] + 1
            require(n < 2**63, "sequence_exhausted")
            current["sent"][lane] = n
        return n

    def accept_seq(self, lane, seq):
        with self.transaction() as current:
            require(type(seq) is int and current["received"][lane] < seq < 2**63, "stale_sequence")
            current["received"][lane] = seq

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
