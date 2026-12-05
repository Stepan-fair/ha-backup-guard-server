"""Validate standalone receiver host bindings and start the administrator's Compose project."""
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import NamedTuple


DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
PROC = Path("/proc")
APP_DATA = ("apps/data", "addons/data")
APP_CONFIG = ("app_configs", "addon_configs", "addons_config")
CORE_DIRS = ("homeassistant", "media", "share", "backup")


class Mount(NamedTuple):
    mount_id: int
    parent_id: int
    device: str
    root: Path
    kind: str
    source: str


def visible_mount(rows):
    if len(rows) == 1:
        return rows[0]
    if len(rows) != 2:
        return None
    lower, upper = rows
    if upper.kind == "autofs":
        lower, upper = upper, lower
    # A kernel automount trigger and its directly mounted block filesystem
    # can occupy exactly the same target. Record order has no meaning here.
    if (lower.kind == "autofs" and lower.device.startswith("0:")
            and upper.kind != "autofs" and re.fullmatch(r"[1-9][0-9]*:[0-9]+", upper.device)
            and upper.source.startswith("/dev/") and upper.mount_id != lower.mount_id
            and upper.parent_id == lower.mount_id and lower.parent_id not in {lower.mount_id, upper.mount_id}):
        return upper
    return None


def mount_table(raw):
    def path(field):
        return Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), field))

    by_target = {}
    for line in raw.splitlines():
        fields = line.split()
        target = path(fields[4])
        split = fields.index("-", 6)
        row = Mount(int(fields[0]), int(fields[1]), fields[2], path(fields[3]),
                    fields[split + 1], fields[split + 2])
        by_target.setdefault(target, []).append(row)
    mounts = {}
    for target, rows in by_target.items():
        mount = visible_mount(rows)
        mounts[target] = (mount.device, mount.root) if mount is not None else None
    return mounts


def backing(path, mounts):
    for ancestor in (path, *path.parents):
        if ancestor in mounts:
            entry = mounts[ancestor]
            if entry is None:
                raise ValueError("Ambiguous host mount identity")
            device, root = entry
            return device, root / path.relative_to(ancestor)
    raise ValueError("Host mount is missing")


def subtree(path, mounts):
    yield backing(path, mounts)
    for target in mounts:
        if target != path and target.is_relative_to(path):
            yield backing(target, mounts)


def compare_storage(data, managed, mounts, managed_mounts=None):
    receiver = tuple(subtree(data, mounts))
    protected = []
    for directory in managed:
        for dev, folder in subtree(directory, mounts if managed_mounts is None else managed_mounts):
            for own_dev, own in receiver:
                if dev == own_dev and (own.is_relative_to(folder) or folder.is_relative_to(own)):
                    raise ValueError("Receiver storage overlaps an HA-managed directory")
            protected.append((dev, folder))
    return receiver, tuple(sorted(protected))


def validate(env, mounts):
    if not re.fullmatch("[a-f0-9]{64}", env.get("GUARD_IMAGE", "")):
        raise ValueError("Supply the verified 64-character registry digest")
    address = ipaddress.ip_address(env.get("GUARD_BIND_IP", ""))
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    if not any(address in ipaddress.ip_network(net) for net in private):
        raise ValueError("A private backup interface address is required")

    data = Path(env.get("GUARD_DATA_DIR", ""))
    if not data.is_absolute() or data == Path("/") or data != data.resolve(strict=True):
        raise ValueError("An existing canonical HDD directory is required")
    managed = [Path("/") / name for name in ("config", "addon_configs", "media", "share", "backup", "backups")]
    # Supervisor's external mount namespace can share a parent with its managed trees.
    for base in map(Path, ("/mnt/data/supervisor", "/usr/share/hassio", "/data")):
        for name in ("addons/data", "apps/data", "addons_config", "addon_configs", "app_configs",
                     "homeassistant", "media", "share", "backup"):
            managed.append(base / name)
    for value in env.get("GUARD_EXTRA_MANAGED_ROOTS", "").splitlines():
        path = Path(value)
        if not path.is_absolute() or not path.is_dir():
            raise ValueError("Supply existing absolute additional HA-managed directories")
        managed.append(path)
    visible = []
    for directory in managed:
        try:
            visible.append(directory.resolve(strict=True))
        except FileNotFoundError:
            continue
    checked = compare_storage(data, visible, mounts)
    if data / "vault" / "transport" not in mounts:
        raise ValueError("Pre-mounted bounded staging filesystem is required")
    if any(not (data / name).is_file() for name in ("options.json", "provision.json")):
        raise ValueError("Missing receiver configuration")
    return data, checked


def loop_image(data, attribute):
    expected = data / "staging.img"
    reported = Path(attribute.read_text().removesuffix("\n"))
    if not reported.is_absolute() or reported.resolve(strict=True) != expected:
        raise ValueError("Unexpected staging backing file")
    info = expected.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_dev != data.stat().st_dev or info.st_dev != (data / "vault").stat().st_dev):
        raise ValueError("Unprotected staging backing file")
    return info.st_dev, info.st_ino


def archive_identity(data, udev_data=Path("/run/udev/data")):
    archive_dev = data.stat().st_dev
    if archive_dev != (data / "vault").stat().st_dev:
        raise ValueError("Archive directory outside the selected HDD")
    with (data / "provision.json").open("rb") as provision:
        raw = provision.read(16385)
    if len(raw) > 16384:
        raise ValueError("Invalid receiver provisioning")
    archive_uuid = json.loads(raw)["archive_uuid"]
    udev = udev_data / f"b{os.major(archive_dev)}:{os.minor(archive_dev)}"
    identified = [line.removeprefix("E:ID_FS_UUID=") for line in udev.read_text().splitlines()
                  if line.startswith("E:ID_FS_UUID=")]
    if not archive_uuid or identified != [archive_uuid]:
        raise ValueError("Receiver HDD UUID differs from the provisioned archive")
    return archive_dev, archive_uuid


def staging_identity(data, mounts):
    archive_dev, archive_uuid = archive_identity(data)
    if backing(data, mounts)[0] != f"{os.major(archive_dev)}:{os.minor(archive_dev)}":
        raise ValueError("Host archive mount changed")
    stage = data / "vault" / "transport"
    dev, root = backing(stage, mounts)
    sysfs = (Path("/sys/dev/block") / dev).resolve(strict=True)
    info = stage.stat()
    if (dev != f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}" or str(root) != "/"
            or info.st_dev == archive_dev):
        raise ValueError("Expected a separately mounted staging filesystem")
    if re.fullmatch(r"loop[0-9]+", sysfs.name):
        if data / "staging.img" in mounts:
            raise ValueError("Staging backing file must be directly on the archive HDD")
        return archive_dev, archive_uuid, dev, loop_image(data, sysfs / "loop/backing_file")
    if "virtual" in sysfs.parts or not (sysfs / "partition").is_file():
        raise ValueError("Expected a dedicated block partition or a verified loop image")
    return archive_dev, archive_uuid, dev, sysfs


def docker_read(*args):
    return subprocess.run([*DOCKER, *args], capture_output=True, check=True, text=True, timeout=15).stdout


def docker_supervisors():
    lines = docker_read("container", "ls", "--all", "--no-trunc", "--format",
                        '{{.ID}}|{{.Names}}|{{.Label "io.hass.type"}}')
    found = []
    for line in lines.splitlines():
        ident, name, kind = line.split("|", 2)
        if name == "hassio_supervisor" or kind == "supervisor":
            if not re.fullmatch("[0-9a-f]{64}", ident):
                raise ValueError("Invalid Supervisor container identity")
            found.append(ident)
    return found


def process_identity(proc, container_id):
    if not re.search(r"(?:^|[-/])" + container_id + r"(?:\.scope)?(?:/|$)",
                     (proc / "cgroup").read_text(), re.MULTILINE):
        raise ValueError("Supervisor PID does not belong to the local container")
    started = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
    ns = (proc / "ns/mnt").stat()
    return started, ns.st_dev, ns.st_ino


def namespace_directory(proc_root, path):
    # Interpret absolute and relative symlinks with the Supervisor's filesystem root.
    pending = list(path.parts[1:])
    base = Path("/")
    links = 0
    while pending:
        part = pending.pop(0)
        if part == "..":
            base = base.parent
            continue
        candidate = proc_root / (base / part).relative_to("/")
        mode = candidate.lstat().st_mode
        if stat.S_ISLNK(mode):
            links += 1
            if links > 40:
                raise ValueError("Ambiguous Supervisor directory")
            link = Path(os.readlink(candidate))
            if link.is_absolute():
                base = Path("/")
                link = link.relative_to("/")
            pending = list(link.parts) + pending
        elif stat.S_ISDIR(mode):
            base /= part
        else:
            raise ValueError("Invalid Supervisor directory")
    return base


def supervisor_directories(proc_root):
    found = {}
    for name in (*CORE_DIRS, *APP_DATA, *APP_CONFIG, "ssl", "apps/local", "addons/local", "core/backup"):
        try:
            found[name] = namespace_directory(proc_root, Path("/data") / name)
        except FileNotFoundError:
            continue
    if (not set(CORE_DIRS).issubset(found) or set(APP_DATA).isdisjoint(found)
            or set(APP_CONFIG).isdisjoint(found)):
        raise ValueError("Incomplete Supervisor managed-directory visibility")
    return tuple(sorted(set(found.values())))


def supervisor_view(mode):
    ids = docker_supervisors()
    if mode == "standalone" and not ids:
        return None
    if mode != "haos" or len(ids) != 1:
        raise ValueError("Expected a single live Supervisor on the local Docker daemon")
    ident = ids[0]
    inspect_args = ("container", "inspect", "--format",
                    "{{.Id}}|{{.State.Status}}|{{.State.Pid}}|{{.State.StartedAt}}", ident)
    inspect = docker_read(*inspect_args)
    cid, status, pid, started = inspect.strip().split("|")
    if cid != ident or status != "running" or not pid.isdigit() or int(pid) < 2 or not started:
        raise ValueError("Supervisor is not active")
    proc = PROC / pid
    identity = process_identity(proc, ident)
    raw = (proc / "mountinfo").read_text()
    mounts = mount_table(raw)
    if not mounts.get(Path("/data")):
        raise ValueError("Missing Supervisor data mount")
    dirs = supervisor_directories(proc / "root")
    for directory in dirs:
        dev = (proc / "root" / directory.relative_to("/")).stat().st_dev
        if backing(directory, mounts)[0] != f"{os.major(dev)}:{os.minor(dev)}":
            raise ValueError("Supervisor managed mount changed")
    if (docker_supervisors() != ids or docker_read(*inspect_args) != inspect
            or (proc / "mountinfo").read_text() != raw or process_identity(proc, ident) != identity):
        raise ValueError("Supervisor process or namespace changed")
    return (ident, pid, started, identity), mounts, dirs


def check_start(env, mounts):
    data, host_proof = validate(env, mounts)
    view = supervisor_view(env.get("GUARD_HOST_MODE", "haos"))
    stage = staging_identity(data, mounts)
    if view is None:
        return host_proof, stage, None
    ident, supervisor_mounts, dirs = view
    if not dirs:
        raise ValueError("Supervisor managed roots unavailable")
    mapped = compare_storage(data, dirs, mounts, supervisor_mounts)
    return host_proof, stage, ident, mapped


def start_evidence(env):
    if not Path("/proc/self/ns/mnt").samefile("/proc/1/ns/mnt"):
        raise ValueError("Run in the host mount namespace")
    table = Path("/proc/self/mountinfo")
    raw = table.read_text()
    proof = check_start(env, mount_table(raw))
    if table.read_text() != raw:
        raise ValueError("Host mounts changed during the preflight")
    return proof


def launch(env):
    before = start_evidence(env)
    compose = [*DOCKER, "compose", "-f", str(Path(__file__).with_name("compose.yaml"))]
    subprocess.run([*compose, "create", "receiver"], check=True)
    if start_evidence(env) != before:
        raise ValueError("Host storage or Supervisor identity changed during the preflight")
    subprocess.run([*compose, "start", "receiver"], check=True)


if __name__ == "__main__":
    try:
        launch(os.environ)
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
        sys.exit("Receiver start failed. Check the Docker host mode, live Supervisor, storage and private interface.")
