"""Linux bootstrap for the official Syncthing process and its fixed jail layout."""

import ctypes
import errno
import os
import secrets
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from xml.etree import ElementTree

from .transport import (
    CONTROL_FOLDER_IGNORES,
    ENGINE_VERSION,
    FOLDER_MARKER,
    GUI_SOCKET,
    STREAMS,
    SyncthingAPI,
    TransportError,
    _device_id,
    _jail_root,
    archive_ignore_patterns,
    transport_config,
)


ENGINE_UID = 65532
CONTROLLER_UID = 65531
TRANSPORT_GID = 65530

_ENGINE_PATH = "/bin/syncthing"
_ENV = {"HOME": "/home", "PATH": "/bin", "TMPDIR": "/tmp"}
_COMMANDS = {
    "generate": ("generate", "--no-port-probing"),
    "device-id": ("device-id",),
    # Run the pinned release directly so Popen tracks the engine itself.
    "serve": (
        "serve", "--no-browser", "--no-upgrade", "--no-restart",
        "--no-port-probing", "--internal-inner-process",
    ),
}
_START_TIMEOUT = 20
_STOP_TIMEOUT = 5
_STOP_FAILURE_EXIT = 70
_CONFIG_ATTRIBUTES = {"ignorePerms", "id", "path", "type", "enabled", "introducer"}
_XML_NAMES = {
    "listenAddresses": "listenAddress", "addresses": "address", "apiKey": "apikey",
    "deviceID": "id",
}


def _config_xml(value):
    """Encode the pinned configuration in the v2.1.7 on-disk format before serve."""
    def add_fields(node, fields):
        for key, value in fields.items():
            tag = _XML_NAMES.get(key, key)
            if key == "devices":
                for device in value:
                    add_fields(ElementTree.SubElement(node, "device"), device)
            elif isinstance(value, list):
                for item in value:
                    ElementTree.SubElement(node, tag).text = item
            else:
                text = str(value).lower() if isinstance(value, bool) else str(value)
                if key == "deviceID" or key in _CONFIG_ATTRIBUTES:
                    node.set(tag, text)
                else:
                    ElementTree.SubElement(node, tag).text = text

    cfg = ElementTree.Element("configuration", version=str(value["version"]))
    for folder in value["folders"]:
        add_fields(ElementTree.SubElement(cfg, "folder"), folder)
    add_fields(cfg, {"devices": value["devices"]})
    add_fields(ElementTree.SubElement(cfg, "gui"), value["gui"])
    add_fields(ElementTree.SubElement(cfg, "options"), value["options"])
    return ElementTree.tostring(cfg, encoding="utf-8", xml_declaration=True)


def _child_process(jail, identity, mode, *, engine_fd=None):
    extra = {} if engine_fd is None else {'pass_fds': (engine_fd,)}
    return subprocess.Popen(
        [
            sys.executable, "-E", "-s", "-B", "-S", "-m", "guardlib.launcher",
            "_child" if engine_fd is None else "_child_fd",
            str(os.getpid()), str(jail), str(identity[0]), str(identity[1]), mode,
        ] + ([] if engine_fd is None else [str(engine_fd)]),
        cwd=Path(__file__).resolve().parent.parent,
        env=_ENV.copy(),
        shell=False,
        close_fds=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if mode == "device-id" else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **extra,
    )


def _directory_identity(path):
    if not path.is_absolute() or ".." in path.parts or path == path.parent:
        raise TransportError("Unsafe Syncthing jail path")
    try:
        for directory in (*reversed(path.parents), path):
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise TransportError("Unsafe Syncthing jail directory")
    except OSError:
        raise TransportError("Unavailable Syncthing jail directory") from None
    return info.st_dev, info.st_ino


def _controller_uid(value):
    if type(value) is not int or not 0 < value < (2**32 - 1) or value == ENGINE_UID:
        raise ValueError("Invalid controller UID")
    return value


def _prctl(libc, operation, argument=0, arg3=0, *, allow_unsupported=False):
    if libc.prctl(operation, argument, arg3, 0, 0) == 0:
        return True
    if allow_unsupported and ctypes.get_errno() == errno.EINVAL:
        return False
    raise OSError("Linux process isolation failed")


def _drop_privileges(libc, uid):
    # Each bounding-set removal needs CAP_SETPCAP, which stays effective until setresuid.
    _prctl(libc, 38, 1)  # PR_SET_NO_NEW_PRIVS
    _prctl(libc, 8, 0)  # PR_SET_KEEPCAPS
    _prctl(libc, 47, 4)  # PR_CAP_AMBIENT / PR_CAP_AMBIENT_CLEAR_ALL
    for capability in range(64):
        if not _prctl(libc, 24, capability, allow_unsupported=True):  # PR_CAPBSET_DROP
            break

    os.setgroups([])
    os.setresgid(TRANSPORT_GID, TRANSPORT_GID, TRANSPORT_GID)
    os.setresuid(uid, uid, uid)
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)  # Linux capability ABI v3, this thread
    caps = (ctypes.c_uint32 * 6)()  # Two sets of effective, permitted, inheritable bits
    if libc.capset(ctypes.byref(header), ctypes.byref(caps)) != 0:
        raise OSError("Linux process isolation failed")
    os.umask(0o007)


def drop_controller_privileges(controller_uid=CONTROLLER_UID):
    """Permanently switch a single-threaded root controller to its configured UID."""
    controller_uid = _controller_uid(controller_uid)
    if sys.platform != "linux" or os.geteuid() != 0:
        raise TransportError("Syncthing controller privilege drop requires Linux root bootstrap")
    try:
        _drop_privileges(ctypes.CDLL(None, use_errno=True), controller_uid)
    except OSError:
        raise TransportError("Syncthing controller privilege drop failed") from None


def _isolated_child(parent_pid, jail, identity, mode, *, engine_fd=None):
    libc = ctypes.CDLL(None, use_errno=True)
    if engine_fd is not None:
        import fcntl
        info = os.fstat(engine_fd)
        if (engine_fd < 3 or not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o7022 or not info.st_mode & 0o001
                or fcntl.fcntl(engine_fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY):
            raise OSError('Unsafe inherited executable')
        os.set_inheritable(engine_fd, False)
    if _directory_identity(jail) != identity:
        raise OSError("Syncthing jail changed")
    descriptor = os.open(jail, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (info.st_dev, info.st_ino) != identity or info.st_uid != 0 or info.st_mode & 0o022:
            raise OSError("Unsafe Syncthing jail")
        os.fchdir(descriptor)
        os.chroot(".")
        os.chdir("/")
    finally:
        os.close(descriptor)
    _drop_privileges(libc, ENGINE_UID)
    _prctl(libc, 1, 9)  # Best-effort PR_SET_PDEATHSIG, subject to signal permissions.
    if os.getppid() != parent_pid:
        raise OSError("Syncthing launcher exited")
    os.execve(_ENGINE_PATH if engine_fd is None else engine_fd,
              [_ENGINE_PATH, "--home=/home", *_COMMANDS[mode]], _ENV.copy())


def _verify_directory(path, *, uid, gid=None, required=0, forbidden=0):
    try:
        info = path.lstat()
    except OSError:
        raise TransportError("Unavailable Syncthing jail layout") from None
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or (gid is not None and info.st_gid != gid)
            or (info.st_mode & required) != required or info.st_mode & forbidden):
        raise TransportError("Unsafe Syncthing jail layout")


def _private_file(path, uid):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != uid:
        raise TransportError("Unsafe Syncthing jail file")
    return True


def _write_bootstrap_file(directory, filename, owner, mode, payload, *, directory_owner=None):
    name = ".bootstrap-" + secrets.token_hex(16)
    descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         mode, dir_fd=directory)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            # Set the mode while root still owns the file, without CAP_FOWNER.
            os.fchmod(stream.fileno(), mode)
            os.fchown(stream.fileno(), owner, TRANSPORT_GID)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # Sticky directories require their owner's identity to replace an
        # engine-owned rule file. Bootstrap is single-threaded and has SETUID.
        if directory_owner is not None:
            os.seteuid(directory_owner)
        try:
            os.replace(name, filename, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            if directory_owner is not None:
                os.seteuid(0)
    finally:
        if directory_owner is not None:
            os.seteuid(directory_owner)
        try:
            os.unlink(name, dir_fd=directory)
        except FileNotFoundError:
            pass
        finally:
            if directory_owner is not None:
                os.seteuid(0)


def _request_shutdown(api):
    try:
        api.request("POST", "/rest/system/shutdown")
    except TransportError:
        # The process wait, independent of the API, decides whether we can return.
        pass


def _loaded_config(actual, wanted):
    """Check values pinned by the bootstrap while accepting upstream default fields."""
    try:
        for key in ("gui", "options"):
            if any(actual[key][field] != value for field, value in wanted[key].items()):
                return False
        if actual["version"] != wanted["version"]:
            return False
        for key, id_field in (("folders", "id"), ("devices", "deviceID")):
            items = actual[key]
            expected = wanted[key]
            index = {item[id_field]: item for item in items}
            if len(items) != len(expected) or len(index) != len(expected):
                return False
            for item in expected:
                loaded = index[item[id_field]]
                for field, value in item.items():
                    actual_value = loaded[field]
                    if field == "devices":
                        if sorted(device["deviceID"] for device in actual_value) != sorted(
                            device["deviceID"] for device in value
                        ):
                            return False
                    elif actual_value != value:
                        return False
        return True
    except (KeyError, TypeError):
        return False


class SyncthingLauncher:
    """One root bootstrap per pre-provisioned jail, from the controller main thread.

    An optional device/inode pin comes from trusted mount provisioning. Generate
    the TLS identity first for pairing. Start returns the authenticated Unix API.
    The serving controller must be PID 1 in a private Linux PID namespace.
    This instance owns the process and must stay alive until stop or controller exit.
    """

    def __init__(self, jail: Path, *, controller_uid=CONTROLLER_UID, jail_identity=None):
        self._jail = Path(jail)
        self._identity = _directory_identity(self._jail)
        if jail_identity is not None and jail_identity != self._identity:
            raise TransportError("Syncthing jail identity changed")
        self._controller = _controller_uid(controller_uid)
        self._process = None
        self._api = None
        self._jail_fd = None
        self._device = None

    def _bootstrap(self):
        if _directory_identity(self._jail) != self._identity:
            raise TransportError("Syncthing jail identity changed")
        if sys.platform != "linux" or os.geteuid() != 0:
            raise TransportError("Syncthing launcher requires Linux root bootstrap")
        import fcntl

        _verify_directory(self._jail, uid=0, forbidden=0o022)
        self._verify_binary()
        for name in ("home", "tmp"):
            _verify_directory(self._jail / name, uid=ENGINE_UID, required=0o700, forbidden=0o077)
        _verify_directory(self._jail / "run", uid=ENGINE_UID, gid=TRANSPORT_GID,
                          required=0o710, forbidden=0o007)
        if self._jail_fd is None:
            descriptor = os.open(self._jail, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                info = os.fstat(descriptor)
                if (info.st_dev, info.st_ino) != self._identity:
                    raise TransportError("Syncthing jail identity changed")
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BaseException:
                os.close(descriptor)
                raise
            self._jail_fd = descriptor

    def _verify_binary(self):
        _verify_directory(self._jail / "bin", uid=0, forbidden=0o022)
        binary = self._jail / "bin" / "syncthing"
        if not _private_file(binary, 0) or binary.stat().st_mode & 0o7022 or not binary.stat().st_mode & 0o001:
            raise TransportError("Unsafe Syncthing executable")

    def _spawn(self, mode):
        return _child_process(self._jail, self._identity, mode)

    def _socket_path(self):
        path = self._jail / GUI_SOCKET.lstrip("/")
        if len(os.fsencode(path)) >= 108:
            raise TransportError("Syncthing GUI socket path is too long")
        return path

    def _clear_stale_socket(self):
        path = self._socket_path()
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != ENGINE_UID:
            raise TransportError("Unsafe Syncthing GUI socket")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(0.5)
                connection.connect(str(path))
        except ConnectionRefusedError:
            path.unlink()
            return
        raise TransportError("Syncthing engine is already running")

    def _short_command(self, mode):
        process = self._spawn(mode)
        try:
            output, _ = process.communicate(timeout=_START_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=_STOP_TIMEOUT)
            raise TransportError("Syncthing identity command timed out") from None
        if process.returncode != 0:
            raise TransportError("Syncthing identity command failed")
        return output

    def generate_identity(self) -> str:
        """Use the official offline generate command for a fresh, empty identity."""
        if self._process is not None:
            raise TransportError("Syncthing engine is already managed")
        try:
            self._bootstrap()
            self._clear_stale_socket()
            home = self._jail / "home"
            cert = _private_file(home / "cert.pem", ENGINE_UID)
            key = _private_file(home / "key.pem", ENGINE_UID)
            config = _private_file(home / "config.xml", ENGINE_UID)
            if (cert, key, config) == (False, False, False):
                self._short_command("generate")
            elif not (cert and key and config):
                raise TransportError("Incomplete Syncthing identity")
            output = self._short_command("device-id")
            if not output or len(output) > 65:
                raise TransportError("Invalid Syncthing identity response")
            self._device = _device_id(output.decode("ascii").strip())
            return self._device
        except (OSError, UnicodeError, ValueError, subprocess.SubprocessError):
            self._unlock()
            raise TransportError("Syncthing identity bootstrap failed") from None
        except BaseException:
            self._unlock()
            raise

    def _check_folders(self, root):
        site = self._jail / root[1:]
        _verify_directory(site, uid=self._controller, gid=TRANSPORT_GID, required=0o710, forbidden=0o027)
        for name in STREAMS:
            folder = site / name
            _verify_directory(folder, uid=self._controller, gid=TRANSPORT_GID,
                              required=0o3770, forbidden=0o007)
            if not _private_file(folder / FOLDER_MARKER, self._controller):
                raise TransportError("Missing Syncthing jail folder marker")

    def _write_config(self, config):
        home_fd = os.open("home", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self._jail_fd)
        try:
            _write_bootstrap_file(home_fd, "config.xml", ENGINE_UID, 0o600, _config_xml(config))
        finally:
            os.close(home_fd)

    def _write_folder_ignores(self, root):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        site_fd = os.open(root[1:], flags, dir_fd=self._jail_fd)
        try:
            for name in STREAMS:
                folder_fd = os.open(name, flags, dir_fd=site_fd)
                try:
                    rules = archive_ignore_patterns([]) if name == "incoming" else CONTROL_FOLDER_IGNORES
                    data = ("\n".join(rules) + "\n").encode("ascii")
                    _write_bootstrap_file(folder_fd, ".stignore", ENGINE_UID, 0o640, data,
                                          directory_owner=self._controller)
                finally:
                    os.close(folder_fd)
        finally:
            os.close(site_fd)

    def start(self, peer_id, peer_address, role, api_key, root, *, pair_id) -> SyncthingAPI:
        """Start the pinned process, with incoming paused until a confirmed allowlist."""
        if sys.platform != "linux" or os.getpid() != 1:
            raise TransportError("Syncthing controller must run as PID 1 in a private Linux PID namespace")
        if self._process is not None:
            raise TransportError("Syncthing engine is already managed")
        root = _jail_root(root)
        try:
            if self._device is None or self._jail_fd is None:
                self.generate_identity()
            configured = transport_config(self._device, peer_id, peer_address, role, api_key, root, pair_id=pair_id)
            self._bootstrap()
            self._check_folders(root)
            self._clear_stale_socket()
            self._write_config(configured)
            self._write_folder_ignores(root)
            process = self._process = self._spawn("serve")
            api = SyncthingAPI(
                self._socket_path(), api_key, pair_id=pair_id, peer_id=peer_id,
                expected_pid=process.pid, expected_uid=ENGINE_UID,
                peer_is_running=lambda: process.poll() is None,
                jail_identity=(self._jail, self._identity),
            )
            deadline = time.monotonic() + _START_TIMEOUT
            while time.monotonic() < deadline and self._process.poll() is None:
                try:
                    version = api.request("GET", "/rest/system/version")
                except TransportError:
                    time.sleep(0.1)
                    continue
                if version.get("version") != ENGINE_VERSION:
                    raise TransportError("Unexpected Syncthing engine version")
                if not _loaded_config(api.request("GET", "/rest/config"), configured):
                    raise TransportError("Syncthing engine configuration differs from bootstrap")
                self._api = api
                return api
            raise TransportError("Syncthing engine startup failed")
        except (OSError, subprocess.SubprocessError):
            self.stop()
            raise TransportError("Syncthing engine bootstrap failed") from None
        except BaseException:
            self.stop()
            raise

    def poll(self) -> int | None:
        """Return the engine exit code if a started process has exited."""
        return self._process.poll() if self._process is not None else None

    def _unlock(self):
        if self._jail_fd is not None:
            os.close(self._jail_fd)
            self._jail_fd = None

    def stop(self):
        """Reap the owned engine or exit the controller so the kernel terminates it."""
        if self._process is not None:
            process = self._process
            try:
                if process.poll() is None:
                    try:
                        process.terminate()
                    except PermissionError:
                        if self._api is not None:
                            # API I/O cannot extend the controller's bounded process wait.
                            threading.Thread(target=_request_shutdown, args=(self._api,), daemon=True).start()
                try:
                    process.wait(timeout=_STOP_TIMEOUT)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=_STOP_TIMEOUT)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                # Exiting as PID 1 makes the kernel tear down the private PID
                # namespace, including the unlike-UID engine.
                os._exit(_STOP_FAILURE_EXIT)
            self._process = None
            self._api = None
        self._unlock()


if __name__ == "__main__":
    try:
        marker, parent, jail_path, device, inode, action, *extra = sys.argv[1:]
        if (marker not in {'_child', '_child_fd'} or action not in _COMMANDS
                or len(extra) != (1 if marker == '_child_fd' else 0)):
            raise ValueError("Invalid invocation")
        _isolated_child(int(parent), Path(jail_path), (int(device), int(inode)), action,
                        engine_fd=int(extra[0]) if extra else None)
    except (OSError, TransportError, ValueError):
        raise SystemExit(126) from None
