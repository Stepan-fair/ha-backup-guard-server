"""Pinned Syncthing configuration and its local controller interface."""

import http.client
import ipaddress
import json
import math
import re
import socket
import stat
import struct
from pathlib import Path
from urllib.parse import parse_qsl


CONFIG_VERSION = 52  # Syncthing 2.1.7
ENGINE_VERSION = "v2.1.7-bg.1"
GUI_SOCKET = "/run/gui.sock"
FOLDER_MARKER = ".backup-guard-folder"
STREAMS = ("incoming", "request", "ack")
SOURCE_LISTENER = "tcp://127.0.0.1:0"
RECEIVER_LISTENER = "tcp://0.0.0.0:22000"

_PAIR_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}")
_ROOT = re.compile(r"/[a-z0-9][a-z0-9_-]{0,127}")
_DEVICE_ID = re.compile(r"[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}")
_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_API_KEY = re.compile(r"[A-Za-z0-9_-]{16,128}")
_PEER_ADDRESS = re.compile(r"tcp://(?:\[([0-9a-fA-F:]+)\]|([0-9.]+)):([1-9][0-9]{0,4})")
_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
))
_IMMUTABLE_NAME = re.compile(r"[0-9a-f]{8}-[0-9a-f]{64}\.tar")
_MAX_ALLOWLIST = 4096
_MAX_BODY = 2 * 1024 * 1024
_NESTED_PATHS = "/*/**"
CONTROL_FOLDER_IGNORES = (_NESTED_PATHS, "!/job.json", "!/lease.json", "*")
_UNIX_CREDENTIALS = struct.Struct("=iII")
_READ_ONLY = {"/rest/config", "/rest/system/ping", "/rest/system/version"}
_FOLDER_ROUTE = "/rest/config/folders/"
_DB_ROUTES = {
    ("GET", "/rest/db/status"): {"folder"},
    ("GET", "/rest/db/completion"): {"folder", "device"},
    ("GET", "/rest/db/ignores"): {"folder"},
    ("POST", "/rest/db/ignores"): {"folder"},
    ("POST", "/rest/db/scan"): {"folder"},
}


class TransportError(RuntimeError):
    """A Syncthing operation failed. Messages contain no engine or request data."""


def _device_id(value):
    if not isinstance(value, str) or not _DEVICE_ID.fullmatch(value):
        raise ValueError("Invalid Syncthing device ID")
    raw = value.replace("-", "")
    if raw == "A" * 56 or raw[-2] not in "AQ":
        raise ValueError("Invalid Syncthing device ID")
    # Four check digits in the canonical textual Device ID.
    for start in range(0, len(raw), 14):
        digits = raw[start:start + 13]
        products = [_BASE32.index(digit) * (1 + index % 2) for index, digit in enumerate(digits)]
        total = sum(high + low for high, low in (divmod(product, 32) for product in products))
        if raw[start + 13] != _BASE32[-total % 32]:
            raise ValueError("Invalid Syncthing device ID")
    return value


def _api_key(value):
    if not isinstance(value, str) or not _API_KEY.fullmatch(value):
        raise ValueError("Invalid Syncthing API key")
    return value


def _peer_address(value):
    match = _PEER_ADDRESS.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError("Invalid Syncthing peer address")
    v6, v4, port = match.groups()
    try:
        address = ipaddress.ip_address(v6 or v4)
    except ValueError:
        raise ValueError("Invalid Syncthing peer address") from None
    if int(port) > 65535 or not any(address in network for network in _PRIVATE_NETWORKS):
        raise ValueError("Invalid Syncthing peer address")
    host = f"[{address}]" if v6 else str(address)
    return f"tcp://{host}:{port}"


def _jail_root(root):
    if not isinstance(root, str) or not _ROOT.fullmatch(root) or root in {"/bin", "/home", "/run", "/tmp"}:
        raise ValueError("Invalid Syncthing folder root")
    return root


def folder_ids(pair_id: str) -> dict[str, str]:
    """Return the exact three folder IDs for a configured pair."""
    if not isinstance(pair_id, str) or not _PAIR_ID.fullmatch(pair_id):
        raise ValueError("Invalid Syncthing pair ID")
    return {stream: f"{pair_id}-{stream}" for stream in STREAMS}


def transport_config(device_id, peer_id, peer_address, role, api_key, root, *, pair_id) -> dict:
    """Build the v2.1.7 REST configuration. Archives start paused on both ends."""
    device_id, peer_id = _device_id(device_id), _device_id(peer_id)
    if device_id == peer_id or role not in ("source", "receiver"):
        raise ValueError("Invalid Syncthing pair")
    root = _jail_root(root)
    peer_address = _peer_address(peer_address)
    api_key = _api_key(api_key)
    listener = SOURCE_LISTENER if role == "source" else RECEIVER_LISTENER
    ids = folder_ids(pair_id)

    folders = []
    for stream, folder_id in ids.items():
        sends = (role == "source") != (stream == "ack")
        folders.append({
            "id": folder_id,
            "path": f"{root}/{stream}",
            "type": "sendonly" if sends else "receiveonly",
            "devices": [{"deviceID": ident} for ident in (device_id, peer_id)],
            "ignorePerms": True,
            "disableFsync": False,
            "maxConflicts": 0,
            "markerName": FOLDER_MARKER,
            "paused": stream == "incoming",
        })
    return {
        "version": CONFIG_VERSION,
        "folders": folders,
        "devices": [
            {"deviceID": ident, "addresses": [address], "introducer": False, "autoAcceptFolders": False}
            for ident, address in ((device_id, SOURCE_LISTENER), (peer_id, peer_address))
        ],
        "gui": {"address": GUI_SOCKET, "unixSocketPermissions": "0660", "enabled": True, "apiKey": api_key},
        "options": {
            "keepTemporariesH": 720,
            "listenAddresses": [listener],
            "globalAnnounceEnabled": False,
            "localAnnounceEnabled": False,
            "relaysEnabled": False,
            "natEnabled": False,
            "announceLANAddresses": False,
            "crashReportingEnabled": False,
            "startBrowser": False,
            "autoUpgradeIntervalH": 0,
            "urAccepted": -1,
        },
    }


def archive_ignore_patterns(basenames) -> list[str]:
    """Admit only exact, root-anchored immutable archive names in this stream."""
    if not isinstance(basenames, (list, tuple, set, frozenset)) or len(basenames) > _MAX_ALLOWLIST:
        raise ValueError("Invalid archive allowlist")
    if any(not isinstance(name, str) or not _IMMUTABLE_NAME.fullmatch(name) for name in basenames):
        raise ValueError("Invalid archive basename")
    # Syncthing expands each allowed basename to also match its descendants.
    # The first matching rule wins, so exclude all nested paths first.
    return [_NESTED_PATHS, *("!/" + name for name in sorted(set(basenames))), "*"]


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, connect_timeout, read_timeout, verify_socket):
        super().__init__("localhost", timeout=connect_timeout)
        self._path = path
        self._read_timeout = read_timeout
        self._verify_socket = verify_socket

    def connect(self):
        # HTTPConnection calls connect before it transmits any request bytes.
        expected_pid, expected_uid, is_running = self._verify_socket()
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)
        credentials = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _UNIX_CREDENTIALS.size)
        pid, uid, _gid = _UNIX_CREDENTIALS.unpack(credentials)
        if (pid, uid) != (expected_pid, expected_uid) or (is_running is not None and not is_running()):
            raise TransportError("Syncthing Unix API peer identity changed")
        self.sock.settimeout(self._read_timeout)


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON member")
    return result


def _number(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("Non-finite JSON number")
    return value


class SyncthingAPI:
    """Use only the configured Unix socket. Folder operations require a pair scope."""

    def __init__(self, socket_path: Path, api_key: str, *, pair_id=None, peer_id=None,
                 expected_pid=None, expected_uid=None, peer_is_running=None, jail_identity=None,
                 connect_timeout=2.0, read_timeout=8.0, scan_timeout=180.0, max_response_bytes=_MAX_BODY):
        self._path = Path(socket_path)
        if not self._path.is_absolute() or "\0" in str(self._path):
            raise ValueError("Invalid Syncthing socket path")
        if expected_pid is not None or expected_uid is not None:
            if type(expected_pid) is not int or expected_pid < 1 or type(expected_uid) is not int or expected_uid < 0:
                raise ValueError("Invalid Syncthing Unix API credentials")
        self._expected_pid = expected_pid
        self._expected_uid = expected_uid
        self._peer_is_running = peer_is_running
        self._jail_identity = jail_identity
        if jail_identity is not None and self._path != jail_identity[0] / GUI_SOCKET.lstrip("/"):
            raise ValueError("Invalid Syncthing jail socket path")
        if (type(max_response_bytes) is not int or max_response_bytes < 1
                or any(type(value) not in (int, float) or not 0 < value <= 3600 for value in (
                    connect_timeout, read_timeout, scan_timeout,
                ))):
            raise ValueError("Invalid Syncthing API limits")
        self._key = _api_key(api_key)
        self._pair = pair_id
        self._folders = folder_ids(pair_id) if pair_id is not None else {}
        self._peer = _device_id(peer_id) if peer_id is not None else None
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout
        self._scan_timeout = scan_timeout
        self._max_response_bytes = max_response_bytes

    def _verify_socket(self):
        if self._expected_pid is None or not hasattr(socket, "SO_PEERCRED"):
            raise TransportError("Syncthing Unix API peer identity is unavailable")
        if self._jail_identity is not None:
            jail, identity = self._jail_identity
            info = jail.lstat()
            if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) != identity:
                raise TransportError("Syncthing Unix API jail identity changed")
        info = self._path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != self._expected_uid:
            raise TransportError("Syncthing Unix API socket identity changed")
        return self._expected_pid, self._expected_uid, self._peer_is_running

    def _allow_config(self, body):
        # Whole-config writes accept only the same constrained schema as the bootstrap.
        try:
            local, remote = body["devices"]
            incoming = body["folders"][0]
            role = {"sendonly": "source", "receiveonly": "receiver"}[incoming["type"]]
            root = incoming["path"].removesuffix("/incoming")
            expected = transport_config(
                local["deviceID"], remote["deviceID"], remote["addresses"][0], role,
                self._key, root, pair_id=self._pair,
            )
            return body == expected and (self._peer is None or remote["deviceID"] == self._peer)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            return False

    def _validate_request(self, method, target, body):
        if (not isinstance(target, str) or not re.fullmatch(r"/rest/[A-Za-z0-9_./?=&-]{1,512}", target)
                or not isinstance(method, str)):
            raise ValueError("Invalid Syncthing API request")
        route, separator, query = target.partition("?")
        try:
            params = dict(parse_qsl(query, strict_parsing=True, max_num_fields=2))
        except ValueError:
            raise ValueError("Invalid Syncthing API request") from None
        if separator and (not params or len(params) != query.count("&") + 1):
            raise ValueError("Invalid Syncthing API request")

        if not params and method == "GET" and route in _READ_ONLY and body is None:
            return
        if not params and method == "POST" and route == "/rest/system/shutdown" and body is None:
            return
        if not params and method == "PUT" and route == "/rest/config" and self._allow_config(body):
            return
        if route.startswith(_FOLDER_ROUTE) and route.removeprefix(_FOLDER_ROUTE) in self._folders.values():
            if not params and method == "GET" and body is None:
                return
            if not params and method == "PATCH" and type(body) is dict and body.keys() == {"paused"}:
                if type(body["paused"]) is bool:
                    return
        if params.keys() == _DB_ROUTES.get((method, route)) and params["folder"] in self._folders.values():
            if "device" in params:
                if self._peer not in (None, _device_id(params["device"])):
                    raise ValueError("Invalid Syncthing API request")
            if route == "/rest/db/ignores":
                if params["folder"] == self._folders.get("incoming"):
                    if method == "GET" and body is None:
                        return
                    if method == "POST" and type(body) is dict and body.keys() == {"ignore"}:
                        lines = body["ignore"]
                        if (type(lines) is list and 2 <= len(lines) <= _MAX_ALLOWLIST + 2
                                and all(type(line) is str for line in lines)
                                and lines == archive_ignore_patterns([line[2:] for line in lines[1:-1]])):
                            return
            elif body is None:
                return
        raise ValueError("Invalid Syncthing API request")

    def request(self, method, path, body=None) -> dict | None:
        """Send an allowlisted request and decode a bounded JSON object or empty write response."""
        self._validate_request(method, path, body)
        headers = {"X-API-Key": self._key, "Accept": "application/json", "Connection": "close"}
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")
            if len(data) > _MAX_BODY:
                raise ValueError("Invalid Syncthing API body")
            headers["Content-Type"] = "application/json"
        timeout = self._scan_timeout if path.startswith("/rest/db/scan?") else self._read_timeout
        connection = _UnixHTTPConnection(str(self._path), self._connect_timeout, timeout, self._verify_socket)
        try:
            connection.request(method, path, body=data, headers=headers)
            with connection.getresponse() as response:
                if not 200 <= response.status < 300:
                    raise TransportError("Syncthing API rejected the request")
                declared = response.length
                if declared is not None and declared > self._max_response_bytes:
                    raise TransportError("Syncthing API response too large")
                raw = response.read(self._max_response_bytes + 1)
                if len(raw) > self._max_response_bytes:
                    raise TransportError("Syncthing API response too large")
                if declared is not None and len(raw) != declared:
                    raise TransportError("Invalid Syncthing API response")
        except (http.client.HTTPException, OSError, AttributeError):
            raise TransportError("Syncthing API unavailable") from None
        finally:
            connection.close()

        if not raw and method != "GET":
            return None
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                               parse_constant=_number, parse_float=_number)
        except (UnicodeError, ValueError, RecursionError):
            raise TransportError("Invalid Syncthing API response") from None
        if type(value) is not dict:
            raise TransportError("Invalid Syncthing API response")
        return value

    def set_paused(self, folder_id, paused):
        self.request("PATCH", f"{_FOLDER_ROUTE}{folder_id}", {"paused": paused})

    def rescan(self, folder_id):
        """Request a synchronous Syncthing scan, which may hash newly staged archives."""
        self.request("POST", f"/rest/db/scan?folder={folder_id}")

    def status(self, folder_id):
        return self.request("GET", f"/rest/db/status?folder={folder_id}")

    def completion(self, folder_id, peer_id):
        return self.request("GET", f"/rest/db/completion?folder={folder_id}&device={peer_id}")

    def set_archive_allowlist(self, folder_id, basenames):
        """Install and read back the current admitted archive names via Syncthing."""
        lines = archive_ignore_patterns(basenames)
        result = self.request("POST", f"/rest/db/ignores?folder={folder_id}", {"ignore": lines})
        if not result or "error" not in result or result["error"] is not None or result.get("ignore") != lines:
            raise TransportError("Syncthing archive allowlist was not confirmed")
