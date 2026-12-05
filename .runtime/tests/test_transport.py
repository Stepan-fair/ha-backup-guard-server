import http.client
import io
import os
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from guardlib.launcher import ENGINE_UID, SyncthingLauncher, _child_process, _config_xml, _write_bootstrap_file
from guardlib.transport import (
    SyncthingAPI,
    TransportError,
    archive_ignore_patterns,
    folder_ids,
    transport_config,
)


DEVICE = "P56IOI7-MZJNU2Y-IQGDREY-DM2MGTI-MGL3BXN-PQ6W5BM-TBBZ4TJ-XZWICQ2"
PEER = "BAAAAAA-AAAAAA7-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA"
KEY = "example-local-test-key"
PAIR = "site-a-pair"
ARCHIVE = "1234abcd-" + "a" * 64 + ".tar"


def config(role, *, address="tcp://10.0.0.20:22000", root="/site-a", pair_id=PAIR, peer=PEER):
    return transport_config(DEVICE, peer, address, role, KEY, root, pair_id=pair_id)


class ConfigTests(unittest.TestCase):
    def test_three_one_way_streams_with_archive_paused_on_start(self):
        expected = {
            "source": ("sendonly", "sendonly", "receiveonly"),
            "receiver": ("receiveonly", "receiveonly", "sendonly"),
        }
        for role, directions in expected.items():
            with self.subTest(role=role):
                value = config(role)
                self.assertEqual(value["version"], 52)
                self.assertEqual(len(value["folders"]), 3)
                for folder, stream, direction in zip(value["folders"], ("incoming", "request", "ack"), directions):
                    self.assertEqual(folder["id"], PAIR + "-" + stream)
                    self.assertEqual(folder["path"], "/site-a/" + stream)
                    self.assertEqual(folder["type"], direction)
                    self.assertEqual(folder["devices"], [{"deviceID": DEVICE}, {"deviceID": PEER}])
                    self.assertEqual(folder["markerName"], ".backup-guard-folder")
                    self.assertIs(folder["paused"], stream == "incoming")
                    self.assertEqual(folder["maxConflicts"], 0)
                    self.assertIs(folder["disableFsync"], False)
                    self.assertIs(folder["ignorePerms"], True)

    def test_only_the_explicit_peer_and_no_public_fallback(self):
        for role, listener in (("source", "tcp://127.0.0.1:0"), ("receiver", "tcp://0.0.0.0:22000")):
            with self.subTest(role=role):
                value = config(role)
                self.assertEqual(value["gui"]["address"], "/run/gui.sock")
                self.assertEqual(value["gui"]["unixSocketPermissions"], "0660")
                self.assertEqual(value["options"]["listenAddresses"], [listener])
                self.assertEqual(value["options"]["autoUpgradeIntervalH"], 0)
                self.assertEqual(value["options"]["keepTemporariesH"], 720)
                self.assertEqual(value["options"]["urAccepted"], -1)
                for name in ("globalAnnounceEnabled", "localAnnounceEnabled", "relaysEnabled", "natEnabled",
                             "crashReportingEnabled", "startBrowser", "announceLANAddresses"):
                    self.assertIs(value["options"][name], False)
                self.assertEqual([device["deviceID"] for device in value["devices"]], [DEVICE, PEER])
                self.assertEqual(value["devices"][1]["addresses"], ["tcp://10.0.0.20:22000"])
                for device in value["devices"]:
                    self.assertIs(device["introducer"], False)
                    self.assertIs(device["autoAcceptFolders"], False)
                    self.assertNotIn("dynamic", device["addresses"])

    def test_peer_must_be_a_private_numeric_tcp_address(self):
        for address in ("tcp://peer.test:22000", "tcp://1.1.1.1:22000", "tcp://127.0.0.1:22000",
                        "tcp://0.0.0.0:22000", "tcp://10.0.0.20:0", "tcp://10.0.0.20:65536",
                        "tcp://10.0.0.20:22000/", "tcp://10.0.0.20:22000?x=1",
                        "tcp://u@10.0.0.20:22000", "tcp://10.0.0.20:22000\n", "dynamic",
                        "quic://10.0.0.20:22000", "relay://10.0.0.20:22000"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                config("source", address=address)

    def test_role_root_pair_and_pinned_identity_are_validated(self):
        for value in ("", "sources", None):
            with self.subTest(role=value), self.assertRaises(ValueError):
                config(value)
        for value in ("/", "site-a", "/../site-a", "/site-a/child", "/site-a/", r"/site-a\child", "/home"):
            with self.subTest(root=value), self.assertRaises(ValueError):
                config("source", root=value)
        for value in ("../site-a", "site-a\n", "", "a/" * 100):
            with self.subTest(pair_id=value), self.assertRaises(ValueError):
                config("source", pair_id=value)
        for value in (DEVICE, "bad", PEER[:-1] + "B"):
            with self.subTest(peer=value), self.assertRaises(ValueError):
                config("source", peer=value)

    def test_only_exact_immutable_basenames_are_allowed(self):
        self.assertEqual(archive_ignore_patterns([]), ["/*/**", "*"])
        self.assertEqual(archive_ignore_patterns([ARCHIVE, ARCHIVE]), ["/*/**", "!/" + ARCHIVE, "*"])
        for value in ("../" + ARCHIVE, "dir/" + ARCHIVE, "dir\\" + ARCHIVE,
                      "1234abcd.tar", "*.tar", ARCHIVE + "\n", ARCHIVE + ".tmp"):
            with self.subTest(filename=value), self.assertRaises(ValueError):
                archive_ignore_patterns([value])

    def test_offline_config_has_real_xml_field_names(self):
        from xml.etree import ElementTree

        value = ElementTree.fromstring(_config_xml(config("source")))
        self.assertEqual(value.tag, "configuration")
        self.assertEqual(value.attrib["version"], "52")
        self.assertEqual(value.findtext("gui/address"), "/run/gui.sock")
        self.assertEqual(value.findtext("gui/unixSocketPermissions"), "0660")
        self.assertEqual(value.findtext("options/crashReportingEnabled"), "false")
        self.assertEqual(value.findtext("folder[@id='site-a-pair-incoming']/disableFsync"), "false")
        self.assertEqual(value.find("folder[@id='site-a-pair-incoming']").attrib["ignorePerms"], "true")
        self.assertEqual(value.find("folder[@id='site-a-pair-incoming']/device").attrib["id"], DEVICE)


class APITests(unittest.TestCase):
    def setUp(self):
        self.path = (Path(tempfile.gettempdir()) / "guard-example.sock").absolute()
        self.api = SyncthingAPI(self.path, KEY, pair_id=PAIR)

    def test_reject_malformed_or_unexpected_requests_before_connecting(self):
        for method, route, body in (
            ("GET", "http://elsewhere/rest/system/ping", None),
            ("GET", "/rest/../rest/system/ping", None),
            ("GET", "/rest/system/ping\r\n", None),
            ("POST", "/rest/system/restart", None),
            ("GET", "/rest/db/status", None),
            ("GET", "/rest/db/status?folder=other-incoming", None),
            ("GET", "/rest/db/status?folder=site-a-pair-incoming&folder=site-a-pair-ack", None),
            ("GET", "/rest/db/status?folder=site-a-pair-incoming#x", None),
            ("PATCH", "/rest/config/folders/site-a-pair-ack", {"path": "/home"}),
            ("POST", "/rest/db/ignores?folder=site-a-pair-ack", {"ignore": ["*"]}),
            ("POST", "/rest/db/ignores?folder=site-a-pair-incoming", {"ignore": ["!*.tar"]}),
        ):
            with self.subTest(method=method, route=route), self.assertRaises(ValueError):
                self.api.request(method, route, body)
        with self.assertRaises(ValueError):
            SyncthingAPI(self.path, "header\r\ninjection", pair_id=PAIR)

    def test_archive_allowlist_response_must_confirm_ignored_patterns(self):
        folder = folder_ids(PAIR)["incoming"]
        expected = {"ignore": ["/*/**", "!/" + ARCHIVE, "*"]}
        with patch.object(self.api, "request", return_value={**expected, "error": None}) as request:
            self.api.set_archive_allowlist(folder, [ARCHIVE])
        request.assert_called_once_with("POST", "/rest/db/ignores?folder=site-a-pair-incoming", expected)
        with patch.object(self.api, "request", return_value={"ignore": ["*"], "error": None}):
            with self.assertRaises(TransportError):
                self.api.set_archive_allowlist(folder, [ARCHIVE])

    def test_api_without_an_expected_process_will_not_send_any_request(self):
        with patch("guardlib.transport.socket.socket") as connect:
            with self.assertRaisesRegex(TransportError, "peer identity"):
                self.api.request("GET", "/rest/system/ping")
        connect.assert_not_called()

    def _response(self, raw, *, max_response_bytes=1024, wrong_pid=False):
        if not hasattr(socket, "SO_PEERCRED"):
            self.skipTest("Linux Unix peer credentials unavailable")
        with tempfile.TemporaryDirectory(prefix="s-") as directory:
            path = Path(directory) / "g"
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                try:
                    server.bind(str(path))
                except OSError as error:
                    self.skipTest(f"Unix socket binding unavailable ({error.errno})")
                server.listen()
                server.settimeout(2)
                received = []
                accepted = threading.Event()

                def reply():
                    with server.accept()[0] as connection:
                        accepted.set()
                        connection.settimeout(2)
                        with connection.makefile("rb") as stream:
                            while line := stream.readline():
                                if line == b"\r\n":
                                    break
                                received.append(line)
                        if received:
                            connection.sendall(raw)

                thread = threading.Thread(target=reply)
                thread.start()
                try:
                    client = SyncthingAPI(
                        path, KEY, pair_id=PAIR, max_response_bytes=max_response_bytes,
                        expected_pid=os.getpid() + int(wrong_pid), expected_uid=os.getuid(),
                    )
                    if wrong_pid:
                        with self.assertRaises(TransportError):
                            client.request("GET", "/rest/system/ping")
                        return None, received
                    return client.request("GET", "/rest/system/ping"), received
                finally:
                    thread.join(2)
                    self.assertTrue(accepted.is_set())
                    self.assertFalse(thread.is_alive())

    def test_api_uses_its_unix_socket_and_key(self):
        payload, request = self._response(
            b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{"ping":"pong"}'
        )
        self.assertEqual(payload, {"ping": "pong"})
        self.assertEqual(request[0], b"GET /rest/system/ping HTTP/1.1\r\n")
        self.assertIn(b"X-API-Key: " + KEY.encode("ascii") + b"\r\n", request)

    def test_wrong_unix_peer_gets_no_request_bytes(self):
        _, received = self._response(
            b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{"ping":"pong"}', wrong_pid=True,
        )
        self.assertEqual(received, [])

    def test_api_does_not_follow_redirects_or_expose_remote_errors(self):
        with self.assertRaises(TransportError) as raised:
            self._response(
                b"HTTP/1.1 302 Found\r\nLocation: http://example.test/\r\nContent-Length: 6\r\n\r\nsecret"
            )
        self.assertNotIn("secret", str(raised.exception))
        self.assertNotIn(KEY, str(raised.exception))

    def test_api_bounds_and_validates_json(self):
        for body, cap in ((b"{}", 1), (b"not JSON", 1024), (b'{"a":1,"a":2}', 1024),
                          (b'{"bad":NaN}', 1024), (b'{"bad":1e500}', 1024), (b"[]", 1024)):
            with self.subTest(body=body, cap=cap), self.assertRaises(TransportError):
                self._response(
                    b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body,
                    max_response_bytes=cap,
                )

    def test_declared_body_length_must_match(self):
        class ResponseStream:
            def makefile(self, _mode):
                return io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}")

        response = http.client.HTTPResponse(ResponseStream(), method="GET")
        response.begin()
        with patch("guardlib.transport._UnixHTTPConnection.request"), patch(
            "guardlib.transport._UnixHTTPConnection.getresponse", return_value=response
        ):
            with self.assertRaises(TransportError):
                self.api.request("GET", "/rest/system/ping")


class LauncherTests(unittest.TestCase):
    def test_sticky_transfer_folders_and_engine_owned_ignore_file(self):
        with tempfile.TemporaryDirectory() as directory:
            launcher = SyncthingLauncher(Path(directory))
            launcher._jail_fd = 1
            with patch("guardlib.launcher._verify_directory") as verify, patch(
                "guardlib.launcher._private_file", return_value=True
            ):
                launcher._check_folders("/site-a")
                for call in verify.call_args_list[1:]:
                    self.assertEqual(call.kwargs["required"] & 0o3770, 0o3770)
            with patch("guardlib.launcher.os.open", return_value=2), patch("guardlib.launcher.os.close"), patch(
                "guardlib.launcher.os.O_NOFOLLOW", 0, create=True
            ), patch("guardlib.launcher.os.O_DIRECTORY", 0, create=True), patch(
                "guardlib.launcher._write_bootstrap_file"
            ) as write:
                launcher._write_folder_ignores("/site-a")
                for call in write.call_args_list:
                    self.assertEqual(call.args[2], ENGINE_UID)
                    self.assertEqual(call.kwargs["directory_owner"], launcher._controller)

    def test_start_requires_linux_pid_one_before_bootstrapping(self):
        with tempfile.TemporaryDirectory() as directory:
            launcher = SyncthingLauncher(Path(directory))
            for platform, pid in (("linux", 42), ("win32", 1)):
                with self.subTest(platform=platform, pid=pid), patch("guardlib.launcher.sys.platform", platform), patch(
                    "guardlib.launcher.os.getpid", return_value=pid
                ), patch.object(launcher, "generate_identity", side_effect=AssertionError("Bootstrap ran too early")) as generate:
                    with self.assertRaisesRegex(TransportError, "PID 1"):
                        launcher.start(PEER, "tcp://10.0.0.20:22000", "source", KEY, "/site-a", pair_id=PAIR)
                    generate.assert_not_called()

    def test_bootstrap_sets_mode_while_the_file_still_belongs_to_root(self):
        owner = 0
        events = []

        def set_mode(_descriptor, mode):
            if owner != 0:
                raise PermissionError("Owner changed and CAP_FOWNER is absent")
            events.append(("mode", mode))

        def set_owner(_descriptor, uid, _group):
            nonlocal owner
            owner = uid
            events.append(("owner", uid))

        stream = Mock()
        stream.fileno.return_value = 42
        with patch("guardlib.launcher.os.O_NOFOLLOW", 0, create=True), patch(
            "guardlib.launcher.os.open", return_value=42
        ), patch("guardlib.launcher.os.fdopen") as fdopen, patch(
            "guardlib.launcher.os.fchmod", side_effect=set_mode, create=True
        ), patch("guardlib.launcher.os.fchown", side_effect=set_owner, create=True), patch(
            "guardlib.launcher.os.fsync"
        ), patch("guardlib.launcher.os.replace"), patch("guardlib.launcher.os.unlink"):
            fdopen.return_value.__enter__.return_value = stream
            _write_bootstrap_file(1, "config.xml", ENGINE_UID, 0o600, b"test")
        self.assertEqual(events, [("mode", 0o600), ("owner", ENGINE_UID)])
        stream.write.assert_called_once_with(b"test")

    def test_installs_control_policies_before_serving_and_pins_engine_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            launcher = SyncthingLauncher(Path(directory))
            launcher._device = DEVICE
            launcher._jail_fd = object()
            events = []

            def record_ignores(root):
                events.append(("ignores", root))

            process = Mock(pid=12345)
            process.poll.return_value = None

            def launch(*args):
                events.append(("launch", args[-1]))
                return process

            with patch.object(launcher, "_bootstrap"), patch.object(launcher, "_check_folders"), patch.object(
                launcher, "_clear_stale_socket"
            ), patch.object(launcher, "_write_config"), patch.object(
                launcher, "_write_folder_ignores", side_effect=record_ignores
            ), patch.object(launcher, "_socket_path", return_value=Path(directory) / "gui.sock"), patch(
                "guardlib.launcher._child_process", side_effect=launch
            ), patch("guardlib.launcher.SyncthingAPI") as make_api, patch(
                "guardlib.launcher.sys.platform", "linux"
            ), patch("guardlib.launcher.os.getpid", return_value=1):
                make_api.return_value.request.side_effect = [{"version": "v2.1.7-bg.1"}, config("source")]
                launcher.start(PEER, "tcp://10.0.0.20:22000", "source", KEY, "/site-a", pair_id=PAIR)
            self.assertEqual(events, [("ignores", "/site-a"), ("launch", "serve")])
            self.assertEqual(make_api.call_args.kwargs["expected_pid"], process.pid)
            self.assertEqual(make_api.call_args.kwargs["expected_uid"], ENGINE_UID)

    def test_child_spawn_uses_argv_and_only_its_sanitized_environment(self):
        jail = Path.cwd() / "staging jail"
        with patch.dict(os.environ, {"SUPERVISOR_TOKEN": "secret", "STGUIADDRESS": "0.0.0.0:8384"}):
            with patch("guardlib.launcher.subprocess.Popen") as popen:
                _child_process(jail, (4, 12), "serve")
        args, settings = popen.call_args
        self.assertIsInstance(args[0], list)
        self.assertEqual(args[0][-4:], [str(jail), "4", "12", "serve"])
        self.assertEqual(settings["env"], {"HOME": "/home", "PATH": "/bin", "TMPDIR": "/tmp"})
        self.assertTrue(settings["close_fds"])
        self.assertFalse(settings["shell"])
        self.assertEqual(settings["stdin"], subprocess.DEVNULL)
        self.assertEqual(settings["stdout"], subprocess.DEVNULL)
        self.assertNotIn("preexec_fn", settings)

    def test_stops_only_the_owned_child_with_bounded_kill_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            launcher = SyncthingLauncher(Path(directory))
            with patch("guardlib.launcher.subprocess.Popen") as popen:
                process = popen.return_value
                process.poll.return_value = None
                process.wait.side_effect = [subprocess.TimeoutExpired("serve", 1), -9]
                launcher._process = process
                launcher.stop()
                process.terminate.assert_called_once_with()
                process.kill.assert_called_once_with()
                self.assertEqual(process.wait.call_count, 2)
                self.assertIsNone(launcher.poll())

    def test_failed_unprivileged_shutdown_exits_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            launcher = SyncthingLauncher(Path(directory))
            process = Mock()
            process.poll.return_value = None
            process.terminate.side_effect = PermissionError
            process.kill.side_effect = PermissionError
            process.wait.side_effect = subprocess.TimeoutExpired("serve", 1)
            launcher._process = process
            launcher._api = Mock()
            launcher._api.request.side_effect = TransportError("Syncthing API unavailable")
            with patch("guardlib.launcher.os._exit", side_effect=SystemExit(70)) as fatal:
                with self.assertRaises(SystemExit):
                    launcher.stop()
            fatal.assert_called_once_with(70)
            process.wait.assert_called_once()

    def test_replaced_jail_is_rejected_before_spawning(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "jail"
            path.mkdir()
            launcher = SyncthingLauncher(path)
            path.rename(path.with_name("original"))
            path.mkdir()
            with self.assertRaisesRegex(TransportError, "jail"):
                launcher.generate_identity()

    def test_linked_jail_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "directory"
            target.mkdir()
            link = root / "link"
            try:
                link.symlink_to(target, target_is_directory=True)
            except OSError as error:
                self.skipTest(f"Creating directory symlinks unavailable ({error.errno})")
            with self.assertRaisesRegex(TransportError, "jail"):
                SyncthingLauncher(link)


if __name__ == "__main__":
    unittest.main()
