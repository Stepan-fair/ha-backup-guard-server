from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import start
from start import compare_storage, mount_table, validate


class ReceiverMountTests(unittest.TestCase):
    def test_autofs_direct_child_is_used_in_either_mountinfo_order(self):
        target = Path("/srv/external")
        lower = "41 10 0:51 / /srv/external rw shared:91 - autofs systemd-1 rw"
        upper = "42 41 8:33 /volume /srv/external rw shared:92 - ext4 /dev/example rw"
        for rows in ((lower, upper), (upper, lower)):
            with self.subTest(rows=rows):
                table = mount_table("\n".join(rows))
                self.assertEqual(start.backing(target / "receiver", table), ("8:33", Path("/volume/receiver")))
                protected = {Path("/data/share"): ("8:33", Path("/volume/receiver"))}
                with self.assertRaisesRegex(ValueError, "overlaps"):
                    compare_storage(target / "receiver", [Path("/data/share")], table, protected)

    def test_other_stacks_remain_ambiguous(self):
        lower = "41 10 0:51 / /srv/external rw - autofs systemd-1 rw"
        upper = "42 41 8:33 / /srv/external rw - ext4 /dev/example rw"
        third = "43 42 8:34 / /srv/external rw - ext4 /dev/other rw"
        for rows in (
            (lower, upper, third), (upper, third),
            (lower, upper.replace("42 41", "42 10")),
            (lower.replace("41 10", "41 42"), upper),
            (lower, upper.replace("42 41", "41 41")),
            (lower, upper.replace("ext4 /dev/example", "autofs systemd-1")),
            (lower, upper.replace("8:33", "0:54").replace("ext4 /dev/example", "tmpfs tmpfs")),
        ):
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError, "Ambiguous"):
                start.backing(Path("/srv/external/receiver"), mount_table("\n".join(rows)))

    def test_automount_selected_device_must_match_the_observed_archive(self):
        table = mount_table("41 10 0:51 / /srv/external rw - autofs systemd-1 rw\n"
                            "42 41 8:33 / /srv/external rw - ext4 /dev/example rw")
        with patch.object(start, "archive_identity", return_value=(123, "fixture-volume")), \
                patch.multiple(start.os, major=lambda _: 8, minor=lambda _: 44, create=True), \
                self.assertRaisesRegex(ValueError, "Host archive mount changed"):
            start.staging_identity(Path("/srv/external/receiver"), table)

    def setUp(self):
        self.mounts = mount_table(
            "1 0 0:1 / / rw - rootfs rootfs rw\n"
            "2 1 0:2 / /srv/hdd rw - ext4 disk rw\n"
            "3 2 0:3 / /srv/hdd/receiver/vault/transport rw - ext4 stage rw\n"
            "4 1 0:2 / /data/mounts/external rw - ext4 disk rw\n"
        )
        self.receiver = Path("/data/mounts/external/receiver")
        self.managed = Path("/data/addons/data")

    def test_sibling_mount_namespace_is_safe(self):
        compare_storage(self.receiver, [self.managed, Path("/srv/hdd/manual")], self.mounts)

    def test_second_namespace_catches_invisible_managed_bind(self):
        supervisor = mount_table(
            "1 0 0:4 / / rw - overlay overlay rw\n"
            "2 1 0:1 /supervisor /data rw - ext4 disk rw\n"
            "3 2 0:2 / /data/mounts/external rw - ext4 disk rw\n"
        )
        with patch.object(start, "validate", return_value=(self.receiver, ())), \
                patch.object(start, "staging_identity", return_value=("example",)), \
                patch.object(start, "supervisor_view", return_value=(("instance",), supervisor, [self.managed])):
            start.check_start({}, self.mounts)
            supervisor[self.managed / "test" / "store"] = ("0:2", Path("/receiver"))
            with self.assertRaisesRegex(ValueError, "overlaps"):
                start.check_start({}, self.mounts)

    def test_missing_supervisor_evidence_cannot_be_used_as_standalone(self):
        with patch.object(start, "docker_supervisors", return_value=[]):
            with self.assertRaises(ValueError):
                start.supervisor_view("haos")
            self.assertIsNone(start.supervisor_view("standalone"))
        with patch.object(start, "docker_supervisors", return_value=["a" * 64]):
            with self.assertRaises(ValueError):
                start.supervisor_view("standalone")

    def test_empty_supervisor_managed_visibility_blocks_start(self):
        with TemporaryDirectory() as directory, self.assertRaises(ValueError):
            start.supervisor_directories(Path(directory))

    def test_real_managed_directory_groups_are_required(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            names = (*start.CORE_DIRS, "apps/data", "app_configs")
            for name in names:
                (root / "data" / name).mkdir(parents=True)
            self.assertEqual(set(start.supervisor_directories(root)), {Path("/data") / p for p in names})
            (root / "data/apps/data").rmdir()
            with self.assertRaises(ValueError):
                start.supervisor_directories(root)

    def test_process_identity_requires_the_local_container_cgroup(self):
        with TemporaryDirectory() as directory:
            proc = Path(directory)
            ident = "a" * 64
            (proc / "ns").mkdir()
            (proc / "ns/mnt").touch()
            (proc / "stat").write_text("42 (example process) S " + "0 " * 18 + "111 0\n")
            (proc / "cgroup").write_text("0::/system.slice/docker-" + ident + ".scope\n")
            stamp = start.process_identity(proc, ident)
            self.assertEqual(stamp[0], "111")
            with self.assertRaises(ValueError):
                start.process_identity(proc, "b" * 64)

    def test_capture_binds_visible_mounts_to_running_docker_instance(self):
        ident = "a" * 64
        inspected = ident + "|running|42|first"
        with TemporaryDirectory() as directory:
            proc = Path(directory) / "42"
            (proc / "ns").mkdir(parents=True)
            (proc / "ns/mnt").touch()
            (proc / "stat").write_text("42 (fixture) S " + "0 " * 18 + "222 0\n")
            (proc / "cgroup").write_text("0::/docker/" + ident + "\n")
            table = "1 0 0:1 / / rw - overlay root rw\n2 1 8:1 /supervisor /data rw - ext4 disk rw\n"
            (proc / "mountinfo").write_text(table)
            for name in (*start.CORE_DIRS, "app_configs", "apps/data"):
                (proc / "root/data" / name).mkdir(parents=True)
            with patch.object(start, "PROC", proc.parent), patch.object(start, "docker_supervisors", return_value=[ident]), \
                    patch.multiple(start.os, major=lambda _: 8, minor=lambda _: 1, create=True), \
                    patch.object(start, "docker_read", side_effect=[inspected, inspected, inspected, inspected + "-changed"]):
                identity, mounts, managed = start.supervisor_view("haos")
                self.assertEqual(identity[:3], (ident, "42", "first"))
                self.assertEqual(mounts[Path("/data")], ("8:1", Path("/supervisor")))
                self.assertIn(Path("/data/apps/data"), managed)
                with self.assertRaisesRegex(ValueError, "changed"):
                    start.supervisor_view("haos")

    def test_changed_supervisor_identity_prevents_compose_start(self):
        with patch.object(start, "start_evidence", side_effect=[("first",), ("restarted",)]), \
                patch.object(start.subprocess, "run") as command, self.assertRaises(ValueError):
            start.launch({})
        self.assertEqual([call.args[0][-2:] for call in command.call_args_list], [["create", "receiver"]])

    def test_stable_evidence_allows_start_after_create(self):
        with patch.object(start, "start_evidence", return_value=("instance",)) as evidence, \
                patch.object(start.subprocess, "run") as command:
            start.launch({})
        self.assertEqual(evidence.call_count, 2)
        self.assertEqual([call.args[0][-2:] for call in command.call_args_list],
                         [["create", "receiver"], ["start", "receiver"]])

    def test_loop_backing_in_managed_directory_refuses_staging(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            data = base / "receiver"
            data.mkdir()
            (data / "vault").mkdir()
            image = data / "staging.img"
            image.write_bytes(b"fixture")
            foreign = base / "share" / "stage.img"
            foreign.parent.mkdir()
            foreign.write_bytes(b"unmanaged")
            loop = base / "loop7" / "loop"
            loop.mkdir(parents=True)
            attribute = loop / "backing_file"
            attribute.write_text(str(foreign) + "\n")
            with self.assertRaisesRegex(ValueError, "backing file"):
                start.loop_image(data, attribute)
            self.assertEqual(image.read_bytes(), b"fixture")
            self.assertEqual(foreign.read_bytes(), b"unmanaged")

    def test_loop_image_requires_single_link_root_0600_on_archive_disk(self):
        with TemporaryDirectory() as directory:
            data = Path(directory).resolve()
            (data / "vault").mkdir()
            image = data / "staging.img"
            image.touch()
            attr = data / "attribute"
            attr.write_text(str(image) + "\n")
            identity = dict(st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_uid=0,
                            st_dev=data.stat().st_dev, st_ino=image.stat().st_ino)
            self.assertEqual(identity["st_dev"], (data / "vault").stat().st_dev)
            for changes in ({}, {"st_uid": 65532}, {"st_mode": stat.S_IFREG | 0o640},
                            {"st_nlink": 2}, {"st_dev": -1}):
                with self.subTest(changes=changes), patch.object(Path, "lstat",
                        return_value=SimpleNamespace(**dict(identity, **changes))):
                    if changes:
                        with self.assertRaisesRegex(ValueError, "Unprotected staging"):
                            start.loop_image(data, attr)
                    else:
                        self.assertEqual(start.loop_image(data, attr), (identity["st_dev"], identity["st_ino"]))

    def test_host_checks_archive_hdd_uuid_before_launch(self):
        with TemporaryDirectory() as directory:
            data = Path(directory)
            (data / "vault").mkdir()
            (data / "provision.json").write_text('{"archive_uuid":"fixture-volume"}')
            device = data / "b8:1"
            with patch.multiple(start.os, major=lambda _: 8, minor=lambda _: 1, create=True):
                device.write_text("E:ID_FS_UUID=fixture-volume\n")
                self.assertEqual(start.archive_identity(data, data), (data.stat().st_dev, "fixture-volume"))
                device.write_text("E:ID_FS_UUID=other-volume\n")
                with self.assertRaisesRegex(ValueError, "HDD UUID"):
                    start.archive_identity(data, data)

    def test_start_refuses_wildcard_binding_and_relative_data_or_tag(self):
        env = {"GUARD_IMAGE": "a" * 64, "GUARD_BIND_IP": "fd00::1", "GUARD_DATA_DIR": "relative"}
        for field, value, expected in (("GUARD_BIND_IP", "0.0.0.0", "private backup interface"),
                ("GUARD_DATA_DIR", "relative", "canonical HDD directory"), ("GUARD_IMAGE", "latest", "digest")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, expected):
                validate(dict(env, **{field: value}), self.mounts)

    def test_alias_inside_cleaned_tree_is_detected(self):
        self.mounts[self.managed / "old-app" / "store"] = ("0:2", Path("/receiver"))
        with self.assertRaises(ValueError):
            compare_storage(self.receiver, [self.managed], self.mounts)

    def test_parent_or_child_alias_of_physical_root_is_detected(self):
        for name in ("/", "/receiver/private"):
            with self.subTest(name=name):
                self.mounts[self.managed] = ("0:2", Path(name))
                with self.assertRaises(ValueError):
                    compare_storage(self.receiver, [self.managed], self.mounts)

    def test_alias_of_only_the_bounded_stage_is_detected(self):
        self.mounts[self.managed / "archive-stage"] = ("0:3", Path("/"))
        with self.assertRaises(ValueError):
            compare_storage(Path("/srv/hdd/receiver"), [self.managed], self.mounts)
