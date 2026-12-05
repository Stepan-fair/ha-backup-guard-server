import errno
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from guardlib import storage
from guardlib.storage import ArchiveStore


INSTANCE = hashlib.sha256(b"test-instance").hexdigest()
OTHER_INSTANCE = hashlib.sha256(b"other-instance").hexdigest()


def archive_record(slug="0123abcd", date="2026-11-29T13:00:00+03:00", **manifest_changes):
    manifest = {
        "slug": slug,
        "date": date,
        "protected": True,
        "compressed": True,
        "type": "partial",
        "name": "Test backup",
        "homeassistant": {"exclude_database": False},
        "folders": ["ssl"],
        "addons": [],
        "extra": {"instance_id": "test-instance", "with_automatic_settings": True},
    }
    inner = b"SecureTar\x03" + bytes(6) + (1).to_bytes(8, "big") + bytes(8 + 104 + 18)
    overrides = manifest_changes.pop("members", {})
    manifest.update(manifest_changes)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as archive:
        members = {
            "./homeassistant.tar.gz": inner,
            "./ssl.tar.gz": inner,
            "./backup.json": json.dumps(manifest).encode(),
        }
        members.update(overrides)
        for name, data in members.items():
            member = tarfile.TarInfo(name)
            member.mtime = 1730973907.25
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    payload = stream.getvalue()
    record = {
        "slug": slug, "date": date, "bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(), "instance_sha256": INSTANCE,
        "components": ["homeassistant", "ssl"], "type": "partial", "name": "Test backup",
    }
    return payload, record


def with_payload(record, payload):
    return dict(record, bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest())


def basename(record):
    return f"{record['slug']}-{record['sha256']}.tar"


def stage(store, payload, record):
    path = store.incoming / basename(record)
    path.write_bytes(payload)
    return path


def make_store(root, source="site-a", instance=INSTANCE, budget=1024**3, reserve=1024):
    return ArchiveStore(root, source, instance, budget, reserve)


def ingest(store, payload, record):
    assert store.admit(record) == record
    path = stage(store, payload, record)
    assert store.receive(path, record) == record
    path.unlink()
    store.finish_transfer(record)


class ArchiveStoreTests(unittest.TestCase):
    def test_long_payload_reads_and_copies_do_not_hold_shared_sql_writer(self):
        self.require_hardlinks()
        store=ArchiveStore(self.root,'site-a',INSTANCE,1024**3,1024,private_staging=True)
        other=ArchiveStore(self.root,'site-b',INSTANCE,1024**3,1024,private_staging=True)
        payload,record=archive_record();store.admit(record);path=stage(store,payload,record)
        original=storage._copy_payload;calls=[]
        def while_another_client_works(*args,**kwargs):
            other.admit(record);calls.append(True)
            return original(*args,**kwargs)
        with patch.object(storage,'_copy_payload',while_another_client_works):
            store.receive(path,record);store.verify([record])
        self.assertGreaterEqual(len(calls),3)
        self.assertEqual(other.pinned_records(),[record])
    def test_administrative_download_verifies_before_exposing_any_bytes(self):
        store=make_store(self.root);payload,record=archive_record()
        ingest(store,payload,record)
        with store.open_verified(record) as (stream,check):
            self.assertEqual(stream.read(),payload);check()
        final=store.archive/basename(record)
        with final.open('r+b') as output:output.write(b'corrupt')
        with self.assertRaises(ValueError):
            with store.open_verified(record):self.fail('Corrupt archive exposed')

    def test_public_name_replaced_during_authorization_keeps_foreign_file_and_witness(self):
        self.require_hardlinks()
        store = make_store(self.root)
        payload, record = archive_record()
        public = store.archive / basename(record)
        witness = store._work / "witness"
        witness.write_bytes(payload)
        os.link(witness, public)
        row = {"work_name": witness.name, "file_inode": str(witness.stat().st_ino)}
        checked = storage._snapshot(public.lstat())
        replacement = store.archive / "other"
        replacement.write_bytes(b"unmanaged")

        @contextmanager
        def authorize():
            if replacement.exists():
                replacement.replace(public)
            yield

        with self.assertRaises(ValueError), store._db() as db:
            store._finish_delete(db, row, record, checked, authorize)
        self.assertEqual(public.read_bytes(), b"unmanaged")
        self.assertEqual(witness.read_bytes(), payload)

    def test_private_witness_replaced_during_authorization_keeps_both_files(self):
        store = make_store(self.root)
        payload, record = archive_record()
        public = store.archive / basename(record)
        witness = store._work / "witness"
        # Resume a deletion after the public name was already unlinked.
        witness.write_bytes(payload)
        row = {"work_name": witness.name, "file_inode": str(witness.stat().st_ino)}

        @contextmanager
        def authorize():
            witness.rename(public)
            witness.write_bytes(b"unmanaged")
            yield

        with self.assertRaisesRegex(ValueError, "witness changed"), store._db() as db:
            store._finish_delete(db, row, record, None, authorize)
        self.assertEqual(witness.read_bytes(), b"unmanaged")
        self.assertEqual(public.read_bytes(), payload)

    def test_commit_fences_unpin_without_holding_lease_during_sqlite_execution(self):
        store = make_store(self.root)
        _, record = archive_record()
        store.admit(record)
        held = revoked = False
        during_commit = []

        @contextmanager
        def authority():
            nonlocal held
            if revoked:
                raise RuntimeError("lease expired")
            held = True
            try:
                yield
            finally:
                held = False

        def commit_pin_change():
            with store._db() as db:
                db.execute("UPDATE archives SET pinned=0 WHERE source=? AND slug=?",
                           (store.source_id, record["slug"]))
                db.set_trace_callback(lambda sql: during_commit.append(held) if sql == "COMMIT" else None)
                storage._authorized_commit(db, authority)

        revoked = True
        with self.assertRaisesRegex(RuntimeError, "lease expired"):
            commit_pin_change()
        self.assertEqual(store.pinned_records(), [record])
        self.assertEqual(during_commit, [])
        revoked = False
        commit_pin_change()
        self.assertEqual(store.pinned_records(), [])
        self.assertEqual(during_commit, [False])

    def test_fsync_crossing_lease_expiry_preserves_last_witness(self):
        self.require_hardlinks()
        store = make_store(self.root)
        records = []
        for i in range(1, 4):
            payload, record = archive_record(f"{i:08x}", f"2026-11-{22+i}T10:00:00+03:00")
            ingest(store, payload, record)
            records.append(record)
        candidate = records[1]
        store.release(candidate["slug"], candidate["sha256"])
        with store._db(write=False) as db:
            witness = store._work / store._row(db, candidate["slug"])["work_name"]
        archive = store.archive / basename(candidate)
        clock = 0
        held = False
        sync = storage._sync_dir
        @contextmanager
        def authorization():
            nonlocal held
            if clock >= 180:
                raise RuntimeError("lease expired")
            held = True
            try:
                yield
            finally:
                held = False
        observed = []
        def delay_after_public_unlink(path):
            nonlocal clock
            if path == store.archive and not archive.exists():
                observed.append(held)
                clock += 181
            sync(path)
        with patch.object(storage, "_sync_dir", delay_after_public_unlink), self.assertRaisesRegex(RuntimeError, "lease expired"):
            store.prune(True, authorization=authorization)
        self.assertEqual(observed, [False])
        self.assertFalse(archive.exists())
        self.assertEqual(hashlib.sha256(witness.read_bytes()).hexdigest(), candidate["sha256"])

    def test_finished_reservation_cannot_be_reopened_by_late_admission(self):
        store = make_store(self.root)
        _, record = archive_record()
        store.admit(record)
        with store._db() as db:
            db.execute("UPDATE archives SET state='ready', staging=0 WHERE source=? AND slug=?",
                       (store.source_id, record["slug"]))
        with self.assertRaises(storage.InactiveReservation):
            store.admit(record)
        with self.assertRaises(storage.InactiveReservation):
            store.confirm_admitted(record)
        self.assertEqual(store.pinned_records(), [record])

    def test_revocation_during_final_hdd_read_preserves_reserved_deletion(self):
        self.require_hardlinks()
        store = make_store(self.root)
        records = []
        for i in range(1, 4):
            payload, record = archive_record(f"{i:08x}", f"2026-11-{22+i}T10:00:00+03:00")
            ingest(store, payload, record)
            records.append(record)
        target = store.archive / basename(records[1])
        store.release(records[1]["slug"], records[1]["sha256"])
        revoked = False
        verify = store._read_verified
        def read_then_revoke(row, r):
            nonlocal revoked
            verify(row, r)
            if r == records[1]:
                revoked = True
        @contextmanager
        def authority():
            if revoked:
                raise RuntimeError("lease expired")
            yield
        with patch.object(store, "_read_verified", read_then_revoke), self.assertRaisesRegex(RuntimeError, "lease expired"):
            store.prune(True, authorization=authority)
        self.assertTrue(target.exists())
        reopened = ArchiveStore(self.root, store.source_id, INSTANCE, 1024**3, 1024, recover_pruning=False)
        self.assertTrue(target.exists())
        self.assertEqual([r["slug"] for r in reopened.pinned_records()], [records[0]["slug"], records[2]["slug"]])

    def test_mounted_staging_usage_counts_engine_private_blocks_without_walking(self):
        from types import SimpleNamespace
        stage_dir = self.root / "transport"
        hidden = stage_dir / "home"
        hidden.mkdir(parents=True)
        (hidden / "unknown.bin").write_bytes(b"x" * 8192)
        (self.root / "unknown.bin").write_bytes(b"y" * 4096)
        own = storage._allocated((self.root / "unknown.bin").stat())
        identity = storage._identity(stage_dir.stat())
        with patch.object(shutil, "disk_usage", return_value=SimpleNamespace(used=30000)):
            self.assertEqual(storage._used_bytes(self.root, (stage_dir, identity)), own + 30000)
            with self.assertRaises(ValueError):
                storage._used_bytes(self.root, (stage_dir, (0, 0)))

    def test_preflight_accounts_for_reservations_without_adopting_a_record(self):
        store = make_store(self.root, budget=5_000_000, reserve=100_000)
        _, record = archive_record()
        store.admit(dict(record, bytes=1_100_000))
        with self.assertRaises(OSError) as err:
            store.preflight(1_500_000)
        self.assertEqual(err.exception.errno, errno.ENOSPC)
        store.preflight(10_000)
        self.assertEqual(store.receipts(), [])

    def test_final_pin_identity_rejects_rewrite_or_release(self):
        self.require_hardlinks()
        store = make_store(self.root)
        payload, record = archive_record()
        ingest(store, payload, record)
        stamp = store.pin_identities([record])
        path = store.archive / basename(record)
        os.utime(path, ns=(path.stat().st_atime_ns, path.stat().st_mtime_ns + 10_000_000))
        self.assertNotEqual(store.pin_identities([record]), stamp)
        store.release(record["slug"], record["sha256"])
        with self.assertRaises(ValueError):
            store.pin_identities([record])

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def require_hardlinks(self):
        with TemporaryDirectory(dir=self.root) as directory:
            source = Path(directory) / "source"
            source.touch()
            try:
                os.link(source, source.with_name("witness"))
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EPERM, errno.ENOTSUP):
                    raise
                self.skipTest("Host does not permit creating hardlinks")

    def test_archive_has_independent_inode_and_survives_transport_mutation(self):
        self.require_hardlinks()
        store = make_store(self.root)
        payload, record = archive_record()
        store.admit(record)
        source = stage(store, payload, record)
        assert store.receive(source, record) == record
        final = store.archive / basename(record)
        assert not source.samefile(final)
        source.write_bytes(b"transport rewrote the file")
        source.unlink()
        assert final.read_bytes() == payload
        assert store.receipts() == [record]
        assert store.verify([record]) is None

    def test_receive_rejects_changed_data_even_with_same_size(self):
        store = make_store(self.root)
        payload, record = archive_record()
        store.admit(record)
        source = stage(store, payload[:-1] + b"X", record)
        with self.assertRaises(ValueError):
            store.receive(source, record)
        assert store.receipts() == []
        assert not (store.archive / basename(record)).exists()

    def test_final_readback_is_required_before_receipt(self):
        self.require_hardlinks()
        store = make_store(self.root)
        old_payload, old_record = archive_record(slug="0123abcc")
        ingest(store, old_payload, old_record)
        payload, record = archive_record()
        store.admit(record)
        source = stage(store, payload, record)
        publish = storage._publish_no_replace

        def corrupt_destination(*args, **kwargs):
            publish(*args, **kwargs)
            (store.archive / basename(record)).write_bytes(payload[:-1] + b"X")

        with patch.object(storage, "_publish_no_replace", corrupt_destination):
            with self.assertRaises(ValueError):
                store.receive(source, record)
        reopened = make_store(self.root)
        assert reopened.receipts() == [old_record]
        assert reopened.receive(source, record) == record
        assert reopened.receipts() == [old_record, record]

    def test_receive_rejects_in_place_source_mutation_during_copy(self):
        store = make_store(self.root)
        payload, record = archive_record()
        store.admit(record)
        source = stage(store, payload, record)
        real_copy = storage._copy_payload

        def mutate_source(stream, size, destination=None):
            result = real_copy(stream, size, destination)
            if destination is not None:
                source.write_bytes(b"changed during copy")
            return result

        self.enterContext(patch.object(storage, "_copy_payload", mutate_source))
        with self.assertRaises(ValueError):
            store.receive(source, record)
        assert store.receipts() == []

    def test_invalid_matching_digest_archive_is_rejected(self):
        cases = [
            "truncated", "trailing-data", "plaintext", "unprotected", "missing-db",
            "wrong-instance", "wrong-date", "wrong-type", "wrong-components", "wrong-name",
            "duplicate", "traversal", "oversized-pax", "ssl-addon", "unknown-folder",
        ]
        for case in cases:
            with self.subTest(case=case), TemporaryDirectory() as directory:
                store = make_store(Path(directory))
                mods = {
                    "plaintext": {"members": {"./ssl.tar.gz": b"\x1f\x8b\x08unprotected"}},
                    "unprotected": {"protected": False},
                    "missing-db": {"homeassistant": {"exclude_database": True}},
                    "wrong-instance": {"extra": {"instance_id": "another", "with_automatic_settings": True}},
                    "wrong-type": {"type": "full"},
                    "wrong-components": {"folders": ["ssl", "share"]},
                    "wrong-name": {"name": "Mismatched"},
                    "ssl-addon": {"folders": [], "addons": [{"slug": "ssl"}]},
                    "unknown-folder": {"folders": ["ssl", "fake_folder"]},
                    "duplicate": {"members": {"ssl.tar.gz": b"duplicate"}},
                    "traversal": {"members": {"../file": b"unexpected"}},
                }
                payload, record = archive_record(**mods.get(case, {}))
                if case == "unknown-folder":
                    old_payload, _ = archive_record()
                    with tarfile.open(fileobj=io.BytesIO(old_payload)) as fixture:
                        encrypted = fixture.extractfile("./ssl.tar.gz").read()
                    payload, record = archive_record(
                        folders=["ssl", "fake_folder"], members={"./fake_folder.tar.gz": encrypted},
                    )
                    record["components"] = ["fake_folder", "homeassistant", "ssl"]
                if case == "truncated":
                    payload = payload[:4608]
                if case == "trailing-data":
                    payload += b"unexpected".ljust(512, b"\0")
                if case == "wrong-date":
                    record["date"] = "2026-11-26T13:00:00+03:00"
                if case == "oversized-pax":
                    pax = tarfile.TarInfo("././@PaxHeader")
                    pax.type = tarfile.XHDTYPE
                    pax.size = 1 << 24
                    payload = pax.tobuf() + payload
                record = with_payload(record, payload)
                store.admit(record)
                with self.assertRaises(ValueError):
                    store.receive(stage(store, payload, record), record)
                assert store.receipts() == []
                assert not (store.archive / basename(record)).exists()

    def test_unknown_existing_matching_archive_is_never_adopted(self):
        store = make_store(self.root)
        payload, record = archive_record()
        store.admit(record)
        incoming = stage(store, payload, record)
        final = store.archive / basename(record)
        final.write_bytes(payload)
        with self.assertRaises(ValueError):
            store.receive(incoming, record)
        assert make_store(self.root).receipts() == []
        assert store.prune(True) == []
        assert final.read_bytes() == payload

    def test_reopens_published_intent_without_staging(self):
        self.require_hardlinks()
        store = make_store(self.root)
        payload, record = archive_record()
        store.admit(record)
        source = stage(store, payload, record)
        real_sync = storage._sync_dir
        final = store.archive / basename(record)

        def stop_after_publish(path):
            if path == store.archive and final.exists():
                raise OSError(errno.EIO, "simulated crash boundary")
            real_sync(path)

        with patch.object(storage, "_sync_dir", stop_after_publish):
            with self.assertRaises(OSError):
                store.receive(source, record)
        assert store.receipts() == []
        source.unlink()
        reopened = make_store(self.root)
        assert reopened.receipts() == [record]
        assert final.read_bytes() == payload

    def test_corrupt_publication_found_on_restart_does_not_hide_an_old_receipt(self):
        self.require_hardlinks()
        store = make_store(self.root)
        old_payload, old_record = archive_record(slug="0123abcc")
        ingest(store, old_payload, old_record)
        payload, record = archive_record()
        store.admit(record)
        source = stage(store, payload, record)
        final = store.archive / basename(record)
        publish = storage._publish_no_replace

        def interrupt_before_readback(*args, **kwargs):
            publish(*args, **kwargs)
            raise OSError(errno.EIO, "simulated crash boundary")

        with patch.object(storage, "_publish_no_replace", interrupt_before_readback):
            with self.assertRaises(OSError):
                store.receive(source, record)
        final.write_bytes(payload[:-1] + b"X")
        reopened = make_store(self.root)
        assert reopened.receipts() == [old_record]
        assert not final.exists()
        assert reopened.receive(source, record) == record

    def test_published_inode_read_eio_can_retry_with_new_inode(self):
        self.require_hardlinks()
        store = make_store(self.root)
        old_payload, old_record = archive_record(slug="0123abcc")
        ingest(store, old_payload, old_record)
        payload, record = archive_record()
        store.admit(record)
        source = stage(store, payload, record)
        final = store.archive / basename(record)
        read = storage._copy_payload
        damaged_inode = None

        def fail_only_the_first_published_inode(stream, size, destination=None):
            nonlocal damaged_inode
            current = os.fstat(stream.fileno()).st_ino
            if damaged_inode is None and final.exists() and final.stat().st_ino == current:
                damaged_inode = current
            if current == damaged_inode:
                raise OSError(errno.EIO, "simulated unreadable archive inode")
            return read(stream, size, destination)

        with patch.object(storage, "_copy_payload", fail_only_the_first_published_inode):
            with self.assertRaises(OSError) as error:
                store.receive(source, record)
            assert error.exception.errno == errno.EIO
            reopened = make_store(self.root)
            assert reopened.receipts() == [old_record]
            assert reopened.receive(source, record) == record
            reopened.verify([old_record, record])
        assert damaged_inode is not None and final.stat().st_ino != damaged_inode

    def test_missing_hardlink_support_cannot_publish_an_archive(self):
        store = make_store(self.root)
        payload, record = archive_record()
        store.admit(record)
        source = stage(store, payload, record)
        failure = PermissionError(errno.EACCES, "simulated hardlink restriction")
        with patch.object(os, "link", side_effect=failure), self.assertRaises(PermissionError):
            store.receive(source, record)
        assert not (store.archive / basename(record)).exists()
        assert store.receipts() == []
        assert source.read_bytes() == payload

    def test_approved_folders_use_supervisor_archive_member_names(self):
        self.require_hardlinks()
        store = make_store(self.root)
        sample, _ = archive_record()
        with tarfile.open(fileobj=io.BytesIO(sample)) as fixture:
            encrypted = fixture.extractfile("./ssl.tar.gz").read()
        payload, record = archive_record(
            folders=["ssl", "apps/local", "share"],
            members={"./apps_local.tar.gz": encrypted, "./share.tar.gz": encrypted},
        )
        record["components"] = ["apps_local", "homeassistant", "share", "ssl"]
        ingest(store, payload, record)
        assert store.receipts() == [record]

    def test_admission_accounts_existing_stage_without_charging_it_twice(self):
        store = make_store(self.root)
        payload, record = archive_record()
        stage(store, payload, record)
        self.enterContext(patch.object(
            storage.shutil, "disk_usage",
            lambda _path: shutil._ntuple_diskusage(10**9, 0, len(payload) + 4096),
        ))
        assert store.admit(record) == record

    def test_damaged_staged_final_must_leave_room_for_parallel_syncthing_temp(self):
        store = make_store(self.root)
        payload, record = archive_record()
        damaged = stage(store, payload[:-1] + b"X", record)
        fake_free = len(payload) + 4096
        with patch.object(shutil, "disk_usage", return_value=shutil._ntuple_diskusage(10**9, 0, fake_free)):
            with self.assertRaises(OSError) as error:
                store.admit(record)
            assert error.exception.errno == errno.ENOSPC
            temporary = store.incoming / (
                f"~syncthing~{basename(record)}.tmp" if os.name == "nt"
                else f".syncthing.{basename(record)}.tmp"
            )
            temporary.write_bytes(payload)
            assert store.admit(record) == record
        assert damaged.read_bytes() == payload[:-1] + b"X"

    def test_active_reservations_of_other_sources_count_against_common_budget(self):
        a = make_store(self.root)
        b = make_store(self.root, source="other")
        _, record = archive_record()
        self.enterContext(patch.object(
            storage.shutil, "disk_usage",
            lambda _path: shutil._ntuple_diskusage(10**9, 0, record["bytes"] * 3),
        ))
        a.admit(record)
        with self.assertRaises(OSError) as error:
            b.admit(record)
        assert error.exception.errno == errno.ENOSPC
        assert a.admit(record) == record

    def test_admission_does_not_credit_staging_that_vanished_during_check(self):
        store = make_store(self.root)
        payload, record = archive_record()
        source = stage(store, payload, record)
        disk_usage = shutil.disk_usage

        def remove_staging(path):
            source.unlink()
            return disk_usage(path)

        with patch.object(shutil, "disk_usage", remove_staging), self.assertRaises(OSError) as error:
            store.admit(record)
        assert error.exception.errno == errno.EAGAIN
        with self.assertRaises(ValueError):
            store.receive(stage(store, payload, record), record)

    def test_growing_stage_digest_read_stops_after_one_extra_byte(self):
        store = make_store(self.root)
        payload, record = archive_record()
        source = stage(store, payload, record)
        open_regular = storage._open_regular
        bytes_read = 0

        class GrowingReader:
            def __init__(self, stream):
                self.stream = stream

            def __getattr__(self, name):
                return getattr(self.stream, name)

            def _grow(self):
                if bytes_read == 0:
                    with source.open("ab") as writer:
                        writer.write(b"X" * 65536)

            def read(self, size=-1):
                nonlocal bytes_read
                self._grow()
                block = self.stream.read(size)
                bytes_read += len(block)
                return block

            def readinto(self, buffer):
                nonlocal bytes_read
                self._grow()
                size = self.stream.readinto(buffer)
                bytes_read += size
                return size

        @contextmanager
        def changing_source(path, mode="rb"):
            with open_regular(path, mode) as stream:
                yield GrowingReader(stream) if path == source else stream

        with patch.object(storage, "_open_regular", changing_source):
            with self.assertRaises(OSError) as error:
                store.admit(record)
        assert error.exception.errno == errno.EAGAIN
        assert bytes_read == len(payload) + 1

    def test_budget_includes_unmanaged_files_and_leaves_them_alone(self):
        store = make_store(self.root, budget=192 * 1024)
        unknown = store.archive / "manual.tar"
        unknown.write_bytes(b"M" * (180 * 1024))
        _, record = archive_record()
        with self.assertRaises(OSError) as error:
            store.admit(record)
        assert error.exception.errno == errno.ENOSPC
        assert unknown.stat().st_size == 180 * 1024

    def test_enospc_while_copying_leaves_old_archive_untouched(self):
        self.require_hardlinks()
        store = make_store(self.root)
        old, old_record = archive_record()
        ingest(store, old, old_record)
        payload, record = archive_record(slug="0123abce")
        store.admit(record)

        copy = storage._copy_payload

        def disk_full(stream, size, destination=None):
            if destination is None:
                return copy(stream, size)
            raise OSError(errno.ENOSPC, "simulated write failure")

        self.enterContext(patch.object(storage, "_copy_payload", disk_full))
        with self.assertRaises(OSError) as error:
            store.receive(stage(store, payload, record), record)
        assert error.exception.errno == errno.ENOSPC
        assert store.receipts() == [old_record]
        assert (store.archive / basename(old_record)).read_bytes() == old

    def test_finish_transfer_waits_for_staging_and_syncthing_temporary_file(self):
        self.require_hardlinks()
        store = make_store(self.root)
        payload, record = archive_record()
        store.admit(record)
        path = stage(store, payload, record)
        store.receive(path, record)
        with self.assertRaises(ValueError):
            store.finish_transfer(record)
        path.unlink()
        temporary = store.incoming / f".syncthing.{basename(record)}.tmp"
        temporary.write_bytes(b"remaining")
        with self.assertRaises(ValueError):
            store.finish_transfer(record)
        temporary.unlink()
        store.finish_transfer(record)
        make_store(self.root).finish_transfer(record)
        assert store.receipts() == [record]

    def test_finish_transfer_cannot_confuse_failed_stat_with_absence(self):
        self.require_hardlinks()
        store = make_store(self.root)
        payload, record = archive_record()
        store.admit(record)
        path = stage(store, payload, record)
        store.receive(path, record)
        path.unlink()
        lstat = os.lstat

        def inaccessible(candidate, *args, **kwargs):
            if candidate == path:
                raise PermissionError(errno.EACCES, "simulated unreadable staging")
            return lstat(candidate, *args, **kwargs)

        with patch.object(os, "lstat", inaccessible), self.assertRaises(PermissionError):
            store.finish_transfer(record)

    def test_receipt_export_is_outside_transport_and_reflects_committed_ingest(self):
        self.require_hardlinks()
        store = make_store(self.root)
        payload, record = archive_record()
        ingest(store, payload, record)
        export = self.root / ".guard" / "site-a" / "receipts.json"
        assert json.loads(export.read_bytes()) == {
            "version": 1, "source": "site-a", "receipts": [record],
        }

    def test_wrong_instance_unadmitted_record_and_noncanonical_paths_fail(self):
        store = make_store(self.root)
        payload, record = archive_record()
        with self.assertRaises(ValueError):
            store.admit(dict(record, instance_sha256=OTHER_INSTANCE))
        path = stage(store, payload, record)
        with self.assertRaises(ValueError):
            store.receive(path, record)
        store.admit(record)
        with self.assertRaises(ValueError):
            store.receive(self.root / basename(record), record)
        with self.assertRaises(ValueError):
            make_store(self.root, source="../bad")

    def test_incoming_symlink_is_never_opened(self):
        store = make_store(self.root)
        payload, record = archive_record()
        store.admit(record)
        external = self.root / "external.tar"
        external.write_bytes(payload)
        path = store.incoming / basename(record)
        try:
            path.symlink_to(external)
        except OSError:
            self.skipTest("Host does not permit creating symlinks")
        with self.assertRaises(ValueError):
            store.receive(path, record)
        assert external.read_bytes() == payload

    def test_verify_detects_same_size_final_mutation(self):
        self.require_hardlinks()
        store = make_store(self.root)
        payload, record = archive_record()
        ingest(store, payload, record)
        (store.archive / basename(record)).write_bytes(payload[:-1] + b"X")
        with self.assertRaises(ValueError):
            store.verify([record])

    def test_out_of_order_arrival_updates_only_current_period_anchors(self):
        self.require_hardlinks()
        store = make_store(self.root)
        dates = [
            ("00000001", "2026-10-01T09:00:00+03:00"),
            ("00000002", "2026-11-13T09:00:00+03:00"),
            ("00000003", "2026-11-27T09:00:00+03:00"),
            ("00000004", "2026-11-23T09:00:00+03:00"),
            ("00000005", "2026-09-01T09:00:00+03:00"),
            ("00000006", "2026-11-02T09:00:00+03:00"),
        ]
        for slug, date in dates:
            ingest(store, *archive_record(slug, date))
        assert store.retained() == {
            "latest": "00000003", "weekly": "00000004",
            "monthly": "00000006", "quarterly": "00000001",
        }

    def test_pruning_requires_explicit_pin_release_and_retains_overlapping_roles(self):
        self.require_hardlinks()
        store = make_store(self.root)
        early, early_record = archive_record("00000001", "2026-11-23T10:00:00+03:00")
        middle, middle_record = archive_record("00000002", "2026-11-24T10:00:00+03:00")
        new, new_record = archive_record("00000003", "2026-11-25T10:00:00+03:00")
        for payload, record in ((early, early_record), (middle, middle_record), (new, new_record)):
            ingest(store, payload, record)
        assert store.retained() == {
            "latest": "00000003", "weekly": "00000001",
            "monthly": "00000001", "quarterly": "00000001",
        }
        assert store.prune(True) == []
        store.release(middle_record["slug"], middle_record["sha256"])
        store.release(early_record["slug"], early_record["sha256"])
        assert store.prune(False) == []
        reopened = make_store(self.root)
        assert reopened.prune(True) == ["00000002"]
        assert not (store.archive / basename(middle_record)).exists()
        assert reopened.receipts() == [early_record, new_record]
        with self.assertRaises(ValueError):
            reopened.admit(middle_record)

    def test_reopens_delete_intent_that_already_unlinked_its_target(self):
        self.require_hardlinks()
        store = make_store(self.root)
        first_payload, first = archive_record("00000001", "2026-11-23T10:00:00+03:00")
        middle, middle_record = archive_record("00000002", "2026-11-24T10:00:00+03:00")
        latest, latest_record = archive_record("00000003", "2026-11-25T10:00:00+03:00")
        for payload, record in ((first_payload, first), (middle, middle_record), (latest, latest_record)):
            ingest(store, payload, record)
        store.release(middle_record["slug"], middle_record["sha256"])
        real_unlink = Path.unlink
        target = store.archive / basename(middle_record)

        def stop_after_unlink(path, *args, **kwargs):
            result = real_unlink(path, *args, **kwargs)
            if path == target:
                raise OSError(errno.EIO, "simulated crash boundary")
            return result

        with patch.object(Path, "unlink", stop_after_unlink):
            with self.assertRaises(OSError):
                store.prune(True)
        reopened = make_store(self.root)
        assert not target.exists()
        assert reopened.receipts() == [first, latest_record]

    def test_delete_recovery_preserves_old_archive_if_protected_replacement_is_damaged(self):
        self.require_hardlinks()
        store = make_store(self.root)
        early, early_record = archive_record("00000001", "2026-11-23T10:00:00+03:00")
        middle, middle_record = archive_record("00000002", "2026-11-24T10:00:00+03:00")
        latest, latest_record = archive_record("00000003", "2026-11-25T10:00:00+03:00")
        for payload, record in ((early, early_record), (middle, middle_record), (latest, latest_record)):
            ingest(store, payload, record)
        store.release(middle_record["slug"], middle_record["sha256"])
        target = store.archive / basename(middle_record)
        latest_path = store.archive / basename(latest_record)
        unlink = Path.unlink

        def stop_before_unlink(path, *args, **kwargs):
            if path == target:
                raise OSError(errno.EIO, "simulated crash boundary")
            return unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", stop_before_unlink), self.assertRaises(OSError):
            store.prune(True)
        latest_path.write_bytes(latest[:-1] + b"X")
        reopened = make_store(self.root)
        assert target.read_bytes() == middle
        assert middle_record in reopened.receipts()
        reopened.verify([middle_record])

    def test_prune_preserves_manual_replacement_even_if_inode_number_is_reused(self):
        self.require_hardlinks()
        store = make_store(self.root)
        early, early_record = archive_record("00000001", "2026-11-23T10:00:00+03:00")
        middle, middle_record = archive_record("00000002", "2026-11-24T10:00:00+03:00")
        latest, latest_record = archive_record("00000003", "2026-11-25T10:00:00+03:00")
        for payload, record in ((early, early_record), (middle, middle_record), (latest, latest_record)):
            ingest(store, payload, record)
        store.release(middle_record["slug"], middle_record["sha256"])
        target = store.archive / basename(middle_record)
        target.unlink()
        target.write_bytes(middle)
        with sqlite3.connect(self.root / ".guard" / "archives.sqlite3") as journal:
            journal.execute(
                "UPDATE archives SET file_inode = ? WHERE source = 'site-a' AND slug = ?",
                (str(target.stat().st_ino), middle_record["slug"]),
            )
        journal.close()
        with self.assertRaises(ValueError):
            store.prune(True)
        assert target.read_bytes() == middle
