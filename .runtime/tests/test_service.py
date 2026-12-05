from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import time
import unittest

from guardlib import state, service
from guardlib import runtime
from guardlib.ha import GuardError
from guardlib.protocol import Signer, open_message


class JournalTests(unittest.TestCase):
    def test_nested_inputs_and_transaction_views_are_detached(self):
        with state.Journal(self.root, "") as j:
            key = j.signer.public_key
            lease = {"fence": 1}
            j.put(lease=lease)
            lease["fence"] = 100
            with j.transaction() as view:
                view["incident"] = {"code": "expected"}
            view["incident"]["code"] = "unexpected"
            j.next_seq("job")
        with state.Journal(self.root, key) as reopened:
            self.assertEqual(reopened.get("lease"), {"fence": 1})
            self.assertEqual(reopened.get("incident"), {"code": "expected"})

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def test_durable_pair_detects_restored_settings_or_missing_state(self):
        with state.Journal(self.root, "") as journal:
            key = journal.signer.public_key
            epoch = journal.epoch
            with self.assertRaises(GuardError):
                state.Journal(self.root, "")
        with state.Journal(self.root, key) as journal:
            self.assertEqual(journal.epoch, epoch)
            self.assertEqual(journal.next_seq("lease"), 1)
            self.assertEqual(journal.next_seq("job"), 1)
        with state.Journal(self.root, key) as journal:
            self.assertEqual(journal.next_seq("job"), 2)
        for f in self.root.iterdir():
            f.unlink()
        with self.assertRaises(GuardError):
            state.Journal(self.root, key)

    def test_unexpected_identity_blocks_monitor(self):
        with state.Journal(self.root, ""):
            pass
        with self.assertRaises(GuardError):
            state.Journal(self.root, Signer.generate().public_key)

    def test_damaged_pending_is_not_adopted_on_reboot(self):
        with state.Journal(self.root, "") as j:
            key = j.signer.public_key
            j.put(pending={"phase": "transferring", "record": {"slug": "12345678"}})
        with self.assertRaises((ValueError, GuardError)):
            with state.Journal(self.root, key):
                pass


class LaneTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        src = root / "source"
        dst = root / "receiver"
        src.mkdir(mode=0o700)
        dst.mkdir(mode=0o700)
        self.src = self.enterContext(state.Journal(src, ""))
        self.dst = self.enterContext(state.Journal(dst, ""))
        self.session = "1" * 32
        self.binding = dict(pair_id="pair-a", source_instance="a" * 64, receiver_id="receiver",
                            volume_uuid="test-volume", epoch=self.src.epoch)
        self.now = 100
        self.receiver = service.ReceiverChannel(self.dst, self.binding, self.src.signer.public_key,
                                                lambda: self.now)
        self.source = service.SourceChannel(self.src, self.binding, self.dst.signer.public_key,
                                            self.exchange, lambda: self.now, self.session)
        self.calls = []
        self.callback = lambda kind, payload: self.calls.append(kind) or {"ready": True}

    def test_lease_and_job_are_independent_and_replays_do_not_repeat_work(self):
        self.source.heartbeat()
        self.assertEqual(self.source.rpc("READY", {"max_bytes": 1, "owned": []}), {"ready": True})
        msg = self.last_job
        self.source.heartbeat()
        with self.assertRaises(GuardError):
            self.receiver.respond("job", msg, self.callback)
        self.assertEqual(self.calls, ["READY"])

    def test_foreign_namespace_or_key_and_wrong_reply_cannot_authorize(self):
        self.source.heartbeat()
        def tamper(lane, raw, timeout):
            body = open_message(raw, self.src.signer.public_key)
            body["volume_uuid"] = "wrong"
            with self.assertRaises(GuardError):
                self.receiver.respond(lane, self.src.signer.seal(body), self.callback)
            return Signer.generate().seal(body)
        self.source.exchange = tamper
        with self.assertRaises((ValueError, GuardError)):
            self.source.rpc("READY", {"max_bytes": 1, "owned": []})
        self.assertEqual(self.calls, [])

    def test_clone_sticky_block_survives_receiver_restart(self):
        self.source.heartbeat()
        clone = service.SourceChannel(self.src, self.binding, self.dst.signer.public_key,
                                      self.exchange, lambda: self.now, "9" * 32)
        with self.assertRaises((ValueError, GuardError)):
            clone.heartbeat()
        self.receiver = service.ReceiverChannel(self.dst, self.binding, self.src.signer.public_key,
                                                lambda: self.now)
        with self.assertRaises((ValueError, GuardError)):
            self.source.heartbeat()

    def test_hash_work_does_not_hold_lease_lock(self):
        from test_storage import archive_record
        _, record = archive_record()
        record["instance_sha256"] = self.binding["source_instance"]
        self.source.heartbeat()
        entered, release = threading.Event(), threading.Event()
        def work(kind, payload):
            entered.set()
            self.assertTrue(release.wait(2))
            return {"records": payload["records"], "challenge": payload["challenge"], "verification_id": "b" * 32}
        self.callback = work
        failures = []
        def worker():
            try:
                self.source.rpc("VERIFY", {"records": [record]})
            except Exception as exc:
                failures.append(exc)
        thread = threading.Thread(target=worker)
        thread.start()
        try:
            self.assertTrue(entered.wait(2))
            self.now += 31
            self.source.heartbeat()
        finally:
            release.set()
            thread.join(3)
        self.assertFalse(failures)

    def test_long_admission_crosses_thirty_seconds_and_can_advance_to_receive(self):
        from test_storage import archive_record
        _, record = archive_record()
        record["instance_sha256"] = self.binding["source_instance"]
        self.source.heartbeat()
        def work(kind, args):
            if kind == "ADMIT":
                self.now += 40
            return {"record": args["record"]}
        self.callback = work
        expect = {"record": record}
        self.assertEqual(self.source.rpc("ADMIT", expect), expect)
        self.assertEqual(self.source.rpc("RECEIVE", expect), expect)

    def test_finish_can_verify_large_archive_without_expiring_at_thirty_seconds(self):
        from test_storage import archive_record
        _,record=archive_record();record['instance_sha256']=self.binding['source_instance']
        self.source.heartbeat()
        def work(kind,args,**kwargs):
            self.now+=40
            return {'record':args['record']}
        self.callback=work
        expected={'record':record}
        self.assertEqual(self.source.rpc('FINISH',expected),expected)
        # A retry after a lost response remains valid, while FINAL keeps its
        # separate short freshness deadline for any deletion authority.
        self.assertEqual(self.source.rpc('FINISH',expected),expected)

    def exchange(self, lane, raw, timeout):
        if lane == "job":
            self.last_job = raw
        return self.receiver.respond(lane, raw, self.callback)

    def test_bad_job_schema_does_not_consume_sequence_or_call_storage(self):
        self.source.heartbeat()
        previous = self.dst.get("received")
        with self.assertRaises(GuardError):
            self.source.rpc("ADMIT", {"record": {"slug": "../../x"}})
        self.assertEqual(self.dst.get("received"), previous)
        self.assertEqual(self.calls, [])


class SourceTests(unittest.TestCase):
    def test_old_guard_inventory_is_read_only_baseline_not_new_owned_work(self):
        from guardlib.ha import HomeAssistant
        entry=dict(slug='deadbeef',name='Backup Guard '+'c'*32,date='2026-01-01',size=123)
        self.source.historical={entry['slug']:HomeAssistant.inventory_fingerprint(entry)}
        self.api.local_inventory.return_value=[entry]
        self.source._check_inventory([])
        self.assertEqual(self.j.get('owned'),[])
        self.api.delete_local.assert_not_called()
        self.api.local_inventory.return_value=[dict(entry,size=124)]
        with self.assertRaises(GuardError):self.source._check_inventory([])
        self.api.local_inventory.return_value=[dict(entry,slug='badbeef0')]
        with self.assertRaises(GuardError):self.source._check_inventory([])
    def setUp(self):
        from unittest.mock import Mock
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)
        self.j = self.enterContext(state.Journal(self.private, ""))
        self.api = Mock()
        self.api.config.return_value = "example-only"
        self.api.expected_components.return_value = ["homeassistant", "ssl"]
        self.api.local_inventory.return_value = []
        self.api.create_exact_job.return_value = "b" * 32
        self.channel = Mock()
        self.channel.rpc.return_value = {"max_bytes": 100, "owned": []}
        self.blobs = Mock()
        self.source = service.SourceWorker(self.j, self.api, self.channel, self.blobs,
                                           instance="a" * 64, max_bytes=100, creation=True,
                                           acceptance=lambda rows: None, wall=lambda: 1767258000)

    def test_preflight_denial_and_local_space_never_generate(self):
        self.channel.rpc.side_effect = GuardError("receiver_full")
        with self.assertRaises(GuardError):
            self.source.tick(True)
        self.api.create_exact_job.assert_not_called()
        self.channel.rpc.side_effect = None
        self.blobs.preflight.side_effect = GuardError("source_full")
        with self.assertRaises(GuardError):
            self.source.tick(True)
        self.api.create_exact_job.assert_not_called()

    def test_ambiguous_creation_is_journalled_before_call_and_never_retried(self):
        def uncertain(name, key_sha, authorize):
            authorize()
            self.assertEqual(self.j.get("pending")["job"]["name"], name)
            raise TimeoutError()
        self.api.create_exact_job.side_effect = uncertain
        with self.assertRaises(TimeoutError):
            self.source.tick(True)
        self.api.find_job.side_effect = GuardError("create_reconciliation")
        with self.assertRaises(GuardError):
            self.source.tick(True)
        self.assertEqual(self.api.create_exact_job.call_count, 1)
        self.assertIsNotNone(self.j.get("pending"))

    def test_backlog_of_three_does_not_create_or_trim(self):
        self.j.put(owned=[{"record": {"slug": str(i)}} for i in range(3)])
        self.source.tick(True)
        self.api.create_exact_job.assert_not_called()
        self.api.delete_local.assert_not_called()

    def test_pending_snapshot_with_unsafe_config_closes_transport_and_retains_copy(self):
        self.j.put(pending={"phase": "snapshot", "record": {}, "job": {"key_sha256": "a" * 64}})
        self.api.config.side_effect = GuardError("unsafe_ha_settings")
        with self.assertRaisesRegex(GuardError, "unsafe_ha_settings"):
            self.source.tick()
        self.blobs.block_policy.assert_called_once_with(True)
        self.blobs.publish.assert_not_called()
        self.blobs.withdraw.assert_not_called()
        self.channel.rpc.assert_not_called()
        self.assertEqual(self.j.get("pending")["phase"], "snapshot")

    def test_manual_backup_is_preserved_but_untracked_guard_job_stops_creation(self):
        inventory = [{"slug": "00000001", "name": "Manual backup"},
                     {"slug": "00000002", "name": "Backup Guard " + "a" * 32}]
        self.api.local_inventory.return_value = inventory
        with self.assertRaisesRegex(GuardError, "inventory_reconciliation"):
            self.source.tick(True)
        self.api.delete_local.assert_not_called()
        self.api.create_exact_job.assert_not_called()
        self.assertEqual(self.j.get("owned"), [])
        self.api.local_inventory.return_value = inventory[:1]
        self.assertEqual(self.source.tick(True), "creating")
        self.api.delete_local.assert_not_called()


class PruneTests(unittest.TestCase):
    def test_late_monitor_result_for_completed_job_cannot_block_pruning_after_resume(self):
        pending = {"phase": "received", "job": self.owned[-1]["job"], "record": self.records[-1]}
        self.j.put(owned=self.owned[:2], pending=pending)
        captured, finish_reply = threading.Event(), threading.Event()
        blocked = set()
        self.blobs.block_policy.side_effect = lambda value: (blocked.add if value else blocked.discard)("policy")
        def config():
            if threading.current_thread() is monitor:
                captured.set()
                self.assertTrue(finish_reply.wait(3))
                raise GuardError("unsafe_ha_settings")
            return "example-only"
        self.api.config.side_effect = config
        errors = []
        def check():
            try:
                self.source.validate_pending(pending)
            except GuardError as error:
                errors.append(error)
        monitor = threading.Thread(target=check)
        monitor.start()
        try:
            self.assertTrue(captured.wait(2))
            self.j.put(pending=None, owned=self.owned, paused=True)
            self.j.put(paused=False)
        finally:
            finish_reply.set()
            monitor.join(3)
        self.assertEqual(len(errors), 1)
        self.assertFalse(blocked)
        self.channel.current.side_effect = lambda: ("boot", 1) if not blocked else None
        self.assertEqual(self.source.tick(), "HDD_readback")
        self.assertTrue(self.deleted)

    def setUp(self):
        SourceTests.setUp(self)
        self.ha = self.api
        from test_storage import archive_record
        from guardlib.protocol import FinalCheck
        self.now = 10
        self.owned = []
        for i in range(1, 4):
            _, r = archive_record(slug=f"{i:08x}", date=f"2026-01-0{i}T05:00:00+00:00")
            self.owned.append({"job": {"name": str(i), "key_sha256": hashlib.sha256(b"example-only").hexdigest()},
                               "record": r})
        self.j.put(owned=self.owned)
        self.source.pruning = True
        self.source.acceptance = lambda _: "restore_accepted"
        self.source.clock = lambda: self.now
        self.proof = FinalCheck()
        self.records = [o["record"] for o in self.owned]
        self.deleted = False
        self.delay = 0
        self.channel.rpc.side_effect = self.rpc
        self.channel.current.return_value = ("boot", 1)
        self.ha.find_job.side_effect = lambda job, **kw: {k: v for k, v in
            self.records[int(job["name"]) - 1].items() if k != "sha256"}
        self.ha.local_inventory.side_effect = lambda: self.records[1:] if self.deleted else self.records
        self.ha.delete_local.side_effect = self.delete
        self.blobs.absent.return_value = True

    def rpc(self, kind, args):
        if kind == "VERIFY":
            self.assertEqual(self.blobs.check_original.call_count, 3)
            return {"verification_id": self.proof.verified(args["records"], self.now)}
        if kind == "FINAL":
            ack = self.proof.answer(args["verification_id"], args["challenge"], args["records"], self.now)
            self.now += self.delay
            return ack
        if kind == "RELEASE":
            self.assertTrue(self.deleted)
            return {"record": args["record"]}
        raise AssertionError(kind)

    def delete(self, job, record, final):
        final()
        self.assertEqual(self.j.get("delete")["record"], record)
        self.deleted = True

    def test_success_requires_full_read_and_two_survivors(self):
        self.source.tick()
        self.assertTrue(self.deleted)
        self.assertEqual(self.j.get("owned"), self.owned[1:])
        self.assertIsNone(self.j.get("delete"))

    def test_explicit_one_copy_mode_keeps_one_verified_newer_original(self):
        self.source.keep_local=1
        self.owned=self.owned[:2];self.records=self.records[:2];self.j.put(owned=self.owned)
        original_rpc=self.rpc
        def rpc(kind,args):
            if kind=='VERIFY':
                self.assertEqual(self.blobs.check_original.call_count,2)
                return {'verification_id':self.proof.verified(args['records'],self.now)}
            return original_rpc(kind,args)
        self.channel.rpc.side_effect=rpc
        self.assertEqual(self.source.tick(),'HDD_readback')
        self.assertTrue(self.deleted);self.assertEqual(len(self.j.get('owned')),1)

    def test_single_local_replacement_needs_capacity_readback_and_restore_acceptance(self):
        self.source.keep_local=1
        self.owned=self.owned[:1];self.records=self.records[:1];self.j.put(owned=self.owned)
        self.blobs.preflight.side_effect=GuardError('source_full')
        original_rpc=self.rpc
        def rpc(kind,args):
            if kind=='READY':return args
            if kind=='VERIFY':
                self.assertEqual(self.blobs.check_original.call_count,1)
                return {'verification_id':self.proof.verified(args['records'],self.now)}
            return original_rpc(kind,args)
        self.channel.rpc.side_effect=rpc
        self.source.acceptance=lambda _:None
        with self.assertRaises(GuardError):self.source.tick(True)
        self.assertFalse(self.deleted)
        self.source.acceptance=lambda _:'restore_accepted'
        self.assertEqual(self.source.tick(True),'HDD_readback')
        self.assertTrue(self.deleted);self.assertEqual(self.j.get('owned'),[])
        self.api.create_exact_job.assert_not_called()

    def test_delay_measured_from_request_send_blocks(self):
        self.delay = 31
        with self.assertRaises(GuardError):
            self.source.tick()
        self.assertFalse(self.deleted)

    def test_pause_between_verify_and_delete_blocks(self):
        original = self.rpc
        def pause(kind, args):
            result = original(kind, args)
            if kind == "FINAL":
                self.j.put(paused=True)
            return result
        self.channel.rpc.side_effect = pause
        with self.assertRaises(GuardError):
            self.source.tick()
        self.assertFalse(self.deleted)

    def test_replacement_after_challenge_blocks(self):
        self.blobs.recheck.side_effect = GuardError("local_changed")
        with self.assertRaises(GuardError):
            self.source.tick()
        self.assertFalse(self.deleted)

    def test_revoked_acceptance_and_changed_key_after_remote_hash(self):
        def revoke(kind, args):
            result = self.rpc(kind, args)
            if kind == "VERIFY":
                self.source.acceptance = lambda _: None
            return result
        self.channel.rpc.side_effect = revoke
        with self.assertRaises(GuardError):
            self.source.tick()
        self.assertFalse(self.deleted)
        self.source.acceptance = lambda _: "restore_accepted"
        def rotate(kind, args):
            result = self.rpc(kind, args)
            if kind == "FINAL":
                self.ha.config.return_value = "different-example"
            return result
        self.channel.rpc.side_effect = rotate
        self.blobs.check_original.reset_mock()
        with self.assertRaises(GuardError):
            self.source.tick()
        self.assertFalse(self.deleted)

    def test_key_changed_since_survivor_was_created(self):
        self.owned[2]["job"]["key_sha256"] = "f" * 64
        self.j.put(owned=self.owned)
        with self.assertRaises(GuardError):
            self.source.tick()
        self.assertFalse(self.deleted)

    def test_delete_unknown_never_repeats_api_call(self):
        def timeout(job, record, final):
            final()
            raise TimeoutError()
        self.ha.delete_local.side_effect = timeout
        with self.assertRaises(TimeoutError):
            self.source.tick()
        with self.assertRaises(GuardError):
            self.source.tick()
        self.assertEqual(self.ha.delete_local.call_count, 1)


class ReceiverTests(unittest.TestCase):
    def test_repeated_admission_does_not_hash_again(self):
        self.store.instance_sha256 = self.record["instance_sha256"]
        self.r.handle("ADMIT", {"record": self.record})
        self.r.handle("ADMIT", {"record": self.record})
        self.store.admit.assert_called_once()
        self.store.confirm_admitted.assert_called_once_with(self.record)

    def test_reopening_old_source_journal_cannot_get_ready_after_sequence_catches_up(self):
        from test_storage import archive_record
        private = self.root / "source"
        private.mkdir(mode=0o700)
        with state.Journal(private, "") as source:
            public = source.signer.public_key
            scope = dict(pair_id="pair", source_instance=self.record["instance_sha256"],
                         receiver_id="receiver", volume_uuid="volume", epoch=source.epoch)
            destination = service.ReceiverChannel(self.j, scope, public)
            def exchange(lane, wire, timeout):
                return destination.respond(lane, wire, self.r.handle)
            client = service.SourceChannel(source, scope, self.j.signer.public_key, exchange)
            client.heartbeat()
            saved = (private / "journal.json").read_bytes()
            client.rpc("READY", {"max_bytes": 1, "owned": []})
        (private / "journal.json").write_bytes(saved)
        self.store.pinned_records.return_value = [archive_record(f"{i:08x}")[1] for i in range(1, 4)]
        with state.Journal(private, public) as restored:
            client = service.SourceChannel(restored, scope, self.j.signer.public_key, exchange, session=client.session)
            client.heartbeat()
            with self.assertRaisesRegex(GuardError, "stale_sequence"):
                client.rpc("READY", {"max_bytes": 1, "owned": []})
            with self.assertRaisesRegex(GuardError, "inventory_reconciliation"):
                client.rpc("READY", {"max_bytes": 1, "owned": []})
        self.store.release.assert_not_called()

    def setUp(self):
        from unittest.mock import Mock
        from test_storage import archive_record
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.j = self.enterContext(state.Journal(self.root, ""))
        self.store, self.volume, self.transport = Mock(), Mock(), Mock()
        self.now = 20
        self.r = service.ReceiverWorker(self.j, self.store, self.volume, self.transport,
                                        5_000_000, lambda rows: None, lambda: self.now)
        _, self.record = archive_record()
        self.store.pinned_records.return_value = []

    def test_volume_failure_pauses_archive_without_touching_store(self):
        self.volume.side_effect = GuardError("volume_unavailable")
        with self.assertRaises(GuardError):
            self.r.handle("READY", {"max_bytes": 1, "owned": []})
        self.transport.pause.assert_called_once()
        self.store.preflight.assert_not_called()

    def test_expired_lease_while_release_is_queued_never_unpins_or_prunes(self):
        from unittest.mock import Mock
        src = self.root / "source"
        src.mkdir(mode=0o700)
        journal = self.enterContext(state.Journal(src, ""))
        scope = dict(pair_id="pair", source_instance=self.record["instance_sha256"], receiver_id="receiver",
                     volume_uuid="volume", epoch=journal.epoch)
        receiver = service.ReceiverChannel(self.j, scope, journal.signer.public_key, lambda: self.now)
        entering = threading.Event()
        original = self.r.handle
        def work(kind, args, **kw):
            entering.set()
            return original(kind, args, **kw)
        source = service.SourceChannel(journal, scope, self.j.signer.public_key,
            lambda lane, raw, _: receiver.respond(lane, raw, work), lambda: self.now)
        source.heartbeat()
        args = {"record": self.record, "challenge": "a" * 32}
        self.j.put(release=args)
        self.store.instance_sha256 = self.record["instance_sha256"]
        self.r.acceptance = lambda _: "restore_accepted"
        errors = []
        def release():
            try:
                source.rpc("RELEASE", args)
            except (ValueError, GuardError) as exc:
                errors.append(exc)
        with self.r.work_lock:
            thread = threading.Thread(target=release)
            thread.start()
            self.assertTrue(entering.wait(2))
            self.now += 181
        thread.join(3)
        self.assertTrue(errors)
        self.store.release.assert_not_called()
        self.store.prune.assert_not_called()

    def test_receiver_full_does_not_prune_or_offer_reduced_history(self):
        import errno
        self.store.preflight.side_effect = OSError(errno.ENOSPC, "full")
        with self.assertRaisesRegex(GuardError, "receiver_full"):
            self.r.handle("READY", {"max_bytes": 1, "owned": []})
        self.store.prune.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "Production archive publication uses hard links")
    def test_old_admit_for_finished_transfer_cannot_poison_current_receiver(self):
        from test_storage import archive_record, make_store, ingest
        root = self.root / "volume"
        root.mkdir()
        self.r.store = store = make_store(root)
        payload, record = archive_record()
        ingest(store, payload, record)
        with self.assertRaisesRegex(GuardError, "inventory_reconciliation"):
            self.r.handle("ADMIT", {"record": record})
        self.assertIsNone(self.j.get("active"))
        self.transport.allow.assert_not_called()
        self.assertFalse(self.j.get("degraded"))
        intent = {"max_bytes": 1, "owned": [record]}
        self.assertEqual(self.r.handle("READY", intent), intent)

    def test_signed_release_still_requires_preceding_final_intent(self):
        self.store.instance_sha256 = self.record["instance_sha256"]
        self.r.acceptance = lambda _: "restore_accepted"
        with self.assertRaises(GuardError):
            self.r.handle("RELEASE", {"record": self.record})
        self.store.release.assert_not_called()
        with self.assertRaises(GuardError):
            self.r.handle("RELEASE", {"record": self.record, "challenge": "unknown"})
        self.store.release.assert_not_called()

    def test_final_rejects_expired_or_changed_generation(self):
        args = {"records": [self.record], "challenge": "b" * 32}
        self.store.pinned_records.return_value = [self.record]
        self.store.pin_identities.return_value = ("original",)
        proof = self.r.handle("VERIFY", args)
        self.now += 61
        final = dict(args, verification_id=proof["verification_id"], challenge="c" * 32)
        with self.assertRaises((GuardError, ValueError)):
            self.r.handle("FINAL", final)
        proof = self.r.handle("VERIFY", args)
        self.store.pin_identities.return_value = ("changed",)
        with self.assertRaises((GuardError, ValueError)):
            self.r.handle("FINAL", dict(final, verification_id=proof["verification_id"]))


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        from test_storage import archive_record
        from unittest.mock import Mock
        import io
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)
        self.j = self.enterContext(state.Journal(self.private, ""))
        self.incoming = self.root / "incoming"
        self.incoming.mkdir()
        self.backup = self.root / "backup"
        self.backup.mkdir()
        self.payload, self.rec = archive_record(name="Backup Guard " + "a" * 32)
        self.rec["name"] = "Backup Guard " + "a" * 32
        self.p = {"phase": "create"}
        @contextmanager
        def download(slug):
            yield io.BytesIO(self.payload)
        self.files = runtime.SourceFiles(self.j, self.incoming, self.backup, download, Mock(), 1)
        self.original = self.backup / (self.rec["slug"] + ".tar")
        self.original.write_bytes(self.payload)

    def test_generation_changed_during_download_is_rejected(self):
        import io
        @contextmanager
        def download(slug):
            yield io.BytesIO(self.payload)
            info = self.original.stat()
            os.utime(self.original, ns=(info.st_atime_ns, info.st_mtime_ns + 10_000_000))
        self.files.download = download
        metadata = dict(self.rec)
        del metadata["sha256"]
        with self.assertRaises((GuardError, ValueError)):
            self.files.snapshot(metadata, self.p)
        self.original.unlink()
        with self.assertRaises((GuardError, ValueError)):
            self.files.snapshot(metadata, self.p)
        self.assertEqual(list(self.incoming.iterdir()), [])

    def test_snapshot_digest_and_original_changed(self):
        metadata = dict(self.rec)
        del metadata["sha256"]
        actual = self.files.snapshot(metadata, self.p)
        self.assertEqual(actual, self.rec)
        original = self.backup / (self.rec["slug"] + ".tar")
        original.write_bytes(self.payload)
        stamp = self.files.check_original(self.rec)
        original.write_bytes(self.payload[:-1] + b"x")
        os.utime(original, ns=(original.stat().st_atime_ns, stamp[1][3] + 10_000_000))
        with self.assertRaises(GuardError):
            self.files.recheck(stamp)
        with self.assertRaises((GuardError, ValueError)):
            self.files.check_original(self.rec)

    def test_corrupt_encrypted_snapshot_cannot_be_admitted(self):
        self.payload = b"X" * len(self.payload)
        metadata = dict(self.rec)
        del metadata["sha256"]
        with self.assertRaises((GuardError, ValueError)):
            self.files.snapshot(metadata, self.p)
        self.assertEqual(list(self.incoming.iterdir()), [])

    def test_replacement_during_snapshot_is_blocked_or_rejected(self):
        import io
        replacement = self.backup / "replacement"
        replacement.write_bytes(self.payload)
        attempted = []
        @contextmanager
        def replace_while_pinned(slug):
            yield io.BytesIO(self.payload)
            attempted.append(True)
            os.replace(replacement, self.original)
        self.files.download = replace_while_pinned
        metadata = {k: v for k, v in self.rec.items() if k != "sha256"}
        with self.assertRaises((GuardError, ValueError, PermissionError)):
            self.files.snapshot(metadata, self.p)
        self.assertEqual(attempted, [True])
        self.assertEqual(list(self.incoming.iterdir()), [])

    def test_missing_mount_rejected(self):
        from unittest.mock import Mock, patch
        v = runtime.Volume.__new__(runtime.Volume)
        stat = os.stat(self.root)
        v.root = self.root
        v.stage = self.incoming
        v.pins = [(self.root, 1, stat.st_dev, stat.st_ino, "wanted", 100, 1)]
        v.mounts = lambda: []
        with patch("guardlib.runtime.os.fstat", return_value=stat), self.assertRaises(GuardError):
            v()

    def test_volume_identifies_readonly_swap_and_uuid_mismatch(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        from unittest.mock import patch
        info = self.root.lstat()
        volume = runtime.Volume.__new__(runtime.Volume)
        volume.pins = [(self.root, 10, info.st_dev, info.st_ino, "archive-uuid", None, 11)]
        with ExitStack() as stack:
            stack.enter_context(patch.object(runtime, "_dev", return_value="8:1"))
            stack.enter_context(patch.object(runtime.os, "fstat", return_value=info))
            stack.enter_context(patch.object(runtime.os, "open", return_value=12))
            stack.enter_context(patch.object(runtime.os, "close"))
            stack.enter_context(patch.object(runtime.os, "O_NOFOLLOW", 0, create=True))
            stack.enter_context(patch.object(runtime.os, "O_DIRECTORY", 0, create=True))
            stack.enter_context(patch.object(runtime.os, "ST_RDONLY", 1, create=True))
            stack.enter_context(patch.object(runtime.os, "fstatvfs", return_value=SimpleNamespace(f_flag=0), create=True))
            mount = stack.enter_context(patch.object(runtime, "_mount_id", return_value=11))
            udev = stack.enter_context(patch.object(Path, "read_text", return_value="E:ID_FS_UUID=archive-uuid"))
            row = "11 1 8:1 / /data rw - ext4 /dev/test rw".split()
            volume.mounts = lambda: [row]
            volume()
            for column in (5, 9):
                row[column] = "ro"
                with self.assertRaises(GuardError):
                    volume()
                row[column] = "rw"
            mount.return_value = 22
            with self.assertRaises(GuardError):
                volume()
            mount.return_value = 11
            udev.return_value = "E:ID_FS_UUID=other-uuid"
            with self.assertRaises(GuardError):
                volume()



class MainTests(unittest.TestCase):
    def test_receiver_rejects_alternate_vault_and_jail_before_using_them(self):
        from guardlib import __main__ as main
        from unittest.mock import patch
        data = Path(self.enterContext(TemporaryDirectory()))
        other = data / "archives"
        other.mkdir()
        (other / "transport").mkdir()
        for provision in ({"archive_root": str(other)}, {"jail": str(other / "transport")}):
            with self.subTest(provision=provision), patch.object(main, "DATA", data), \
                    patch.object(main, "read_regular", return_value=b'{"role":"receiver"}'), \
                    patch.object(main, "trusted_json", return_value=provision), \
                    patch.object(main, "SyncthingLauncher") as launch, \
                    self.assertRaisesRegex(GuardError, "untrusted_provisioning"):
                main._serve("receiver")
            launch.assert_not_called()

    def test_receiver_refuses_supervisor_environment_before_reading_data(self):
        from guardlib import __main__ as main
        from unittest.mock import patch
        for key in ("SUPERVISOR_TOKEN", "HASSIO_TOKEN"):
            with self.subTest(key=key), patch.dict(os.environ, {key: ""}), \
                    patch.object(main, "read_regular") as read, \
                    self.assertRaisesRegex(GuardError, "requires_standalone_receiver"):
                main._serve("receiver")
            read.assert_not_called()

    def test_pause_stops_active_engine_and_resume_needs_readmission(self):
        from test_storage import archive_record
        from unittest.mock import Mock
        _, record = archive_record()
        api = Mock()
        t = runtime.Transport(api, "example")
        t.allow(record)
        t.set_block("operator", True)
        api.set_paused.assert_called_with("example-incoming", True)
        with self.assertRaises(GuardError):
            t.allow(record)
        t.set_block("operator", False)
        api.set_paused.assert_called_with("example-incoming", True)
        t.allow(record)
        api.set_paused.assert_called_with("example-incoming", False)
        self.assertEqual(api.set_archive_allowlist.call_count, 2)

    def test_refuses_non_pid_one_before_engine_bootstrap(self):
        from guardlib import __main__ as main
        from unittest.mock import patch
        with patch.object(main.os, "getpid", return_value=17):
            with self.assertRaisesRegex(GuardError, "requires_pid_one"):
                main.run("source")

    def test_unpaired_missing_acceptance_file_gates_pruning(self):
        from guardlib.runtime import Acceptance
        root = Path(self.enterContext(TemporaryDirectory()))
        policy = Acceptance(root / "absent", "a" * 64, lambda: "b" * 64)
        self.assertIsNone(policy([]))

    def test_unsafe_role_options(self):
        from guardlib import __main__ as main
        with self.assertRaises(GuardError):
            main.settings("receiver", {"role": "source"})
        with self.assertRaises(GuardError):
            main.settings("source", {"role": "source", "enable_creation": "false"})


@unittest.skipUnless(os.name == "posix", "Production snapshot publication requires POSIX hard links")
class DeliveryTests(unittest.TestCase):
    def test_lost_receipt_keeps_independent_queue_and_finishes_after_restart(self):
        import io
        import shutil
        from unittest.mock import Mock
        from test_storage import archive_record, make_store, INSTANCE
        base = Path(self.enterContext(TemporaryDirectory()))
        for name in ("source", "receiver", "vault", "incoming", "backup"):
            (base / name).mkdir(mode=0o700)
        src = self.enterContext(state.Journal(base / "source", ""))
        dst = self.enterContext(state.Journal(base / "receiver", ""))
        store = make_store(base / "vault")
        api, transport = Mock(), Mock()
        api.expected_components.return_value = ["homeassistant", "ssl"]
        api.local_inventory.return_value = []
        api.config.return_value = "example-only"
        api.create_exact_job.return_value = "e" * 32
        worker = service.ReceiverWorker(dst, store, lambda: None, Mock(), 1024**2, lambda _: None)
        peer = Mock()
        lost = True
        def rpc(kind, args):
            nonlocal lost
            reply = worker.handle(kind, args)
            if kind == "RECEIVE" and lost:
                lost = False
                raise TimeoutError()
            return reply
        peer.rpc.side_effect = rpc
        @contextmanager
        def download(_slug):
            yield io.BytesIO(payload)
        blobs = runtime.SourceFiles(src, base / "incoming", base / "backup", download, transport, 1)
        def source():
            return service.SourceWorker(src, api, peer, blobs, instance=INSTANCE, max_bytes=1024**2,
                                        creation=True, acceptance=lambda _: None, wall=lambda: 1767258000)
        self.assertEqual(source().tick(True), "creating")
        name = src.get("pending")["job"]["name"]
        payload, record = archive_record(name=name)
        record["name"] = name
        api.find_job.return_value = {k: v for k, v in record.items() if k != "sha256"}
        filename = service.basename(record)
        original = base / "backup" / (record["slug"] + ".tar")
        original.write_bytes(payload)
        local = base / "incoming" / filename
        remote = store.incoming / filename
        def transfer(*_):
            if local.exists():
                shutil.copyfile(local, remote)
            elif remote.exists():
                remote.unlink()
        transport.allow.side_effect = transfer
        transport.scan.side_effect = transfer
        self.assertEqual(source().tick(), "created")
        self.assertFalse(local.exists())
        self.assertEqual(source().tick(), "transferring")
        self.assertFalse(os.path.samefile(original, local))
        with self.assertRaises(TimeoutError):
            source().tick()
        self.assertTrue(local.exists())
        self.assertEqual(store.receipts(), [record])
        self.assertEqual(src.get("pending")["phase"], "transferring")
        self.assertEqual(source().tick(), "HDD_readback")
        self.assertEqual(source().tick(), "HDD_readback")
        self.assertFalse(local.exists())
        self.assertFalse(remote.exists())
        self.assertEqual(original.read_bytes(), payload)
        self.assertEqual((store.archive / filename).read_bytes(), payload)
        self.assertIsNone(src.get("pending"))
        self.assertEqual(src.get("owned")[0]["record"], record)
        self.assertEqual(api.create_exact_job.call_count, 1)
