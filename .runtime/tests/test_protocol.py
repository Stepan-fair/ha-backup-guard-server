import json
import unittest
from copy import deepcopy

from guardlib.protocol import FinalCheck, LeaseBook, Signer, open_message, validate_record


class SignedMessageTests(unittest.TestCase):
    def setUp(self):
        self.signer = Signer.generate()

    def test_key_roundtrip_and_canonical_object_order(self):
        restored = Signer.from_private(self.signer.private_bytes())
        message = {"sequence": 9, "name": "Копия", "records": [{"b": True, "a": None}]}
        reordered = {"records": [{"a": None, "b": True}], "name": "Копия", "sequence": 9}
        wire = restored.seal(message)

        self.assertEqual(restored.public_key, self.signer.public_key)
        self.assertEqual(self.signer.seal(reordered), wire)
        self.assertEqual(open_message(wire, self.signer.public_key), message)

    def test_wrong_signer_tampering_and_invalid_public_key(self):
        wire = self.signer.seal({"kind": "VERIFIED", "bytes": 15})
        altered = wire.replace(b'"bytes":15', b'"bytes":16')
        self.assertNotEqual(wire, altered)
        with self.assertRaises(ValueError):
            open_message(altered, self.signer.public_key)
        with self.assertRaises(ValueError):
            open_message(wire, Signer.generate().public_key)
        with self.assertRaises(ValueError):
            open_message(wire, "not-a-key")

    def test_wire_rejects_noncanonical_and_ambiguous_encodings(self):
        wire = self.signer.seal({"bytes": 15, "meta": {"ok": True}})
        invalid = (
            b" " + wire,
            wire.replace(b'"bytes":15', b'"bytes":15,"bytes":15'),
            wire.replace(b'"ok":true', b'"ok":true,"\\u006fk":true'),
            wire.replace(b'"bytes":15', b'"bytes":15.0'),
            wire.replace(b'"bytes":15', b'"bytes":1e309'),
            wire.replace(b'"bytes":15', b'"bytes":NaN'),
            wire.replace(b'"bytes":15', b'"bytes":9223372036854775808'),
            wire.replace(b'"bytes":15', b'"bytes":-0'),
            wire.replace(b'"bytes":15', b'"bytes":"\\ud800"'),
            wire.replace(b'"bytes":15', b'"bytes":"\xff"'),
            wire[:-1] + b',"extra":null}',
        )
        for candidate in invalid:
            self.assertNotEqual(wire, candidate)
            with self.subTest(candidate=candidate[:60]), self.assertRaises(ValueError):
                open_message(candidate, self.signer.public_key)

    def test_seal_rejects_non_json_scalars_and_objects(self):
        invalid = (1.0, float("nan"), float("inf"), 2**63, "\ud800", {1: "wrong"}, (1,), b"bytes")
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.signer.seal({"invalid": value})
        with self.assertRaises(ValueError):
            self.signer.seal([{"key": True}])

    def test_enforces_wire_size_depth_and_field_bounds(self):
        wire = self.signer.seal({"text": "brackets inside: { [ ] } and \\\""})
        self.assertEqual(open_message(wire, self.signer.public_key)["text"], "brackets inside: { [ ] } and \\\"")
        for candidate in (wire + b" " * (256 * 1024), b"[" * 1500 + b"0" + b"]" * 1500):
            with self.subTest(size=len(candidate)), self.assertRaises(ValueError):
                open_message(candidate, self.signer.public_key)

        nested = 0
        for _ in range(40):
            nested = [nested]
        too_many_bytes = ["x" * 8000 for _ in range(33)]
        for value in (nested, "x" * 16385, [None] * 4097, too_many_bytes):
            with self.subTest(value_type=type(value)), self.assertRaises(ValueError):
                self.signer.seal({"value": value})

    def test_wire_rejects_noncanonical_signature_encoding(self):
        message = json.loads(self.signer.seal({"kind": "VERIFIED"}))
        message["signature"] = " " + message["signature"]
        wire = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
        with self.assertRaises(ValueError):
            open_message(wire, self.signer.public_key)


class LeaseBookTests(unittest.TestCase):
    def setUp(self):
        self.state = {}
        self.book = LeaseBook(self.state, "boot-1")

    def test_renewal_and_expiry_use_receiver_monotonic_time(self):
        fence = self.book.acquire("source-1", 100.0)
        self.book.renew("source-1", fence, 130.0)
        self.book.validate("source-1", fence, 309.999)
        with self.assertRaises(ValueError):
            self.book.renew("source-1", fence, 310.0)
        with self.assertRaises(ValueError):
            self.book.validate("source-1", fence, 310.0)
        self.assertGreater(self.book.acquire("source-2", 310.0), fence)

    def test_duplicate_acquire_does_not_extend_lease(self):
        fence = self.book.acquire("source-1", 100.0)
        self.assertEqual(self.book.acquire("source-1", 200.0), fence)
        with self.assertRaises(ValueError):
            self.book.validate("source-1", fence, 280.0)

    def test_active_session_conflict_is_sticky_across_reboots_and_timeout(self):
        fence = self.book.acquire("source-1", 100.0)
        with self.assertRaises(ValueError):
            self.book.acquire("source-2", 110.0)
        with self.assertRaises(ValueError):
            self.book.validate("source-1", fence, 111.0)

        reloaded = json.loads(json.dumps(self.state))
        restarted = LeaseBook(reloaded, "boot-2")
        with self.assertRaises(ValueError):
            restarted.acquire("source-1", 500.0)
        restarted.reset_block()
        self.assertGreater(restarted.acquire("source-2", 501.0), fence)

    def test_conflicting_heartbeat_blocks_pair_but_stale_fence_does_not(self):
        old = self.book.acquire("source-1", 100.0)
        new = self.book.acquire("source-2", 281.0)
        previous = deepcopy(self.state)
        with self.assertRaises(ValueError):
            self.book.renew("source-1", old, 282.0)
        self.assertEqual(previous, self.state)

        with self.assertRaises(ValueError):
            self.book.renew("source-3", new, 283.0)
        with self.assertRaises(ValueError):
            self.book.validate("source-2", new, 284.0)

    def test_authenticated_request_from_foreign_session_blocks_both_until_reset(self):
        old_fence = self.book.acquire("source-1", 100.0)
        fence = self.book.acquire("source-2", 280.0)
        with self.assertRaises(ValueError):
            self.book.validate("source-1", old_fence, 281.0)
        self.book.validate("source-2", fence, 282.0)

        with self.assertRaises(ValueError):
            self.book.validate("source-3", fence, 283.0)
        with self.assertRaises(ValueError):
            self.book.validate("source-2", fence, 284.0)
        with self.assertRaises(ValueError):
            self.book.acquire("source-3", 500.0)

        restarted = LeaseBook(json.loads(json.dumps(self.state)), "boot-2")
        with self.assertRaises(ValueError):
            restarted.acquire("source-2", 1.0)
        restarted.reset_block()
        self.assertGreater(restarted.acquire("source-2", 2.0), fence)

    def test_live_lease_survives_state_reload_but_old_boot_fence_does_not(self):
        fence = self.book.acquire("source-1", 100.0)
        reloaded = json.loads(json.dumps(self.state))
        previous_boot = LeaseBook(reloaded, "boot-1")
        previous_boot.validate("source-1", fence, 101.0)

        restarted = LeaseBook(reloaded, "boot-2")
        with self.assertRaises(ValueError):
            restarted.validate("source-1", fence, 102.0)
        self.assertGreater(restarted.acquire("source-1", 1.0), fence + 1)
        with self.assertRaises(ValueError):
            previous_boot.validate("source-1", fence, 103.0)

    def test_invalid_inputs_and_clock_rollback_do_not_change_state(self):
        fence = self.book.acquire("source-1", 100.0)
        previous = deepcopy(self.state)
        for invalid in (float("nan"), float("inf"), -1, True, 99.0, 10**1000):
            with self.subTest(now=invalid), self.assertRaises(ValueError):
                self.book.acquire("source-2", invalid)
        with self.assertRaises(ValueError):
            self.book.renew("source-1", True, 110.0)
        with self.assertRaises(ValueError):
            self.book.acquire("", 110.0)
        with self.assertRaises(ValueError):
            self.book.validate("source-2", fence + 1, 110.0)
        self.book.reset_block()
        self.assertEqual(previous, self.state)
        malformed = {"fence": 10}
        with self.assertRaises(ValueError):
            LeaseBook(malformed, "boot-2")
        self.assertEqual(malformed, {"fence": 10})


def record(slug, n):
    return {
        "slug": slug,
        "date": "2026-06-13T04:00:00+00:00",
        "bytes": n,
        "sha256": "a" * 64,
        "instance_sha256": "b" * 64,
        "components": ["homeassistant", "ssl"],
        "type": "partial",
        "name": "Managed backup",
    }


class FinalCheckTests(unittest.TestCase):
    def setUp(self):
        self.check = FinalCheck()
        self.records = [record("a0000001", 99), record("a0000002", 100)]
        self.signer = Signer.generate()

    def test_delayed_signed_verified_cannot_be_turned_into_final_ack(self):
        verification_id = self.check.verified(self.records, 110.0)
        wire = self.signer.seal({"kind": "VERIFIED", "verification_id": verification_id})
        delayed = open_message(wire, self.signer.public_key)
        self.assertFalse(FinalCheck.accept(delayed, "challenge", self.records, 5.0, 6.0))
        with self.assertRaises(ValueError):
            self.check.answer(delayed["verification_id"], "challenge", self.records, 170.001)

    def test_delayed_signed_final_ack_uses_time_since_sending(self):
        verification_id = self.check.verified(self.records, 110.0)
        answer = self.check.answer(verification_id, "challenge", self.records, 170.0)
        signed_ack = open_message(self.signer.seal(answer), self.signer.public_key)
        self.assertEqual(signed_ack["verification_id"], verification_id)
        self.assertTrue(FinalCheck.accept(signed_ack, "challenge", self.records, 414.0, 444.0))
        self.assertFalse(FinalCheck.accept(signed_ack, "challenge", self.records, 414.0, 444.001))
        self.assertFalse(FinalCheck.accept(signed_ack, "challenge", self.records, 414.0, 413.999))
        self.assertFalse(FinalCheck.accept(signed_ack, "challenge", self.records, 414.0, float("nan")))
        self.assertFalse(FinalCheck.accept(signed_ack, "different", self.records, 414.0, 415.0))

    def test_confirmation_binds_entire_record_set_without_order(self):
        verification_id = self.check.verified(self.records, 110.0)
        changed = deepcopy(self.records)
        changed[0]["name"] = "Different backup"
        altered_sets = [changed, self.records[:-1], [self.records[0]] * 2,
                        [self.records[0], dict(self.records[1], bytes=101)],
                        [self.records[0], dict(self.records[1], sha256="c" * 64)]]
        for records in altered_sets:
            with self.subTest(records=records), self.assertRaises(ValueError):
                self.check.answer(verification_id, "challenge", records, 111.0)

        answer = self.check.answer(verification_id, "challenge", self.records[::-1], 112.0)
        self.assertTrue(FinalCheck.accept(answer, "challenge", self.records, 1.0, 2.0))
        for records in altered_sets:
            with self.subTest(records=records):
                self.assertFalse(FinalCheck.accept(answer, "challenge", records, 1.0, 2.0))

    def test_used_proof_and_receiver_restart_cannot_issue_final_ack(self):
        verification_id = self.check.verified(self.records, 110.0)
        with self.assertRaises(ValueError):
            FinalCheck().answer(verification_id, "challenge", self.records, 111.0)
        self.check.answer(verification_id, "challenge", self.records, 111.0)
        with self.assertRaises(ValueError):
            self.check.answer(verification_id, "challenge2", self.records, 112.0)

    def test_invalid_proof_input_leaves_current_proof_intact(self):
        verification_id = self.check.verified(self.records, 110.0)
        for records in ([], [dict(self.records[0], bytes=True)], [dict(self.records[0], sha256="?")]):
            with self.subTest(records=records), self.assertRaises(ValueError):
                self.check.verified(records, 111.0)
        with self.assertRaises(ValueError):
            self.check.answer(verification_id, "challenge", self.records, 109.999)
        with self.assertRaises(ValueError):
            self.check.answer(verification_id, "", self.records, 111.0)
        self.check.answer(verification_id, "challenge", self.records, 111.0)

    def test_full_verification_rejects_invalid_record_metadata(self):
        good = self.records[0]
        missing_instance = {key: value for key, value in good.items() if key != "instance_sha256"}
        invalid = {
            "missing instance": missing_instance,
            "invalid instance": dict(good, instance_sha256="A" * 64),
            "naive date": dict(good, date="2026-06-13T04:00:00"),
            "impossible date": dict(good, date="2026-02-30T04:00:00Z"),
            "invalid date separator": dict(good, date="2026-06-13/04:00:00Z"),
            "invalid offset": dict(good, date="2026-06-13T04:00:00+05:60"),
            "unsafe component": dict(good, components=["../unknown", "homeassistant", "ssl"]),
            "non-list components": dict(good, components="homeassistant,ssl"),
            "unsorted components": dict(good, components=["ssl", "homeassistant"]),
            "duplicate component": dict(good, components=["homeassistant", "ssl", "ssl"]),
            "missing required component": dict(good, components=["homeassistant"]),
            "invalid type": dict(good, type="unknown"),
            "empty name": dict(good, name="  "),
            "oversized name": dict(good, name="я" * 9000),
            "private extra attribute": dict(good, filename="archive.tar"),
            "integer overflow": dict(good, bytes=2**63),
        }
        proof = self.check.verified([good], 110.0)
        for label, invalid_record in invalid.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.check.verified([invalid_record], 111.0)
        self.check.answer(proof, "challenge", [good], 112.0)

    def test_record_accepts_utc_and_valid_offsets_without_rewriting_date(self):
        for timestamp in ("2026-06-13T04:00:00Z", "2026-06-13T04:00:00.123456+05:30"):
            archive = dict(self.records[0], date=timestamp, type="full")
            with self.subTest(timestamp=timestamp):
                validate_record(archive)
                self.assertEqual(archive["date"], timestamp)
