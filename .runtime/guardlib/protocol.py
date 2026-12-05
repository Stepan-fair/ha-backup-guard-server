"""Signed control messages and receiver-side deletion safeguards.

Wire messages are UTF-8 JSON objects with exactly "body" and "signature".
Canonical JSON sorts object keys by Unicode code point, uses compact separators
and literal Unicode, preserves array order, and accepts only signed 64-bit
integers as numbers. No whitespace or BOM is added. The Ed25519 signature is
lowercase hex and covers the domain prefix followed by the canonical body.

Controllers validate the signed body schema, peer identity, sequence, receiver
boot, fence and storage state under their own locks. This module does no I/O.
"""

import hashlib
import json
import math
import re
import secrets
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


MAX_MESSAGE_BYTES = 256 * 1024
MAX_DEPTH = 32
MAX_ITEMS = 4096
MAX_STRING_BYTES = 16 * 1024
LEASE_SECONDS = 180
VERIFIED_SECONDS = 60
FINAL_SECONDS = 30

_MAX_INTEGER = 2**63 - 1
_MIN_INTEGER = -(2**63)
_SIGNING_DOMAIN = b"ha-backup-guard/control/v1\0"
_ENCODER = json.JSONEncoder(ensure_ascii=False, sort_keys=True, separators=(",", ":"))
_TOKEN = re.compile(r"[A-Za-z0-9_-]{1,128}")
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_RECORD_FIELDS = {"slug", "date", "bytes", "sha256", "instance_sha256", "components", "type", "name"}
_REQUIRED_COMPONENTS = {"homeassistant", "ssl"}
_LEASE_FIELDS = {"boot_id", "fence", "blocked", "session", "renewed_at"}
_FINAL_FIELDS = {"kind", "verification_id", "challenge", "records_sha256"}


def _hex(value, length):
    return (
        type(value) is str
        and len(value) == length
        and re.fullmatch(r"[0-9a-f]+", value) is not None
    )


def _string_size(value):
    if type(value) is not str or len(value) > MAX_STRING_BYTES:
        raise ValueError("Invalid JSON string")
    try:
        length = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("Invalid Unicode in JSON") from None
    if length > MAX_STRING_BYTES:
        raise ValueError("JSON string too long")
    return length + 2  # Quotes. Escapes may increase the actual size.


def _validate_json(value, depth=1, remaining=MAX_MESSAGE_BYTES):
    # The remaining lower bound also limits work on aliased local objects
    # which can expand to a much larger tree when serialized.
    if remaining <= 0:
        raise ValueError("JSON message too large")
    if type(value) is dict:
        if depth > MAX_DEPTH or len(value) > MAX_ITEMS:
            raise ValueError("JSON object exceeds structure limits")
        remaining -= 2
        for key, child in value.items():
            remaining -= _string_size(key) + 1
            remaining = _validate_json(child, depth + 1, remaining)
    elif type(value) is list:
        if depth > MAX_DEPTH or len(value) > MAX_ITEMS:
            raise ValueError("JSON array exceeds structure limits")
        remaining -= 2
        for child in value:
            remaining = _validate_json(child, depth + 1, remaining)
    elif type(value) is str:
        remaining -= _string_size(value)
    elif type(value) is int:
        if not _MIN_INTEGER <= value <= _MAX_INTEGER:
            raise ValueError("JSON integer outside supported range")
        remaining -= 1
    elif type(value) is bool or value is None:
        remaining -= 4
    else:
        raise ValueError("Unsupported JSON value")
    if remaining < 0:
        raise ValueError("JSON message too large")
    return remaining


def _canonical(value):
    _validate_json(value)
    result = bytearray()
    for chunk in _ENCODER.iterencode(value):
        result.extend(chunk.encode("utf-8"))
        if len(result) > MAX_MESSAGE_BYTES:
            raise ValueError("JSON message too large")
    return bytes(result)


def _check_wire_depth(raw):
    # Bound nesting before the JSON decoder allocates or recurses. ASCII
    # structural bytes cannot appear inside a multibyte UTF-8 code point.
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 92:  # backslash
                escaped = True
            elif byte == 34:  # quote
                in_string = False
        elif byte == 34:
            in_string = True
        elif byte in (91, 123):  # [ {
            depth += 1
            if depth > MAX_DEPTH:
                raise ValueError("JSON message too deeply nested")
        elif byte in (93, 125):  # ] }
            depth -= 1
            if depth < 0:
                raise ValueError("Invalid JSON structure")


def _strict_object(pairs):
    if len(pairs) > MAX_ITEMS:
        raise ValueError("JSON object exceeds structure limits")
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _strict_integer(token):
    if len(token) > 20:
        raise ValueError("JSON integer outside supported range")
    value = int(token)
    if not _MIN_INTEGER <= value <= _MAX_INTEGER:
        raise ValueError("JSON integer outside supported range")
    return value


def _reject_number(_token):
    raise ValueError("Unsupported JSON number")


class Signer:
    """One controller's Ed25519 signer. Only the public key is exchanged."""

    def __init__(self, key):
        self._key = key

    @classmethod
    def generate(cls):
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private(cls, raw: bytes):
        if type(raw) is not bytes or len(raw) != 32:
            raise ValueError("Invalid private signing key")
        return cls(Ed25519PrivateKey.from_private_bytes(raw))

    def private_bytes(self) -> bytes:
        return self._key.private_bytes_raw()

    @property
    def public_key(self) -> str:
        return self._key.public_key().public_bytes_raw().hex()

    def seal(self, body: dict) -> bytes:
        if type(body) is not dict:
            raise ValueError("Message body must be an object")
        canonical_body = _canonical(body)
        signature = self._key.sign(_SIGNING_DOMAIN + canonical_body).hex()
        # Embed the exact bytes signed, avoiding a second read of caller data.
        raw = b'{"body":' + canonical_body + b',"signature":"' + signature.encode("ascii") + b'"}'
        if len(raw) > MAX_MESSAGE_BYTES:
            raise ValueError("JSON message too large")
        _check_wire_depth(raw)
        return raw


def open_message(raw: bytes, public_key: str) -> dict:
    """Authenticate one canonical wire message against the pinned public key."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_MESSAGE_BYTES:
        raise ValueError("Invalid message size")
    if not _hex(public_key, 64):
        raise ValueError("Invalid public signing key")
    _check_wire_depth(raw)
    try:
        envelope = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_object,
            parse_int=_strict_integer,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except ValueError:
        raise ValueError("Invalid JSON message") from None
    if type(envelope) is not dict or envelope.keys() != {"body", "signature"}:
        raise ValueError("Invalid signed message envelope")
    body, signature = envelope["body"], envelope["signature"]
    if type(body) is not dict or not _hex(signature, 128):
        raise ValueError("Invalid signed message fields")
    if _canonical(envelope) != raw:
        raise ValueError("Noncanonical JSON message")
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
    try:
        key.verify(bytes.fromhex(signature), _SIGNING_DOMAIN + _canonical(body))
    except InvalidSignature:
        raise ValueError("Invalid message signature") from None
    return body


def _token(value):
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def _clock(value):
    # Stay within the exact-integer range of a float so offsets of 30–180s
    # retain their meaning even when validating an invalid persisted clock.
    if type(value) not in (int, float) or not 0 <= value < 2**53 or not math.isfinite(value):
        raise ValueError("Invalid monotonic clock")
    return value


def _fence(value):
    return type(value) is int and 0 <= value <= _MAX_INTEGER


def _next_fence(value):
    if value >= _MAX_INTEGER:
        raise ValueError("Lease fencing counter exhausted")
    return value + 1


class LeaseBook:
    """One pair's lease on the receiver.

    Caller authenticates each request and rejects stale sequences before using
    the book. Serialize operations and atomically persist the supplied state
    before publishing approvals, including boot changes and a conflict block.
    A unique boot_id is required on each receiver controller start. An empty
    state is valid only for a newly initialized pair. The caller must handle
    missing or rolled-back persisted state through its recovery procedure.
    """

    def __init__(self, state: dict, boot_id: str):
        if type(state) is not dict or not _token(boot_id):
            raise ValueError("Invalid lease state or boot ID")

        if not state:
            state.update(boot_id=boot_id, fence=0, blocked=False, session=None, renewed_at=None)
        else:
            if state.keys() != _LEASE_FIELDS:
                raise ValueError("Invalid persisted lease fields")
            if not _token(state["boot_id"]) or not _fence(state["fence"]) or type(state["blocked"]) is not bool:
                raise ValueError("Invalid persisted lease state")
            if state["session"] is None:
                if state["renewed_at"] is not None or (state["blocked"] and state["fence"] == 0):
                    raise ValueError("Invalid inactive lease state")
            else:
                if not _token(state["session"]) or state["blocked"] or state["fence"] == 0:
                    raise ValueError("Invalid active lease state")
                _clock(state["renewed_at"])
            if state["boot_id"] != boot_id:
                state.update(
                    boot_id=boot_id,
                    fence=_next_fence(state["fence"]),
                    session=None,
                    renewed_at=None,
                )

        self._state = state
        self._boot_id = boot_id

    def _check_boot(self):
        if self._state["boot_id"] != self._boot_id:
            raise ValueError("Lease book belongs to a prior boot")

    def _active(self, session, now):
        if not _token(session):
            raise ValueError("Invalid process session ID")
        _clock(now)
        self._check_boot()
        if self._state["blocked"]:
            raise ValueError("Pair blocked after session conflict")
        renewed = self._state["renewed_at"]
        if renewed is None:
            return False
        if now < renewed:
            raise ValueError("Receiver monotonic clock moved backwards")
        return now - renewed < LEASE_SECONDS

    def _check_fence(self, session, fence, now):
        if not _fence(fence) or not self._active(session, now) or fence != self._state["fence"]:
            raise ValueError("No matching unexpired lease")

    def _check_owner(self, session):
        if session != self._state["session"]:
            self._state.update(blocked=True, session=None, renewed_at=None)
            # This intentional state change must be persisted even on error.
            raise ValueError("Pair blocked after session conflict")

    def acquire(self, session: str, now: float) -> int:
        if self._active(session, now):
            self._check_owner(session)
            return self._state["fence"]
        fence = _next_fence(self._state["fence"])
        self._state.update(fence=fence, session=session, renewed_at=now)
        return fence

    def renew(self, session: str, fence: int, now: float) -> None:
        self._check_fence(session, fence, now)
        self._check_owner(session)
        self._state["renewed_at"] = now

    def validate(self, session: str, fence: int, now: float) -> None:
        self._check_fence(session, fence, now)
        self._check_owner(session)

    def reset_block(self) -> None:
        """Explicit operator reset after investigating the conflicting session."""
        self._check_boot()
        self._state["blocked"] = False


def validate_record(record: dict) -> None:
    """Validate the shared archive record schema using only its metadata."""
    if type(record) is not dict or record.keys() != _RECORD_FIELDS:
        raise ValueError("Invalid archive record fields")

    if not (
        _hex(record["slug"], 8)
        and _hex(record["sha256"], 64)
        and _hex(record["instance_sha256"], 64)
        and type(record["bytes"]) is int
        and 0 < record["bytes"] <= _MAX_INTEGER
    ):
        raise ValueError("Invalid archive identity")

    timestamp = record["date"]
    if type(timestamp) is not str or _TIMESTAMP.fullmatch(timestamp) is None:
        raise ValueError("Invalid archive timestamp")
    try:
        datetime.fromisoformat(timestamp)
    except ValueError:
        raise ValueError("Invalid archive timestamp") from None

    components = record["components"]
    if (
        type(components) is not list
        or len(components) > MAX_ITEMS
        or not all(_token(component) for component in components)
        or components != sorted(set(components))
        or not _REQUIRED_COMPONENTS.issubset(components)
    ):
        raise ValueError("Invalid archive components")

    if type(record["type"]) is not str or record["type"] not in ("full", "partial"):
        raise ValueError("Invalid archive type")
    name = record["name"]
    _string_size(name)
    if not name.strip():
        raise ValueError("Empty archive name")


def _record_set_digest(records):
    if type(records) is not list or not 0 < len(records) <= MAX_ITEMS:
        raise ValueError("Invalid archive record set")
    by_slug = {}
    for record in records:
        validate_record(record)
        slug = record["slug"]
        if slug in by_slug:
            raise ValueError("Duplicate archive slug")
        by_slug[slug] = record
    ordered = [by_slug[slug] for slug in sorted(by_slug)]
    return hashlib.sha256(_canonical(ordered)).hexdigest()


class FinalCheck:
    """Bounded, single-use record of the most recent completed HDD read.

    A new full verification supersedes any previous one. The receiver calls
    verified only after full readback, and calls answer while it holds the
    lock for the verified files, active pins, lease and healthy volume.
    """

    def __init__(self):
        self._proof = None

    def verified(self, records: list[dict], now: float) -> str:
        _clock(now)
        if self._proof is not None and now < self._proof[2]:
            raise ValueError("Receiver monotonic clock moved backwards")
        digest = _record_set_digest(records)
        verification_id = secrets.token_hex(16)
        self._proof = (verification_id, digest, now)
        return verification_id

    def answer(self, verification_id: str, challenge: str, records: list[dict], now: float) -> dict:
        _clock(now)
        if not _hex(verification_id, 32) or not _token(challenge):
            raise ValueError("Invalid final challenge")
        if self._proof is None:
            raise ValueError("No current full verification")
        proof_id, digest, completed_at = self._proof
        if verification_id != proof_id or not 0 <= now - completed_at <= VERIFIED_SECONDS:
            raise ValueError("No matching fresh full verification")
        if _record_set_digest(records) != digest:
            raise ValueError("Archive record set differs from full verification")
        self._proof = None
        return {
            "kind": "FINAL_ACK",
            "verification_id": verification_id,
            "challenge": challenge,
            "records_sha256": digest,
        }

    @staticmethod
    def accept(answer: dict, challenge: str, records: list[dict], sent_at: float, now: float) -> bool:
        """Check a signed ACK payload against one outstanding local challenge.

        The caller authenticates the envelope, matches its verification ID
        and other protocol fields, and consumes the outstanding challenge.
        sent_at must be the local monotonic time just before publishing the
        challenge, and now must be checked immediately before deletion.
        """
        try:
            if not 0 <= _clock(now) - _clock(sent_at) <= FINAL_SECONDS:
                return False
            return (
                type(answer) is dict
                and answer.keys() == _FINAL_FIELDS
                and type(answer["kind"]) is str
                and answer["kind"] == "FINAL_ACK"
                and _token(challenge)
                and _token(answer["challenge"])
                and answer["challenge"] == challenge
                and _hex(answer["verification_id"], 32)
                and _hex(answer["records_sha256"], 64)
                and answer["records_sha256"] == _record_set_digest(records)
            )
        except ValueError:
            return False
