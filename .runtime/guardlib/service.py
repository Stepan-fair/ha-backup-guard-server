"""Signed two-lane control plane and crash-recoverable backup workflows."""
from contextlib import contextmanager
import errno
import hashlib
import os
from pathlib import Path
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

from .ha import GuardError, JOB_NAME, require
from .protocol import FinalCheck, LeaseBook, LEASE_SECONDS, open_message, validate_record
from .storage import InactiveReservation


BASE = {"version", "pair_id", "source_instance", "receiver_id", "volume_uuid", "epoch",
        "session", "lane", "seq", "kind", "payload"}
REPLY = {"receiver_boot", "fence", "request_seq"}
SCOPE = {"pair_id", "source_instance", "receiver_id", "volume_uuid", "epoch"}
KINDS = {"READY", "ADMIT", "RECEIVE", "FINISH", "VERIFY", "FINAL", "RELEASE"}
RESPONSES = {"ACQUIRE": "LEASE", "RENEW": "LEASE", "READY": "READY", "ADMIT": "ADMITTED",
             "RECEIVE": "RECEIVED", "FINISH": "FINISHED", "VERIFY": "VERIFIED",
             "FINAL": "FINAL_ACK", "RELEASE": "RELEASED"}
def token():
    return secrets.token_hex(16)


def _fields(body, exact):
    require(type(body) is dict and body.keys() == exact, "invalid_message")


def _identity(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{32}", value)


def _envelope(body, binding, lane, *, reply=False):
    _fields(body, BASE | (REPLY if reply else set()))
    require(type(body["version"]) is int and body["version"] == 1 and body["lane"] == lane
            and lane in {"lease", "job"} and all(body[k] == binding[k] for k in SCOPE)
            and _identity(body["session"]) and type(body["seq"]) is int and body["seq"] > 0
            and type(body["payload"]) is dict, "invalid_message")


def _job_args(kind, args, instance):
    require(type(args) is dict,"invalid_message")
    if kind == "READY":
        _fields(args, {"max_bytes", "owned", "hold"} if args.get("hold") is True else {"max_bytes", "owned"})
        require(type(args["max_bytes"]) is int and args["max_bytes"] > 0, "invalid_message")
        records = args["owned"]
        require(type(records) is list and len(records) <= (13 if args.get("hold") is True else 3), "invalid_message")
    elif kind in {"VERIFY", "FINAL"}:
        final = kind == "FINAL"
        fields={"records","verification_id","challenge"} if final else {"records","challenge"}
        if final and args.get('drain') is True:fields.add('drain')
        _fields(args,fields)
        require(_identity(args["challenge"]), "invalid_message")
        records = args["records"]
        require(type(records) is list and 1 <= len(records) <= (14 if kind=="VERIFY" or args.get('drain') is True else 4),
                "invalid_message")
        if final:
            require(_identity(args["verification_id"]) and _identity(args["challenge"]), "invalid_message")
    else:
        _fields(args, {"record", "challenge"} if kind == "RELEASE" else {"record"})
        if kind == "RELEASE":
            require(_identity(args["challenge"]), "invalid_message")
        records = [args["record"]]
    try:
        for record in records:
            validate_record(record)
            require(record["instance_sha256"] == instance, "invalid_message")
    except ValueError:
        raise GuardError("invalid_message") from None
    require(len({r["slug"] for r in records}) == len(records), "invalid_message")


def _bind(journal, binding, peer):
    _fields(binding, SCOPE)
    wanted = dict(binding, peer=peer)
    existing = journal.get("binding")
    require(existing is None or existing == wanted, "pair_binding_changed")
    if existing is None:
        journal.put(binding=wanted)


class ReceiverChannel:
    def __init__(self, journal, binding, peer, clock=time.monotonic):
        _bind(journal, binding, peer)
        self.journal, self.binding, self.peer, self.clock = journal, binding, peer, clock
        self.boot = token()
        self.persisted = journal.get("lease")
        self.book = LeaseBook(self.persisted, self.boot)
        self.journal.put(lease=self.persisted)
        self.lease_lock = threading.RLock()
        self.job_lock = threading.Lock()

    def _lease(self, method, *args):
        try:
            return method(*args)
        finally:
            if self.persisted != self.journal.get("lease"):
                self.journal.put(lease=self.persisted)

    def _validate(self, body):
        p = body["payload"]
        require(p["receiver_boot"] == self.boot, "lease_expired")
        self._lease(self.book.validate, body["session"], p["fence"], self.clock())

    def _reply(self, body, kind, result):
        response = dict(self.binding, version=1, lane=body["lane"], session=body["session"],
                        seq=self.journal.next_seq(body["lane"]), kind=kind, payload=result,
                        request_seq=body["seq"], receiver_boot=self.boot, fence=self.persisted["fence"])
        return self.journal.signer.seal(response)

    @contextmanager
    def chunk_authorization(self, request):
        """Fresh authority for an already authenticated, schema-checked chunk.

        Hold only around publication, never around long disk reads or fsync.
        Chunk parsing/signature validation remains the caller's responsibility.
        """
        with self.lease_lock:
            require(all(request.get(key) == value for key, value in self.binding.items()),
                    'invalid_message')
            require(not self.journal.get('paused') and not self.journal.get('degraded'),
                    'receiver_denied')
            require(request.get('receiver_boot') == self.boot, 'lease_expired')
            try:
                self._lease(self.book.validate, request['session'], request['fence'], self.clock())
                self.book.validate(request['session'], request['fence'], self.clock())
            except (KeyError, ValueError):
                raise GuardError('lease_expired') from None
            yield

    def authorize_chunk(self, request):
        with self.chunk_authorization(request):
            pass

    def respond(self, lane, raw, work):
        body = open_message(raw, self.peer)
        _envelope(body, self.binding, lane)
        kind, p = body["kind"], body["payload"]
        lock = self.lease_lock if lane == "lease" else self.job_lock
        with lock:
            if lane == "lease":
                require(kind in {"ACQUIRE", "RENEW"}, "invalid_message")
                _fields(p, set() if kind == "ACQUIRE" else {"receiver_boot", "fence"})
            else:
                require(kind in KINDS, "invalid_message")
                _fields(p, {"receiver_boot", "fence", "args"})
                _job_args(kind, p["args"], self.binding["source_instance"])
            if kind != "ACQUIRE":
                require(_identity(p["receiver_boot"]) and type(p["fence"]) is int and p["fence"] > 0,
                        "invalid_message")
            self.journal.accept_seq(lane, body["seq"])
            if lane == "lease":
                if kind == "ACQUIRE":
                    self._lease(self.book.acquire, body["session"], self.clock())
                    self._lease(self.book.renew, body["session"], self.persisted["fence"], self.clock())
                else:
                    self._validate(body)
                    self._lease(self.book.renew, body["session"], p["fence"], self.clock())
                return self._reply(body, "LEASE", {})
            with self.lease_lock:
                self._validate(body)
                if kind == "FINAL":
                    return self._reply(body, RESPONSES[kind], work(kind, p["args"]))
            if kind in {"RELEASE", "FINISH"}:
                @contextmanager
                def authorization():
                    with self.lease_lock:
                        try:
                            self._validate(body)
                            # Persisting lease state can wait for the journal.
                            # Sample the clock again at the mutation boundary.
                            self.book.validate(body["session"], p["fence"], self.clock())
                        except ValueError:
                            raise GuardError("lease_expired") from None
                        yield
                result = work(kind, p["args"], authorization=authorization)
            else:
                result = work(kind, p["args"])
            with self.lease_lock:
                self._validate(body)
                return self._reply(body, RESPONSES[kind], result)

    def deny(self, lane, raw, reason):
        # A failure can be reported only for a peer-authenticated, scoped request.
        body = open_message(raw, self.peer)
        _envelope(body, self.binding, lane)
        with self.lease_lock:
            return self._reply(body, "DENIED", {"code": reason})


class SourceChannel:
    def __init__(self, journal, binding, peer, exchange, clock=time.monotonic, session=None):
        _bind(journal, binding, peer)
        require(binding["epoch"] == journal.epoch, "pair_binding_changed")
        self.journal, self.binding, self.peer = journal, binding, peer
        self.exchange, self.clock = exchange, clock
        self.session = session or token()
        self.lease_lock = threading.RLock()
        self.job_lock = threading.Lock()
        self.grant = None

    def _call(self, lane, kind, payload, timeout):
        seq = self.journal.next_seq(lane)
        request = dict(self.binding, version=1, seq=seq, session=self.session, lane=lane,
                       kind=kind, payload=payload)
        raw = self.journal.signer.seal(request)
        start = self.clock()
        reply = open_message(self.exchange(lane, raw, timeout), self.peer)
        _envelope(reply, self.binding, lane, reply=True)
        require(reply["session"] == self.session and type(reply["request_seq"]) is int and
                reply["request_seq"] == seq and _identity(reply["receiver_boot"]) and
                type(reply["fence"]) is int and reply["fence"] >= 0 and
                0 <= self.clock() - start <= timeout, "invalid_reply")
        self.journal.accept_seq(lane, reply["seq"])
        if reply["kind"] == "DENIED":
            code = reply["payload"].get("code")
            raise GuardError(code if code in PUBLIC_CODES else "receiver_denied")
        require(reply["kind"] == RESPONSES[kind] and reply["fence"] > 0, "invalid_reply")
        return reply, start

    def heartbeat(self):
        with self.lease_lock:
            grant = self.grant
        renew = grant and 0 <= self.clock() - grant[2] < LEASE_SECONDS
        p = dict(receiver_boot=grant[0], fence=grant[1]) if renew else {}
        try:
            reply, start = self._call("lease", "RENEW" if renew else "ACQUIRE", p, 25)
            updated = (reply["receiver_boot"], reply["fence"], start)
            require(not renew or updated[:2] == grant[:2], "lease_expired")
        except Exception:
            with self.lease_lock:
                self.grant = None
            raise
        with self.lease_lock:
            self.grant = updated

    def current(self):
        with self.lease_lock:
            require(self.grant and 0 <= self.clock() - self.grant[2] < LEASE_SECONDS, "lease_expired")
            return self.grant[:2]

    def rpc(self, kind, args):
        with self.job_lock:
            boot, fence = self.current()
            timeout = 12 * 3600 if kind in {"RECEIVE", "RELEASE", "FINISH"} else 30
            if kind == "ADMIT":
                # Recovery of an existing reservation can still require a full
                # staging-credit read. This deadline never authorizes deletion.
                timeout = 6 * 3600
            if kind == "VERIFY":
                args = dict(args, challenge=token())
                size = sum(r["bytes"] for r in args["records"])
                timeout = min(6 * 3600, 600 + (size + 10 * 1024**2 - 1) // (10 * 1024**2))
            reply, _ = self._call("job", kind, dict(receiver_boot=boot, fence=fence, args=args), timeout)
            require((reply["receiver_boot"], reply["fence"]) == self.current() == (boot, fence),
                    "lease_expired")
            if kind == "VERIFY":
                verification = reply["payload"]
                _fields(verification, {"records", "challenge", "verification_id"})
                require(verification["records"] == args["records"] and verification["challenge"] == args["challenge"]
                        and _identity(verification["verification_id"]), "invalid_reply")
                return {"verification_id": verification["verification_id"]}
            return reply["payload"]


PUBLIC_CODES = {"receiver_full", "volume_unavailable", "receiver_degraded", "transfer_pending", "inventory_reconciliation",
                "transport_scan_wait", "transfer_paused",
                "receiver_denied", "lease_expired", "expired_proof", "component_mismatch", "storage_error"}


def basename(record):
    validate_record(record)
    return record["slug"] + "-" + record["sha256"] + ".tar"


class ReceiverWorker:
    def __init__(self, journal, store, volume, transport, max_bytes, acceptance, clock=time.monotonic,
                 *, finish_staging=None, keep_local=2):
        require(type(keep_local) is int and keep_local in (1,2,3), 'invalid_settings')
        self.keep_local=keep_local
        self.j, self.store, self.volume, self.transport = journal, store, volume, transport
        self.max_bytes, self.acceptance, self.clock = max_bytes, acceptance, clock
        self.work_lock = threading.Lock()
        self.proof = FinalCheck()
        self.generations = None
        self.finish_staging = finish_staging

    def check_volume(self):
        try:
            self.volume()
        except (OSError, ValueError, GuardError):
            self.transport.pause()
            raise GuardError("volume_unavailable") from None

    def handle(self, kind, args, *, authorization=None):
        # FINAL already holds the lease lock. Never wait behind a weekly scrub.
        if not self.work_lock.acquire(blocking=kind != "FINAL"):
            raise GuardError("expired_proof")
        try:
            self.check_volume()
            require(not self.j.get("paused"), "receiver_denied")
            require(not self.j.get("degraded"), "receiver_degraded")
            try:
                reply = self._handle(kind, args, authorization)
                self.check_volume()
                require(not self.j.get("paused"), "receiver_denied")
                return reply
            except OSError as error:
                if error.errno == errno.ENOSPC:
                    self.transport.pause()
                    raise GuardError("receiver_full") from None
                if error.errno == errno.EAGAIN:
                    raise GuardError("transfer_pending") from None
                self.j.put(degraded=True)
                self.transport.pause()
                raise GuardError("storage_error") from None
        finally:
            self.work_lock.release()

    def _handle(self, kind, args, authorization):
        if kind == "READY":
            _fields(args, {"max_bytes", "owned", "hold"} if args.get("hold") is True else {"max_bytes", "owned"})
            size = args["max_bytes"]
            require(type(size) is int and 0 < size <= self.max_bytes, "receiver_full")
            require(self.j.get("active") is None, "transfer_pending")
            from .location_store import LocationStore
            hold=args.get('hold') is True
            require(not hold or isinstance(self.store,LocationStore),'receiver_denied')
            require(len(args['owned']) <= (13 if hold else self.keep_local),'receiver_denied')
            self._check_inventory(args["owned"])
            if isinstance(self.store,LocationStore):self.store.pin_identities(args['owned'])
            self.store.preflight(size)
            return args
        from .location_store import LocationStore
        if isinstance(self.store,LocationStore) and kind=='FINAL':
            require(type(args.get('records')) is list and len(args['records'])>self.keep_local,'insufficient_survivors')
            self.store.pin_identities(self.store.receipts())
        if kind in {"VERIFY", "FINAL"}:
            return self._verify(kind, args)
        _fields(args, {"record", "challenge"} if kind == "RELEASE" else {"record"})
        record = args["record"]
        validate_record(record)
        require(record["instance_sha256"] == self.store.instance_sha256 and record["bytes"] <= self.max_bytes,
                "component_mismatch")
        active = self.j.get("active")
        if kind == "ADMIT":
            require(active is None or active == record, "transfer_pending")
            try:
                if active == record:
                    self.store.confirm_admitted(record)
                else:
                    self.store.admit(record)
                    self.j.put(active=record)
            except InactiveReservation:
                raise GuardError("inventory_reconciliation") from None
            self.transport.allow(record)
        elif kind == "RECEIVE":
            require(active == record, "transfer_pending")
            path = self.store.incoming / basename(record)
            if not path.exists():
                raise GuardError("transfer_pending")
            # Repeated receipt requests must establish a fresh readback.
            try:
                self.store.receive(path, record)
                self.store.verify([record])
            except ValueError:
                self.j.put(degraded=True)
                self.transport.pause()
                raise GuardError("receiver_degraded") from None
        elif kind == "FINISH":
            require(active is None or active == record, "transfer_pending")
            if self.finish_staging is not None:
                require(authorization is not None, 'receiver_denied')
                self.finish_staging(record, authorization=authorization)
            elif active == record:
                self.transport.allow(record)
            try:
                self.store.finish_transfer(record)
            except ValueError:
                raise GuardError("transfer_pending") from None
            self.transport.pause()
            self.j.put(active=None)
        elif kind == "RELEASE":
            require(authorization is not None, "receiver_denied")
            inventory = self.store.receipts()
            require(self.j.get("release") == {"record": record, "challenge": args["challenge"]},
                    "receiver_denied")
            @contextmanager
            def commit_guard():
                require(self.acceptance(inventory) == "restore_accepted", "receiver_denied")
                self.volume()
                require(not self.j.get("paused") and not self.j.get("degraded"), "receiver_denied")
                with authorization():
                    yield
            with commit_guard():
                pass
            self.store.release(record["slug"], record["sha256"], authorization=commit_guard)
            self.store.prune(enabled=True, authorization=commit_guard)
        else:
            raise GuardError("invalid_message")
        return {"record": record}

    def _check_inventory(self, records):
        pins = self.store.pinned_records()
        require(sorted(pins, key=lambda r: r["slug"]) == sorted(records, key=lambda r: r["slug"]),
                "inventory_reconciliation")

    def _verify(self, kind, args):
        fields={"records","challenge"} if kind=="VERIFY" else {"records","challenge","verification_id"}
        if kind=='FINAL' and args.get('drain') is True:fields.add('drain')
        _fields(args,fields)
        records = args["records"]
        require(type(records) is list and 1 <= len(records) <= (14 if kind=="VERIFY" or args.get('drain') is True else 4), "invalid_message")
        for record in records:
            validate_record(record)
        self._check_inventory(records)
        from .location_store import LocationStore
        require((len(records)<=4 and 'drain' not in args) or isinstance(self.store,LocationStore),"invalid_message")
        generations = self.store.pin_identities(records)
        if kind == "VERIFY":
            self.generations = None
            try:
                self.store.verify(records)
            except ValueError:
                self.j.put(degraded=True)
                self.transport.pause()
                raise GuardError("receiver_degraded") from None
            self.check_volume()
            require(generations == self.store.pin_identities(records), "expired_proof")
            self.generations = generations
            return dict(args, verification_id=self.proof.verified(records, self.clock()))
        require(generations == self.generations, "expired_proof")
        self.generations = None
        answer = self.proof.answer(args["verification_id"], args["challenge"], records, self.clock())
        require((len(records)==self.keep_local+1 or self.keep_local==1 and len(records)==1
                 or isinstance(self.store,LocationStore) and args.get('drain') is True and self.keep_local+1<len(records)<=14)
                and all(datetime.fromisoformat(r['date'])>datetime.fromisoformat(records[0]['date'])
                        for r in records[1:]), 'insufficient_survivors')
        require(self.acceptance(self.store.receipts()) == "restore_accepted", "receiver_denied")
        self.j.put(release={"record": records[0], "challenge": args["challenge"]})
        return answer

    def scrub(self, wall, force=False):
        with self.work_lock:
            self.check_volume()
            previous = self.j.get("scrub")
            require(wall >= previous, "clock_rollback")
            if self.j.get("degraded") and not force:
                return
            if not force and wall - previous < 7 * 86400:
                return
            try:
                for r in self.store.receipts():
                    self.check_volume()
                    self.store.verify([r])
                self.check_volume()
            except (OSError, ValueError, GuardError):
                self.j.put(degraded=True)
                self.transport.pause()
                raise GuardError("receiver_degraded") from None
            self.j.put(scrub=int(wall), degraded=False)


class SourceWorker:
    def __init__(self, journal, ha, channel, blobs, *, instance, max_bytes, creation=False,
                 pruning=False, acceptance, wall=time.time, clock=time.monotonic, halted=lambda: False, policy=None,
                 recovery_sha256=None,historical=None):
        self.j, self.ha, self.channel, self.blobs = journal, ha, channel, blobs
        self.instance, self.max_bytes, self.creation, self.pruning = instance, max_bytes, creation, pruning
        self.acceptance, self.wall, self.clock = acceptance, wall, clock
        self.halted = halted
        from .policy import validate_policy
        self.policy=None if policy is None else validate_policy(policy)
        self.keep_local=2 if self.policy is None else self.policy['keep_local']
        self.hold=bool(self.policy and self.policy['hold'])
        require(not self.hold or not self.pruning,'invalid_settings')
        self.recovery_sha256=recovery_sha256
        self.historical={} if historical is None else dict(historical)
        self.policy_lock = threading.Lock()

    def validate_pending(self, pending):
        with self.policy_lock:
            require(self.j.get("pending") == pending, "job_superseded")
            try:
                require(not self.j.get("paused") and not self.halted(), "paused")
                require(hashlib.sha256(self.ha.config().encode()).hexdigest() == pending["job"]["key_sha256"],
                        "encryption_key_changed")
            except Exception:
                with self.j.lock:
                    if self.j.get("pending") == pending:
                        self.blobs.block_policy(True)
                raise
            with self.j.lock:
                require(self.j.get("pending") == pending, "job_superseded")
                self.blobs.block_policy(False)

    def tick(self, manual=False):
        now = int(self.wall())
        require(now >= self.j.get("wall"), "clock_rollback")
        if now > self.j.get("wall"):
            self.j.put(wall=now)
        if self.j.get("paused") or self.halted():
            return "paused"
        deleting = self.j.get("delete")
        require(not (deleting and self.hold),'inventory_reconciliation')
        if deleting:
            return self._reconcile_delete(deleting)
        pending = self.j.get("pending")
        if pending:
            return self._advance(pending)
        owned = self.j.get("owned")
        if len(owned) >= (14 if self.hold else self.keep_local+1):
            if not self.hold and len(owned)<=14 and self.pruning and self.acceptance([o["record"] for o in owned]) == "restore_accepted":
                return self._prune(owned)
            return "local_limit"
        from .policy import local_time,due
        local = (datetime.fromtimestamp(now, timezone(timedelta(hours=3))) if self.policy is None
                 else local_time(now,self.policy))
        day = local.date().isoformat()
        scheduled=(day!=self.j.get('day') and (manual or local.hour>=5)) if self.policy is None else due(now,self.j.get('day'),self.policy,manual=manual)
        if not self.creation or not scheduled:
            if owned:
                return self.acceptance([o["record"] for o in owned]) or "HDD_readback"
            return "idle"
        key_sha = hashlib.sha256(self.ha.config().encode()).hexdigest()
        require(self.recovery_sha256 is None or self.recovery_sha256==key_sha,'encryption_key_changed')
        self.blobs.block_policy(False)
        self.ha.info()
        self._check_inventory(owned)
        expected = self.ha.expected_components()
        try:self.blobs.preflight(self.max_bytes)
        except GuardError as error:
            if (str(error)!='source_full' or self.keep_local!=1 or len(owned)!=1 or not self.pruning
                    or self.acceptance([o['record'] for o in owned])!='restore_accepted'):raise
            plan={'max_bytes':self.max_bytes,'owned':[item['record'] for item in owned]}
            require(self.channel.rpc('READY',plan)==plan,'receiver_denied')
            # Advanced one-copy mode: fresh remote readback + accepted restore
            # before releasing the sole local original. Never a space-pressure
            # archive/history deletion. The following tick creates its successor.
            return self._prune(owned)
        ready_sent = self.clock()
        plan = {"max_bytes": self.max_bytes, "owned": [item["record"] for item in owned]}
        if self.hold:plan['hold']=True
        response = self.channel.rpc("READY", plan)
        require(response == plan, "receiver_denied")
        grant = self.channel.current()
        def authorize():
            require(self.channel.current() == grant and 0 <= self.clock() - ready_sent <= 30
                    and not self.j.get("paused") and not self.halted(), "lease_expired")
        require(not self.j.get("paused") and not self.halted(), "paused")
        job = dict(name="Backup Guard " + token(), started=local.isoformat(), components=expected,
                   instance_sha256=self.instance, key_sha256=key_sha)
        pending = {"phase": "create", "job": job}
        self.j.put(pending=pending, day=day)
        job["job_id"] = self.ha.create_exact_job(job["name"], key_sha, authorize)
        self.j.put(pending=pending)
        return "creating"

    def _check_inventory(self, owned):
        expected = sorted((i["record"]["slug"], i["record"]["name"]) for i in owned)
        slugs = {slug for slug, _ in expected}
        from .ha import HomeAssistant
        actual=[]
        for r in self.ha.local_inventory():
            if r['slug'] in self.historical:
                require(r['slug'] not in slugs and HomeAssistant.inventory_fingerprint(r)==self.historical[r['slug']],
                        'inventory_reconciliation')
                continue
            if r['slug'] in slugs or JOB_NAME.fullmatch(r['name']):actual.append((r['slug'],r['name']))
        actual.sort()
        require(actual == expected, "inventory_reconciliation")

    def _advance(self, p):
        self.validate_pending(p)
        phase = p["phase"]
        if phase == "create":
            metadata = self.ha.find_job(p["job"])
            require(metadata["bytes"] <= self.max_bytes, "actual_backup_too_large")
            record = self.blobs.snapshot(metadata, p)
            p.update(phase="snapshot", record=record)
            self.j.put(pending=p)
            return "created"
        record = p["record"]
        if phase == "snapshot":
            self._record_rpc("ADMIT", record)
            self.validate_pending(p)
            self.blobs.publish(record, p)
            p["phase"] = "transferring"
            self.j.put(pending=p)
            return "transferring"
        if phase == "transferring":
            # Recover the allowlist after either engine was restarted.
            self._record_rpc("ADMIT", record)
            self.validate_pending(p)
            self.blobs.enable(record)
            self._record_rpc("RECEIVE", record)
            self.validate_pending(p)
            p["phase"] = "received"
            self.j.put(pending=p)
            return "HDD_readback"
        require(phase == "received", "invalid_private_state")
        self.blobs.withdraw(record, p)
        self._record_rpc("FINISH", record)
        self.blobs.cleanup(record, p)
        with self.j.lock:
            self.j.put(owned=self.j.get("owned") + [{"record": record, "job": p["job"]}],
                       last_good=int(datetime.fromisoformat(record["date"]).timestamp()), pending=None)
            self.blobs.block_policy(False)
        return "HDD_readback"

    def _record_rpc(self, kind, record):
        require(self.channel.rpc(kind, {"record": record}) == {"record": record}, "invalid_reply")

    def _prune(self, owned):
        self._check_inventory(owned)
        key_sha = hashlib.sha256(self.ha.config().encode()).hexdigest()
        require(all(o["job"]["key_sha256"] == key_sha for o in owned), "encryption_key_changed")
        # Default mode retains two newer local originals. Explicit one-copy mode
        # can retain one, or just its independently verified HDD archive when the
        # local preflight proved that two originals cannot coexist.
        ordered = sorted(owned, key=lambda item: datetime.fromisoformat(item["record"]["date"]))
        candidate = ordered[0]
        records = [o["record"] for o in ordered]
        require((self.keep_local<len(records)<=14 or self.keep_local==1 and len(records)==1)
                and len({r['slug'] for r in records})==len(records)
                and all(datetime.fromisoformat(r['date'])>datetime.fromisoformat(records[0]['date']) for r in records[1:]),
                "insufficient_survivors")
        checks = []
        for item in ordered:
            r = item["record"]
            require(dict(self.ha.find_job(item["job"], verify_job=False), sha256=r["sha256"]) == r, "local_changed")
            checks.append(self.blobs.check_original(r))
        boot_fence = self.channel.current()
        verify = self.channel.rpc("VERIFY", {"records": records})
        _fields(verify, {"verification_id"})
        challenge = token()
        args = dict(records=records, challenge=challenge, verification_id=verify["verification_id"])
        if len(records)>self.keep_local+1:args["drain"]=True
        sent = self.clock()
        answer = self.channel.rpc("FINAL", args)
        def fresh():
            require(not self.j.get("paused") and not self.halted() and self.channel.current() == boot_fence
                    and answer.get("verification_id") == verify["verification_id"]
                    and FinalCheck.accept(answer, challenge, records, sent, self.clock()), "expired_proof")
        def decide():
            # The six full reads and the HA inventory request can take hours.
            # Recheck the current local policy on this connected DELETE path.
            require(self.acceptance(records) == "restore_accepted", "invalid_acceptance")
            require(hashlib.sha256(self.ha.config().encode()).hexdigest() == key_sha, "encryption_key_changed")
            self._check_inventory(owned)
            for checked in checks:
                self.blobs.recheck(checked)
            fresh()
            self.j.put(delete={"record": records[0], "challenge": challenge, "phase": "intent"})
            for checked in checks:
                self.blobs.recheck(checked)
            fresh()
        self.ha.delete_local(candidate["job"], records[0], decide)
        return self._reconcile_delete(self.j.get("delete"))

    def _reconcile_delete(self, intent):
        record = intent["record"]
        inventory = self.ha.local_inventory()
        require(all(r["slug"] != record["slug"] for r in inventory), "delete_reconciliation")
        require(self.blobs.absent(record), "delete_reconciliation")
        ack = self.channel.rpc("RELEASE", {"record": record, "challenge": intent["challenge"]})
        require(ack == {"record": record}, "invalid_reply")
        self.j.put(owned=[o for o in self.j.get("owned") if o["record"] != record], delete=None)
        return "HDD_readback"
