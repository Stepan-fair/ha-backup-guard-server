"""PID-1 entry point. Bootstrap the confined engine before starting any threads."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import secrets
import signal
import sys
import threading
import time

from .ha import GuardError, HomeAssistant, LocalAPI, require
from .bootstrap import source_layout
from .launcher import CONTROLLER_UID, SyncthingLauncher, drop_controller_privileges
from .protocol import open_message
from .runtime import Acceptance, Mailbox, SourceFiles, Transport, Volume, receiver_paths, trusted_json
from .service import PUBLIC_CODES, ReceiverChannel, ReceiverWorker, SourceChannel, SourceWorker
from .state import Journal, atomic_file, read_regular
from .storage import ArchiveStore
from .transport import TransportError


DATA = Path("/data")
KNOWN = PUBLIC_CODES | {"paused", "ha_busy", "ha_agent_errors", "supervisor_rejected", "ha_rejected",
    "ha_auth", "ha_unavailable", "supervisor_unavailable", "create_reconciliation", "create_unknown",
    "component_failure", "actual_backup_too_large", "source_full", "unsafe_ha_settings", "local_changed",
    "local_original_unavailable", "delete_reconciliation", "insufficient_survivors", "peer_timeout",
    "clock_rollback", "expired_proof", "receiver_full", "encryption_key_changed", "invalid_acceptance",
    "invalid_reply", "invalid_message", "stale_sequence", "pair_identity_changed", "pair_binding_changed",
    "pair_state_missing", "transport_error", "protection_overdue", "local_limit", "receiver_denied",
    "operation_failed", "unpaired", "engine_stopped", "worker_stopped", "requires_standalone_receiver",
    "untrusted_provisioning"}


def code(error):
    if isinstance(error, GuardError) and str(error) in KNOWN:
        return str(error)
    from .transport import TransportError
    if isinstance(error, TransportError):
        return "transport_error"
    return "operation_failed"


def settings(role, options):
    require(role in {"source", "receiver"} and options.get("role") == role, "invalid_role")
    result = dict(options)
    for key in ("enable_creation", "enable_pruning"):
        require(type(options.get(key, False)) is bool, "invalid_settings")
        result.setdefault(key, False)
    for key, default in (("max_backup_bytes", 32 * 1024**3), ("source_reserve_bytes", 3 * 1024**3),
                         ("budget_bytes", 10**12)):
        n = result.setdefault(key, default)
        require(type(n) is int and 0 < n < 2**63, "invalid_settings")
    require(result["max_backup_bytes"] < result["budget_bytes"] and
            options.get("daily_hour", 5) == 5 and options.get("keep_local", 2) == 2, "invalid_settings")
    return result


def binding(options, journal):
    if not options.get("local_public_key"):
        return None
    for name in ("local_public_key", "peer_public_key", "instance_sha256"):
        require(re.fullmatch("[a-f0-9]{64}", options.get(name, "")), "invalid_pair")
    for name in ("source_id", "receiver_id", "pair_id", "volume_uuid"):
        require(re.fullmatch("[a-z0-9][a-z0-9_-]{0,127}", options.get(name, "")), "invalid_pair")
    require(options["local_public_key"] != options["peer_public_key"], "invalid_pair")
    epoch = journal.epoch if options["role"] == "source" else options.get("source_epoch", "")
    require(re.fullmatch("[a-f0-9]{32}", epoch), "invalid_pair")
    return dict(source_instance=options["instance_sha256"], pair_id=options["pair_id"],
                receiver_id=options["receiver_id"], volume_uuid=options["volume_uuid"], epoch=epoch)


def _report(journal, status):
    atomic_file(journal.root, "status.json", json.dumps({"state": status, "at": int(time.time())}).encode())


def _daemon(target, *args):
    t = threading.Thread(target=target, args=args, daemon=True)
    t.start()
    return t


def _stdin(events):
    while True:
        raw = sys.stdin.buffer.readline(257)
        if not raw or len(raw) > 256:
            return
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            continue
        if type(body) is dict and body.keys() == {"command"}:
            body = body["command"]
        if isinstance(body, str) and body in {"create_now", "pause", "resume", "recheck", "status"}:
            try:
                events.put_nowait(body)
            except queue.Full:
                pass


def _requests(lane, box, channel, worker, stop):
    previous = None
    previous_status = None
    while not stop.is_set():
        try:
            raw = box.read("request", lane)
            digest = hashlib.sha256(raw).digest()
            if digest != previous:
                previous = digest
                try:
                    ack = channel.respond(lane, raw, worker.handle)
                    kind = open_message(raw, channel.peer)["kind"]
                    status = {"READY": "ready", "ADMIT": "transferring", "RECEIVE": "HDD_readback",
                              "FINISH": "HDD_readback", "VERIFY": "HDD_readback",
                              "FINAL": "restore_accepted", "RELEASE": "restore_accepted"}.get(kind)
                except (OSError, ValueError, GuardError, KeyError, TypeError, TransportError) as exc:
                    reason = code(exc)
                    status = reason
                    # Denials carry no exception text. A bad signature, scope or stale
                    # sequence must not overwrite a previously published valid response.
                    if reason in {"stale_sequence", "invalid_message"}:
                        continue
                    ack = channel.deny(lane, raw, reason if reason in PUBLIC_CODES else "receiver_denied")
                box.write("ack", lane, ack)
                if lane == "job" and status and status != previous_status:
                    _report(channel.journal, status)
                    previous_status = status
        except FileNotFoundError:
            pass
        except (OSError, ValueError, GuardError, KeyError, TypeError, TransportError):
            pass
        stop.wait(0.25)


def _heartbeat(channel, stop, delay):
    if stop.wait(delay):
        return
    while not stop.is_set():
        try:
            channel.heartbeat()
        except (OSError, ValueError, GuardError, TransportError):
            pass
        stop.wait(30)


def _source_loop(worker, commands, journal, stop):
    previous = None
    first = journal.get("first_seen")
    if not first:
        first = int(time.time())
        journal.put(first_seen=first)
    while not stop.is_set():
        try:
            command = commands.get_nowait()
        except queue.Empty:
            command = None
        try:
            if command == "recheck":
                owned = [item["record"] for item in journal.get("owned")]
                if owned:
                    worker.channel.rpc("VERIFY", {"records": owned})
            status = worker.tick(manual=command == "create_now")
            issue = "local_limit" if status == "local_limit" else None
        except (OSError, ValueError, GuardError, KeyError, TypeError, TransportError) as exc:
            status = issue = code(exc)
            if status in {"transfer_pending", "ha_busy"}:
                issue = None
        if status != previous:
            _report(journal, status)
            try:
                worker.ha.status(status)
                previous = status
            except (OSError, ValueError, GuardError, TransportError):
                pass
        overdue = int(time.time()) - (journal.get("last_good") or first) > 36 * 3600
        incident = {"code": issue, "overdue": overdue} if issue or overdue else None
        if incident != journal.get("incident"):
            try:
                worker.ha.notify(issue, overdue=overdue)
                journal.put(incident=incident)
            except (OSError, ValueError, GuardError, TransportError):
                pass
        stop.wait(5)


def _scrub_loop(worker, requested, stop):
    while not stop.is_set():
        force = requested.is_set()
        requested.clear()
        try:
            worker.scrub(int(time.time()), force)
        except (OSError, ValueError, GuardError, TransportError):
            pass
        stop.wait(10)


def _monitor_pending(worker, journal, stop):
    while not stop.wait(5):
        pending = journal.get("pending")
        if pending is not None:
            try:
                worker.validate_pending(pending)
            except (OSError, ValueError, GuardError, KeyError, TypeError, TransportError):
                # RPC polling observes the block; the source loop reports the cause.
                pass


def _supervise(launcher, journal, stop, threads, commands, work, scrub, receiver, transport):
    while not stop.wait(0.2):
        require(launcher.poll() is None, "engine_stopped")
        require(all(t.is_alive() for t in threads), "worker_stopped")
        try:
            command = commands.get_nowait()
        except queue.Empty:
            continue
        if command in {"pause", "resume"}:
            journal.put(paused=command == "pause")
            transport.set_block("operator", command == "pause")
        elif command == "status":
            print(read_regular(journal.root / "status.json", 1024).decode(), flush=True)
        elif receiver and command == "recheck":
            scrub.set()
        elif not receiver:
            try:
                work.put_nowait(command)
            except queue.Full:
                pass


def run(role):
    require(sys.platform == "linux" and os.getpid() == 1, "requires_pid_one")
    require(threading.active_count() == 1 and os.geteuid() == 0, "invalid_bootstrap")
    import fcntl
    fd = os.open(DATA, os.O_NOFOLLOW | os.O_DIRECTORY | os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise GuardError("worker_already_running") from None
        _serve(role)
    finally:
        os.close(fd)


def _serve(role):
    receiver = role == "receiver"
    require(not receiver or not {"SUPERVISOR_TOKEN", "HASSIO_TOKEN"}.intersection(os.environ),
            "requires_standalone_receiver")
    options = settings(role, json.loads(read_regular(DATA / "options.json", 65536)))
    provision = {}
    try:
        provision = trusted_json(DATA / "provision.json")
    except FileNotFoundError:
        require(not receiver, "untrusted_provisioning")
    if receiver:
        root, jail = receiver_paths(DATA, provision)
    else:
        jail = source_layout(options["source_id"])
        require(jail.is_absolute() and jail == jail.resolve(strict=True), "invalid_bootstrap")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    launcher = SyncthingLauncher(jail)
    with ExitStack() as stack:
        stack.callback(launcher.stop)
        volume = None
        if receiver:
            require(provision["archive_uuid"] == options.get("volume_uuid") or
                    not options.get("local_public_key"), "volume_unavailable")
            volume = Volume(root, jail, provision["archive_uuid"], provision.get("staging_uuid"),
                            provision.get("staging_dev"), provision["staging_total_bytes"])
            stack.callback(volume.close)
        device = launcher.generate_identity()
        os.seteuid(CONTROLLER_UID)
        try:
            journal = stack.enter_context(Journal(DATA / "private", options.get("local_public_key", "")))
            scope = binding(options, journal)
            if scope is not None:
                identity = {k: options[k] for k in ("source_id", "local_device_id", "peer_device_id",
                                                     "local_public_key", "peer_public_key", "role")}
                require(journal.get("transport") in (None, identity), "pair_binding_changed")
                if journal.get("transport") is None:
                    journal.put(transport=identity)
        finally:
            os.seteuid(0)
        recovery = {"schema": 1, "role": role, "local_public_key": journal.signer.public_key,
                    "device_id": device, "epoch": journal.epoch}
        atomic_file(DATA, "recovery.json", json.dumps(recovery).encode(), mode=0o644)
        if scope is None:
            drop_controller_privileges()
            _report(journal, "unpaired")
            print(json.dumps(recovery), flush=True)
            while not stop.wait(1):
                pass
            return
        src = options["source_id"]
        require(device == options.get("local_device_id"), "pair_identity_changed")
        api = launcher.start(options["peer_device_id"], options["peer_address"], role,
                             secrets.token_hex(32), "/" + src, pair_id=scope["pair_id"])
        drop_controller_privileges()
        transport = Transport(api, scope["pair_id"])
        transport.set_block("operator", journal.get("paused"))
        box = Mailbox(jail / src, transport, options["peer_public_key"], stop)
        stack.callback(box.close)
        stack.callback(stop.set)
        commands, work = queue.Queue(16), queue.Queue(8)
        scrub = threading.Event()
        _report(journal, "starting")
        threads = []
        if receiver:
            volume()
            store = ArchiveStore(root, src, scope["source_instance"], options["budget_bytes"],
                                 max(50_000_000_000, (options["budget_bytes"] + 19) // 20),
                                 staging_identity=volume.staging_identity, recover_pruning=False)
            accepted = Acceptance(DATA / "acceptance.json", scope["source_instance"],
                                  lambda: provision.get("key_sha256"), journal)
            policy = accepted if options["enable_pruning"] else lambda _: None
            worker = ReceiverWorker(journal, store, volume, transport, options["max_backup_bytes"], policy)
            channel = ReceiverChannel(journal, scope, options["peer_public_key"])
            threads.extend(_daemon(_requests, lane, box, channel, worker, stop) for lane in ("lease", "job"))
            threads.append(_daemon(_scrub_loop, worker, scrub, stop))
        else:
            local = LocalAPI(os.environ["SUPERVISOR_TOKEN"])
            ha = HomeAssistant(local.ws, local.http)
            channel = SourceChannel(journal, scope, options["peer_public_key"], box.exchange)
            def current_job_grant():
                transport.require_unblocked()
                return channel.current()
            box.check_job_grant = current_job_grant
            accepted = Acceptance(DATA / "acceptance.json", scope["source_instance"],
                                  lambda: hashlib.sha256(ha.config().encode()).hexdigest(), journal)
            blobs = SourceFiles(journal, jail / src / "incoming", Path("/backup"), local.download,
                                transport, options["source_reserve_bytes"])
            worker = SourceWorker(journal, ha, channel, blobs, instance=scope["source_instance"],
                                  max_bytes=options["max_backup_bytes"], creation=options["enable_creation"],
                                  pruning=options["enable_pruning"], acceptance=accepted, halted=stop.is_set)
            delay = 181 if journal.get("sent")["lease"] else 0
            threads.extend((_daemon(_heartbeat, channel, stop, delay), _daemon(_monitor_pending, worker, journal, stop),
                            _daemon(_source_loop, worker, work, journal, stop)))
        _daemon(_stdin, commands)
        _supervise(launcher, journal, stop, threads, commands, work, scrub, receiver, transport)


if __name__ == "__main__":
    try:
        require(len(sys.argv) <= 2, "invalid_role")
        run(sys.argv[1] if len(sys.argv) == 2 else os.environ.get("GUARD_ROLE"))
    except Exception as error:
        print("Backup Guard stopped: " + code(error), file=sys.stderr, flush=True)
        sys.exit(70)
