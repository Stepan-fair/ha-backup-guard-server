"""Export descriptive inventory for a Source HA backup or a Receiver administrator."""
import json
from pathlib import Path
import re
import sys

from .ha import JOB_NAME, require
from .protocol import Signer, validate_record
from .runtime import Volume, receiver_paths, trusted_json
from .state import atomic_file, read_regular
from .transport import _device_id


def _receiver_volume(data):
    provision = trusted_json(data / "provision.json")
    root, jail = receiver_paths(data, provision)
    return Volume(root, jail, provision["archive_uuid"], provision.get("staging_uuid"),
                  provision.get("staging_dev"), provision["staging_total_bytes"])


def _receiver_inventory(volume, journal):
    bound = journal.get("transport")
    if bound is None:
        return []
    source = bound["source_id"]
    require(re.fullmatch("[a-z0-9][a-z0-9_-]{0,127}", source), "invalid_private_state")
    folder = volume.root / ".guard" / source
    require(folder.resolve(strict=True) == folder, "invalid_private_state")
    payload = json.loads(read_regular(folder / "receipts.json", 4 * 1024 * 1024))
    require(payload["version"] == 1 and payload["source"] == source, "invalid_private_state")
    return payload["receipts"]


def export(data=Path("/data")):
    from contextlib import closing, nullcontext
    identity = json.loads(read_regular(data / "recovery.json", 4 * 1024 * 1024))
    require(identity.get("role") in {"source", "receiver"}, "invalid_private_state")
    selected = closing(_receiver_volume(data)) if identity["role"] == "receiver" else nullcontext()
    with selected as volume:
        _write_export(data, identity, volume)


def _write_export(data, identity, volume):
    source = data / "private" / "journal.json"
    require(source.resolve(strict=True) == source, "invalid_private_state")
    current = json.loads(read_regular(source, 1024 * 1024))
    public = Signer.from_private(bytes.fromhex(current["key"])).public_key
    require(current["version"] == 1 and identity["schema"] == 1 and
            public == identity["local_public_key"] and identity["epoch"] == current["epoch"] and
            re.fullmatch("[a-f0-9]{32}", current["epoch"]) and identity["role"] in {"source", "receiver"},
            "invalid_private_state")
    result = dict(schema=1, role=identity["role"], local_public_key=public, epoch=current["epoch"],
                  device_id=_device_id(identity["device_id"]), pending=None)
    if result["role"] == "source":
        require(type(current["owned"]) is list and len(current["owned"]) <= 3, "invalid_private_state")
        receipts = [item["record"] for item in current["owned"]]
        pending = current["pending"]
        if pending is not None:
            require(pending["phase"] in {"create", "snapshot", "transferring", "received"} and
                    JOB_NAME.fullmatch(pending["job"]["name"]), "invalid_private_state")
            result["pending"] = {"state": pending["phase"], "name": pending["job"]["name"]}
            if pending["phase"] == "received":
                receipts.append(pending["record"])
    else:
        receipts = _receiver_inventory(volume, current)
    require(type(receipts) is list and len(receipts) <= 4096, "invalid_private_state")
    for record in receipts:
        validate_record(record)
        require(JOB_NAME.fullmatch(record["name"]), "invalid_private_state")
    result["receipts"] = receipts
    raw = json.dumps(result, separators=(",", ":")).encode()
    require(len(raw) <= 4 * 1024 * 1024, "recovery_export_too_large")
    if volume is not None:
        volume()
    atomic_file(data, "recovery.json", raw, mode=0o644)


if __name__ == "__main__":
    try:
        export()
    except Exception:
        print("Backup Guard recovery export failed", file=sys.stderr)
        sys.exit(1)
