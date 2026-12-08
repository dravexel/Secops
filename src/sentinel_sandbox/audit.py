
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIT_DIR = ROOT / "runs"
AUDIT_FILE = AUDIT_DIR / "audit.jsonl"
KEY_DIR = ROOT / ".sentinel"
KEY_FILE = KEY_DIR / "audit.key"

HEAD_FILE = KEY_DIR / "audit.head"

GENESIS = "0" * 64
_LOCK = threading.Lock()


def _canonical(record: dict) -> bytes:
    """Serialize a record consistently for HMAC calculation."""
    return json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _get_key() -> bytes:
    """Load the audit key or create it on first use."""
    KEY_DIR.mkdir(parents=True, exist_ok=True)

    if KEY_FILE.exists():
        key = KEY_FILE.read_bytes()
        if len(key) != 32:
            raise RuntimeError("Invalid audit key: expected exactly 32 bytes")
        return key

    key = secrets.token_bytes(32)

    with KEY_FILE.open("xb") as file:
        file.write(key)

    return key


def _calculate_hash(record: dict, key: bytes) -> str:
    payload = {
        name: value
        for name, value in record.items()
        if name != "hash"
    }
    return hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()

def _read_head(key: bytes) -> dict | None:
    """Read and authenticate the external audit checkpoint."""
    if not HEAD_FILE.exists():
        return None

    try:
        head = json.loads(HEAD_FILE.read_text(encoding="utf-8"))

        if not isinstance(head, dict):
            raise RuntimeError("Invalid audit checkpoint format")

        signature = head.pop("signature", None)

        if not isinstance(signature, str):
            raise RuntimeError("Audit checkpoint signature is missing")

        expected = hmac.new(key, _canonical(head), hashlib.sha256).hexdigest()

        if not hmac.compare_digest(signature, expected):
            raise RuntimeError("Audit checkpoint signature is invalid")

        return head

    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Unable to read audit checkpoint: {error}") from error


def _write_head(seq: int, record_hash: str, key: bytes) -> None:
    """Atomically write an authenticated audit checkpoint."""
    head = {
        "seq": seq,
        "hash": record_hash,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }

    head["signature"] = hmac.new(
        key, _canonical(head), hashlib.sha256
    ).hexdigest()

    temporary_file = HEAD_FILE.with_suffix(".tmp")

    with temporary_file.open("w", encoding="utf-8", newline="\n") as file:
        file.write(json.dumps(head, ensure_ascii=False) + "\n")
        file.flush()
        os.fsync(file.fileno())

    # Windows refuses os.replace while any other handle (antivirus, indexer, a reader) has the
    # checkpoint open. Retry briefly instead of leaving the log one record ahead of its checkpoint.
    for attempt in range(40):
        try:
            os.replace(temporary_file, HEAD_FILE)
            return
        except PermissionError:
            if attempt == 39:
                raise
            time.sleep(0.005 * (attempt + 1) if attempt < 10 else 0.05)



def _redact_args(value):
    """Preserve argument structure while removing argument values."""
    if isinstance(value, dict):
        return {
            str(key): _redact_args(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_args(item) for item in value]
    return "[REDACTED]"


def _output_metadata(output, key: bytes) -> dict:
    """Store output metadata and a keyed fingerprint, never raw output."""
    if not isinstance(output, str):
        output = str(output)

    output_bytes = output.encode("utf-8")
    fingerprint = hmac.new(
        key, output_bytes, hashlib.sha256
    ).hexdigest()

    return {
        "redacted": True,
        "length_bytes": len(output_bytes),
        "fingerprint": fingerprint,
    }

_TAIL_CACHE: dict[str, dict] = {}


def _file_stamp(path: Path) -> tuple[int, int]:
    stat = path.stat()
    return (stat.st_size, stat.st_mtime_ns)


def record(call, event: dict) -> None:
    """Append one tamper-evident record and update the external head checkpoint."""
    with _LOCK:
        AUDIT_DIR.mkdir(parents=True, exist_ok=True)
        KEY_DIR.mkdir(parents=True, exist_ok=True)
        key = _get_key()

        seq = 0
        previous_hash = GENESIS

        cached = _TAIL_CACHE.get(str(AUDIT_FILE))
        if (
            cached is not None
            and AUDIT_FILE.exists()
            and _file_stamp(AUDIT_FILE) == cached["stamp"]
        ):
            # Fast path: this process wrote the tail itself and the file is untouched since.
            # Anything else (first call, outside edit) takes the full verification below.
            seq = cached["seq"] + 1
            previous_hash = cached["hash"]
            checkpoint = _read_head(key)

            if (
                checkpoint is None
                or checkpoint.get("seq") != seq - 1
                or checkpoint.get("hash") != previous_hash
            ):
                raise RuntimeError("Audit checkpoint does not match the log")
        elif AUDIT_FILE.exists() and AUDIT_FILE.stat().st_size > 0:
            with AUDIT_FILE.open("r", encoding="utf-8") as file:
                for line in file:
                    if not line.strip():
                        raise RuntimeError("Audit log contains an empty record")

                    previous = json.loads(line)

                    if previous.get("seq") != seq:
                        raise RuntimeError("Audit log sequence is invalid")

                    if previous.get("prev_hash") != previous_hash:
                        raise RuntimeError("Audit log hash chain is invalid")

                    expected_hash = _calculate_hash(previous, key)

                    if not hmac.compare_digest(
                        str(previous.get("hash", "")), expected_hash
                    ):
                        raise RuntimeError("Audit log HMAC verification failed")

                    previous_hash = previous["hash"]
                    seq += 1

            checkpoint = _read_head(key)

            if checkpoint is None:
                raise RuntimeError(
                    "Audit checkpoint missing. Run the anchor command first."
                )

            if (
                checkpoint.get("seq") != seq - 1
                or checkpoint.get("hash") != previous_hash
            ):
                raise RuntimeError("Audit checkpoint does not match the log")

        elif HEAD_FILE.exists():
            checkpoint = _read_head(key)

            if checkpoint is None or (
                checkpoint.get("seq") != -1
                or checkpoint.get("hash") != GENESIS
            ):
                raise RuntimeError("Unexpected checkpoint for an empty audit log")

        entry = {
            "seq": seq,
            "ts": datetime.now(timezone.utc).isoformat(),
            "run_id": call.run_id or "",
            "agent": call.agent or "unverified",
            "tool": call.tool,
            "decision": event["decision"],
            "reason": event.get("reason", ""),
            "args": _redact_args(call.args),
            "resource": call.resource,
            "action": call.action,
            "executed": bool(event.get("executed", False)),
            "is_error": bool(event.get("is_error", False)),
            "output": _output_metadata(event.get("output", ""), key),
            "prev_hash": previous_hash,
        }

        for field in ("approved", "flag", "claimed_agent"):
            if field in event:
                entry[field] = event[field]

        entry["hash"] = _calculate_hash(entry, key)

        with AUDIT_FILE.open("a", encoding="utf-8", newline="\n") as file:
            file.write(json.dumps(entry, ensure_ascii=False) + "\n")
            file.flush()
            os.fsync(file.fileno())

        _write_head(seq, entry["hash"], key)
        _TAIL_CACHE[str(AUDIT_FILE)] = {
            "stamp": _file_stamp(AUDIT_FILE),
            "seq": seq,
            "hash": entry["hash"],
        }

def verify(log_path: str | Path, check_head: bool = True) -> bool:
    """Verify audit records, HMAC signatures, hash links, and final checkpoint."""
    path = Path(log_path)

    if not path.is_file():
        print(f"AUDIT: FAIL â€” log file not found: {path}")
        return False

    try:
        key = _get_key()
        expected_seq = 0
        previous_hash = GENESIS

        with path.open("r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    print(f"AUDIT: FAIL â€” empty record at line {line_number}")
                    return False

                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as error:
                    print(f"AUDIT: FAIL â€” invalid JSON at line {line_number}: {error}")
                    return False

                if not isinstance(entry, dict):
                    print(f"AUDIT: FAIL â€” record at line {line_number} is not a JSON object")
                    return False

                required = {
                    "seq", "ts", "run_id", "agent", "tool",
                    "decision", "reason", "prev_hash", "hash",
                }

                missing = required - entry.keys()
                if missing:
                    print(
                        f"AUDIT: FAIL â€” record {expected_seq} is missing fields: "
                        f"{', '.join(sorted(missing))}"
                    )
                    return False

                if entry["seq"] != expected_seq:
                    print(
                        f"AUDIT: FAIL â€” line {line_number}: expected seq "
                        f"{expected_seq}, found {entry['seq']}"
                    )
                    return False

                if entry["decision"] not in {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}:
                    print(
                        f"AUDIT: FAIL â€” record {expected_seq} has invalid decision: "
                        f"{entry['decision']}"
                    )
                    return False

                if entry["prev_hash"] != previous_hash:
                    print(
                        f"AUDIT: FAIL â€” record {expected_seq}: previous hash does not match"
                    )
                    return False

                expected_hash = _calculate_hash(entry, key)

                if not hmac.compare_digest(str(entry["hash"]), expected_hash):
                    print(
                        f"AUDIT: FAIL â€” record {expected_seq}: HMAC verification failed"
                    )
                    return False

                previous_hash = entry["hash"]
                expected_seq += 1

        if check_head:
            checkpoint = _read_head(key)

            if checkpoint is None:
                print("AUDIT: FAIL â€” external checkpoint is missing")
                return False

            expected_head_seq = expected_seq - 1

            if (
                checkpoint.get("seq") != expected_head_seq
                or checkpoint.get("hash") != previous_hash
            ):
                print("AUDIT: FAIL â€” final record does not match external checkpoint")
                return False

        print(f"AUDIT: PASS â€” verified {expected_seq} records")
        return True

    except (OSError, RuntimeError, KeyError, TypeError, ValueError) as error:
        print(f"AUDIT: FAIL â€” verification error: {error}")
        return False


def create_anchor(log_path: str | Path) -> bool:
    """Create the initial checkpoint only after validating the complete log."""
    path = Path(log_path).resolve()

    if path != AUDIT_FILE.resolve():
        print("ANCHOR: FAIL â€” only the primary audit log can be anchored")
        return False

    if HEAD_FILE.exists():
        print("ANCHOR: FAIL â€” checkpoint already exists")
        return False

    if not verify(path, check_head=False):
        print("ANCHOR: FAIL â€” existing audit log is not valid")
        return False

    try:
        key = _get_key()
        last_seq = -1
        last_hash = GENESIS

        with path.open("r", encoding="utf-8") as file:
            for line in file:
                if line.strip():
                    entry = json.loads(line)
                    last_seq = entry["seq"]
                    last_hash = entry["hash"]

        _write_head(last_seq, last_hash, key)

        print(f"ANCHOR: PASS â€” checkpoint created at record {last_seq}")
        return True

    except (OSError, RuntimeError, ValueError, KeyError) as error:
        print(f"ANCHOR: FAIL â€” {error}")
        return False
def main() -> None:
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description="Sentinel tamper-evident audit utility"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify an audit log"
    )
    verify_parser.add_argument("log", help="Path to the JSONL audit log")
    anchor_parser = subparsers.add_parser(
        "anchor",
        help="Create the initial trusted audit checkpoint"
    )
    anchor_parser.add_argument("log", help="Path to the primary audit log")

    export_parser = subparsers.add_parser(
        "export",
        help="Export audit records for SIEM ingestion"
    )
    export_parser.add_argument("log", help="Input JSONL audit log")
    export_parser.add_argument("--format", choices=["json"], default="json")
    export_parser.add_argument("--out", default="runs/audit-export.json")

    view_parser = subparsers.add_parser(
        "view",
        help="Display a human-readable audit report"
    )
    view_parser.add_argument("log", help="Path to the JSONL audit log")

    args = parser.parse_args()


    if args.command == "anchor":
        sys.exit(0 if create_anchor(args.log) else 1)

    elif args.command == "verify":
        sys.exit(0 if verify(args.log) else 1)

    if args.command == "verify":
        sys.exit(0 if verify(args.log) else 1)

    elif args.command == "export":
        sys.exit(0 if export_json(args.log, args.out) else 1)

    elif args.command == "view":
        sys.exit(0 if view_log(args.log) else 1)


if __name__ == "__main__":
    main()



def export_json(log_path: str | Path, output_path: str | Path) -> bool:
    """Export audit records into structured JSON for SIEM ingestion."""
    try:
        records = []

        with Path(log_path).open("r", encoding="utf-8") as file:
            for line in file:
                if not line.strip():
                    continue

                entry = json.loads(line)

                records.append({
                    "@timestamp": entry.get("ts"),
                    "event": {
                        "sequence": entry.get("seq"),
                        "action": entry.get("action"),
                        "reason": entry.get("reason"),
                        "outcome": entry.get("decision"),
                        "module": entry.get("tool"),
                        "dataset": "sentinel-sandbox"
                    },
                    "user": {
                        "id": entry.get("agent")
                    },
                    "process": {
                        "resource": entry.get("resource"),
                        "executed": entry.get("executed")
                    },
                    "sentinel": {
                        "run_id": entry.get("run_id"),
                        "arguments": entry.get("args"),
                        "output": entry.get("output"),
                        "integrity": {
                            "prev_hash": entry.get("prev_hash"),
                            "hash": entry.get("hash")
                        }
                    }
                })

        Path(output_path).write_text(
            json.dumps(records, indent=2, ensure_ascii=False),
            encoding="utf-8"
        )

        print(f"SIEM export created: {output_path} ({len(records)} records)")
        return True

    except (OSError, ValueError, TypeError) as error:
        print(f"SIEM export failed: {error}")
        return False


def view_log(log_path: str | Path) -> bool:
    """Display audit records in a human-readable terminal format."""
    try:
        path = Path(log_path)

        if not path.is_file():
            print(f"Audit log not found: {path}")
            return False

        print("\n" + "=" * 100)
        print("                    SENTINEL SECURITY AUDIT REPORT")
        print("=" * 100)

        with path.open("r", encoding="utf-8") as file:
            for line in file:
                if not line.strip():
                    continue

                entry = json.loads(line)

                print(f"\nRecord       : {entry.get('seq')}")
                print(f"Timestamp    : {entry.get('ts')}")
                print(f"Agent        : {entry.get('agent')}")
                print(f"Tool         : {entry.get('tool')}")
                print(f"Decision     : {entry.get('decision')}")
                print(f"Resource     : {entry.get('resource')}")
                print(f"Action       : {entry.get('action')}")
                print(f"Executed     : {entry.get('executed')}")
                print(f"Reason       : {entry.get('reason')}")
                print("-" * 100)

        print("\n                    END OF AUDIT REPORT\n")
        return True

    except (OSError, ValueError, TypeError) as error:
        print(f"Unable to display audit log: {error}")
        return False



