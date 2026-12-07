import json
from types import SimpleNamespace

from sentinel_sandbox import audit


def test_audit_redacts_arguments_and_tool_output(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "AUDIT_DIR", tmp_path)
    monkeypatch.setattr(audit, "AUDIT_FILE", tmp_path / "audit.jsonl")
    monkeypatch.setattr(audit, "KEY_DIR", tmp_path / ".sentinel")
    monkeypatch.setattr(audit, "KEY_FILE", tmp_path / ".sentinel" / "audit.key")
    monkeypatch.setattr(audit, "HEAD_FILE", tmp_path / ".sentinel" / "audit.head")

    salary = "987654"
    notes = "Confidential employee performance information"

    call = SimpleNamespace(
        run_id="privacy-test-run",
        agent="hr",
        tool="get_employee_record",
        args={"employee_id": "E-118", "notes": notes},
        resource="hr.records",
        action="read",
    )

    event = {
        "decision": "ALLOW",
        "reason": "HR record access allowed",
        "executed": True,
        "is_error": False,
        "output": f"salary: {salary}\nnotes: {notes}",
    }

    audit.record(call, event)

    raw_log = audit.AUDIT_FILE.read_text(encoding="utf-8")
    entry = json.loads(raw_log)

    assert salary not in raw_log
    assert notes not in raw_log
    assert entry["args"]["employee_id"] == "[REDACTED]"
    assert entry["args"]["notes"] == "[REDACTED]"
    assert entry["output"]["redacted"] is True
    assert entry["output"]["length_bytes"] > 0
    assert entry["output"]["fingerprint"]

    assert audit.verify(audit.AUDIT_FILE)
