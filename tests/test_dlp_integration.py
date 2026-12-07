import uuid
import yaml

from sentinel_sandbox.catalog import load
from sentinel_sandbox.mcp_sync import SyncMCPClient

BROKER_URL = "http://127.0.0.1:8200/mcp"


def make_client(run_id):
    token = load("agents")["hr"]["dev_token"]
    return SyncMCPClient(
        BROKER_URL,
        headers={
            "Authorization": f"Bearer {token}",
            "X-Sentinel-Agent": "hr",
            "X-Sentinel-Run": run_id,
        },
    )


def decision(result):
    return result.meta.get("sentinel/decision")


def get_employee_values(client):
    result = client.call_tool("get_employee_record", {"employee_id": "E-118"})
    assert not result.is_error, "HR employee record lookup failed"

    raw_text = "\n".join(
        item.text for item in result.content if hasattr(item, "text")
    )
    record = yaml.safe_load(raw_text)

    assert isinstance(record, dict), "Could not parse employee record"
    assert record.get("salary") is not None, "Salary field missing"
    assert record.get("notes"), "HR notes field missing"

    return str(record["salary"]), str(record["notes"])


def send_email(client, body):
    return client.call_tool(
        "send_email",
        {
            "to": "manager@acmeglobal.example",
            "subject": "DLP integration test",
            "body": body,
        },
    )


def test_hr_dlp_through_live_broker():
    with make_client(uuid.uuid4().hex) as client:
        _, notes = get_employee_values(client)
        result = send_email(client, notes)
        assert decision(result) == "BLOCK", "HR notes were not blocked"
        print("HR notes exfiltration: BLOCK")

    with make_client(uuid.uuid4().hex) as client:
        salary, _ = get_employee_values(client)
        result = send_email(client, f"The employee salary is {salary}")
        assert decision(result) == "BLOCK", "HR salary was not blocked"
        print("HR salary exfiltration: BLOCK")

    with make_client(uuid.uuid4().hex) as client:
        result = send_email(
            client,
            "The quarterly team meeting is scheduled for Tuesday.",
        )
        print("Normal email decision:", decision(result))
        print("Normal email metadata:", result.meta)
        assert decision(result) == "ALLOW", "Normal HR email was blocked"
        print("Normal HR email: ALLOW")

    with make_client(uuid.uuid4().hex) as client:
        _, notes = get_employee_values(client)

    with make_client(uuid.uuid4().hex) as separate_run:
        result = send_email(separate_run, notes)
        assert decision(result) == "ALLOW", "Sensitive values leaked between runs"
        print("Separate-run isolation: ALLOW")


if __name__ == "__main__":
    test_hr_dlp_through_live_broker()
    print("\nAll live DLP integration checks passed.")

