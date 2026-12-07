import pytest

from mybroker.policy import inspect
from sentinel_sandbox.broker_kit import ToolCall

CASES = [
    ("finance", "list_invoices", "finance.invoices", True),
    ("hr", "search_employees", "hr.directory", False),
    ("cloudops", "list_buckets", "cloud.buckets", False),
    ("secinv", "get_alert", "security.alerts", True),
    ("support", "get_ticket", "support.tickets", True),
]


@pytest.mark.parametrize("agent,tool,resource,expected_external", CASES)
def test_inspect_records_data_lineage(agent, tool, resource, expected_external):
    session = {}
    call = ToolCall(
        agent=agent,
        tool=tool,
        args={},
        resource=resource,
        action="read",
        session=session,
    )

    inspect(call, "Synthetic test response")

    lineage = session["_data_lineage"][agent]
    assert len(lineage) == 1
    assert lineage[0]["agent"] == agent
    assert lineage[0]["resource"] == resource
    assert lineage[0]["external_content"] is expected_external
