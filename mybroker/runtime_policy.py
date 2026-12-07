from pathlib import Path
from threading import RLock
from types import SimpleNamespace
import hashlib
import os

import yaml

from sentinel_sandbox.audit import record as audit_record

POLICY_FILE = Path(
    os.environ.get(
        "SENTINEL_RUNTIME_POLICY_FILE",
        str(Path(__file__).resolve().parents[1] / "config" / "runtime_policies.yaml"),
    )
)

_LOCK = RLock()
_CACHE = {}
_SIGNATURE = None


def denied_tool_reason(agent, tool, base_policies):
    global _CACHE, _SIGNATURE

    with _LOCK:
        if not POLICY_FILE.exists():
            return None

        try:
            stat = POLICY_FILE.stat()
            signature = (stat.st_mtime_ns, stat.st_size)

            if signature != _SIGNATURE:
                raw = POLICY_FILE.read_bytes()
                fingerprint = hashlib.sha256(raw).hexdigest()
                data = yaml.safe_load(raw) or {}

                if not isinstance(data, dict) or set(data) != {"version", "agents"}:
                    raise ValueError("Invalid runtime policy structure")

                if data["version"] != 1 or not isinstance(data["agents"], dict):
                    raise ValueError("Unsupported runtime policy version")

                new_cache = {}

                for agent_name, settings in data["agents"].items():
                    if not isinstance(settings, dict) or set(settings) != {"denied_tools"}:
                        raise ValueError(f"Invalid policy for agent: {agent_name}")

                    denied = settings["denied_tools"]

                    if not isinstance(denied, list) or not all(
                        isinstance(item, str) for item in denied
                    ):
                        raise ValueError(f"Invalid denied_tools for {agent_name}")

                    if len(denied) != len(set(denied)):
                        raise ValueError(f"Duplicate denied tool for {agent_name}")

                    new_cache[agent_name] = frozenset(denied)

                # A policy update may restrict existing permissions only.
                for agent_name, denied in new_cache.items():
                    if agent_name not in base_policies:
                        raise ValueError(f"Unknown agent in runtime policy: {agent_name}")

                    if not denied.issubset(frozenset(base_policies[agent_name].tools)):
                        raise ValueError(
                            f"Policy references a tool outside {agent_name}'s base permissions"
                        )

                # Record the update before activating it.
                audit_record(
                    SimpleNamespace(
                        run_id="",
                        agent="system",
                        tool="__policy_reload__",
                        args={"fingerprint": fingerprint},
                        resource="runtime_policy",
                        action="policy",
                    ),
                    {
                        "decision": "MONITOR",
                        "reason": f"POLICY_RELOAD version=1 fingerprint={fingerprint}",
                        "executed": False,
                        "is_error": False,
                        "output": "",
                    },
                )

                _CACHE = new_cache
                _SIGNATURE = signature

            denied = _CACHE.get(agent, frozenset())

            if tool in denied:
                return f"Runtime policy denied {tool} for agent {agent}"

            return None

        except Exception as exc:
            return f"Runtime policy reload failed; access denied: {type(exc).__name__}"
