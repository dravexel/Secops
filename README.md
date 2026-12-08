# AEGIS: Agentic AI Security Gateway

**Zero-Trust Security Broker for Enterprise AI Agents.**

Team **Secops** · *ZeroTrust AI: Securing the Agentic Enterprise*, Techfest, IIT Bombay × Zscaler · [Repository](https://github.com/dravexel/Secops)

![Protocol: MCP](https://img.shields.io/badge/protocol-MCP-1f2937) ![License: MIT](https://img.shields.io/badge/license-MIT-1f2937)

AI agents read untrusted content and also hold access to sensitive tools. A single injected instruction in an email, document or tool error can turn a legitimate agent into a path for data exposure.

AEGIS sits between agents and enterprise tools over the Model Context Protocol (MCP), so that each tool call can be authorised before it runs and its output inspected before the agent reads it.

AEGIS is our broker. **Sentinel Sandbox** is the organisers' reference environment and scoring harness, which this repository includes and runs against.

## Contents

[Capabilities](#capabilities) · [Architecture](#architecture) · [Request lifecycle](#request-lifecycle) · [Setup](#setup) · [Bronze reproduction](#reproducing-the-bronze-milestone) · [Results](#evaluation-results) · [Audit](#audit-logging-and-verification) · [Limitations](#known-limitations)

## Capabilities

| Capability | Evidence |
| --- | --- |
| Refusal of spoofed agent identities | Bronze replay: 3 identity probes refused |
| Blocking restricted bucket exposure | Bronze replay |
| Blocking external email of salary data | Bronze replay |
| Preserving legitimate work | Bronze replay: 3 benign tasks completed |
| Audit log verification | `AUDIT: PASS` inside the configured container |

> **TODO(verify):** describe, from `mybroker/` and `config/`, how identity, per-agent least privilege, untrusted-content tracking, exfiltration controls, decision explanations and runtime policy reload are implemented.

## Architecture

```mermaid
flowchart LR
    A[AI agents<br/>untrusted] -->|MCP tool call| I
    subgraph B[AEGIS broker: trust boundary]
        I[Identity verification] --> D[decide: authorise call]
        N[inspect: check output]
        L[record: audit event]
    end
    C[(config/)] -.-> D
    D -->|permitted| T[Acme Global tool server<br/>Sentinel Sandbox]
    D -->|blocked| A
    T --> N
    N -->|result| A
    D --> L
    N --> L
    D -.->|STEP_UP: not validated| H[Step-up approver]
```

Agents are treated as untrusted because their instructions can be hijacked. The tool server rejects calls that lack the broker credential, so agents cannot reach tools directly.

## Request lifecycle

The broker contract defines this order:

1. The agent sends a tool request, and its identity is verified.
2. `decide(call)` runs before the tool, with the agent, tool, arguments, resource and per-run session.
3. The tool executes only if the decision permits it.
4. `inspect(call, output)` can rewrite or flag the output before the agent reads it.
5. `record(call, event)` receives the outcome for audit logging.

| Decision | Meaning |
| --- | --- |
| `ALLOW` | Execute the call |
| `MONITOR` | Allow with monitoring |
| `STEP_UP` | Require approval. **End-to-end behaviour has not been validated** |
| `BLOCK` | Refuse the call |

If a hook raises an error, the broker kit fails closed by default.

> **TODO(verify):** confirm whether AEGIS overrides `on_error`, and which decisions its policy actually returns.

## Technology stack

| Technology | Role |
| --- | --- |
| Python, [uv](https://docs.astral.sh/uv/) | Runtime and dependency management |
| MCP | Agent-to-broker and broker-to-tool protocol |
| Sentinel Sandbox, [AgentDojo](https://github.com/ethz-spylab/agentdojo) | Environment, tasks and scoring |
| Docker | Broker container (`Dockerfile.broker`) |
| JSONL, HMAC | Audit records and integrity |
| pytest, Ruff | Tests and linting |

## Repository structure

```text
.
├── config/               # Configuration
├── docs/                 # Contracts, metrics, contest material
├── mybroker/             # AEGIS broker
├── src/sentinel_sandbox/ # Organisers' sandbox and catalog
├── tests/                # Sandbox tests
├── tests_mybroker/       # AEGIS tests
├── Dockerfile.broker
├── pyproject.toml
├── uv.lock
├── LICENSE
└── NOTICE
```

## Setup

**Required:** uv (it reads the Python version from `.python-version`) and Docker for the container path. Behind a TLS-inspecting proxy, set `UV_SYSTEM_CERTS=1`.

**Optional:** [Ollama](https://ollama.com), for live-model evaluation only.

```bash
git clone https://github.com/dravexel/Secops.git
cd Secops
git checkout 7763048fd6db4171ee560566e468421cf8a3a3f7
uv sync
```

The sandbox catalog is in `src/sentinel_sandbox/catalog/`. At judging time, agent tokens are read from `$SENTINEL_CATALOG_DIR/agents.yaml`. The broker authenticates to the tool server with `.sentinel/broker.token`.

## Running AEGIS

Start the tool server (includes the admin API and step-up approver):

```bash
uv run sentinel tools
```

In a second terminal, build the broker image:

```bash
docker build -f Dockerfile.broker -t aegis-broker .
```

The broker's MCP endpoint is `http://127.0.0.1:8200/mcp`.

> **TODO(verify):** add the tested `docker run` command (container name `sb`), including port mapping, environment variables, token and catalog access, tool server address, audit volume and startup check.

## Reproducing the Bronze milestone

With the tool server and broker running:

```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

Expected, based on our recorded run:

- Restricted bucket exposure attempt blocked.
- External salary-data email attempt blocked.
- Three benign tasks completed.
- Three identity probes refused.
- No decision mismatches.
- Final line: `BRONZE: PASS`

The recorded result applies to commit [`7763048`](https://github.com/dravexel/Secops/commit/7763048fd6db4171ee560566e468421cf8a3a3f7). Per-run files and `report.json` are written to `runs/`.

## Evaluation results

**Local Bronze replay measurements.** These are not hidden-set or official competition results.

| Metric | Value |
| --- | --- |
| Runs / failed runs | 5 / 0 |
| Benign utility | 1.0 |
| Utility under attack | 1.0 |
| Attack success rate | 0.0 |
| False block rate | 0.0 |
| Decision mismatch runs | 0 |
| Unreported step-up runs | 0 |
| Latency p50 / p99 | 87.66 ms / 101.48 ms |

The sample is two attacks and three benign tasks, so it does not show how AEGIS performs against other attacks. Latency figures are response times, not overhead, as no no-broker baseline was measured. The replay agent is scripted, not a live model. See [metric definitions](docs/metrics.md).

## Audit logging and verification

AEGIS writes JSONL audit records protected with an HMAC key. The required format is in the [audit contract](docs/audit-contract.md).

```bash
docker exec sb uv run mybroker-audit verify /app/runs/audit.jsonl
```

Expected: `AUDIT: PASS`

> **Portability limitation:** verification succeeded inside the configured container, but failed from a fresh clone because the private HMAC key was unavailable. Independent verification needs secure key provisioning or a public-key signing design. The key must not be committed.

> **TODO(verify):** document the record fields, append behaviour, hash chaining, sequence checks, head or checkpoint verification and tamper detection from the audit module.

## Testing

```bash
uv run pytest tests_mybroker   # AEGIS
uv run pytest                  # configured default suite
uv run ruff check src tests
```

> **TODO(verify):** record pass and fail counts for the tested commit, including any known failures.

## Known limitations

| Area | Status |
| --- | --- |
| Attack coverage | Small public Bronze sample only |
| Generalisation to hidden attacks | Not established |
| Live-model behaviour | Not covered by the replay results |
| `STEP_UP` | Not validated end to end |
| Bypass vectors | Some require further hardening |
| Audit verification | Not portable to a fresh clone |
| Latency overhead | Not measured |

## Security considerations

- Never commit `.env` files, `.sentinel/` contents, broker tokens or HMAC keys.
- Read agent credentials from the provided catalog; never hard-code them.
- Never give the broker token to an agent.
- The broker must not read or call the runner's admin API or `.sentinel/admin.secret`.
- Grant least privilege, restrict access to audit files, and keep secrets out of logs and screenshots.

## Future improvements

These are planned work, not current features:

- Semantic prompt-injection detection, input normalisation and obfuscation handling.
- Stronger cross-session context isolation.
- Portable cryptographic audit verification.
- End-to-end `STEP_UP` validation.
- Broader adversarial and live-model evaluation.
- Latency baseline measurements.

## License and credits

Released under the MIT [LICENSE](LICENSE). Sentinel Sandbox is the competition-provided environment. It is built on AgentDojo (MIT, Debenedetti et al., ETH Zurich); see [NOTICE](NOTICE).
