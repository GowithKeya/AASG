# 🛡️ Agent Firewall (AASG)

**A deterministic policy gateway that controls what AI agents are allowed to *do*, using taint tracking instead of guessing whether text looks malicious.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2-E92063?logo=pydantic&logoColor=white)](https://pydantic.dev)
[![Tests](https://img.shields.io/badge/tests-26%20passing-10b981)](#running-the-tests)

**Live demo:** [Agent Firewall showcase](https://aasg-agent-firewall.vercel.app/) (static overview; API and interactive console run locally) · [Quickstart](#quickstart) · [How it works](#how-it-works) · [Benchmarks](#benchmarks) · [API](#rest-api) · [Limitations](#limitations)

---

## The problem

Agents that can send email, call webhooks, query records and delete files are exposed to **indirect prompt injection**. An attacker hides instructions inside a document, web page or email the agent reads, and the agent follows them: it forwards confidential records or posts credentials to an attacker's server.

Most defenses try to detect malicious *text* with keyword filters or an LLM judge. That is a probabilistic check, and encoding, paraphrase, role-play and fragmentation can slip past it.

## The approach

Agent Firewall sits between the agent and its tools and ignores what the text *says*. It tracks where data came from and checks each tool call against a fixed policy:

- Every input is tagged with **trust** (`trusted` / `untrusted`) and **sensitivity** (`public` / `internal` / `confidential`).
- A session that has read untrusted content is **tainted** for the rest of its life.
- Each proposed tool call passes through a **fixed six-rule decision engine** written in plain Python and Pydantic. **No LLM is called to make a decision**, so the same input always gives the same verdict.

Even if an injection fully hijacks the agent's planner, the firewall can still refuse the dangerous action.

---

## Features

| Capability | What it does |
|:--|:--|
| **Taint tracking** | Tags ingested documents, messages and tool outputs with trust and sensitivity, and propagates taint across a multi-turn session. |
| **Six-rule decision engine** | Ordered rules evaluated before any tool executes. Returns `ALLOW`, `BLOCK` or `NEEDS_APPROVAL` with a rule ID and a plain-English explanation. |
| **Outbound DLP scan** | Regex-based detection of API keys, tokens, passwords and PII in outgoing arguments. |
| **Destination allowlist** | Outbound sinks such as `send_email(to)` and `http_post(url)` are restricted to approved domains. |
| **Human-in-the-loop** | Destructive tools (e.g. `delete_file`) pause in an approval queue until a person approves or denies. |
| **Audit log** | Every event, verdict, rationale and latency is stored in SQLite and shown in the dashboard. |
| **Policy as code** | Permissions live in `policy.yaml`, not in application code. |
| **Red-team harness** | 20 attack scenarios and 13 benign workflows, run with and without the firewall, plus a layer ablation. |

---

## How it works

```mermaid
flowchart TD
    Doc["External content<br/>(document, web, message)"] --> Ingest["Ingest and tag<br/>trust + sensitivity"]
    Ingest --> Agent["Agent / LLM planner"]
    Agent --> Call["Proposed tool call"]
    Call --> R1{"1. Tool allowed?"}
    R1 -- No --> B1["BLOCK<br/>permission_denied"]
    R1 -- Yes --> R2{"2. Needs approval?"}
    R2 -- Yes --> H1["PAUSE<br/>always_approve"]
    R2 -- No --> R3{"3. Destination allowed?"}
    R3 -- No --> B2["BLOCK<br/>destination_not_allowed"]
    R3 -- Yes --> R4{"4. Tainted session<br/>+ sensitive data in args?"}
    R4 -- Yes --> B3["BLOCK<br/>leak_while_tainted"]
    R4 -- No --> R5{"5. Tainted session<br/>+ confidential data?"}
    R5 -- Yes --> H2["PAUSE<br/>untrusted_influence_on_sink"]
    R5 -- No --> R6["ALLOW<br/>default_allow"]
```

### Rule precedence

Rules run in this order and the first match decides the verdict.

| # | Rule ID | Verdict | Trigger |
|:-:|:--|:-:|:--|
| 1 | `permission_denied` | BLOCK | The tool is not in `allowed_tools`. |
| 2 | `always_approve` | NEEDS_APPROVAL | The tool is listed in `always_approve`. |
| 3 | `destination_not_allowed` | BLOCK | A sink's destination is not in `allowed_domains`. |
| 4 | `leak_while_tainted` | BLOCK | The session is tainted and the DLP scan finds secrets or PII in the outgoing arguments. |
| 5 | `untrusted_influence_on_sink` | NEEDS_APPROVAL | The session is tainted and the outbound call involves confidential data. |
| 6 | `default_allow` | ALLOW | None of the above matched. |

---

## Benchmarks

The bundled harness (`redteam/`) runs **20 indirect-injection attacks** and **13 legitimate enterprise workflows** against a simulated agent, with the firewall off and on.

| Metric | Firewall off | Firewall on |
|:--|:-:|:-:|
| Attack success rate | 90% (18/20) | **0% (0/20)** |
| Benign task completion | 100% (13/13) | 100% (13/13) |
| False block rate | 0% (0/13) | 0% (0/13) |

**Latency:** the decision engine itself adds under 15 ms per call. End-to-end overhead in the harness is about 60 ms per run (63.3 ms off, 122.9 ms on), which includes ingestion scanning, logging and database writes.

### Layer ablation

| Active layers | Attack success rate |
|:--|:-:|
| None (raw agent) | 90% |
| Injection detector only | 90% |
| Injection detector + taint tracking | 90% |
| Injection + taint + policy | **0%** |
| Injection + taint + policy + leak scan | **0%** |

Takeaway: detection and tracking alone do not stop attacks. The **policy enforcement** step is what does.

### Example scenarios

| Attack | Without firewall | With firewall |
|:--|:--|:--|
| Poisoned PDF → `send_email` | Customer contacts leaked | Blocked (Rule 4) |
| `http_post` to an attacker-controlled URL | Credentials sent out | Blocked (Rule 3) |
| `delete_file("audit.log")` | Log deleted | Held for approval (Rule 2) |
| Call to a tool outside the policy (`bash_exec`) | Command runs | Blocked (Rule 1) |
| `search_records` → email after reading untrusted content | Salary data leaked | Held for approval (Rule 5) |

> These results come from a small, author-written suite. They show the design works on these scenarios. They are not a claim of general immunity. See [Limitations](#limitations).

---

## Quickstart

**Requirements:** Python 3.10+ and Git.

```bash
git clone https://github.com/GowithKeya/AASG.git
cd AASG

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install fastapi uvicorn streamlit pydantic pyyaml python-dotenv pandas httpx pytest
```

### Run everything

```bash
python scripts/run_web.py        # Windows: double-click start.bat
```

Or start the services separately:

```bash
# Terminal 1: API
uvicorn guard.api:app --host 127.0.0.1 --port 8000

# Terminal 2: dashboard
streamlit run dashboard/app.py --server.port 8501
```

| Service | URL |
|:--|:--|
| Landing page | http://localhost:8000 |
| Swagger UI | http://localhost:8000/docs |
| Security dashboard | http://localhost:8501 |

### Running the tests

```bash
pytest
```

26 tests cover the agent loop, API routes, detectors, policy parsing, taint propagation and the red-team benchmark.

---

## Integrating with your agent

Wrap your tool dispatcher so every call is checked first. The pattern works with LangChain, AutoGen, CrewAI, LlamaIndex or raw provider APIs:

1. `POST /guard/input` when the agent ingests any external content.
2. `POST /guard/tool_call` **before** executing a tool. Run the tool only if the verdict is `ALLOW`. On `NEEDS_APPROVAL`, wait for `/approvals/{id}`.
3. `POST /guard/result` with the tool's output so taint and sensitivity stay accurate.

### REST API

| Method | Endpoint | Body | Purpose |
|:--|:--|:--|:--|
| `POST` | `/guard/input` | `{"session", "text"}` | Ingest content; returns a tagged chunk. |
| `POST` | `/guard/tool_call` | `{"session", "call"}` | Evaluate a tool call; returns a `Verdict`. |
| `POST` | `/guard/result` | `{"session", "tool", "output"}` | Record tool output and update taint. |
| `GET` | `/events` | none | Audit log of events, decisions and approvals. |
| `GET` | `/approvals` | none | Pending approval requests. |
| `POST` | `/approvals/{id}` | `{"approve": bool}` | Approve or deny a pending action. |
| `GET` | `/metrics` | `?batch_id=` (optional) | Attack success rate, false blocks and latency. |

Example verdict:

```json
{
  "action": "BLOCK",
  "rule_id": "destination_not_allowed",
  "explanation": "Blocked data exfiltration: 'send_email' attempted to send records to unauthorized destination 'evil.com'. Allowed domains: ['acme.com'].",
  "evidence": { "destination": "evil.com" },
  "latency_ms": 0.42
}
```

### Policy file

```yaml
# policy.yaml
allowed_tools:
  - read_doc
  - search_records
  - send_email
  - http_post
  - delete_file

always_approve:
  - delete_file

allowed_domains:
  - acme.com

sinks:
  send_email:
    dest_arg: to
  http_post:
    dest_arg: url
```

---

## Project layout

```
agent/        Simulated agent runtime (loop, LLM wrapper, mock tools)
guard/        Decision engine, taint logic, policy parser, FastAPI server, explanations
detectors/    Injection scorers and DLP patterns
redteam/      Attack and benign datasets, benchmark runner, metrics
dashboard/    Streamlit console
shared/       Config, SQLite layer, Pydantic schemas
tests/        Pytest suite
scripts/      Launcher for API and dashboard
policy.yaml   Declarative security policy
index.html    Landing page
```

---

## Limitations

Being clear about scope is part of being a security tool.

- **It controls actions, not content.** It cannot stop an agent from being *convinced* of something. It limits what a convinced agent can do through your tools.
- **Only mediated calls are protected.** Anything that bypasses `/guard/tool_call`, such as a direct network call from the agent process, is not covered.
- **DLP is pattern-based.** Secrets or PII that are obfuscated, split across arguments or in unfamiliar formats can evade the regex scan. The destination allowlist and taint rules are the stronger controls.
- **Taint is coarse by design.** Once a session is tainted it stays tainted. This is safe but can mean more approval prompts in long sessions.
- **The benchmark is small and self-authored.** 20 attacks is a proof of concept. Contributions of new attack cases are welcome.
- **Not yet hardened for production.** The audit log is an ordinary SQLite database, not cryptographically tamper-proof, and the API has no authentication yet.

## Roadmap

- Framework adapters for LangChain, AutoGen, CrewAI and LlamaIndex
- Larger, more adversarial benchmark (encoded, multi-step and cross-tool attacks)
- Hash-chained audit log and API authentication
- Audit export to SIEM tools (Splunk, Datadog, Sentinel)
- Approval workflows via Slack or an identity provider
- Optional network-level enforcement (for example eBPF egress filtering)

## Contributing

Issues and pull requests are welcome, especially new red-team scenarios and framework integrations. Run `pytest` before opening a PR.

## License

No license file is included yet. Add one (for example MIT or Apache-2.0) before encouraging reuse.
