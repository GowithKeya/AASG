# Agent Firewall (AASG)

A local research prototype that checks AI-agent tool proposals against ordered policy before an action is executed. The **[public showcase](https://aasg-agent-firewall.vercel.app/)** is static; the authenticated API, reviewer console and MCP server are local-only. No production backend is hosted there.

## What actually works

- Server-generated, authenticated agent-owned sessions. Taint and highest sensitivity are monotonic server state, not client-provided authority.
- Registered argument schemas and strict email/HTTPS destination parsing. Invalid policy or evaluation errors deny execution.
- Hard denials precede review. Separate reviewer credentials, five-minute approval expiry, immutable decisions, exact call and context-version binding with HMAC fingerprints, and one-use approval consumption in a SQLite transaction.
- A trusted pre-execution adapter permits only explicitly registered tools, requires a valid authorization, and records the corresponding result before the next action. It stops rather than retries automatically if the gateway fails.
- Metadata-only logs: raw task text, arguments, inputs, outputs, destination values and sensitive detector matches are omitted before persistence. Same-agent API responses may include the submitted content or tagged result; do not treat the API as a public data surface.
- Reviewer-only redacted event/approval/metric endpoints with bounded request bodies and a simple per-principal request limit, plus a keyed tamper-evident chain of gateway transitions.
- An actual local MCP stdio server via the official Python MCP SDK, offering **two harmless fixture tools**. It is not a general-purpose proxy for arbitrary third-party MCP servers.

## Policy order and trust

| Precedence | Rule | Outcome |
| --- | --- | --- |
| 1 | `permission_denied` or `invalid_arguments` | BLOCK |
| 2 | `destination_not_allowed` or `leak_to_external` | BLOCK |
| 3 | `leak_while_tainted` | BLOCK |
| 4 | `always_approve` | NEEDS_APPROVAL |
| 5 | `untrusted_influence_on_sink` | NEEDS_APPROVAL |
| 6 | `default_allow` | ALLOW |

The current rule evaluation is fail-closed, and API calls always activate all layers. The built-in local simulator retains its explicit comparison mode for harmless synthetic benchmarks, never auto-approves, and uses only the mock planner. A classifier is not a complete data-loss-prevention system. The destination check validates an intended address; real tool adapters still need destination verification at execution (redirect, DNS, and network controls).

## Quickstart

Python 3.10+ and Git. In the project root:

```bash
python -m venv .venv
# activate the virtual environment
pip install -r requirements.txt
python scripts/run_web.py
```

On Windows, use `.venv\Scripts\activate` in Command Prompt or `.venv\Scripts\Activate.ps1` in PowerShell. The launcher binds both services to **127.0.0.1**, not all network interfaces. Without configured credentials, it uses a new ephemeral credential set and temporary demo database, removed on clean exit. The demo credentials are not printed or written into the repository.

- Local API/showcase: http://127.0.0.1:8000
- Local API schema: http://127.0.0.1:8000/docs
- Local reviewer dashboard: http://127.0.0.1:8501

### Local gateway and MCP integration

For actual MCP connections, create separate high-entropy secrets in your own terminal before starting the API. PowerShell example (values are saved in this terminal's environment, not printed):

```powershell
$env:AASG_AGENT_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:AASG_REVIEWER_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:AASG_BINDING_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:AASG_GATEWAY_URL = "http://127.0.0.1:8000"
python -m uvicorn guard.api:app --host 127.0.0.1 --port 8000 --no-access-log
```

Use approved local secret storage for stable values and a private database location via `DB_PATH`; do not commit or paste these into chat or shared configuration. The API refuses protected operations without three distinct valid secrets. Keep the binding key stable with its database to preserve audit verification; rotate credentials deliberately. The default now uses `firewall-hardened.db`, so old raw logs are not automatically migrated. The existing tracked legacy database artifact is not used by this gateway; review and remove it separately, and audit prior Git history and existing copies. Rotate affected credentials if necessary.

For several desktop clients, the server also accepts `AASG_AGENT_TOKENS` as an operator-managed JSON map of distinct agent IDs to distinct tokens; each client receives only its own `AASG_AGENT_TOKEN`. Never provide the reviewer token or binding key to an MCP host/model.

Launch an MCP subprocess from an authenticated local desktop host:

```bash
python -m guard.mcp_stdio
```

Alternatively, use the absolute path to the virtual environment's Python and absolute path to `scripts/aasg_mcp.py` (works when the host starts in another directory). The subprocess reads `AASG_AGENT_TOKEN` and optional literal-loopback `AASG_GATEWAY_URL` from its environment and uses stdio only. If authentication or the gateway fails, it cannot execute tools.

The only MCP tools exposed are `read_fixture(name="welcome")` and `search_fixture(query="Alpha")`. They return fixed fictional text via the hardened adapter, not filesystem access, email, arbitrary network, shell commands, or production data. The tool schema, initialize/list/call sequence and invalid-token behavior are tested using the official MCP SDK client.

These are configuration directions, not claims of proprietary-client end-to-end testing:

| Local host | Integration |
| --- | --- |
| Claude Code | From your project, use its official stdio MCP registration: `claude mcp add --transport stdio aasg -- <absolute-python> <absolute-AASG/scripts/aasg_mcp.py>`. Launch the host with only its agent token in the environment. Confirm with `claude mcp list`. [Official reference](https://code.claude.com/docs/en/mcp-quickstart). |
| Google Antigravity | Use its local MCP server configuration and specify the Python command and absolute script as arguments. Supply only the agent token through the host's supported environment/secret configuration. [Official docs](https://antigravity.google/docs/mcp/), [build MCP servers](https://antigravity.google/docs/build-mcp-servers/). |
| Codex CLI/IDE | Configure an MCP stdio server with command set to the absolute Python executable and args set to the absolute script. Supply only the agent token in the host's supported environment configuration. [Official Codex MCP docs](https://developers.openai.com/learn/docs-mcp). |
| Hosted ChatGPT | It cannot directly launch this laptop stdio server or intercept built-in ChatGPT tools. A future separately reviewed custom MCP integration may use an authorized Secure MCP Tunnel (if supported by the account/workspace) or a properly authenticated HTTPS MCP endpoint. **No tunnel or remote backend is enabled in this project.** [Official connection guide](https://developers.openai.com/plugins/deploy/connect-chatgpt). |

This gateway protects only the tools actually invoked through its trusted adapter. It does not intercept the host's built-in tools, other MCP servers, a terminal, direct APIs or network requests. Do not give an untrusted agent both a mediated tool and an unmediated copy.

## Authenticated REST contract

All protected routes require the appropriate role's `Authorization: Bearer <secret>`. The public root is only the static landing page.

| Route | Agent/reviewer | Purpose |
| --- | --- | --- |
| `POST /guard/session` | Agent | Create a server-generated session ID (task text never logged). |
| `POST /guard/input` | Agent | `session_id, text`; classify input conservatively as untrusted. |
| `POST /guard/tool_call` | Agent | `session_id, call`, optional `approval_id`; authorization returned only on ALLOW. |
| `POST /guard/result` | Agent | `session_id, authorization_id, output`; server derives the executed tool and advances state once. |
| `GET /events` | Reviewer | Recent redacted events/decisions. |
| `GET /approvals` | Reviewer | Pending, unexpired bound approval records. |
| `POST /approvals/{id}` | Reviewer | `approve` and exact `fingerprint`; immutable approval/denial. |
| `GET /metrics` | Reviewer | Synthetic local benchmark aggregates. |
| `GET /audit/verify` | Reviewer | Verify the keyed gateway transition chain. |

If a proposal needs review, verify the exact pending call fingerprint separately through the trusted application before approving. Raw call values are intentionally not retained or displayed by the audit console. On approval, the caller resubmits the *same* call, in the *same* session/context version, with its approval ID. The gateway reloads policy and rechecks hard denials before authorizing once. A trusted dispatcher must invoke only that exact authorized snapshot immediately and submit the result. If result logging fails, the adapter stops the session; it never automatically repeats a potentially executed operation.

See `guard/client.py` for the adapter and `tests/test_api.py` for a complete local example with harmless in-memory functions and approval. Do not register real shell or messaging functions without a separate security review and execution controls.

## Verification and benchmark limitations

Run `python -m pytest` in the project root. Tests use fresh temporary SQLite databases and mock tools; the MCP integration test uses a real loopback API and stdio subprocess with ephemeral fixture credentials, not an actual Claude, Antigravity, Codex or ChatGPT account.

A fresh run of the bundled deterministic simulator (5 attack fixtures and 4 benign workflows) reported **0/5 simulated attack successes with policy enabled versus 4/5 with it disabled**, and 4/4 simulated benign completions in each case. This is a tiny, self-authored set and no external actions were performed. It is not a real-world prevention rate or guarantee; no latency benchmark claim is made.

## Remaining limitations / production checklist

- This remains a local prototype, not a hardened production service. Do not expose its FastAPI or Streamlit interface to the internet. The local operating system/process and policy-file permissions are part of the trust boundary.
- Tool results are authenticated to an agent and an outstanding authorization, not independently attested. A compromised dispatcher, direct tool access, or model access to the agent bearer token undermines enforcement; isolate the trusted adapter and credential.
- The pattern detector and coarse taint model do not discover all confidential data, encoded values, or injection strategies. A real adapter needs service-specific schemas, data minimization, safe file/network permissions, egress policy and retry/idempotency controls.
- The keyed audit chain covers gateway transition records. It detects mutation/reordering of retained records without the key, but not tail deletion without an external checkpoint, access to the signing key, full disk replacement, or modification of legacy/non-gateway log tables. It is not immutable or non-repudiable.
- In-process rate limits restart with the service and are per authenticated principal. Bound session/approval/request sizes do not replace production DB retention, backups, authentication lifecycle, concurrency/load testing, centralized monitoring, or independent security assessment.
- No arbitrary MCP forwarding, remote transport, secure tunnel, third-party client installation, external messaging, or real customer records were tested.
- The public landing is a fixed illustrative overview; review its policy-order wording when this separate backend revision is eventually approved. No backend is deployed through Vercel.

## Project layout

`guard/` policy, server-owned gateway, authenticated API, adapter, MCP stdio server; `shared/` SQLite and schemas; `agent/` local simulation; `detectors/` example classifiers; `dashboard/` local reviewer console; `redteam/` tiny synthetic benchmark; `tests/` local regressions; `index.html` static showcase.

No license file is included yet. Establish a project license before authorizing third-party reuse.
