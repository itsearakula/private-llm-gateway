# private-llm-gateway

[![CI](https://github.com/itsearakula/private-llm-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/itsearakula/private-llm-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/itsearakula/private-llm-gateway)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![GitHub stars](https://img.shields.io/github/stars/itsearakula/private-llm-gateway?style=flat)](https://github.com/itsearakula/private-llm-gateway/stargazers)

**One OpenAI-compatible VPC proxy for private LLMs — with Indian PII redaction, hash-chained audit logs, per-user keys, policy caps, and tool-call approval hooks.**

Point any OpenAI SDK, LangChain, Vercel AI SDK, or Microsoft Teams agent at `http://gateway:8080/v1` and route by model alias + policy across **vLLM**, **Ollama**, **AWS Bedrock (Converse API)**, **Azure OpenAI**, or any OpenAI-compatible endpoint — with **zero data retention by default**.

![private-llm-gateway demo](assets/demo.gif)

---

## Architecture

```mermaid
flowchart LR
    Client["Client / Agent<br/>(OpenAI SDK, Teams Bot, CLI)"]
    Auth["Per-User Key Auth<br/>(Salted SHA-256 + Model Scope)"]
    Policy["Policy Engine<br/>(Group Rules, Daily Token & USD Caps)"]
    PII["Indian PII Redactor<br/>(PAN, Aadhaar+Verhoeff, GSTIN,<br/>Phone, Email, IFSC, Bank A/C)"]
    Router["Upstream Router"]
    Approval["Tool-Call Approval Queue<br/>(SQLite + CLI + Signed Webhook)"]
    Audit["Hash-Chained Audit Log<br/>(Append-Only JSONL + SQLite<br/>SHA-256 Hashes, Zero Body Retention)"]
    Metrics["/health & /metrics<br/>(Prometheus)"]

    subgraph Upstreams["Configured Upstreams (YAML)"]
        Ollama["Ollama (VPC Sidecar)"]
        vLLM["vLLM (On-Prem GPU)"]
        Bedrock["AWS Bedrock (Converse + SigV4)"]
        Azure["Azure OpenAI (Private Endpoint)"]
        OAI["Any OpenAI-Compatible URL"]
    end

    Client -->|"Bearer plg_..."| Auth --> Policy --> PII --> Router
    Router --> Ollama & vLLM & Bedrock & Azure & OAI
    Router -->|"Sensitive tool_calls<br/>(e.g. send_*, wire_*)"| Approval
    Approval -->|"HTTP 202 + Webhook"| Client
    PII -.->|"In-memory reversible restore<br/>(non-stream & SSE stream)"| Client
    Router --> Audit
    Router --> Metrics
```

---

## Features

| Feature | What it does |
| --- | --- |
| **OpenAI-Compatible Proxy** | `/v1/chat/completions` (sync + SSE streaming), `/v1/embeddings`, `/v1/models` |
| **Multi-Upstream YAML Routing** | Routes by model alias to `ollama`, `vllm`, `bedrock` (Converse API with pure-Python SigV4), `azure_openai`, or any `openai_compatible` URL |
| **Per-User Hashed API Keys** | Salted SHA-256 hashes in SQLite (`plg keys create/list/revoke`), scoped per user, group, role, allowed models, and daily caps |
| **Indian PII Redaction** | Redacts **PAN**, **Aadhaar** (validated with **Verhoeff checksum** to avoid false positives on random 12-digit numbers), **GSTIN**, **Indian phone numbers**, **email**, **IFSC**, and contextual **bank account numbers** before anything leaves your VPC. Optionally reversible on responses — including across chunked SSE streams — using an in-memory map discarded immediately after each request |
| **Hash-Chained Audit Log** | Every call is logged to both append-only JSONL and SQLite with `prev_hash` + `entry_hash`. Tampering with any row or line breaks `plg audit verify` |
| **Policy & Approval Hooks** | Group allow/block lists (e.g. block cloud models for `analysts`), daily token & USD budget caps, and `agent-pay-guard`-style tool-call approval rules (`send_*`, `wire_*`, `post_*`) with CLI, HTTP API, HMAC-signed webhooks, and one-time idempotent consumption via `X-Approval-Id` |
| **Zero Data Retention Default** | Prompts, completions, embeddings, and raw PII are **never stored** unless you explicitly set `audit.store_bodies: true` |
| **VPC Deployment Ready** | Non-root `Dockerfile`, `docker-compose.yml` with an Ollama sidecar on an internal bridge network, `/health`, and `/metrics` (Prometheus) |

---

## Zero Data Retention: What Is and Isn't Stored

By default (`audit.store_bodies: false`), the gateway stores **metadata and cryptographic hashes only**:

| Stored (SQLite + JSONL) | NOT Stored by Default |
| --- | --- |
| `user_id`, `key_id`, `group`, `timestamp` | Raw prompt text or chat messages |
| `model_alias`, `upstream_provider`, `upstream_model` | Raw LLM completions or SSE stream text |
| `prompt_tokens`, `completion_tokens`, `estimated_cost_usd`, `latency_ms` | Embedding vectors or input documents |
| `policy_decision`, `policy_reason`, `status_code` | Raw PII values or reversible token maps |
| `pii_redacted_counts` (e.g. `{"PAN": 1, "AADHAAR": 1}`) | Plaintext API keys (only salted SHA-256 hashes) |
| `request_hash`, `response_hash` (SHA-256 digests) | |
| `prev_hash`, `entry_hash` (tamper-evident chain) | |
| Approval queue metadata (tool name, argument hash, redacted preview) | |

---

## Quickstart

### 1. Run with Docker Compose (VPC + Ollama sidecar)

```bash
cp config.example.yaml config.yaml
export PLG_ADMIN_KEY="replace-with-strong-admin-key"
docker compose up --build -d
curl http://localhost:8080/health
```

### 2. Run locally with Python (3.11+)

```bash
pip install -e ".[dev]"
cp config.example.yaml config.yaml

# Create a scoped user API key (prints plaintext once; only salted hash is stored)
plg -c config.yaml keys create --user analyst1 --group analysts --models local-llama,local-embed

# Start the gateway
plg -c config.yaml serve
```

### 3. Call it with any OpenAI SDK

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8080/v1",
    api_key="plg_...",  # key from `plg keys create`
)

resp = client.chat.completions.create(
    model="local-llama",
    messages=[
        {"role": "user", "content": "Verify PAN ABCDE1234F and IFSC HDFC0001234."}
    ],
)
print(resp.choices[0].message.content)
```

The upstream only sees `Verify PAN [PAN_1] and IFSC [IFSC_1].`, while your client receives the restored response (when `pii.reversible: true`).

---

## Policy & Tool-Call Approval Flow

When a model returns a `tool_calls` item matching `policy.approval_rules` (for example `send_email` matching `send_*`):

1. The gateway **pauses** the call, writes a pending record to SQLite, fires the HMAC-signed webhook (`X-PLG-Signature: sha256=...`), and returns **HTTP `202 Accepted`**:
   ```json
   {
     "status": "approval_required",
     "approval_id": "apr_a1b2c3d4e5f678",
     "tool_name": "send_email",
     "reason": "External outbound communication requires human approval"
   }
   ```
2. A reviewer approves or denies via CLI or HTTP API:
   ```bash
   plg -c config.yaml approvals list --status pending
   plg -c config.yaml approvals approve apr_a1b2c3d4e5f678 --by srinal --note "Verified"
   ```
   Or via HTTP:
   ```bash
   curl -X POST http://localhost:8080/v1/approvals/apr_a1b2c3d4e5f678/approve \
     -H "X-Admin-Key: $PLG_ADMIN_KEY" \
     -H "Content-Type: application/json" \
     -d '{"resolved_by": "srinal", "note": "Verified"}'
   ```
3. The agent retries `POST /v1/chat/completions` with header `X-Approval-Id: apr_a1b2c3d4e5f678`. The gateway verifies the approval belongs to the caller, atomically marks it `consumed` (preventing replay), and completes the request.

Agents (such as `teams-deal-agent-starter`) can also create explicit approval requests before running any side-effecting action via `POST /v1/approvals`, render an Adaptive Card, and resolve it via `POST /v1/approvals/{id}/approve` or `/deny`.

---

## CLI Reference

```bash
plg -c config.yaml serve                                        # Start FastAPI server
plg -c config.yaml keys create --user u1 --group analysts       # Issue hashed API key
plg -c config.yaml keys list                                    # List key metadata
plg -c config.yaml keys revoke <key_id>                         # Revoke a key
plg -c config.yaml approvals list --status pending              # Inspect approval queue
plg -c config.yaml approvals approve <id> --by srinal           # Approve tool call
plg -c config.yaml approvals deny <id> --by srinal --note "..." # Deny tool call
plg -c config.yaml audit verify                                 # Verify JSONL + SQLite hash chains
plg redact-test "PAN ABCDE1234F, IFSC HDFC0001234"              # Test Indian PII redactor
```

---

## Observability

- `GET /health` — returns gateway status, configured upstream aliases, and zero-retention flag.
- `GET /metrics` — Prometheus exposition format with:
  - `plg_requests_total{endpoint,model,status}`
  - `plg_tokens_total{model,type}`
  - `plg_pii_redactions_total{entity}`
  - `plg_policy_decisions_total{decision}`
  - `plg_request_latency_ms_sum{model}` / `plg_request_latency_ms_count{model}`
  - `plg_pending_approvals`

---

## Threat Model & What This Does NOT Protect Against

### Threats addressed
- **Accidental PII leakage to third-party/cloud LLMs:** Regex + Verhoeff-validated Indian PII redaction strips structured identifiers before upstream transit.
- **Uncontrolled spend / shadow AI usage:** Per-user hashed keys, group model allow/block rules, and daily token/USD caps prevent runaway scripts or interns from hitting expensive cloud models.
- **Unreviewed agent side effects:** Sensitive tool calls (`send_*`, `wire_*`, `post_*`) are intercepted into a human-in-the-loop approval queue with single-use consumption.
- **Post-hoc audit log tampering:** Hash-chained JSONL + SQLite logs detect silent edits or deletions of historical records via `plg audit verify`.

### What this does NOT protect against
- **Unstructured / contextual PII:** Names, addresses, deal codenames, or free-form financial descriptions that don't match structured Indian ID formats are not redacted. Combine with local VPC models (Ollama/vLLM) for confidential deal rooms.
- **Prompt injection inside documents:** A gateway cannot guarantee an LLM won't follow hidden instructions in untrusted PDFs/emails. Use approval hooks on every side-effecting tool and test models with a benchmark like [dealroom-injection-bench](https://github.com/itsearakula/dealroom-injection-bench).
- **Host / root compromise:** If an attacker has root access to the gateway host, they can read memory (including in-flight reversible PII maps) or rewrite the entire hash chain from genesis. Ship `audit.jsonl` hashes periodically to WORM/S3 Object Lock storage for strong non-repudiation.
- **TLS termination & network isolation:** Run the gateway behind your VPC load balancer / reverse proxy (Envoy, Nginx, AWS ALB) with TLS and restrict upstream egress via security groups.
- **Upstream provider retention policies:** Even with zero retention on the gateway, cloud upstreams follow your contract with them. Use your own AWS Bedrock / Azure OpenAI private endpoints with zero-data-retention agreements, or self-hosted vLLM/Ollama.

---

## Development & Tests

All tests run against in-process `httpx.MockTransport` stubs — **no real cloud credentials or network calls** are required:

```bash
pip install -e ".[dev]"
ruff check src tests
pytest -v
```

## License

MIT — see [LICENSE](LICENSE).

## Related repos

Private, auditable AI agents for finance and deal teams, by [Srinal Earakula](https://github.com/itsearakula).

**Safety rails**

- [agent-pay-guard](https://github.com/itsearakula/agent-pay-guard): Spend caps, approval holds, idempotency ledger and signed receipts for AI agents that move money.
- [dealroom-injection-bench](https://github.com/itsearakula/dealroom-injection-bench): Benchmark of whether AI models follow harmless hidden instructions planted in synthetic deal documents.
- [private-llm-gateway](https://github.com/itsearakula/private-llm-gateway) (this repo): OpenAI-compatible proxy for private or client-owned models, with PII redaction, audit log, caps and approval hooks.

**Diligence**

- [deal-model-audit](https://github.com/itsearakula/deal-model-audit): One-command audit of Excel deal models: hardcoded cells, broken formulas, circular refs and balance sheets that don't balance.
- [dataroom-redflags](https://github.com/itsearakula/dataroom-redflags): Local open-model diligence agent that writes a red-flag memo with every flag cited to a source page.
- [india-dataroom-parser](https://github.com/itsearakula/india-dataroom-parser): Turns Indian deal-room files (GST, ITR, MCA, Tally, bank statements) into cited JSON/CSV with cross-checks.

**Infra**

- [box-sizer](https://github.com/itsearakula/box-sizer): Estimates how many finance users one DGX Spark, Mac Studio or rented GPU can serve, and the cost per seat.
- [teams-deal-agent-starter](https://github.com/itsearakula/teams-deal-agent-starter): Starter kit for a Microsoft Teams deal agent on open models, with progress updates and approval cards (in progress).
