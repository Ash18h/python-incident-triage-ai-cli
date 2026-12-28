# IncidentTriageAI

[![CI](https://github.com/Ash18h/python-incident-triage-ai-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Ash18h/python-incident-triage-ai-cli/actions/workflows/ci.yml)

A portable, zero-dependency Python 3.8+ CLI utility for **governed AI-assisted incident triage and RCA/runbook drafting**. It ingests messy user tickets, raw stack traces, or deterministic CSV failure reports from [LogTriageTool](https://github.com/Ash18h/python-log-triage-cli) and [ApiHealthCheck](https://github.com/Ash18h/python-api-health-check-cli), applies best-effort local PII/secret redaction, sends the sanitised evidence to a configurable HTTPS LLM endpoint (Gemini, Azure OpenAI, OpenAI, or an internal corporate gateway), validates a strict JSON triage schema, and outputs ready-to-review Markdown RCA and customer-safe update drafts.

Built strictly on the **Python standard library** (no `pip` installs or third-party SDKs) for rapid InfoSec auditability and cross-platform execution from support laptops, management jump boxes, or CI runners.

---

## Why This Exists: Deterministic Truth First, Governed AI Second

In regulated enterprise operations (ITIL 4, ISO 27001, UK GDPR), standard code and LLMs belong at different layers of the incident lifecycle:

| Portfolio Tool | Support Phase | Approach | Role |
|---|---|---|---|
| **1. [LogTriageTool](https://github.com/Ash18h/python-log-triage-cli)** | Reactive Investigation | **Deterministic Python** | Dynamically parses IIS W3C & `HTTPERR` logs in UTC into a 15-column triage CSV |
| **2. [ApiHealthCheck](https://github.com/Ash18h/python-api-health-check-cli)** | Proactive Verification | **Deterministic Python** | Outside-in DNS, cutover IP, live TLS cert, redirect, latency, and JSON checks with `X-Correlation-ID` |
| **3. IncidentTriageAI** *(this repo)* | Triage, Synthesis & Knowledge | **Stateless Governed AI** | Drops healthy `PASS` noise, scrubs common PII/secrets locally, enforces structured JSON triage, and drafts RCAs & customer updates for human review |

* **Stateless by design:** `IncidentTriageAI` does **not** train an LLM or store incident memory inside an AI model. Every call starts from a blank slate; your ITSM platform (Halo, Jira Service Management, ServiceNow, Confluence) remains the system of record.
* **Human-in-the-loop:** Every generated JSON record sets `"requires_human_review": true` and every Markdown RCA opens with an explicit L2/L3 review banner before publication.

---

## Key Features

* **Zero external dependencies:** Uses only Python 3.8+ standard library modules (`urllib.request`, `ipaddress`, `csv`, `json`, `re`, `argparse`, `unittest`).
* **Deterministic CSV funneling:** Automatically detects `ApiHealthCheck` CSVs (dropping healthy `PASS` rows by default and prioritising `FAIL` before `WARN`), `LogTriageTool` CSVs, or raw `.txt`/`.log` tickets.
* **Best-effort local redaction + audit trail:** Scrubs JWTs, common secret prefixes (`AIza...`, `sk-...`, `ghp_...`), `Authorization` headers, API keys (including quoted JSON keys), SQL connection credentials, email addresses, IPv4, and IPv6 addresses while preserving timestamps (`HH:MM:SS`), `Correlation-ID` UUIDs, HTTP status codes, and edge trace headers (`X-Azure-Ref`). Always saves `<ticket>_redacted.txt` locally for operator review.
* **HTTPS enforcement & redirect blocking:** Refuses plain `http://` endpoints unless `--allow-insecure-http` is explicitly supplied for local mock testing, and blocks HTTP `3xx` redirects to prevent HTTPS downgrades or cross-host credential forwarding.
* **Provider-agnostic REST client:** Supports native **Gemini REST (`:generateContent`)** with enforced `responseSchema` via `x-goog-api-key`, plus **OpenAI-compatible (`/v1/chat/completions`)** endpoints (OpenAI, Azure OpenAI via `--auth-header api-key`, LiteLLM/Kong gateways, or internal self-hosted models via `--base-url` / `LLM_BASE_URL`). Respects standard corporate `HTTPS_PROXY` environment variables.
* **Zero-cost offline testing:** Includes `--dry-run` mode and an 11-test local loopback mock-LLM `unittest` suite running across 10 Windows & Linux GitHub Actions CI jobs with zero live API calls.

---

## Quick Start

### Prerequisites
* Python 3.8+ (`py --version` on Windows or `python3 --version` on Linux/macOS)
* No `pip install` required

### 1. Run Offline `--dry-run` (Verify Local Redaction, $0 / Zero Network Calls)

Test local redaction on the synthetic raw ticket (`sample_ticket.txt`) or the synthetic Project 2 failure CSV (`sample_health_failures.csv`):

```powershell
# Raw user ticket / stack trace
py .\IncidentTriageAI.py --input .\sample_ticket.txt --dry-run
Get-Content .\triage_out\INC-88412_redacted.txt -Encoding utf8

# Project 2 ApiHealthCheck CSV handoff
py .\IncidentTriageAI.py --input .\sample_health_failures.csv --ticket-id CHG-4021 --dry-run
Get-Content .\triage_out\CHG-4021_redacted.txt -Encoding utf8
```

### 2. Run Against Gemini REST API (Synthetic Test Data Only on Free Tier)

Load your API key into current process memory only (the temporary unmanaged BSTR is zeroed and freed immediately, while `$env:GEMINI_API_KEY` remains in the current shell's environment until cleared below; never commit keys to files or Git):

```powershell
$sec = Read-Host "Paste Gemini API key" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
  $env:GEMINI_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
} finally {
  [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

py .\IncidentTriageAI.py --input .\sample_health_failures.csv --ticket-id CHG-4021
Get-Content .\triage_out\CHG-4021_rca.md -Encoding utf8

# Clean up session key and local output folder after testing
Remove-Item Env:GEMINI_API_KEY -ErrorAction SilentlyContinue
Remove-Item .\triage_out -Recurse -Force -ErrorAction SilentlyContinue
```

### 3. Example: Enterprise Corporate VPN / Azure OpenAI / Internal Gateway

Swap `--provider`, `--base-url`, and `--auth-header` without changing any code:

```bash
# Azure OpenAI or internal APIM/LiteLLM gateway over Private Endpoint
export AZURE_OPENAI_KEY="<scoped-key-or-short-lived-token>"
python3 IncidentTriageAI.py \
  --input ./chg4021_smoke.csv \
  --ticket-id CHG-4021 \
  --provider openai-compatible \
  --base-url "https://ai-gw.corp.internal/openai/deployments/triage-model/chat/completions?api-version=2024-10-21" \
  --model "triage-model" \
  --auth-env AZURE_OPENAI_KEY \
  --auth-header api-key
```

---

## CLI Options

| Flag | Default | Description |
|---|---|---|
| `--input` | *(required)* | Path to raw ticket text (`.txt`/`.log`) or `ApiHealthCheck` / `LogTriageTool` CSV (`.csv`). |
| `--ticket-id` | Auto-detected / filename | Optional ticket or change ID for output filenames (e.g. `CHG-4021`, `INC-88412`). |
| `--out-dir` | `triage_out` | Directory for the redacted audit payload, JSON triage, and Markdown RCA. |
| `--provider` | `gemini` | LLM REST provider format: `gemini` or `openai-compatible` (Azure, OpenAI, internal gateways). |
| `--model` | `gemini-3.5-flash-lite` / `gpt-6-luna` | Model identifier (defaults to `gemini-3.5-flash-lite` for `gemini`, `gpt-6-luna` for `openai-compatible`). |
| `--base-url` | Provider default | Override HTTPS API base URL (or set `LLM_BASE_URL` env var) for corporate VPN endpoints, internal gateways, or local mock servers. |
| `--allow-insecure-http` | `false` | Explicitly allow plain `http://` in `--base-url` (intended only for local mock/CI testing). |
| `--auth-env` | `GEMINI_API_KEY` / `OPENAI_API_KEY` | Environment variable holding the API key or short-lived token. |
| `--auth-header` | Provider default | Optional custom auth header name (e.g. `api-key` for Azure OpenAI gateways). |
| `--timeout` | `30` | HTTP request timeout in seconds. |
| `--max-rows` | `25` | Maximum failure/warning CSV rows to include in the prompt. |
| `--include-pass` | `false` | Include `PASS` rows when ingesting an `ApiHealthCheck` CSV (default drops `PASS` noise). |
| `--dry-run` | `false` | Run ingestion and local redaction only; write `<ticket>_redacted.txt` without calling any LLM API. |

---

## Generated Artifacts

Each live run writes three files into `--out-dir` (default `triage_out/`, excluded via `.gitignore`):

1. **`<ticket>_redacted.txt`** — Exact sanitised payload sent to the LLM (audit record for operator inspection).
2. **`<ticket>_triage.json`** — Machine-readable validated JSON (`priority`, `priority_rationale`, `executive_summary`, `suspected_layers`, `diagnostic_checks`, `customer_update`, `rca_notes`, `redaction_counts`, `requires_human_review`).
3. **`<ticket>_rca.md`** — Human-reviewable Markdown RCA, ordered diagnostic checklist, and customer-safe stakeholder update ready for Halo, Jira Service Management, ServiceNow, or Confluence.

---

## Governance, Privacy & Production Conversion Path

* **Best-effort redaction notice:** Regex-based scrubbing is a defence-in-depth safeguard, not a guarantee of complete disclosure safety. Always inspect `<ticket>_redacted.txt` before transmitting real operational data and use only approved enterprise zero-data-retention endpoints for production tickets.
* **No production server footprint:** Designed strictly for read-only client-side execution on an engineer's workstation, jump box, or CI runner—never installed on production application servers.
* **Enterprise production rollout path:**
  1. Point `--base-url` to an internal AI Gateway / VNet Private Endpoint (e.g. Azure OpenAI Private Link + APIM/LiteLLM) under an enterprise data-privacy contract.
  2. Replace static keys with short-lived Microsoft Entra ID / IAM identity tokens passed via `--auth-env`.
  3. Trigger via serverless function or iPaaS webhook (Azure Functions / Make / Logic Apps) on P1/P2 ticket creation to post an **internal draft note** for engineer verification.
  4. Optionally add a permission-filtered **RAG** layer over approved Confluence/SharePoint SOPs so drafts cite organisation-specific runbooks.

---

## Automated Testing & Cross-Platform CI

All automated verification runs **100% offline** using `unittest` and a dynamically bound `127.0.0.1` mock LLM server (clearing proxy variables and enforcing `NO_PROXY` for loopback):

```powershell
py -m unittest -v test_incident_triage_ai.py
```

### Verified Test Coverage (11 Tests across 10 CI Jobs)
* Local redaction of emails, IPv4, IPv6, JWTs, quoted JSON secrets, unlabeled key prefixes, and SQL credentials while preserving timestamps (`HH:MM:SS`) and UUID `Correlation-ID`s.
* HTTPS enforcement blocking plain `http://` unless `--allow-insecure-http` is explicitly set.
* Offline `--dry-run` (zero network requests) plus missing/empty input validation.
* End-to-end Gemini `:generateContent` flow (Project 2 CSV `PASS` filtering, `x-goog-api-key` header auth, `responseSchema` attachment, JSON/Markdown artifact generation).
* OpenAI-compatible flow for both default `Authorization: Bearer` and custom Azure `api-key` headers.
* Project 1 `LogTriageTool` CSV ingestion and client IP scrubbing.
* Clean failure handling for missing API keys, HTTP `429` rate limits, and malformed/incomplete JSON responses across both providers.
* Security regression coverage for HTTP `3xx` redirect blocking, active credential/PII scrubbing on upstream error bodies and model outputs, immutable `"requires_human_review": true` enforcement, and non-object provider JSON rejection without tracebacks.

**GitHub Actions CI Matrix:** Windows (`windows-latest`, Python 3.8–3.13) + Linux (`ubuntu-latest`, Python 3.10–3.13).

---

## Repository Structure

```text
IncidentTriageAI/
├── .github/
│   ├── copilot-instructions.md      # Standard-library & security rules for GitHub Copilot
│   └── workflows/
│       └── ci.yml                   # 10-job Windows + Linux offline CI matrix
├── IncidentTriageAI.py              # Zero-dependency CLI tool
├── test_incident_triage_ai.py       # 11-test offline mock-LLM unittest suite
├── sample_ticket.txt                # Synthetic RFC-safe raw ticket with fake secrets
├── sample_health_failures.csv       # Synthetic 24-column ApiHealthCheck failure export
├── .gitignore                       # Blocks .env, real CSVs/logs, and triage_out/
└── README.md
```

---

## Disclaimer

All sample inputs in this repository (`sample_ticket.txt`, `sample_health_failures.csv`) use fictional services, RFC 2606 domains (`example.com`), RFC 5737 test IP addresses (`198.51.100.x`, `203.0.113.x`), and clearly synthetic placeholder tokens. Never commit real customer tickets, production logs, or live API keys to version control.
