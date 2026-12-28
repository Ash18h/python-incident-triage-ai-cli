from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any
import urllib.error
from urllib.parse import urlparse
import urllib.request

MIN_PYTHON = (3, 8)
if sys.version_info < MIN_PYTHON:
    sys.exit(
        f"Error: Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required "
        f"(detected {sys.version_info.major}.{sys.version_info.minor})."
    )

DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com"
DEFAULT_OPENAI_MODEL = "gpt-6-luna"

VALID_PRIORITIES = {"P1", "P2", "P3", "P4"}

SYSTEM_PROMPT = (
    "You are a senior L3 Application Support & Site Reliability Engineer operating under "
    "ITIL 4, ISO 27001, and UK GDPR standards. Analyse ONLY the provided redacted incident "
    "evidence (which may be a user ticket, stack trace, ApiHealthCheck CSV summary, or "
    "LogTriageTool CSV summary). Do not invent log entries, IP addresses, or credentials. "
    "Preserve exact correlation IDs, HTTP status codes, certificate dates, and timings when "
    "referencing evidence. Return strictly valid JSON matching the requested schema with:\n"
    "- priority: one of P1, P2, P3, P4\n"
    "- priority_rationale: concise ITIL impact/urgency justification\n"
    "- executive_summary: 2-3 clear sentences summarising what failed and probable impact\n"
    "- suspected_layers: list of implicated technical layers (e.g. IIS / App Pool, SQL, Reverse Proxy / WAF, TLS)\n"
    "- diagnostic_checks: 3-5 concrete, ordered next checks (referencing correlation IDs, APM, SQL, or LogTriageTool where relevant)\n"
    "- customer_update: plain-English, customer-safe status update free of internal server names or blame\n"
    "- rca_notes: concise technical hypothesis and preventative follow-up recommendations for an L2/L3 engineer to review."
)

GEMINI_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "priority": {
            "type": "STRING",
            "enum": ["P1", "P2", "P3", "P4"],
        },
        "priority_rationale": {"type": "STRING"},
        "executive_summary": {"type": "STRING"},
        "suspected_layers": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "diagnostic_checks": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "customer_update": {"type": "STRING"},
        "rca_notes": {"type": "STRING"},
    },
    "required": [
        "priority",
        "priority_rationale",
        "executive_summary",
        "suspected_layers",
        "diagnostic_checks",
        "customer_update",
        "rca_notes",
    ],
}

# Best-effort ordered local redaction rules (most specific secrets first to avoid double-counting)
REDACTION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "jwt_tokens",
        re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "known_secret_prefixes",
        re.compile(
            r"\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-(?:proj-)?[0-9A-Za-z\-_]{20,}|ghp_[0-9A-Za-z]{20,})\b"
        ),
        "[REDACTED_SECRET]",
    ),
    (
        "auth_headers",
        re.compile(
            r"(?i)(['\"]?Authorization['\"]?\s*:\s*['\"]?(?:Bearer|Basic|Token)\s+)"
            r"(?!\[REDACTED_)[^\s\r\n'\"]+"
        ),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        "api_keys",
        re.compile(
            r"(?i)(['\"]?(?:X-Api-Key|x-goog-api-key|api[_-]?key|apikey|access[_-]?token|"
            r"secret[_-]?key|client[_-]?secret)['\"]?\s*[:=]\s*['\"]?)"
            r"(?!\[REDACTED_)[A-Za-z0-9_\-\.]{8,}"
        ),
        r"\1[REDACTED_API_KEY]",
    ),
    (
        "connection_passwords",
        re.compile(
            r"(?i)(['\"]?(?:Password|Pwd)['\"]?\s*[:=]\s*['\"]?)(?!\[REDACTED_)[^;\r\n\"']+"
        ),
        r"\1[REDACTED_PASSWORD]",
    ),
    (
        "connection_users",
        re.compile(
            r"(?i)(['\"]?(?:User\s*Id|UID)['\"]?\s*[:=]\s*['\"]?)(?!\[REDACTED_)[^;\r\n\"']+"
        ),
        r"\1[REDACTED_DB_USER]",
    ),
    (
        "email_addresses",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
]

IPV4_PATTERN = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
IPV6_CANDIDATE_PATTERN = re.compile(r"(?<![A-Za-z0-9:])([0-9A-Fa-f:]{2,39})(?![A-Za-z0-9:])")
TIMESTAMP_PATTERN = re.compile(r"^\d{2}:\d{2}:\d{2}$")
TICKET_ID_PATTERN = re.compile(
    r"(?i)\b(?:ticket|incident|change|ref)\s*[:#]\s*([A-Z]{2,6}-\d{3,10})\b"
)


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Stateless AI incident triage and RCA/runbook drafter with best-effort local "
            "PII/secret redaction, HTTPS endpoint enforcement, structured JSON output, "
            "and offline dry-run support."
        )
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Path to raw ticket text (.txt/.log) or ApiHealthCheck/LogTriageTool CSV (.csv)",
    )
    parser.add_argument(
        "--ticket-id",
        help="Optional ticket/change ID for output filenames (e.g. CHG-4021, INC-88412)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("triage_out"),
        help="Directory for redacted audit payload, JSON triage, and Markdown RCA (default: triage_out)",
    )
    parser.add_argument(
        "--provider",
        choices=("gemini", "openai-compatible"),
        default="gemini",
        help="LLM REST provider format (default: gemini; use openai-compatible for Azure/OpenAI/internal gateways)",
    )
    parser.add_argument(
        "--model",
        help=(
            f"Model identifier (default: {DEFAULT_GEMINI_MODEL} for gemini, "
            f"{DEFAULT_OPENAI_MODEL} for openai-compatible)"
        ),
    )
    parser.add_argument(
        "--base-url",
        help=(
            "Override HTTPS API base URL (or set LLM_BASE_URL env var) for corporate VPN "
            "private endpoints, internal gateways, or local mock servers"
        ),
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Explicitly allow plain http:// in --base-url (intended ONLY for local mock/CI testing)",
    )
    parser.add_argument(
        "--auth-env",
        help="Environment variable holding API key/token (default: GEMINI_API_KEY or OPENAI_API_KEY)",
    )
    parser.add_argument(
        "--auth-header",
        help="Optional custom auth header name (e.g. 'api-key' for Azure OpenAI gateways)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="HTTP request timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=25,
        help="Maximum failure/warning CSV rows to include in prompt (default: 25)",
    )
    parser.add_argument(
        "--include-pass",
        action="store_true",
        help="Include PASS rows when ingesting an ApiHealthCheck CSV (default drops PASS noise)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run ingestion and local redaction only; write redacted audit file without calling any LLM API",
    )
    return parser.parse_args()


def sanitize_filename_token(value: str) -> str:
    """Keep ticket IDs safe for Windows and Linux filenames."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    return cleaned.strip("._-") or "INC-TRIAGE"


def validate_base_url(base_url: str, allow_insecure_http: bool = False) -> str:
    """Enforce HTTPS by default so API keys and evidence are not sent over cleartext HTTP."""
    cleaned = base_url.strip()
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(
            f"Unsupported URL scheme '{parsed.scheme}' in --base-url (expected https://)."
        )
    if not parsed.netloc:
        raise ValueError(f"Invalid --base-url '{base_url}': missing hostname.")
    if scheme == "http" and not allow_insecure_http:
        raise ValueError(
            "Refusing to target unencrypted http:// endpoint. Use https://, or pass "
            "--allow-insecure-http explicitly for local/mock testing."
        )
    return cleaned.rstrip("/")


def redact_sensitive_data(text: str) -> tuple[str, dict[str, int]]:
    """Best-effort local scrubbing of common PII and secret patterns before LLM transmission."""
    counts: dict[str, int] = {}
    redacted = text

    for category, pattern, replacement in REDACTION_RULES:
        redacted, num_subs = pattern.subn(replacement, redacted)
        counts[category] = num_subs

    ip_count = 0

    def _replace_ipv4(match: re.Match[str]) -> str:
        nonlocal ip_count
        octets = [int(g) for g in match.groups()]
        if all(0 <= octet <= 255 for octet in octets):
            ip_count += 1
            return f"[REDACTED_IP_{ip_count}]"
        return match.group(0)

    redacted = IPV4_PATTERN.sub(_replace_ipv4, redacted)

    def _replace_ipv6(match: re.Match[str]) -> str:
        nonlocal ip_count
        token = match.group(1)
        if token.count(":") < 2 or TIMESTAMP_PATTERN.match(token):
            return token
        try:
            ipaddress.IPv6Address(token)
        except ValueError:
            return token
        ip_count += 1
        return f"[REDACTED_IP_{ip_count}]"

    redacted = IPV6_CANDIDATE_PATTERN.sub(_replace_ipv6, redacted)
    counts["ip_addresses"] = ip_count
    return redacted, counts


def format_api_health_csv(
    rows: list[dict[str, str]],
    include_pass: bool,
    max_rows: int,
    ticket_id: str,
) -> tuple[str, dict[str, int]]:
    """Convert ApiHealthCheck 24-column CSV rows into a compact diagnostic brief."""
    pass_count = sum(1 for r in rows if (r.get("result") or "").upper() == "PASS")
    warn_count = sum(1 for r in rows if (r.get("result") or "").upper() == "WARN")
    fail_count = sum(1 for r in rows if (r.get("result") or "").upper() == "FAIL")

    selected = [
        r
        for r in rows
        if include_pass or (r.get("result") or "").upper() != "PASS"
    ]
    rank = {"FAIL": 0, "WARN": 1, "PASS": 2}
    selected.sort(key=lambda r: rank.get((r.get("result") or "").upper(), 3))
    truncated = max(0, len(selected) - max_rows)
    selected = selected[:max_rows]

    lines = [
        (
            f"SOURCE: ApiHealthCheck CSV | TICKET: {ticket_id} | "
            f"TOTAL_ROWS: {len(rows)} ({fail_count} FAIL, {warn_count} WARN, {pass_count} PASS) | "
            f"ROWS_INCLUDED: {len(selected)}"
        )
    ]
    if truncated:
        lines.append(f"NOTE: {truncated} additional row(s) omitted due to --max-rows={max_rows}.")
    lines.append("")

    if not selected:
        lines.append("All endpoints reported PASS; no FAIL or WARN findings to triage.")
    else:
        for idx, row in enumerate(selected, start=1):
            lines.append(
                f"[{idx}] {row.get('result', 'UNKNOWN')} | {row.get('endpoint_name', 'Unknown')} | "
                f"{row.get('http_method', 'GET')} {row.get('url', 'N/A')}"
            )
            lines.append(
                f"    Timestamp UTC: {row.get('timestamp_utc', 'N/A')} | "
                f"IP: {row.get('resolved_ip', 'N/A')} | Status: {row.get('http_status', 'N/A')} | "
                f"Timings: dns={row.get('dns_ms', 'N/A')}ms tls={row.get('tls_ms', 'N/A')}ms "
                f"http={row.get('http_ms', 'N/A')}ms total={row.get('duration_ms', 'N/A')}ms"
            )
            lines.append(
                f"    Cert: {row.get('cert_status', 'N/A')} "
                f"(expiry={row.get('cert_expiry_utc', 'N/A')}, days_left={row.get('cert_days_left', 'N/A')}, "
                f"issuer={row.get('cert_issuer', 'N/A')}, tls={row.get('tls_version', 'N/A')})"
            )
            lines.append(
                f"    Correlation-ID: {row.get('correlation_id', 'N/A')} | "
                f"Edge: {row.get('edge_trace_headers', 'N/A')} | Attempts: {row.get('attempts', '1')}"
            )
            lines.append(f"    Cause: {row.get('probable_cause', 'N/A')}")
            lines.append(f"    Suggested Next Step: {row.get('next_investigation_step', 'N/A')}")
            lines.append("")

    stats = {
        "total_rows": len(rows),
        "included_rows": len(selected),
        "skipped_pass_rows": 0 if include_pass else pass_count,
        "fail_rows": fail_count,
        "warn_rows": warn_count,
    }
    return "\n".join(lines).strip() + "\n", stats


def format_log_triage_csv(
    rows: list[dict[str, str]],
    max_rows: int,
    ticket_id: str,
) -> tuple[str, dict[str, int]]:
    """Convert LogTriageTool CSV rows (IIS W3C / HTTPERR) into a compact brief."""
    selected = rows[:max_rows]
    truncated = max(0, len(rows) - max_rows)
    lines = [
        (
            f"SOURCE: LogTriageTool CSV | TICKET: {ticket_id} | "
            f"TOTAL_ROWS: {len(rows)} | ROWS_INCLUDED: {len(selected)}"
        )
    ]
    if truncated:
        lines.append(f"NOTE: {truncated} additional row(s) omitted due to --max-rows={max_rows}.")
    lines.append("")

    for idx, row in enumerate(selected, start=1):
        summary_parts = [f"{k}={v}" for k, v in row.items() if v not in ("", None, "-")]
        lines.append(f"[{idx}] " + " | ".join(summary_parts))

    stats = {
        "total_rows": len(rows),
        "included_rows": len(selected),
        "skipped_pass_rows": 0,
    }
    return "\n".join(lines).strip() + "\n", stats


def load_input_evidence(
    input_path: Path,
    ticket_id_arg: str | None,
    include_pass: bool,
    max_rows: int,
) -> tuple[str, str, str, dict[str, int]]:
    """Load ticket text or Project 1/2 CSV and return (ticket_id, input_type, raw_evidence, stats)."""
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    if input_path.suffix.lower() == ".csv":
        with input_path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            fieldnames = set(reader.fieldnames or [])
            rows = list(reader)

        if not fieldnames:
            raise ValueError(f"CSV file has no header row: {input_path}")

        ticket_id = sanitize_filename_token(ticket_id_arg or input_path.stem)
        if {"endpoint_name", "result", "probable_cause"}.issubset(fieldnames):
            evidence, stats = format_api_health_csv(rows, include_pass, max_rows, ticket_id)
            return ticket_id, "ApiHealthCheck CSV", evidence, stats

        evidence, stats = format_log_triage_csv(rows, max_rows, ticket_id)
        return ticket_id, "LogTriageTool / Diagnostic CSV", evidence, stats

    with input_path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        raw_text = handle.read().strip()
    if not raw_text:
        raise ValueError(f"Input file is empty: {input_path}")

    detected_ticket = None
    if not ticket_id_arg:
        match = TICKET_ID_PATTERN.search(raw_text)
        if match:
            detected_ticket = match.group(1).upper()

    ticket_id = sanitize_filename_token(ticket_id_arg or detected_ticket or input_path.stem)
    evidence = f"SOURCE: Raw Incident Ticket / Trace | TICKET: {ticket_id}\n\n{raw_text}\n"
    stats = {"total_chars": len(raw_text)}
    return ticket_id, "Raw Ticket / Stack Trace", evidence, stats


def build_llm_request(
    provider: str,
    base_url: str,
    model: str,
    api_key: str,
    redacted_evidence: str,
    custom_auth_header: str | None = None,
    allow_insecure_http: bool = False,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Construct validated provider-specific REST URL, headers, and JSON body."""
    clean_base = validate_base_url(base_url, allow_insecure_http=allow_insecure_http)

    if provider == "gemini":
        if ":generateContent" in clean_base:
            url = clean_base
        else:
            url = f"{clean_base}/v1beta/models/{model}:generateContent"

        auth_hdr = custom_auth_header or "x-goog-api-key"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "IncidentTriageAI/1.0 (Python-StdLib)",
            auth_hdr: api_key,
        }
        payload: dict[str, Any] = {
            "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": [{"role": "user", "parts": [{"text": redacted_evidence}]}],
            "generationConfig": {
                "temperature": 0.2,
                "responseMimeType": "application/json",
                "responseSchema": GEMINI_RESPONSE_SCHEMA,
            },
        }
        return url, headers, payload

    # OpenAI-compatible REST endpoint (OpenAI, Azure OpenAI, LiteLLM/Kong, local vLLM/Ollama)
    if "/chat/completions" in clean_base:
        url = clean_base
    else:
        url = f"{clean_base}/v1/chat/completions"

    headers = {
        "Content-Type": "application/json",
        "User-Agent": "IncidentTriageAI/1.0 (Python-StdLib)",
    }
    if custom_auth_header:
        headers[custom_auth_header] = api_key
    else:
        headers["Authorization"] = f"Bearer {api_key}"

    schema_reminder = (
        "Respond strictly with a single JSON object containing keys: "
        "priority (P1|P2|P3|P4), priority_rationale (string), executive_summary (string), "
        "suspected_layers (array of strings), diagnostic_checks (array of strings), "
        "customer_update (string), rca_notes (string)."
    )
    payload = {
        "model": model,
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": f"{SYSTEM_PROMPT}\n\n{schema_reminder}"},
            {"role": "user", "content": redacted_evidence},
        ],
    }
    return url, headers, payload


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP 3xx redirects to prevent HTTPS downgrades and cross-host credential forwarding."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _extract_secret_values(headers: dict[str, str]) -> tuple[str, ...]:
    """Collect active credential strings from request headers for defense-in-depth scrubbing."""
    ignored = {"content-type", "accept", "user-agent"}
    secrets: list[str] = []
    for name, value in headers.items():
        if name.lower() in ignored or not value:
            continue
        cleaned = value.strip()
        if len(cleaned) >= 4:
            secrets.append(cleaned)
        if cleaned.lower().startswith("bearer "):
            token = cleaned[7:].strip()
            if len(token) >= 4:
                secrets.append(token)
    return tuple(secrets)


def _scrub_text(text: str, secret_values: tuple[str, ...] = ()) -> str:
    """Apply best-effort local redaction plus exact active-credential scrubbing."""
    scrubbed, _ = redact_sensitive_data(text)
    for secret in secret_values:
        if secret and secret in scrubbed:
            scrubbed = scrubbed.replace(secret, "[REDACTED_SECRET]")
    return scrubbed


def _sanitize_error_snippet(
    text: str,
    secret_values: tuple[str, ...] = (),
    limit: int = 200,
) -> str:
    """Redact and truncate upstream response snippets before surfacing them to stderr."""
    scrubbed = _scrub_text(text, secret_values)
    collapsed = " ".join(scrubbed.split())
    if len(collapsed) > limit:
        return collapsed[:limit] + "..."
    return collapsed


def call_llm_api(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_sec: float,
) -> tuple[dict[str, Any], float]:
    """Send HTTPS POST request via standard library urllib (respects corporate HTTPS_PROXY, blocks redirects)."""
    body_bytes = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url=url, data=body_bytes, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    secret_values = _extract_secret_values(headers)

    start = time.perf_counter()
    try:
        with opener.open(request, timeout=timeout_sec) as response:
            raw_body = response.read().decode("utf-8", errors="replace")
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
    except urllib.error.HTTPError as error:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        raw_detail = ""
        try:
            if error.code not in (301, 302, 303, 307, 308):
                raw_detail = error.read().decode("utf-8", errors="replace")
        except OSError:
            raw_detail = ""
        finally:
            try:
                error.close()
            except OSError:
                pass

        if error.code in (301, 302, 303, 307, 308):
            raise RuntimeError(
                f"LLM endpoint attempted an HTTP {error.code} redirect after {elapsed_ms} ms. "
                "Redirects are blocked to prevent HTTPS downgrades and cross-host credential forwarding."
            ) from error

        detail = _sanitize_error_snippet(raw_detail, secret_values, limit=300)
        if error.code in (401, 403):
            raise RuntimeError(
                f"API authentication failed (HTTP {error.code} after {elapsed_ms} ms). "
                f"Verify your API key/token and permissions. Details: {detail}"
            ) from error
        if error.code == 429:
            raise RuntimeError(
                f"API rate limit or Free Tier quota exceeded (HTTP 429 after {elapsed_ms} ms). "
                f"Wait briefly and retry, or check your quota limits. Details: {detail}"
            ) from error
        raise RuntimeError(
            f"LLM endpoint returned HTTP {error.code} after {elapsed_ms} ms. Details: {detail}"
        ) from error
    except urllib.error.URLError as error:
        reason = _sanitize_error_snippet(str(error.reason), secret_values, limit=200)
        raise RuntimeError(
            f"Network error contacting LLM endpoint ({reason}). "
            "Verify --base-url, VPN routing, proxy settings (HTTPS_PROXY), or TLS root CA trust."
        ) from error
    except (socket.timeout, TimeoutError) as error:
        raise RuntimeError(
            f"LLM request timed out after {timeout_sec}s. Retry or increase --timeout."
        ) from error

    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError as error:
        snippet = _sanitize_error_snippet(raw_body, secret_values, limit=200)
        raise RuntimeError(f"LLM endpoint returned non-JSON HTTP body: {snippet}") from error

    if not isinstance(parsed, dict):
        raise RuntimeError("LLM endpoint returned JSON that was not a top-level object.")

    return parsed, elapsed_ms


def extract_and_validate_triage(
    provider: str,
    response_json: dict[str, Any],
    secret_values: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Extract model text payload, enforce the triage JSON contract, and scrub model output."""
    if not isinstance(response_json, dict):
        raise ValueError("LLM response payload must be a JSON object.")

    if provider == "gemini":
        candidates = response_json.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise ValueError("Gemini response did not contain any candidates.")
        first_candidate = candidates[0]
        if not isinstance(first_candidate, dict):
            raise ValueError("Gemini candidate entry must be a JSON object.")
        content = first_candidate.get("content")
        if not isinstance(content, dict):
            raise ValueError("Gemini candidate content must be a JSON object.")
        parts = content.get("parts")
        if not isinstance(parts, list):
            raise ValueError("Gemini candidate parts must be a list.")
        text_chunks = [
            p.get("text", "")
            for p in parts
            if isinstance(p, dict) and isinstance(p.get("text"), str) and p.get("text")
        ]
        raw_text = "\n".join(text_chunks).strip()
    else:
        choices = response_json.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ValueError("OpenAI-compatible response did not contain any choices.")
        first_choice = choices[0]
        if not isinstance(first_choice, dict):
            raise ValueError("OpenAI-compatible choice entry must be a JSON object.")
        message = first_choice.get("message")
        if not isinstance(message, dict):
            raise ValueError("OpenAI-compatible choice message must be a JSON object.")
        content = message.get("content")
        if not isinstance(content, str):
            raise ValueError("OpenAI-compatible message content must be a string.")
        raw_text = content.strip()

    if not raw_text:
        raise ValueError("Model returned an empty text response.")

    if raw_text.startswith("```"):
        raw_text = re.sub(r"^```(?:json)?\s*", "", raw_text)
        raw_text = re.sub(r"\s*```$", "", raw_text)

    try:
        triage = json.loads(raw_text)
    except json.JSONDecodeError as error:
        snippet = _sanitize_error_snippet(raw_text, secret_values, limit=200)
        raise ValueError(f"Model output was not valid JSON: {snippet}") from error

    if not isinstance(triage, dict):
        raise ValueError("Model JSON output must be a JSON object.")

    required_str_keys = (
        "priority",
        "priority_rationale",
        "executive_summary",
        "customer_update",
        "rca_notes",
    )
    for key in required_str_keys:
        val = triage.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Missing or empty required string field '{key}' in model JSON.")

    priority = triage["priority"].strip().upper()
    if priority not in VALID_PRIORITIES:
        raise ValueError(
            f"Invalid priority '{priority}' (expected one of {sorted(VALID_PRIORITIES)})."
        )

    for list_key in ("suspected_layers", "diagnostic_checks"):
        items = triage.get(list_key)
        if (
            not isinstance(items, list)
            or not items
            or not all(isinstance(i, str) and i.strip() for i in items)
        ):
            raise ValueError(f"Field '{list_key}' must be a non-empty list of strings.")

    return {
        "priority": priority,
        "priority_rationale": _scrub_text(triage["priority_rationale"].strip(), secret_values),
        "executive_summary": _scrub_text(triage["executive_summary"].strip(), secret_values),
        "suspected_layers": [
            _scrub_text(item.strip(), secret_values) for item in triage["suspected_layers"]
        ],
        "diagnostic_checks": [
            _scrub_text(item.strip(), secret_values) for item in triage["diagnostic_checks"]
        ],
        "customer_update": _scrub_text(triage["customer_update"].strip(), secret_values),
        "rca_notes": _scrub_text(triage["rca_notes"].strip(), secret_values),
    }


def render_markdown_rca(record: dict[str, Any]) -> str:
    """Render a ready-to-paste Markdown RCA, diagnostic checklist, and customer update."""
    redaction_parts = [
        f"{k.replace('_', ' ')}: {v}"
        for k, v in record["redaction_counts"].items()
        if v > 0
    ]
    redaction_summary = ", ".join(redaction_parts) if redaction_parts else "none detected"

    layers_md = "\n".join(f"- {layer}" for layer in record["suspected_layers"])
    checks_md = "\n".join(
        f"{idx}. {step}" for idx, step in enumerate(record["diagnostic_checks"], start=1)
    )

    return (
        f"# Incident Triage & Draft RCA — {record['ticket_id']}\n\n"
        f"> **Status:** AI-Generated Draft (Requires L2/L3 Engineer Review before publication)  \n"
        f"> **Suggested Priority:** `{record['priority']}` | **Generated (UTC):** {record['generated_utc']}  \n"
        f"> **Source:** `{record['source_file']}` ({record['input_type']}) | **Model:** `{record['model']}`  \n"
        f"> **Best-Effort Local Redaction:** {redaction_summary}\n\n"
        f"## 1. Executive Summary\n\n"
        f"{record['executive_summary']}\n\n"
        f"**Priority Rationale ({record['priority']}):** {record['priority_rationale']}\n\n"
        f"## 2. Suspected Technical Layers\n\n"
        f"{layers_md}\n\n"
        f"## 3. Immediate Ordered Diagnostic Checks\n\n"
        f"{checks_md}\n\n"
        f"## 4. Stakeholder / Customer-Safe Update Draft\n\n"
        f"> {record['customer_update']}\n\n"
        f"## 5. Technical RCA Notes & Follow-Up Actions\n\n"
        f"{record['rca_notes']}\n"
    )


def format_redaction_summary(counts: dict[str, int]) -> str:
    """Format a compact console summary of local redaction counts."""
    non_zero = [f"{v} {k.replace('_', ' ')}" for k, v in counts.items() if v > 0]
    return ", ".join(non_zero) if non_zero else "0 sensitive patterns detected"


def main() -> int:
    """Orchestrate ingestion, best-effort local redaction, LLM call, validation, and export."""
    args = parse_args()

    try:
        ticket_id, input_type, raw_evidence, input_stats = load_input_evidence(
            args.input, args.ticket_id, args.include_pass, max(1, args.max_rows)
        )
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    redacted_evidence, redaction_counts = redact_sensitive_data(raw_evidence)

    provider = args.provider
    model = args.model or (DEFAULT_GEMINI_MODEL if provider == "gemini" else DEFAULT_OPENAI_MODEL)
    default_base = DEFAULT_GEMINI_BASE_URL if provider == "gemini" else DEFAULT_OPENAI_BASE_URL
    base_url = args.base_url or os.environ.get("LLM_BASE_URL") or default_base
    auth_env = args.auth_env or ("GEMINI_API_KEY" if provider == "gemini" else "OPENAI_API_KEY")

    try:
        validate_base_url(base_url, allow_insecure_http=args.allow_insecure_http)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    args.out_dir.mkdir(parents=True, exist_ok=True)
    redacted_path = args.out_dir / f"{ticket_id}_redacted.txt"
    redacted_path.write_text(redacted_evidence, encoding="utf-8")

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"IncidentTriageAI — {now_utc}")
    print(f"Ticket ID      : {ticket_id}")
    if "total_rows" in input_stats:
        print(
            f"Input detected : {input_type} ({input_stats['total_rows']} rows total -> "
            f"{input_stats['skipped_pass_rows']} PASS skipped, "
            f"{input_stats['included_rows']} retained)"
        )
    else:
        print(f"Input detected : {input_type} ({input_stats['total_chars']} chars)")
    print(f"Redaction pass : {format_redaction_summary(redaction_counts)} (best-effort; verify audit file)")
    print(f"Audit payload  : {redacted_path}")

    if args.dry_run:
        target_url, _, preview_payload = build_llm_request(
            provider=provider,
            base_url=base_url,
            model=model,
            api_key="<REDACTED_IN_DRY_RUN>",
            redacted_evidence=redacted_evidence,
            custom_auth_header=args.auth_header,
            allow_insecure_http=args.allow_insecure_http,
        )
        print(f"Dry-run mode   : No network call made (would POST to {target_url})")
        print(f"Auth env var   : {auth_env} (not required in --dry-run)")
        print(f"Payload size   : {len(json.dumps(preview_payload))} bytes")
        return 0

    api_key = os.environ.get(auth_env, "").strip()
    if not api_key:
        print(
            f"Error: Environment variable '{auth_env}' is not set.\n"
            f"Set it in your current PowerShell session (e.g. $env:{auth_env} = '<your-key>') "
            "or run with --dry-run to verify local redaction without calling an API.",
            file=sys.stderr,
        )
        return 1

    url, headers, payload = build_llm_request(
        provider=provider,
        base_url=base_url,
        model=model,
        api_key=api_key,
        redacted_evidence=redacted_evidence,
        custom_auth_header=args.auth_header,
        allow_insecure_http=args.allow_insecure_http,
    )

    print(f"Calling LLM    : {provider} / {model}")
    secret_values = _extract_secret_values(headers)
    try:
        response_json, elapsed_ms = call_llm_api(url, headers, payload, args.timeout)
        triage = extract_and_validate_triage(provider, response_json, secret_values=secret_values)
    except (RuntimeError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    full_record: dict[str, Any] = {
        **triage,
        "ticket_id": ticket_id,
        "generated_utc": now_utc,
        "source_file": args.input.name,
        "input_type": input_type,
        "provider": provider,
        "model": model,
        "redaction_counts": redaction_counts,
        "requires_human_review": True,
    }

    triage_json_path = args.out_dir / f"{ticket_id}_triage.json"
    rca_md_path = args.out_dir / f"{ticket_id}_rca.md"

    triage_json_path.write_text(json.dumps(full_record, indent=2), encoding="utf-8")
    rca_md_path.write_text(render_markdown_rca(full_record), encoding="utf-8")

    print(f"Status         : 200 OK ({elapsed_ms} ms)")
    print(f"Triage Verdict : [{full_record['priority']}] {full_record['executive_summary']}")
    print("Artifacts Saved:")
    print(f"  1. {redacted_path}")
    print(f"  2. {triage_json_path}")
    print(f"  3. {rca_md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())