# GitHub Copilot Instructions for IncidentTriageAI

- Target Python 3.8+ using the Python standard library ONLY (no pip installs, no requests, no pydantic, no google-genai SDK).
- Start all Python modules with `from __future__ import annotations`.
- Support calling the Gemini REST API (:generateContent) via urllib.request using the x-goog-api-key header read from an environment variable (GEMINI_API_KEY by default), with configurable --base-url and --model. Never hardcode API keys or pass keys in URL query strings.
- Enforce local PII and secret redaction (emails, IP addresses, Bearer/JWT tokens, API keys, SQL connection strings) before building any outbound LLM payload, and save an audit copy of the redacted payload locally.
- Enforce structured JSON output via Gemini `responseMimeType` and `responseSchema`, validate required keys locally, and render a human-reviewable Markdown RCA and customer-update draft.
- Keep automated tests 100% offline using unittest and a local http.server.HTTPServer mock endpoint.
