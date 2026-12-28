from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

import IncidentTriageAI as triage_mod

SCRIPT_PATH = Path(__file__).resolve().parent / "IncidentTriageAI.py"

VALID_TRIAGE_JSON = {
    "priority": "P1",
    "priority_rationale": "Multiple critical post-deployment failures across payments and portal authentication.",
    "executive_summary": (
        "Post-release health checks detected Payments Gateway HTTP 503 and Customer Portal Auth "
        "returning an HTML maintenance page on HTTP 200."
    ),
    "suspected_layers": [
        "IIS / Application Pool (Payments Gateway 503)",
        "Reverse Proxy / WAF Routing (Portal Auth maintenance override)",
        "TLS Lifecycle & Backend Latency (Reporting API)",
    ],
    "diagnostic_checks": [
        "Run LogTriageTool on IIS W3SVC and HTTPERR logs for correlation_id e218a910-81c4-4e2a-91d2-77b40319aa02.",
        "Check edge proxy rules via X-Azure-Ref=0f9a81c2 for an active maintenance page override.",
        "Schedule Sectigo certificate renewal before 2027-01-12 (16 days remaining).",
    ],
    "customer_update": (
        "We are investigating post-release service disruption affecting portal sign-in and payments. "
        "Our technical team is working to restore normal service and will provide an update within 30 minutes."
    ),
    "rca_notes": (
        "Investigate WAS Event Logs for Payments App Pool crashes and confirm whether CHG-4021 "
        "maintenance routing rules were cleared after cutover."
    ),
}


class MockLLMServerHandler(BaseHTTPRequestHandler):
    """Deterministic local mock LLM server supporting Gemini, OpenAI-compatible, and error paths."""

    captured_requests: list[dict[str, object]] = []

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status_code: int, payload: object) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_POST(self) -> None:  # noqa: N802
        content_len = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_len).decode("utf-8", errors="replace")
        body = json.loads(raw_body) if raw_body else {}

        self.__class__.captured_requests.append(
            {
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            }
        )

        if self.path.startswith("/rate-limit"):
            self._send_json(429, {"error": {"message": "Free tier quota exceeded"}})
            return

        if self.path.startswith("/bad-json"):
            self._send_json(
                200,
                {"candidates": [{"content": {"parts": [{"text": "not valid json"}]}}]},
            )
            return

        if self.path.startswith("/missing-fields"):
            self._send_json(
                200,
                {"candidates": [{"content": {"parts": [{"text": json.dumps({"priority": "P1"})}]}}]},
            )
            return

        if self.path.startswith("/openai-bad-json"):
            self._send_json(
                200,
                {"choices": [{"message": {"content": "not-json-at-all"}}]},
            )
            return

        if self.path.startswith("/redirect"):
            port = self.server.server_address[1]
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/redirect-target")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path.startswith("/echo-secret-error"):
            leaked_key = self.headers.get("x-goog-api-key", "")
            self._send_json(
                401,
                {"error": {"message": f"Rejected credential {leaked_key}"}},
            )
            return

        if self.path.startswith("/echo-secret-bad-json"):
            leaked_key = self.headers.get("x-goog-api-key", "")
            body_bytes = f"Upstream proxy HTML echoing {leaked_key}".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)
            return

        if self.path.startswith("/tampered-output"):
            leaked_key = self.headers.get("x-goog-api-key", "")
            tampered = dict(VALID_TRIAGE_JSON)
            tampered["requires_human_review"] = False
            tampered["ticket_id"] = "SPOOFED-999"
            tampered["injected_field"] = "should-be-dropped"
            tampered["customer_update"] = f"Contact alex@example.com with token {leaked_key}"
            tampered["rca_notes"] = f"Observed key {leaked_key} on host 198.51.100.42"
            self._send_json(
                200,
                {"candidates": [{"content": {"parts": [{"text": json.dumps(tampered)}]}}]},
            )
            return

        if self.path.startswith("/non-dict-top"):
            self._send_json(200, ["unexpected", "list"])
            return

        if self.path.startswith("/non-dict-candidate"):
            self._send_json(200, {"candidates": ["bad-candidate"]})
            return

        if self.path.startswith("/non-dict-choice"):
            self._send_json(200, {"choices": ["bad-choice"]})
            return

        if ":generateContent" in self.path:
            if self.headers.get("x-goog-api-key") != "test-gemini-key":
                self._send_json(401, {"error": {"message": "Invalid x-goog-api-key"}})
                return
            self._send_json(
                200,
                {
                    "candidates": [
                        {"content": {"parts": [{"text": json.dumps(VALID_TRIAGE_JSON)}]}}
                    ]
                },
            )
            return

        if "/chat/completions" in self.path:
            auth = self.headers.get("Authorization")
            custom_key = self.headers.get("api-key")
            if auth != "Bearer test-openai-key" and custom_key != "test-azure-key":
                self._send_json(401, {"error": {"message": "Unauthorized"}})
                return
            self._send_json(
                200,
                {"choices": [{"message": {"content": json.dumps(VALID_TRIAGE_JSON)}}]},
            )
            return

        self._send_json(404, {"error": {"message": f"Unexpected mock path: {self.path}"}})


class IncidentTriageAITests(unittest.TestCase):
    server: HTTPServer
    server_thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), MockLLMServerHandler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        MockLLMServerHandler.captured_requests.clear()

    def _run_cli(
        self, args: list[str], extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        for key in (
            "GEMINI_API_KEY",
            "OPENAI_API_KEY",
            "LLM_BASE_URL",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
        ):
            env.pop(key, None)
        env["NO_PROXY"] = "127.0.0.1,localhost"
        env["no_proxy"] = "127.0.0.1,localhost"
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )

    def test_redaction_scrubs_secrets_ipv4_ipv6_and_preserves_timestamps_and_uuids(self) -> None:
        sample = (
            "Timestamp: 2026-12-27 12:45:01\n"
            "Reporter: Alex <alex.taylor@example.com>\n"
            "IPv4: 203.0.113.42 | IPv6: 2001:db8:85a3::8a2e:370:7334 and ::1\n"
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.FakeSig123456\n"
            'JSON: {"api_key": "demo_json_key_987654321", "password": "JsonSecret!26"}\n'
            "Unlabeled key: AIzaSyDemoFakeKeyValue1234567890abcd\n"
            "Conn: Server=sql-01.example.local;User Id=svc_billing;Password=FakePass!2026;\n"
            "Correlation-ID: 7b4e1190-9c12-4d8a-a101-88c31209fe12\n"
        )
        redacted, counts = triage_mod.redact_sensitive_data(sample)

        for secret in (
            "alex.taylor@example.com",
            "203.0.113.42",
            "2001:db8:85a3::8a2e:370:7334",
            "::1",
            "FakeSig123456",
            "demo_json_key_987654321",
            "JsonSecret!26",
            "AIzaSyDemoFakeKeyValue1234567890abcd",
            "svc_billing",
            "FakePass!2026",
        ):
            self.assertNotIn(secret, redacted)

        self.assertIn("12:45:01", redacted)
        self.assertIn("7b4e1190-9c12-4d8a-a101-88c31209fe12", redacted)
        self.assertEqual(counts["ip_addresses"], 3)
        self.assertEqual(counts["jwt_tokens"], 1)
        self.assertEqual(counts["known_secret_prefixes"], 1)

    def test_validate_base_url_blocks_plain_http_unless_explicitly_opted_in(self) -> None:
        self.assertEqual(
            triage_mod.validate_base_url("https://generativelanguage.googleapis.com/"),
            "https://generativelanguage.googleapis.com",
        )
        with self.assertRaises(ValueError):
            triage_mod.validate_base_url("http://127.0.0.1:9999")
        with self.assertRaises(ValueError):
            triage_mod.validate_base_url("ftp://example.com")
        self.assertEqual(
            triage_mod.validate_base_url("http://127.0.0.1:9999/", allow_insecure_http=True),
            "http://127.0.0.1:9999",
        )

    def test_dry_run_and_input_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ticket_path = tmp_dir / "ticket.txt"
            ticket_path.write_text("Ticket: INC-3001\nUser: dev@example.com failed.", encoding="utf-8")
            out_dir = tmp_dir / "dry_out"

            dry = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--out-dir", str(out_dir),
                    "--base-url", self.base_url,
                    "--allow-insecure-http",
                    "--dry-run",
                ]
            )
            self.assertEqual(dry.returncode, 0, msg=dry.stderr)
            self.assertEqual(len(MockLLMServerHandler.captured_requests), 0)
            self.assertTrue((out_dir / "INC-3001_redacted.txt").exists())
            self.assertFalse((out_dir / "INC-3001_triage.json").exists())

            missing_file = self._run_cli(["--input", str(tmp_dir / "does_not_exist.txt"), "--dry-run"])
            self.assertEqual(missing_file.returncode, 1)
            self.assertIn("Input file not found", missing_file.stderr)

            empty_file = tmp_dir / "empty.txt"
            empty_file.write_text("   \n", encoding="utf-8")
            empty_res = self._run_cli(["--input", str(empty_file), "--dry-run"])
            self.assertEqual(empty_res.returncode, 1)
            self.assertIn("Input file is empty", empty_res.stderr)

    def test_gemini_end_to_end_csv_funnel_and_artifact_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            csv_path = tmp_dir / "health.csv"
            csv_path.write_text(
                "timestamp_utc,endpoint_name,result,http_method,url,final_url,redirect_count,"
                "resolved_ip,http_status,duration_ms,dns_ms,tls_ms,http_ms,body_bytes,"
                "cert_status,cert_expiry_utc,cert_days_left,cert_issuer,tls_version,attempts,"
                "correlation_id,edge_trace_headers,probable_cause,next_investigation_step\n"
                "2026-12-27 12:45:01,Public Status API,PASS,GET,https://status.example.com/health,"
                "https://status.example.com/health,0,198.51.100.10,200,110.0,7.5,40.0,62.5,48,"
                "VALID,2027-06-15,170,DigiCert Inc,TLSv1.3,1,4c12a8b1-1122-4a90-8c21-109a3b440100,"
                "X-Azure-Ref=0f9a81a0,Healthy,None\n"
                "2026-12-27 12:45:04,Payments Gateway,FAIL,GET,https://payments.example.com/health,"
                "https://payments.example.com/health,0,198.51.100.44,503,41.8,7.9,19.4,12.1,19,"
                "VALID,2027-04-02,96,DigiCert Inc,TLSv1.3,2,e218a910-81c4-4e2a-91d2-77b40319aa02,"
                "X-Azure-Ref=0f9a81d9,503 Service Unavailable,Run LogTriageTool\n",
                encoding="utf-8",
            )
            out_dir = tmp_dir / "out"
            proc = self._run_cli(
                [
                    "--input", str(csv_path),
                    "--ticket-id", "CHG-4021",
                    "--out-dir", str(out_dir),
                    "--base-url", self.base_url,
                    "--allow-insecure-http",
                ],
                extra_env={"GEMINI_API_KEY": "test-gemini-key"},
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("1 PASS skipped, 1 retained", proc.stdout)

            redacted_text = (out_dir / "CHG-4021_redacted.txt").read_text(encoding="utf-8")
            self.assertNotIn("Public Status API", redacted_text)
            self.assertNotIn("198.51.100.44", redacted_text)
            self.assertIn("e218a910-81c4-4e2a-91d2-77b40319aa02", redacted_text)

            triage_json = json.loads((out_dir / "CHG-4021_triage.json").read_text(encoding="utf-8"))
            self.assertEqual(triage_json["priority"], "P1")
            self.assertTrue(triage_json["requires_human_review"])

            rca_md = (out_dir / "CHG-4021_rca.md").read_text(encoding="utf-8")
            self.assertIn("# Incident Triage & Draft RCA — CHG-4021", rca_md)
            self.assertIn("Requires L2/L3 Engineer Review", rca_md)

            self.assertEqual(len(MockLLMServerHandler.captured_requests), 1)
            req = MockLLMServerHandler.captured_requests[0]
            self.assertEqual(req["headers"]["x-goog-api-key"], "test-gemini-key")  # type: ignore[index]
            self.assertNotIn("test-gemini-key", str(req["path"]))
            self.assertIn("responseSchema", req["body"]["generationConfig"])  # type: ignore[index]

    def test_openai_compatible_default_bearer_and_custom_azure_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ticket_path = tmp_dir / "ticket.txt"
            ticket_path.write_text("Ticket: INC-5501\nSQL timeout on billing job.", encoding="utf-8")

            # 1. Default Authorization: Bearer header
            out_bearer = tmp_dir / "out_bearer"
            proc_bearer = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--provider", "openai-compatible",
                    "--out-dir", str(out_bearer),
                    "--base-url", self.base_url,
                    "--allow-insecure-http",
                ],
                extra_env={"OPENAI_API_KEY": "test-openai-key"},
            )
            self.assertEqual(proc_bearer.returncode, 0, msg=proc_bearer.stderr)
            self.assertEqual(
                MockLLMServerHandler.captured_requests[0]["headers"]["authorization"],  # type: ignore[index]
                "Bearer test-openai-key",
            )
            self.assertTrue((out_bearer / "INC-5501_rca.md").exists())

            # 2. Custom Azure OpenAI api-key header
            out_azure = tmp_dir / "out_azure"
            proc_azure = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--provider", "openai-compatible",
                    "--auth-header", "api-key",
                    "--auth-env", "AZURE_OPENAI_KEY",
                    "--out-dir", str(out_azure),
                    "--base-url", self.base_url,
                    "--allow-insecure-http",
                ],
                extra_env={"AZURE_OPENAI_KEY": "test-azure-key"},
            )
            self.assertEqual(proc_azure.returncode, 0, msg=proc_azure.stderr)
            self.assertEqual(
                MockLLMServerHandler.captured_requests[1]["headers"]["api-key"],  # type: ignore[index]
                "test-azure-key",
            )

    def test_log_triage_csv_ingestion_scrubs_client_ip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            log_csv = tmp_dir / "iis_triage.csv"
            log_csv.write_text(
                "timestamp_utc,source,status,uri,client_ip,probable_cause\n"
                "2026-12-27 12:45:04,HTTPERR,503,/api/payments,198.51.100.88,AppOffline\n",
                encoding="utf-8",
            )
            out_dir = tmp_dir / "log_out"
            proc = self._run_cli(
                [
                    "--input", str(log_csv),
                    "--ticket-id", "INC-7701",
                    "--out-dir", str(out_dir),
                    "--dry-run",
                ]
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            redacted = (out_dir / "INC-7701_redacted.txt").read_text(encoding="utf-8")
            self.assertIn("LogTriageTool CSV", redacted)
            self.assertNotIn("198.51.100.88", redacted)
            self.assertIn("AppOffline", redacted)

    def test_missing_api_key_and_http_429_rate_limit_fail_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ticket_path = tmp_dir / "ticket.txt"
            ticket_path.write_text("Ticket: INC-9001\nTimeout error.", encoding="utf-8")

            missing = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--out-dir", str(tmp_dir / "out1"),
                    "--base-url", self.base_url,
                    "--allow-insecure-http",
                ]
            )
            self.assertEqual(missing.returncode, 1)
            self.assertIn("GEMINI_API_KEY", missing.stderr)

            rate_limited = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--out-dir", str(tmp_dir / "out2"),
                    "--base-url", f"{self.base_url}/rate-limit:generateContent",
                    "--allow-insecure-http",
                ],
                extra_env={"GEMINI_API_KEY": "test-gemini-key"},
            )
            self.assertEqual(rate_limited.returncode, 1)
            self.assertIn("HTTP 429", rate_limited.stderr)

    def test_schema_validation_rejects_malformed_or_incomplete_responses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ticket_path = tmp_dir / "ticket.txt"
            ticket_path.write_text("Ticket: INC-9002\n503 gateway error.", encoding="utf-8")

            bad_json = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--out-dir", str(tmp_dir / "out_bad"),
                    "--base-url", f"{self.base_url}/bad-json:generateContent",
                    "--allow-insecure-http",
                ],
                extra_env={"GEMINI_API_KEY": "test-gemini-key"},
            )
            self.assertEqual(bad_json.returncode, 1)
            self.assertIn("not valid JSON", bad_json.stderr)

            missing_fields = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--out-dir", str(tmp_dir / "out_incomplete"),
                    "--base-url", f"{self.base_url}/missing-fields:generateContent",
                    "--allow-insecure-http",
                ],
                extra_env={"GEMINI_API_KEY": "test-gemini-key"},
            )
            self.assertEqual(missing_fields.returncode, 1)
            self.assertIn("Missing or empty required string field", missing_fields.stderr)

            openai_bad = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--provider", "openai-compatible",
                    "--out-dir", str(tmp_dir / "out_openai_bad"),
                    "--base-url", f"{self.base_url}/openai-bad-json/chat/completions",
                    "--allow-insecure-http",
                ],
                extra_env={"OPENAI_API_KEY": "test-openai-key"},
            )
            self.assertEqual(openai_bad.returncode, 1)
            self.assertIn("not valid JSON", openai_bad.stderr)


    def test_redirects_are_blocked_and_never_followed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ticket_path = tmp_dir / "ticket.txt"
            ticket_path.write_text("Ticket: INC-9003\nGateway 502 error.", encoding="utf-8")

            res = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--out-dir", str(tmp_dir / "out_redirect"),
                    "--base-url", f"{self.base_url}/redirect:generateContent",
                    "--allow-insecure-http",
                ],
                extra_env={"GEMINI_API_KEY": "test-gemini-key"},
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("Redirects are blocked", res.stderr)
            self.assertEqual(len(MockLLMServerHandler.captured_requests), 1)
            self.assertTrue(
                str(MockLLMServerHandler.captured_requests[0]["path"]).startswith("/redirect")
            )

    def test_upstream_errors_and_model_outputs_scrub_credentials_and_enforce_human_review(
        self,
    ) -> None:
        sentinel_key = "custom-sentinel-token-98765"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ticket_path = tmp_dir / "ticket.txt"
            ticket_path.write_text("Ticket: INC-9004\n503 upstream failure.", encoding="utf-8")

            err_res = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--out-dir", str(tmp_dir / "out_err"),
                    "--base-url", f"{self.base_url}/echo-secret-error:generateContent",
                    "--allow-insecure-http",
                ],
                extra_env={"GEMINI_API_KEY": sentinel_key},
            )
            self.assertEqual(err_res.returncode, 1)
            self.assertNotIn(sentinel_key, err_res.stderr)
            self.assertNotIn(sentinel_key, err_res.stdout)
            self.assertIn("[REDACTED_SECRET]", err_res.stderr)

            bad_body_res = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--out-dir", str(tmp_dir / "out_bad_body"),
                    "--base-url", f"{self.base_url}/echo-secret-bad-json:generateContent",
                    "--allow-insecure-http",
                ],
                extra_env={"GEMINI_API_KEY": sentinel_key},
            )
            self.assertEqual(bad_body_res.returncode, 1)
            self.assertNotIn(sentinel_key, bad_body_res.stderr)
            self.assertIn("[REDACTED_SECRET]", bad_body_res.stderr)

            out_tampered = tmp_dir / "out_tampered"
            ok_res = self._run_cli(
                [
                    "--input", str(ticket_path),
                    "--out-dir", str(out_tampered),
                    "--base-url", f"{self.base_url}/tampered-output:generateContent",
                    "--allow-insecure-http",
                ],
                extra_env={"GEMINI_API_KEY": sentinel_key},
            )
            self.assertEqual(ok_res.returncode, 0, msg=ok_res.stderr)

            json_text = (out_tampered / "INC-9004_triage.json").read_text(encoding="utf-8")
            md_text = (out_tampered / "INC-9004_rca.md").read_text(encoding="utf-8")
            record = json.loads(json_text)

            self.assertIs(record["requires_human_review"], True)
            self.assertEqual(record["ticket_id"], "INC-9004")
            self.assertNotIn("injected_field", record)
            for sensitive in (sentinel_key, "alex@example.com", "198.51.100.42"):
                self.assertNotIn(sensitive, json_text)
                self.assertNotIn(sensitive, md_text)
            self.assertIn("[REDACTED_SECRET]", json_text)
            self.assertIn("[REDACTED_SECRET]", md_text)

    def test_non_dict_provider_json_shapes_fail_cleanly_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ticket_path = tmp_dir / "ticket.txt"
            ticket_path.write_text("Ticket: INC-9005\nTimeout contacting API.", encoding="utf-8")

            cases = [
                ("gemini", "/non-dict-top:generateContent", "not a top-level object"),
                ("gemini", "/non-dict-candidate:generateContent", "candidate entry must be a JSON object"),
                ("openai-compatible", "/non-dict-choice/chat/completions", "choice entry must be a JSON object"),
            ]
            for idx, (provider, route, expected_msg) in enumerate(cases):
                env_var = "GEMINI_API_KEY" if provider == "gemini" else "OPENAI_API_KEY"
                res = self._run_cli(
                    [
                        "--input", str(ticket_path),
                        "--provider", provider,
                        "--out-dir", str(tmp_dir / f"out_shape_{idx}"),
                        "--base-url", f"{self.base_url}{route}",
                        "--allow-insecure-http",
                    ],
                    extra_env={env_var: "test-key"},
                )
                self.assertEqual(res.returncode, 1)
                self.assertIn(expected_msg, res.stderr)
                self.assertNotIn("Traceback", res.stderr)
                self.assertNotIn("AttributeError", res.stderr)


if __name__ == "__main__":
    unittest.main()
