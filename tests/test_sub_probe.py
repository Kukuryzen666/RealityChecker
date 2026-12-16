"""Integration and unit tests for the subscription route prober and ``reality sub`` CLI."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import http.server
import io
import json
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from reality_checker.cli import EXIT_ERROR, EXIT_OK, main
from reality_checker.sub_probe import (
    USER_AGENT,
    _HttpResponse,
    _resolve_base_url,
    analyze_sample_url,
    extract_subscription_endpoints,
    normalize_target_url,
    probe_subscription,
)


@contextlib.contextmanager
def _local_http_server(handler_cls):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class TestSubProbeHelpers(unittest.TestCase):
    def test_url_normalization_and_sample_analysis(self):
        self.assertEqual(normalize_target_url("sub.example.test/"), "https://sub.example.test")
        self.assertEqual(normalize_target_url("http://sub.example.test/"), "http://sub.example.test")
        info = analyze_sample_url("https://sample.example.test/AbCdEfGh12345678")
        self.assertEqual(info["token"], "AbCdEfGh12345678")
        self.assertEqual(info["length"], 16)
        self.assertEqual(info["charset"], "[A-Za-z0-9]")
        self.assertEqual(info["prefix"], "")

        sub_info = analyze_sample_url("https://sample.example.test/sub/a1b2c3d4e5f60718")
        self.assertEqual(sub_info["prefix"], "/sub")
        self.assertEqual(sub_info["charset"], "[0-9a-f]")

    def test_http_80_to_443_redirect_check(self):
        import ssl

        ctx = ssl.create_default_context()
        redirect_resp = _HttpResponse(
            status=301,
            headers={"location": "https://sub.example.test/"},
            body=b"",
        )
        with patch("reality_checker.sub_probe._sync_http_get", return_value=redirect_resp):
            resolved, info = asyncio.run(
                _resolve_base_url("http://sub.example.test/", timeout=2.0, ssl_context=ctx)
            )
        self.assertEqual(resolved, "https://sub.example.test")
        self.assertEqual(info, "80 -> 443 (301)")

        with patch("reality_checker.sub_probe._sync_http_get", side_effect=OSError("refused")):
            resolved, info = asyncio.run(
                _resolve_base_url("http://sub.example.test/", timeout=2.0, ssl_context=ctx)
            )
        self.assertEqual(resolved, "https://sub.example.test")
        self.assertIn("HTTPS", info)

    def test_extracts_endpoints_from_json_and_yaml(self):
        singbox = json.dumps({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {
                    "type": "vless",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "tls": {
                        "server_name": "cdn.example.com",
                        "utls": {"fingerprint": "chrome"},
                        "reality": {"public_key": "SB_PBK_VALUE", "short_id": "cafe1234"},
                    },
                },
            ]
        }).encode("utf-8")
        sb_eps = extract_subscription_endpoints(singbox, source_path="/singbox")
        self.assertEqual(len(sb_eps), 1)
        self.assertEqual(sb_eps[0]["host:port"], "198.51.100.10:443")
        self.assertEqual(sb_eps[0]["sni"], "cdn.example.com")
        self.assertEqual(sb_eps[0]["pbk"], "SB_PBK_VALUE")
        self.assertEqual(sb_eps[0]["sid"], "cafe1234")
        self.assertEqual(sb_eps[0]["fp"], "chrome")

        clash_yaml = (
            "proxies:\n"
            "  - name: NodeA\n"
            "    type: vless\n"
            "    server: 203.0.113.55\n"
            "    port: 8443\n"
            "    servername: assets.example.org\n"
            "    client-fingerprint: firefox\n"
            "    reality-opts:\n"
            "      public-key: YAML_PBK\n"
            "      short-id: beef\n"
            "  - {name: NodeB, type: trojan, server: 203.0.113.56, port: 443, sni: edge.example.org}\n"
        ).encode("utf-8")
        yaml_eps = extract_subscription_endpoints(clash_yaml, source_path="/clash")
        self.assertEqual(len(yaml_eps), 2)
        self.assertEqual(yaml_eps[0]["host:port"], "203.0.113.55:8443")
        self.assertEqual(yaml_eps[0]["pbk"], "YAML_PBK")
        self.assertEqual(yaml_eps[0]["sid"], "beef")
        self.assertEqual(yaml_eps[1]["protocol"], "trojan")
        self.assertEqual(yaml_eps[1]["sni"], "edge.example.org")


class TestSubProbeIntegration(unittest.IsolatedAsyncioTestCase):
    async def test_soft_404_filtering_api_and_base64_vless_subscription(self):
        token = "AbCdEfGh12345678"
        vless_uri = (
            "vless://11111111-1111-1111-1111-111111111111@203.0.113.42:443"
            "?type=tcp&security=reality&sni=cdn.example.net&pbk=TEST_PBK_XYZ&sid=01ab23cd&fp=chrome#Demo"
        )
        encoded_sub = base64.b64encode(vless_uri.encode("utf-8"))
        seen_user_agents = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                seen_user_agents.append(self.headers.get("User-Agent"))
                if self.path == "/api/v1":
                    body = b'{"status":"ok","panel":"remnawave"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == f"/{token}":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Subscription-Userinfo", "upload=0; download=1024; total=10737418240")
                    self.send_header("Profile-Title", "base64:VGVzdFByb2ZpbGU=")
                    self.send_header("Content-Length", str(len(encoded_sub)))
                    self.end_headers()
                    self.wfile.write(encoded_sub)
                    return
                # Soft-404 SPA fallback for every other route (including baseline random paths)
                spa = b"<!doctype html><html><body><div>SPA Soft-404 Stub</div></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(spa)))
                self.end_headers()
                self.wfile.write(spa)

            def log_message(self, format, *args):
                return

        with _local_http_server(Handler) as base_url:
            sample = f"https://sample.example.test/{token}"
            result = await probe_subscription(base_url, sample_url=sample, concurrency=4, timeout=3.0)

            self.assertTrue(seen_user_agents)
            self.assertTrue(all(ua == USER_AGENT for ua in seen_user_agents))

            findings = result["Findings"]
            self.assertEqual([item["Path"] for item in findings], ["/api/v1", f"/{token}"])
            self.assertEqual(findings[0]["Status"], 200)
            self.assertEqual(findings[0]["Content-Type"], "application/json")
            self.assertIn("subscription-userinfo", findings[1]["Headers"])
            self.assertIn("profile-title", findings[1]["Headers"])

            endpoints = result["Extracted endpoints"]
            self.assertEqual(len(endpoints), 1)
            self.assertEqual(endpoints[0]["host:port"], "203.0.113.42:443")
            self.assertEqual(endpoints[0]["sni"], "cdn.example.net")
            self.assertEqual(endpoints[0]["pbk"], "TEST_PBK_XYZ")
            self.assertEqual(endpoints[0]["sid"], "01ab23cd")
            self.assertEqual(endpoints[0]["fp"], "chrome")

            for fmt in ("json", "plain", "rich"):
                argv = ["sub", base_url, "--sample-url", sample, "--format", fmt]
                if fmt == "rich":
                    argv.append("--no-color")
                with redirect_stdout(io.StringIO()) as out:
                    code = await asyncio.to_thread(main, argv)
                self.assertEqual(code, EXIT_OK)
                text = out.getvalue()
                if fmt == "json":
                    parsed = json.loads(text)
                    self.assertEqual([f["Path"] for f in parsed["Findings"]], ["/api/v1", f"/{token}"])
                    self.assertEqual(parsed["Extracted endpoints"][0]["pbk"], "TEST_PBK_XYZ")
                else:
                    self.assertIn("Found Paths", text)
                    self.assertIn("Details / Headers", text)
                    self.assertIn("Extracted Reality / Proxy Endpoints", text)
                    self.assertIn("203.0.113.42:443", text)
                    self.assertIn("cdn.example.net", text)
                    self.assertIn("TEST_PBK_XYZ", text)
                    self.assertIn("TestProfile", text)

    async def test_dynamic_soft404_wordlist_tokens_file_redirect_and_429(self):
        attempts = {}
        lock = threading.Lock()
        token = "TokEn99887766554"

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/custom-admin":
                    self.send_response(302)
                    self.send_header("Location", "/login-portal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == f"/sub/{token}":
                    with lock:
                        count = attempts.get(self.path, 0) + 1
                        attempts[self.path] = count
                    if count == 1:
                        self.send_response(429)
                        self.send_header("Retry-After", "0.05")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    body = b"trojan://secret@198.51.100.7:8443?sni=edge.example.org&fp=firefox#NodeT1\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                # Path-echoing soft-404 stub
                slug = self.path.strip("/") or "root"
                body = f"<html><body>Not found: {slug}</body></html>".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                return

        with TemporaryDirectory() as tmpdir, _local_http_server(Handler) as base_url:
            wordlist_path = Path(tmpdir) / "paths.txt"
            wordlist_path.write_text("# extra routes\ncustom-admin\n", encoding="utf-8")
            tokens_path = Path(tmpdir) / "tokens.txt"
            tokens_path.write_text(f"{token}\n", encoding="utf-8")

            with redirect_stdout(io.StringIO()) as out:
                code = await asyncio.to_thread(
                    main,
                    [
                        "sub",
                        base_url,
                        "--wordlist",
                        str(wordlist_path),
                        "--tokens-file",
                        str(tokens_path),
                        "--concurrency",
                        "4",
                        "--format",
                        "json",
                    ],
                )
            self.assertEqual(code, EXIT_OK)
            data = json.loads(out.getvalue())
            self.assertEqual([f["Path"] for f in data["Findings"]], ["/custom-admin", f"/sub/{token}"])
            self.assertEqual(data["Findings"][0]["Status"], 302)
            self.assertEqual(data["Findings"][0]["Headers"]["location"], "/login-portal")
            self.assertGreaterEqual(data["Subscription Probe"].get("Rate limits (429)", 0), 1)
            self.assertEqual(data["Extracted endpoints"][0]["protocol"], "trojan")
            self.assertEqual(data["Extracted endpoints"][0]["sni"], "edge.example.org")

    def test_cli_validation_errors(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["sub", "http://127.0.0.1:9", "--concurrency", "0"]), EXIT_ERROR)
            self.assertEqual(main(["sub", "http://127.0.0.1:9", "--sample-url", "https://example.com/"]), EXIT_ERROR)
            self.assertEqual(main(["sub", "http://127.0.0.1:9", "--wordlist", "missing-wordlist.txt"]), EXIT_ERROR)


if __name__ == "__main__":
    unittest.main()
