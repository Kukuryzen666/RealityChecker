"""Unit and integration tests for passive OSINT discovery and ``reality osint`` CLI."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import http.server
import io
import json
import ssl
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from reality_checker.cli import EXIT_ERROR, EXIT_OK, main
from reality_checker.osint_finder import (
    _HttpResult,
    _sync_http_get as real_osint_http_get,
    classify_url,
    discover_domain_urls,
    extract_routes_from_js,
    normalize_domain,
    parse_urlscan_results,
    parse_wayback_cdx,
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


class TestOsintHelpers(unittest.TestCase):
    def test_normalize_domain_validation(self):
        self.assertEqual(normalize_domain("https://Panel.Example.COM/sub/123"), "panel.example.com")
        self.assertEqual(normalize_domain("example.org."), "example.org")
        for bad in ("", "192.0.2.1", "localhost", "not a domain", "bad_label.example.com"):
            with self.assertRaises(ValueError):
                normalize_domain(bad)

    def test_classify_url_categories(self):
        self.assertEqual(
            classify_url("https://example.com/sub/AbCdEfGh12345678"),
            "Subscription Candidate",
        )
        self.assertEqual(
            classify_url("https://lk.example.com/AbCdEfGh12345678"),
            "Subscription Candidate",
        )
        self.assertEqual(
            classify_url("https://example.com/550e8400-e29b-41d4-a716-446655440000"),
            "Subscription Candidate",
        )
        self.assertEqual(
            classify_url("https://example.com/api/v1/client/subscribe?token=xyz"),
            "Subscription Candidate",
        )
        self.assertEqual(
            classify_url("https://example.com/api/v1/users"),
            "API Endpoint",
        )
        self.assertEqual(
            classify_url("https://api.example.com/health"),
            "API Endpoint",
        )
        self.assertEqual(
            classify_url("https://example.com/privacy-policy"),
            "Web Page",
        )
        self.assertEqual(
            classify_url("https://example.com/assets/index.js"),
            "Asset",
        )
        self.assertEqual(
            classify_url("https://example.com/logo", mimetype="image/png"),
            "Asset",
        )

    def test_parse_wayback_cdx_and_urlscan(self):
        cdx_payload = json.dumps([
            ["original", "statuscode", "mimetype"],
            ["https://example.test/", "200", "text/html"],
            ["https://example.test/api/v1/status", "200", "application/json"],
            ["https://lk.example.test/sub/SecretTok123456", "200", "text/plain"],
            ["https://other-site.org/sub/ignored", "200", "text/plain"],
            ["https://example.test/assets/app.js", "-", "application/javascript"],
        ]).encode("utf-8")
        wb_rows = parse_wayback_cdx(cdx_payload, "example.test")
        self.assertEqual(len(wb_rows), 4)
        self.assertEqual(wb_rows[0]["source"], "Wayback CDX")
        self.assertEqual(wb_rows[1]["status"], 200)
        self.assertEqual(wb_rows[2]["url"], "https://lk.example.test/sub/SecretTok123456")

        urlscan_payload = json.dumps({
            "results": [
                {
                    "task": {"url": "https://example.test/AbCdEfGh12345678"},
                    "page": {"url": "https://example.test/AbCdEfGh12345678", "status": "200", "mimeType": "text/plain"},
                    "lists": {
                        "urls": [
                            "https://api.example.test/v2/config",
                            "https://cdn.thirdparty.invalid/analytics.js",
                        ]
                    },
                    "requests": [
                        {"request": {"url": "https://example.test/sub/UserToken987654"}},
                    ],
                }
            ]
        }).encode("utf-8")
        us_rows = parse_urlscan_results(urlscan_payload, "example.test")
        urls = [row["url"] for row in us_rows]
        self.assertIn("https://example.test/AbCdEfGh12345678", urls)
        self.assertIn("https://api.example.test/v2/config", urls)
        self.assertIn("https://example.test/sub/UserToken987654", urls)
        self.assertNotIn("https://cdn.thirdparty.invalid/analytics.js", urls)

    def test_extract_routes_from_js(self):
        js_bundle = """
        const cfg = {
            api: "/api/v1/auth/login",
            health: "/v1/health",
            subUrl: `${window.location.origin}/sub/${token}`,
            legacy: "/sub/" + userToken,
            absUrl: "https://shop.example.test/api/v2/plans",
            external: "https://fonts.googleapis.com/css2",
            asset: "/assets/chunk-123.js"
        };
        """
        routes = extract_routes_from_js(js_bundle, base_url="https://example.test/", target_domain="example.test")
        paths = {item["path"] for item in routes}
        urls = {item["url"] for item in routes}
        self.assertIn("/api/v1/auth/login", paths)
        self.assertIn("/v1/health", paths)
        self.assertIn("/sub/${token}", paths)
        self.assertIn("/sub/{userToken}", paths)
        self.assertIn("https://shop.example.test/api/v2/plans", urls)
        self.assertNotIn("https://fonts.googleapis.com/css2", urls)
        self.assertNotIn("/assets/chunk-123.js", paths)


class TestOsintIntegration(unittest.IsolatedAsyncioTestCase):
    async def test_discover_domain_urls_js_bundle_osint_and_verify_subs(self):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError:
            self.skipTest("Install cryptography for local TLS verification integration test")

        now = datetime.now(timezone.utc)
        pem = serialization.Encoding.PEM
        token = "AbCdEfGh12345678"

        with TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "node.example.test")])
            cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(1)
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("node.example.test")]), False)
                .sign(key, hashes.SHA256())
            )
            cert_path = root / "srv.pem"
            key_path = root / "srv.key"
            cert_path.write_bytes(cert.public_bytes(pem))
            key_path.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(cert_path, key_path)
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ssl_ctx.set_alpn_protocols(["h2"])

            async with await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=ssl_ctx) as tls_srv:
                tls_port = tls_srv.sockets[0].getsockname()[1]
                vless_uri = (
                    f"vless://11111111-1111-1111-1111-111111111111@127.0.0.1:{tls_port}"
                    "?type=tcp&security=reality&flow=xtls-rprx-vision"
                    "&sni=node.example.test&pbk=OSINT_PBK&sid=cc33&fp=chrome#OsintNode"
                )
                sub_body = base64.b64encode(vless_uri.encode("utf-8"))

                class Handler(http.server.BaseHTTPRequestHandler):
                    def do_GET(self):  # noqa: N802
                        if self.path == "/":
                            html = (
                                b"<!doctype html><html><head>"
                                b'<script type="module" src="/assets/app.js"></script>'
                                b"<script>const health='/api/v2/health';</script>"
                                b"</head><body>Panel</body></html>"
                            )
                            self.send_response(200)
                            self.send_header("Content-Type", "text/html; charset=utf-8")
                            self.send_header("Content-Length", str(len(html)))
                            self.end_headers()
                            self.wfile.write(html)
                            return
                        if self.path == "/assets/app.js":
                            js = (
                                'const API="/api/v1/users";'
                                f'const DEMO_SUB="/sub/{token}";'
                                'const TPL=`${origin}/sub/${id}`;'
                            ).encode("utf-8")
                            self.send_response(200)
                            self.send_header("Content-Type", "application/javascript")
                            self.send_header("Content-Length", str(len(js)))
                            self.end_headers()
                            self.wfile.write(js)
                            return
                        if self.path == f"/sub/{token}":
                            self.send_response(200)
                            self.send_header("Content-Type", "text/plain; charset=utf-8")
                            self.send_header("Profile-Title", "base64:T3NpbnRQcm9maWxl")
                            self.send_header("Subscription-Userinfo", "upload=0; download=1073741824; total=10737418240")
                            self.send_header("Content-Length", str(len(sub_body)))
                            self.end_headers()
                            self.wfile.write(sub_body)
                            return
                        self.send_response(404)
                        self.send_header("Content-Length", "0")
                        self.end_headers()

                    def log_message(self, format, *args):
                        return

                with _local_http_server(Handler) as base_url:
                    wb_json = json.dumps([
                        ["original", "statuscode", "mimetype"],
                        ["https://example.test/api/v1/users", "200", "application/json"],
                        ["https://example.test/sub/WaybackToken12345", "200", "text/plain"],
                        ["https://example.test/privacy-policy", "200", "text/html"],
                    ]).encode("utf-8")
                    us_json = json.dumps({
                        "results": [{
                            "task": {"url": "https://example.test/XyZ987654321AbCd"},
                            "page": {"url": "https://example.test/XyZ987654321AbCd", "status": "200", "mimeType": "text/plain"},
                        }]
                    }).encode("utf-8")

                    def fake_osint_get(url, *, timeout=10.0, ssl_context=None, accept="*/*"):
                        if "web.archive.org" in url:
                            return _HttpResult(url=url, status=200, headers={}, body=wb_json)
                        if "urlscan.io" in url:
                            return _HttpResult(url=url, status=200, headers={}, body=us_json)
                        return real_osint_http_get(url, timeout=timeout, ssl_context=ssl_context, accept=accept)

                    with (
                        patch.object(Path, "home", return_value=root),
                        patch("reality_checker.osint_finder._sync_http_get", side_effect=fake_osint_get),
                        patch("reality_checker.osint_finder._frontend_entry_urls", return_value=[base_url]),
                    ):
                        # 1) Full discovery without verify_subs
                        result = await discover_domain_urls("example.test", timeout=3.0, scan_js=True)
                        summary = result["Passive OSINT Discovery"]
                        self.assertEqual(summary["Domain"], "example.test")
                        self.assertEqual(summary["JS bundles scanned"], 1)
                        self.assertGreaterEqual(summary["Subscription candidates"], 3)
                        self.assertGreaterEqual(summary["API endpoints"], 2)

                        by_path = {(r["Category"], r["Path"]): r for r in result["Discovered URLs & Routes"]}
                        self.assertIn(("Subscription Candidate", f"/sub/{token}"), by_path)
                        self.assertIn(("Subscription Candidate", "/sub/WaybackToken12345"), by_path)
                        self.assertIn(("Subscription Candidate", "/XyZ987654321AbCd"), by_path)
                        self.assertIn(("API Endpoint", "/api/v1/users"), by_path)
                        self.assertIn(("API Endpoint", "/api/v2/health"), by_path)
                        self.assertIn(("Web Page", "/privacy-policy"), by_path)

                        # 2) CLI --no-js
                        with redirect_stdout(io.StringIO()) as out_nojs:
                            code = await asyncio.to_thread(
                                main, ["osint", "example.test", "--no-js", "--format", "json"],
                            )
                        self.assertEqual(code, EXIT_OK)
                        nojs_data = json.loads(out_nojs.getvalue())
                        self.assertNotIn("Frontend JS", nojs_data["Passive OSINT Discovery"]["Sources"])
                        self.assertNotIn("JS bundles scanned", nojs_data["Passive OSINT Discovery"])

                        # 3) CLI --verify-subs across json, plain, rich
                        # Keep only the local concrete sub URL verifiable over local HTTP
                        local_only_wb = json.dumps([["original", "statuscode", "mimetype"]]).encode("utf-8")
                        local_only_us = json.dumps({"results": []}).encode("utf-8")

                        def local_sub_get(url, *, timeout=10.0, ssl_context=None, accept="*/*"):
                            if "web.archive.org" in url:
                                return _HttpResult(url=url, status=200, headers={}, body=local_only_wb)
                            if "urlscan.io" in url:
                                return _HttpResult(url=url, status=200, headers={}, body=local_only_us)
                            return real_osint_http_get(url, timeout=timeout, ssl_context=ssl_context, accept=accept)

                        with patch("reality_checker.osint_finder._sync_http_get", side_effect=local_sub_get):
                            for fmt in ("json", "plain", "rich"):
                                argv = ["osint", "example.test", "--verify-subs", "--format", fmt]
                                if fmt == "rich":
                                    argv.append("--no-color")
                                with redirect_stdout(io.StringIO()) as out:
                                    code = await asyncio.to_thread(main, argv)
                                self.assertEqual(code, EXIT_OK)
                                text = out.getvalue()
                                if fmt == "json":
                                    data = json.loads(text)
                                    self.assertEqual(data["Passive OSINT Discovery"]["Verified subscriptions"], 1)
                                    self.assertEqual(data["Passive OSINT Discovery"]["Alive TLS nodes"], 1)
                                    self.assertEqual(data["Verified Subscriptions"][0]["Profile title"], "OsintProfile")
                                    self.assertEqual(data["Verified Subscriptions"][0]["Traffic"], "1.00 / 10.00 GB")
                                    self.assertEqual(data["Verified Subscriptions"][0]["Alive TLS"], 1)
                                    self.assertEqual(data["Live Verification"][0]["Status"], "Self-Signed")
                                    self.assertEqual(data["Live Verification"][0]["TLS"], "TLSv1.3")
                                else:
                                    self.assertIn("Passive OSINT Discovery", text)
                                    self.assertIn("Discovered URLs & Routes", text)
                                    self.assertIn("Subscription Candidate", text)
                                    self.assertIn("Verified Subscriptions", text)
                                    self.assertIn("Live Node Verification", text)
                                    self.assertIn("OsintProfile", text)
                                    self.assertIn("OsintNode", text)

    async def test_partial_source_failure_preserves_remaining_results(self):
        us_json = json.dumps({
            "results": [{"task": {"url": "https://example.test/api/v1/info"}, "page": {"status": 200}}]
        }).encode("utf-8")

        def fake_get(url, *, timeout=10.0, ssl_context=None, accept="*/*"):
            if "web.archive.org" in url:
                return _HttpResult(url=url, status=503, headers={}, body=b"")
            return _HttpResult(url=url, status=200, headers={}, body=us_json)

        with patch("reality_checker.osint_finder._sync_http_get", side_effect=fake_get):
            result = await discover_domain_urls("example.test", scan_js=False, timeout=2.0)

        summary = result["Passive OSINT Discovery"]
        self.assertEqual(summary["Total unique URLs"], 1)
        self.assertIn("Wayback CDX: HTTP 503", summary["Source errors"])
        self.assertEqual(result["Discovered URLs & Routes"][0]["Category"], "API Endpoint")

    def test_cli_validation_errors(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["osint", "192.0.2.1"]), EXIT_ERROR)
            self.assertEqual(main(["osint", "example.com", "--timeout", "0"]), EXIT_ERROR)


if __name__ == "__main__":
    unittest.main()
