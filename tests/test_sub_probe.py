"""Integration and unit tests for the subscription route prober and ``reality sub`` CLI."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import http.server
import io
import json
import socket
import ssl
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from reality_checker.cli import EXIT_ERROR, EXIT_OK, main
from reality_checker.sub_probe import (
    USER_AGENT,
    _HttpResponse,
    _resolve_base_url,
    analyze_sample_url,
    analyze_token,
    decode_content_disposition,
    decode_profile_title,
    decode_profile_update_interval,
    decode_subscription_userinfo,
    extract_subscription_endpoints,
    extract_token_from_url,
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
        self.assertEqual(yaml_eps[0]["remark"], "NodeA")
        self.assertEqual(yaml_eps[0]["type"], "reality")
        self.assertEqual(yaml_eps[1]["protocol"], "trojan")
        self.assertEqual(yaml_eps[1]["sni"], "edge.example.org")
        self.assertEqual(yaml_eps[1]["remark"], "NodeB")
        self.assertEqual(yaml_eps[1]["type"], "tls")

    def test_header_decoders_and_token_entropy(self):
        future_dt = datetime(2030, 1, 15, 12, 30, 0, tzinfo=timezone.utc)
        future_ts = int(future_dt.timestamp())
        ui = decode_subscription_userinfo(
            f"upload=1073741824; download=2147483648; total=10737418240; expire={future_ts}"
        )
        self.assertIsNotNone(ui)
        self.assertEqual(ui["used_gb"], 3.0)
        self.assertEqual(ui["total_gb"], 10.0)
        self.assertEqual(ui["remaining_gb"], 7.0)
        self.assertEqual(ui["traffic"], "3.00 / 10.00 GB")
        self.assertEqual(ui["remaining"], "7.00 GB")
        self.assertEqual(ui["expire_utc"], "2030-01-15 12:30:00 UTC")
        self.assertFalse(ui["expired"])

        expired_ts = int(datetime(2020, 1, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp())
        ui_exp = decode_subscription_userinfo(f"upload=0; download=0; total=0; expire={expired_ts}")
        self.assertIsNotNone(ui_exp)
        self.assertTrue(ui_exp["unlimited"])
        self.assertEqual(ui_exp["remaining"], "Unlimited")
        self.assertTrue(ui_exp["expired"])
        self.assertIn("EXPIRED", ui_exp["expire"])

        ui_never = decode_subscription_userinfo("upload=0; download=536870912; total=0; expire=0")
        self.assertIsNotNone(ui_never)
        self.assertEqual(ui_never["traffic"], "0.50 GB / Unlimited")
        self.assertEqual(ui_never["expire"], "Never")
        self.assertIsNone(decode_subscription_userinfo("invalid-header"))

        self.assertEqual(decode_profile_title("base64:VlBO"), "VPN")
        self.assertEqual(decode_profile_title("base64:0KLQtdGB0YI="), "Тест")
        self.assertEqual(decode_profile_title("base64:VGVzdFByb2ZpbGU="), "TestProfile")
        self.assertEqual(decode_profile_title("Plain Profile"), "Plain Profile")

        self.assertEqual(decode_profile_update_interval("24"), "24h (1d)")
        self.assertEqual(decode_profile_update_interval("12"), "12h")

        self.assertEqual(
            decode_content_disposition('attachment; filename="my-sub.yaml"'),
            "my-sub.yaml",
        )
        self.assertEqual(
            decode_content_disposition("attachment; filename*=UTF-8''%D0%9F%D1%80%D0%BE%D1%84%D0%B8%D0%BB%D1%8C.yaml"),
            "Профиль.yaml",
        )

        tok = extract_token_from_url("https://panel.example.test/sub/AbCdEfGh12345678")
        self.assertIsNotNone(tok)
        self.assertEqual(tok["token"], "AbCdEfGh12345678")
        self.assertEqual(tok["length"], 16)
        self.assertEqual(tok["charset"], "[A-Za-z0-9]")
        self.assertGreater(tok["entropy_bits"], 90.0)
        self.assertIn("bits", tok["entropy"])

        uuid_tok = analyze_token("550e8400-e29b-41d4-a716-446655440000")
        self.assertEqual(uuid_tok["charset"], "UUID")
        self.assertEqual(uuid_tok["entropy_bits"], 128.0)
        self.assertEqual(uuid_tok["strength"], "strong")
        self.assertIsNone(extract_token_from_url("https://panel.example.test/api/v1"))

    def test_extracts_remark_type_and_flow_across_formats(self):
        vmess_payload = base64.b64encode(json.dumps({
            "v": "2",
            "ps": "VMess WS Node",
            "add": "198.51.100.20",
            "port": "443",
            "net": "ws",
            "tls": "tls",
            "host": "ws.example.org",
            "fp": "chrome",
        }).encode("utf-8")).decode("ascii")
        text = "\n".join([
            (
                "vless://11111111-1111-1111-1111-111111111111@203.0.113.42:443"
                "?type=tcp&security=reality&flow=xtls-rprx-vision&sni=cdn.example.net"
                "&pbk=TEST_PBK&sid=01ab&fp=chrome#Germany Node 1"
            ),
            f"vmess://{vmess_payload}",
            "hysteria2://pass@198.51.100.30:8443?sni=hy2.example.org#HY2 Fast",
        ]).encode("utf-8")
        eps = extract_subscription_endpoints(text, source_path="/sub/test")
        self.assertEqual(len(eps), 3)
        self.assertEqual(eps[0]["remark"], "Germany Node 1")
        self.assertEqual(eps[0]["type"], "reality")
        self.assertEqual(eps[0]["security"], "reality")
        self.assertEqual(eps[0]["flow"], "xtls-rprx-vision")
        self.assertEqual(eps[1]["remark"], "VMess WS Node")
        self.assertEqual(eps[1]["type"], "ws")
        self.assertEqual(eps[1]["security"], "tls")
        self.assertEqual(eps[1]["sni"], "ws.example.org")
        self.assertEqual(eps[2]["protocol"], "hysteria2")
        self.assertEqual(eps[2]["remark"], "HY2 Fast")
        self.assertEqual(eps[2]["security"], "tls")

        xray_json = json.dumps({
            "outbounds": [{
                "tag": "XrayReality",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "203.0.113.80", "port": 443, "users": [{"flow": "xtls-rprx-vision"}]}]},
                "streamSettings": {
                    "network": "grpc",
                    "security": "reality",
                    "realitySettings": {"serverName": "grpc.example.net", "publicKey": "XRAY_PBK", "shortId": "abcd"},
                },
            }]
        }).encode("utf-8")
        xray_eps = extract_subscription_endpoints(xray_json)
        self.assertEqual(len(xray_eps), 1)
        self.assertEqual(xray_eps[0]["remark"], "XrayReality")
        self.assertEqual(xray_eps[0]["type"], "grpc")
        self.assertEqual(xray_eps[0]["security"], "reality")
        self.assertEqual(xray_eps[0]["flow"], "xtls-rprx-vision")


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
            self.assertEqual(main(["sub"]), EXIT_ERROR)
            self.assertEqual(main(["sub", "http://127.0.0.1:9", "--file", "sub.txt"]), EXIT_ERROR)
            self.assertEqual(main(["sub", "http://127.0.0.1:9", "--with-geo"]), EXIT_ERROR)
            self.assertEqual(main(["sub", "--file", "missing-subscription.txt"]), EXIT_ERROR)

    async def test_file_inspection_vless_vmess_and_clash_yaml(self):
        vmess_payload = base64.b64encode(json.dumps({
            "v": "2",
            "ps": "VMess-Berlin",
            "add": "198.51.100.44",
            "port": 443,
            "net": "ws",
            "tls": "tls",
            "host": "ws.berlin.example",
            "fp": "edge",
        }).encode("utf-8")).decode("ascii")
        future_ts = int(datetime(2030, 5, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp())
        sub_text = "\n".join([
            "#profile-title: base64:0KLQtdGB0YI=",
            f"#subscription-userinfo: upload=1073741824; download=2147483648; total=10737418240; expire={future_ts}",
            "#profile-update-interval: 24",
            (
                "vless://11111111-1111-1111-1111-111111111111@203.0.113.42:443"
                "?type=tcp&security=reality&flow=xtls-rprx-vision&sni=cdn.example.net"
                "&pbk=FILE_PBK&sid=01ab&fp=chrome#DE Reality"
            ),
            f"vmess://{vmess_payload}",
        ])
        clash_yaml = (
            "proxies:\n"
            "  - name: ClashReality\n"
            "    type: vless\n"
            "    server: 203.0.113.55\n"
            "    port: 8443\n"
            "    flow: xtls-rprx-vision\n"
            "    servername: assets.example.org\n"
            "    client-fingerprint: firefox\n"
            "    reality-opts:\n"
            "      public-key: CLASH_PBK\n"
            "      short-id: beef\n"
            "  - name: ClashWS\n"
            "    type: vmess\n"
            "    server: 198.51.100.77\n"
            "    port: 443\n"
            "    tls: true\n"
            "    network: ws\n"
            "    ws-opts:\n"
            "      path: /ws\n"
            "      headers:\n"
            "        Host: ws.clash.example\n"
        )
        with TemporaryDirectory() as tmpdir:
            sub_path = Path(tmpdir) / "sub.txt"
            sub_path.write_text(sub_text, encoding="utf-8")
            clash_path = Path(tmpdir) / "clash.yaml"
            clash_path.write_text(clash_yaml, encoding="utf-8")

            for fmt in ("json", "plain", "rich"):
                argv = ["sub", "--file", str(sub_path), "--format", fmt]
                if fmt == "rich":
                    argv.append("--no-color")
                with redirect_stdout(io.StringIO()) as out:
                    code = await asyncio.to_thread(main, argv)
                self.assertEqual(code, EXIT_OK)
                text = out.getvalue()
                if fmt == "json":
                    data = json.loads(text)
                    self.assertEqual(data["Subscription Metadata"]["Profile title"], "Тест")
                    self.assertEqual(data["Subscription Metadata"]["Traffic"], "3.00 / 10.00 GB")
                    self.assertEqual(data["Subscription Metadata"]["Remaining"], "7.00 GB")
                    self.assertEqual(data["Subscription Metadata"]["Expires (UTC)"], "2030-05-01 00:00:00 UTC")
                    self.assertEqual(data["Subscription Metadata"]["Update interval"], "24h (1d)")
                    eps = data["Extracted endpoints"]
                    self.assertEqual(len(eps), 2)
                    self.assertEqual(eps[0]["remark"], "DE Reality")
                    self.assertEqual(eps[0]["flow"], "xtls-rprx-vision")
                    self.assertEqual(eps[1]["remark"], "VMess-Berlin")
                    self.assertEqual(eps[1]["type"], "ws")
                else:
                    self.assertIn("Subscription Metadata", text)
                    self.assertIn("3.00 / 10.00 GB", text)
                    self.assertIn("2030-05-01 00:00:00 UTC", text)
                    self.assertIn("Remark", text)
                    self.assertIn("Security", text)
                    self.assertIn("PBK / SID", text)
                    self.assertIn("DE Reality", text)
                    self.assertIn("VMess-Berlin", text)
                    self.assertIn("FILE_PBK", text)
                    self.assertIn("01ab", text)
                    if fmt == "plain":
                        self.assertIn("FILE_PBK / 01ab", text)

            with redirect_stdout(io.StringIO()) as out:
                code = await asyncio.to_thread(main, ["sub", "--file", str(clash_path), "--format", "json"])
            self.assertEqual(code, EXIT_OK)
            clash_data = json.loads(out.getvalue())
            self.assertEqual(clash_data["Subscription Probe"]["Payload format"], "clash-yaml")
            clash_eps = clash_data["Extracted endpoints"]
            self.assertEqual(len(clash_eps), 2)
            self.assertEqual(clash_eps[0]["remark"], "ClashReality")
            self.assertEqual(clash_eps[0]["flow"], "xtls-rprx-vision")
            self.assertEqual(clash_eps[0]["pbk"], "CLASH_PBK")
            self.assertEqual(clash_eps[1]["remark"], "ClashWS")
            self.assertEqual(clash_eps[1]["type"], "ws")
            self.assertEqual(clash_eps[1]["sni"], "ws.clash.example")

    async def test_direct_subscription_url_metadata_and_token_entropy(self):
        token = "AbCdEfGh12345678"
        vless_uri = (
            "vless://11111111-1111-1111-1111-111111111111@203.0.113.42:443"
            "?type=tcp&security=reality&flow=xtls-rprx-vision&sni=cdn.example.net"
            "&pbk=DIRECT_PBK&sid=aa11&fp=chrome#DirectNode"
        )
        encoded = base64.b64encode(vless_uri.encode("utf-8"))
        future_ts = int(datetime(2031, 2, 3, 4, 5, 6, tzinfo=timezone.utc).timestamp())

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == f"/sub/{token}":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Profile-Title", "base64:VlBO")
                    self.send_header("Profile-Update-Interval", "12")
                    self.send_header("Content-Disposition", "attachment; filename*=UTF-8''sub-export.txt")
                    self.send_header(
                        "Subscription-Userinfo",
                        f"upload=0; download=2147483648; total=10737418240; expire={future_ts}",
                    )
                    self.send_header("Content-Length", str(len(encoded)))
                    self.end_headers()
                    self.wfile.write(encoded)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format, *args):
                return

        with _local_http_server(Handler) as base_url:
            direct_url = f"{base_url}/sub/{token}"
            with redirect_stdout(io.StringIO()) as out:
                code = await asyncio.to_thread(main, ["sub", direct_url, "--format", "json"])
            self.assertEqual(code, EXIT_OK)
            data = json.loads(out.getvalue())
            meta = data["Subscription Metadata"]
            self.assertEqual(meta["Profile title"], "VPN")
            self.assertEqual(meta["Traffic"], "2.00 / 10.00 GB")
            self.assertEqual(meta["Remaining"], "8.00 GB")
            self.assertEqual(meta["Expires (UTC)"], "2031-02-03 04:05:06 UTC")
            self.assertEqual(meta["Update interval"], "12h")
            self.assertEqual(meta["Filename"], "sub-export.txt")
            self.assertEqual(meta["Token"], token)
            self.assertIn("95.3 bits", meta["Token entropy"])
            self.assertEqual(data["Extracted endpoints"][0]["remark"], "DirectNode")

    async def test_verify_nodes_with_local_tls_socket_and_with_geo(self):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError:
            self.skipTest("Install cryptography for local TLS socket integration test")

        now = datetime.now(timezone.utc)
        pem = serialization.Encoding.PEM

        def make_server_ctx(root: Path, stem: str, san_domain: str) -> ssl.SSLContext:
            key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, san_domain)])
            cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(1)
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(san_domain)]), False)
                .sign(key, hashes.SHA256())
            )
            cert_path = root / f"{stem}.pem"
            key_path = root / f"{stem}.key"
            cert_path.write_bytes(cert.public_bytes(pem))
            key_path.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert_path, key_path)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.set_alpn_protocols(["h2"])
            return ctx

        with TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            ctx_ok = make_server_ctx(root, "node1", "node1.example.test")
            ctx_other = make_server_ctx(root, "other", "other.example.test")

            closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            closed_sock.bind(("127.0.0.1", 0))
            dead_port = closed_sock.getsockname()[1]
            closed_sock.close()

            async with (
                await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=ctx_ok) as srv1,
                await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=ctx_other) as srv2,
            ):
                port1 = srv1.sockets[0].getsockname()[1]
                port2 = srv2.sockets[0].getsockname()[1]

                sub_file = root / "nodes.txt"
                sub_file.write_text(
                    "\n".join([
                        (
                            f"vless://11111111-1111-1111-1111-111111111111@127.0.0.1:{port1}"
                            "?type=tcp&security=reality&flow=xtls-rprx-vision"
                            "&sni=node1.example.test&pbk=PBK1&sid=aa11&fp=chrome#LocalLive"
                        ),
                        (
                            f"vless://22222222-2222-2222-2222-222222222222@127.0.0.1:{port2}"
                            "?type=tcp&security=reality&sni=expected.example.test&pbk=PBK2&sid=bb22#WrongCert"
                        ),
                        f"trojan://secret@127.0.0.1:{dead_port}?sni=dead.example.test#DeadNode",
                        "ss://YWVzLTI1Ni1nY206cGFzcw==@192.0.2.50:8388#PlainSS",
                    ]),
                    encoding="utf-8",
                )

                rdap_mock = {
                    "RDAP": "Live",
                    "Registered origin ASN": "AS64512",
                    "Registrant": "Local Testnet",
                    "Registration country": "DE",
                }
                with (
                    patch.object(Path, "home", return_value=root),
                    patch("reality_checker.rdap.registration", return_value=rdap_mock),
                ):
                    with redirect_stdout(io.StringIO()) as out_json:
                        code = await asyncio.to_thread(
                            main,
                            ["sub", "--file", str(sub_file), "--verify-nodes", "--with-geo", "--format", "json"],
                        )
                    self.assertEqual(code, EXIT_OK)
                    payload = json.loads(out_json.getvalue())
                    self.assertEqual(payload["Subscription Probe"]["Nodes verified"], 3)
                    self.assertEqual(payload["Subscription Probe"]["Nodes alive (TLS)"], 2)
                    self.assertEqual(payload["Subscription Probe"]["Nodes cert mismatch"], 1)
                    self.assertEqual(payload["Subscription Probe"]["Nodes unreachable"], 1)
                    self.assertEqual(payload["Subscription Probe"]["Nodes skipped (no host/port/SNI)"], 1)

                    live_rows = {row["Remark"]: row for row in payload["Live Verification"]}
                    self.assertEqual(set(live_rows), {"LocalLive", "WrongCert", "DeadNode"})
                    self.assertEqual(live_rows["LocalLive"]["Status"], "Self-Signed")
                    self.assertEqual(live_rows["LocalLive"]["TLS"], "TLSv1.3")
                    self.assertEqual(live_rows["LocalLive"]["ALPN"], "h2")
                    self.assertTrue(live_rows["LocalLive"]["Key Exchange"])
                    self.assertIsNotNone(live_rows["LocalLive"]["TLS RTT (ms)"])
                    self.assertIn("node1.example.test", live_rows["LocalLive"]["Actual Cert SAN / CN"])
                    self.assertEqual(live_rows["LocalLive"]["ASN"], "AS64512")
                    self.assertEqual(live_rows["LocalLive"]["Country"], "DE")

                    self.assertEqual(live_rows["WrongCert"]["Status"], "Cert Mismatch")
                    self.assertIn("other.example.test", live_rows["WrongCert"]["Actual Cert SAN / CN"])
                    self.assertEqual(live_rows["DeadNode"]["Status"], "Unreachable")

                    for fmt in ("plain", "rich"):
                        argv = ["sub", "--file", str(sub_file), "--verify-nodes", "--with-geo", "--format", fmt, "--width", "160"]
                        if fmt == "rich":
                            argv.append("--no-color")
                        with redirect_stdout(io.StringIO()) as out_tbl:
                            code = await asyncio.to_thread(main, argv)
                        self.assertEqual(code, EXIT_OK)
                        rendered = out_tbl.getvalue()
                        self.assertIn("Live Node Verification", rendered)
                        self.assertIn("Key Exchange", rendered)
                        self.assertIn("TLS RTT (ms)", rendered)
                        self.assertIn("ASN / Country", rendered)
                        self.assertIn("AS64512 / DE", rendered)
                        self.assertIn("LocalLive", rendered)
                        self.assertIn("Cert Mismatch", rendered)
                        self.assertIn("Unreachable", rendered)

            # Verified node path (CA-trusted) via probe_tls mock
            async def fake_probe_tls(target, port, sni_list, timeout=2.0):
                sni = sni_list[0]
                return [(
                    {
                        "Port": port,
                        "SNI": sni,
                        "TLS": "TLSv1.3",
                        "ALPN": "h2",
                        "Key Exchange": "X25519MLKEM768",
                        "TCP RTT (ms)": 2.1,
                        "TLS RTT (ms)": 5.4,
                    },
                    {
                        "Port": port,
                        "Probed SNI": sni,
                        "Actual Cert SAN / CN": sni,
                        "TLS": "TLSv1.3",
                        "ALPN": "h2",
                        "Key Exchange": "X25519MLKEM768",
                        "TCP RTT (ms)": 2.1,
                        "TLS RTT (ms)": 5.4,
                        "SHA256": "a" * 64,
                        "Self-Signed": False,
                        "Issuer": "Trusted CA",
                        "Trust": "Trusted",
                    },
                )]

            verified_file = root / "verified.txt"
            verified_file.write_text(
                "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443"
                "?type=tcp&security=reality&sni=cdn.example.com&pbk=PBK_V&sid=1122#TrustedNode\n",
                encoding="utf-8",
            )
            with patch("reality_checker.local_tls.probe_tls", side_effect=fake_probe_tls):
                with redirect_stdout(io.StringIO()) as out_v:
                    code = await asyncio.to_thread(
                        main,
                        ["sub", "--file", str(verified_file), "--verify-nodes", "--format", "json"],
                    )
            self.assertEqual(code, EXIT_OK)
            v_data = json.loads(out_v.getvalue())
            self.assertEqual(v_data["Subscription Probe"]["Nodes verified (CA)"], 1)
            self.assertEqual(v_data["Live Verification"][0]["Status"], "Verified")
            self.assertEqual(v_data["Live Verification"][0]["Key Exchange"], "X25519MLKEM768")


if __name__ == "__main__":
    unittest.main()
