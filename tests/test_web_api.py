import asyncio
import http.client
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, patch

from reality_checker import __version__
from reality_checker.asn_lookup import IPNetworkInfo
from reality_checker.db import RealityDatabase
from reality_checker.scanner import RealityScanner, ScanResult
from reality_checker.web_server import WebDashboardServer


class TestWebAPI(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        db = RealityDatabase(str(Path(directory.name) / "web.db"))
        with patch("reality_checker.web_server.RealityDatabase", return_value=db):
            self.server = WebDashboardServer(host="127.0.0.1", port=0)
        self.listener = await asyncio.start_server(self.server.handle_request, "127.0.0.1", 0)
        self.port = self.listener.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        for task in (self.server.active_scan_task, self.server.active_audit_task):
            if task and not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        self.listener.close()
        await self.listener.wait_closed()

    async def request(self, method, route, data=None, headers=None):
        def fetch():
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            try:
                body = None if data is None else json.dumps(data)
                connection.request(method, route, body=body, headers=headers or {})
                response = connection.getresponse()
                result = response.read().decode("utf-8")
                if response.getheader("Content-Type", "").startswith("application/json"):
                    result = json.loads(result)
                return response.status, result, dict(response.getheaders())
            finally:
                connection.close()

        return await asyncio.to_thread(fetch)

    async def test_index_page(self):
        status, body, _ = await self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Reality", body)
        self.assertIn("--color-accent:", body)
        self.assertIn(f"v{__version__}", body)
        self.assertNotIn("{{VERSION}}", body)
        self.assertNotIn("/*__DESIGN_TOKENS__*/", body)

    async def test_api_snis(self):
        status, data, _ = await self.request("GET", "/api/snis")
        self.assertEqual(status, 200)
        self.assertIn("tech_giants", data["presets"])

    async def test_api_suggest_sni(self):
        self.server.asn_resolver.get_network_info = AsyncMock(
            return_value=IPNetworkInfo(ip="192.0.2.1", subnet_24="192.0.2.0/24", asn=24940),
        )
        status, data, _ = await self.request("GET", "/api/suggest-sni?target=192.0.2.1")
        self.assertEqual(status, 200)
        self.assertTrue(data["recommendations"])

    async def test_api_pages_and_explicit_sni(self):
        fake_probe = AsyncMock(side_effect=lambda ip, **options: ScanResult(ip=ip))
        with patch.object(RealityScanner, "scan_single_ip", fake_probe):
            status, data, _ = await self.request(
                "POST", "/api/scan", {"target": "192.0.2.0/30", "sni": "host.testbed.net"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(data["status"], "started")
            await self.server.active_scan_task
        self.assertEqual(fake_probe.await_count, 2)
        self.assertTrue(all(call.kwargs["sni"] == "host.testbed.net" for call in fake_probe.await_args_list))
        _, first, _ = await self.request("GET", "/api/scan/status?limit=1")
        _, second, _ = await self.request("GET", "/api/scan/status?limit=1&offset=1")
        self.assertEqual(first["scanned_hosts"], 2)
        self.assertTrue(first["has_more"])
        self.assertEqual(first["next_offset"], 1)
        self.assertNotEqual(first["results"][0]["ip"], second["results"][0]["ip"])
        self.assertFalse(second["has_more"])

    async def test_stop_waits_for_bounded_workers(self):
        running = set()
        started = asyncio.Event()
        entered = []

        async def probe(ip, **options):
            entered.append(ip)
            running.add(ip)
            if len(running) == 2:
                started.set()
            try:
                await asyncio.Future()
            finally:
                running.remove(ip)

        with patch.object(RealityScanner, "scan_single_ip", new=AsyncMock(side_effect=probe)):
            status, _, _ = await self.request("POST", "/api/scan", {"target": "192.0.2.0/28", "concurrency": 2})
            self.assertEqual(status, 200)
            await asyncio.wait_for(started.wait(), 3)
            status, data, _ = await self.request("POST", "/api/stop")
        self.assertEqual((status, data["status"]), (200, "stopped"))
        self.assertTrue(self.server.active_scan_task.done())
        self.assertFalse(running)
        self.assertEqual(len(entered), 2)

    async def test_invalid_inputs_do_not_start_scan(self):
        for payload in ([], {"target": ""}, {"target": "192.0.2.1", "concurrency": 0}, {"target": "192.0.2.1", "timeout": "bad"}):
            status, _, _ = await self.request("POST", "/api/scan", payload)
            self.assertEqual(status, 400)
        self.assertFalse(self.server.is_scanning)

    async def test_cross_origin_host_and_oversize_requests_are_rejected(self):
        for headers, expected in (
            ({"Origin": "http://foreign.example"}, 403),
            ({"Host": "foreign.example"}, 403),
            ({"Content-Length": "65537"}, 413),
        ):
            status, _, response_headers = await self.request("POST", "/api/db/purge", headers=headers)
            self.assertEqual(status, expected)
            self.assertNotIn("Access-Control-Allow-Origin", response_headers)

    async def test_audit_preserves_previous_status_for_unresolved_dns(self):
        ip, domain = "192.0.2.1", "host.testbed.net"
        self.server.db.save_vpn_batch([{
            "ip": ip, "port": 443, "tls_version": "TLSv1.3",
            "checks": [{"domain": domain, "check": {"is_vpn": True}}],
        }])
        probe = AsyncMock(return_value=ScanResult(
            ip=ip, port_443_open=True, tls_version="TLSv1.3", subnet_match_type="DNS_UNRESOLVED",
            network_info=IPNetworkInfo(ip=ip, subnet_24="192.0.2.0/24", asn=64512, asn_org="Test"),
        ))
        with patch.object(RealityScanner, "scan_single_ip", new=probe):
            status, _, _ = await self.request("POST", "/api/db/audit")
            self.assertEqual(status, 200)
            await self.server.active_audit_task
        probe.assert_awaited_once_with(ip, sni=domain, https_port=443)
        self.assertEqual(self.server.audit_progress["inconclusive"], 1)
        record, = self.server.db.query_servers()["servers"]
        self.assertEqual(record["last_status"], "REALITY_ACTIVE")
        self.assertEqual(record["is_active"], 1)
        group, = self.server.db.network_summary()
        self.assertEqual((group["subnet"], group["asn"]), ("192.0.2.0/24", 64512))
        self.assertIn(domain, {host["domain"] for host in group["hosts"]})


if __name__ == "__main__":
    unittest.main()
