"""
Integration test for RealityChecker Web Dashboard and REST API.
"""

import asyncio
import json
import unittest
import urllib.request
from reality_checker.web_server import WebDashboardServer


class TestWebAPI(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.server = WebDashboardServer(host="127.0.0.1", port=8991)
        self.server_task = asyncio.create_task(self.server.start())
        # Wait a moment for server to bind
        await asyncio.sleep(0.2)

    async def asyncTearDown(self):
        self.server_task.cancel()
        try:
            await self.server_task
        except asyncio.CancelledError:
            pass

    async def test_index_page(self):
        loop = asyncio.get_running_loop()
        def fetch():
            req = urllib.request.Request("http://127.0.0.1:8991/")
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                return resp.status, resp.read().decode("utf-8")
        status, body = await loop.run_in_executor(None, fetch)
        self.assertEqual(status, 200)
        self.assertIn("RealityChecker", body)

    async def test_api_snis(self):
        loop = asyncio.get_running_loop()
        def fetch():
            req = urllib.request.Request("http://127.0.0.1:8991/api/snis")
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        status, data = await loop.run_in_executor(None, fetch)
        self.assertEqual(status, 200)
        self.assertIn("presets", data)
        self.assertIn("tech_giants", data["presets"])

    async def test_api_suggest_sni(self):
        loop = asyncio.get_running_loop()
        def fetch():
            req = urllib.request.Request("http://127.0.0.1:8991/api/suggest-sni?target=1.1.1.1")
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        status, data = await loop.run_in_executor(None, fetch)
        self.assertEqual(status, 200)
        self.assertIn("recommendations", data)
        self.assertGreater(len(data["recommendations"]), 0)

    async def test_api_scan_lifecycle(self):
        loop = asyncio.get_running_loop()
        def run_cycle():
            # 1. Trigger scan
            req = urllib.request.Request(
                "http://127.0.0.1:8991/api/scan",
                data=json.dumps({"target": "1.1.1.1", "sni": "cloudflare.com", "concurrency": 2, "timeout": 2.0}).encode(),
                headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                start_data = json.loads(resp.read().decode())

            # 2. Check status
            req_status = urllib.request.Request("http://127.0.0.1:8991/api/scan/status")
            with urllib.request.urlopen(req_status, timeout=2.0) as resp:
                status_data = json.loads(resp.read().decode())

            return start_data, status_data

        start_data, status_data = await loop.run_in_executor(None, run_cycle)
        self.assertEqual(start_data.get("status"), "started")
        self.assertIn("total_hosts", status_data)


if __name__ == "__main__":
    unittest.main()
