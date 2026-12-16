import asyncio
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from reality_checker.cli import main
from reality_checker.port_check import DEFAULT_PORTS, check_listeners, listener_report, parse_ports


class ListenerTests(unittest.IsolatedAsyncioTestCase):
    async def test_tcp_http_timings(self):
        requests = []

        async def handler(reader, writer):
            try:
                data = await reader.read(4096)
                if data.startswith(b"HEAD "):
                    requests.append(data)
                    writer.write(b"HTTP/1.0 405 Method Not Allowed\r\n\r\n")
                    await writer.drain()
            finally:
                writer.close()

        async with await asyncio.start_server(handler, "127.0.0.1", 0) as http:
            async with await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0) as tcp:
                ports = [server.sockets[0].getsockname()[1] for server in (tcp, http)]
                with redirect_stdout(io.StringIO()) as output:
                    code = await asyncio.to_thread(main, ["ports", "--ports", ",".join(map(str, ports)),
                                                          "--format", "json"])
                self.assertEqual(code, 0)
                rows = json.loads(output.getvalue())["Open ports"]
                self.assertEqual([row["port"] for row in rows], ports)
                self.assertEqual([row["protocol"] for row in rows], ["TCP", "HTTP"])
                self.assertTrue(all(row["connect_ms"] >= 0 for row in rows))
                self.assertEqual(requests, [b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"])

    async def test_remote_address_loopback_bind(self):
        async def handler(reader, writer):
            writer.close()

        async with await asyncio.start_server(handler, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            rows = await check_listeners("127.0.0.1", (port,))
            self.assertEqual([row["port"] for row in rows], [port])

    def test_existing_tls_timing(self):
        data = {"TLS": {"TLS version": "TLSv1.3", "TCP connect (ms)": 2.75}}
        with (patch("reality_checker.local_tls.service_report", return_value=data),
              patch("reality_checker.port_check.check_listeners", return_value=[{"port": 8443, "protocol": "TLS", "connect_ms": 2.75}]),
              patch("reality_checker.cli.enrich_dossier"), redirect_stdout(io.StringIO()) as output):
            self.assertEqual(main(["dossier", "service.example", "--port", "8443"]), 0)
        self.assertIn("8443  TLS", output.getvalue())
        self.assertIn("2.750", output.getvalue())

    def test_ports(self):
        self.assertEqual(parse_ports("443,8000-8010,8001,65535"), (443, *range(8000, 8011), 65535))
        self.assertEqual(parse_ports("common"), (80, 443, 4433, 5443, 6443, 7443, 8080, 8443, 8880, 9443,
                                                 10443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096))
        for value in ("0-3", "2-1", "65535-65536", "1-2-3"):
            with self.assertRaises(ValueError):
                parse_ports(value)
        self.assertEqual(parse_ports("22, 443,22,65535"), (22, 443, 65535))
        self.assertEqual(len(parse_ports(",".join(map(str, range(1, 65))))), 64)
        for value in ("", "22,", "-1", "0", "65536", "80.0"):
            with self.assertRaises(ValueError):
                parse_ports(value)

    def test_unavailable(self):
        with patch("reality_checker.port_check.listening_ports", side_effect=OSError("unavailable")):
            result = listener_report()
        self.assertEqual(result["Checked"], list(DEFAULT_PORTS))
        self.assertIn("Error", result)
        self.assertNotIn("Listening", result)

    @unittest.skipUnless(sys.platform in ("win32", "linux"), "Windows or Linux socket table")
    async def test_real_listeners(self):
        def close(reader, writer):
            writer.close()

        async with await asyncio.start_server(close, "127.0.0.1", 0) as first:
            async with await asyncio.start_server(close, "127.0.0.1", 0) as second:
                ports = [server.sockets[0].getsockname()[1] for server in (first, second)]
                options = ["--port", str(ports[0]), "--ports", ",".join(map(str, ports)), "--format", "json"]
                with patch("reality_checker.port_check.listening_ports", return_value=set(ports)):
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(await asyncio.to_thread(main, ["ports", *options]), 0)
                    self.assertEqual(json.loads(output.getvalue())["Local TCP listeners"]["Listening"], ports)
                # Keep both accepting sockets alive until dossier has completed all
                # TCP and protocol probes; closing a server context early races clients.
                with patch("reality_checker.local_tls.service_report", return_value={"TLS": {}}):
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(await asyncio.to_thread(main, ["dossier", "localhost", *options]), 0)
                    self.assertEqual([row["port"] for row in json.loads(output.getvalue())["Open ports"]], ports)

    def test_remote_and_cached_dossiers_exclude_local_state(self):
        with (
            patch("reality_checker.local_tls.service_report", return_value={"TLS": {}}),
            patch("reality_checker.port_check.listener_report") as inventory,
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(main(["dossier", "service.example"]), 0)
            self.assertEqual(main(["dossier", "localhost", "--offline"]), 0)
            inventory.assert_not_called()
