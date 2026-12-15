import asyncio
import io
import json
import socket
import ssl
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

from reality_checker.cli import main
from reality_checker.local_tls import service_host, service_report


class LocalTLSTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        home = patch.object(Path, "home", return_value=self.root)
        home.start()
        self.addCleanup(home.stop)

    async def run_cli(self, command, port, *options, host="localhost"):
        with redirect_stdout(io.StringIO()) as output:
            code = await asyncio.to_thread(main, [command, host, "--port", str(port),
                                                  "--format", "json", *options])
        return code, json.loads(output.getvalue())

    async def test_timeout_and_cached_failure(self):
        async def stall(reader, writer):
            try:
                await reader.read()
            finally:
                writer.close()

        async with await asyncio.start_server(stall, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            code, result = await self.run_cli("check", port, "--timeout", "0.2", host="127.0.0.1")
            self.assertEqual(code, 1)
            self.assertIn("timed out", result["Service"]["Error"])
        with patch("reality_checker.local_tls.local_tls", side_effect=AssertionError):
            code, result = await self.run_cli("dossier", port, "--offline", host="127.0.0.1")
        self.assertEqual(code, 1)
        self.assertEqual(result["Service"]["Source"], "Cached")

    def test_service_identity(self):
        self.assertEqual(service_host("2001:0db8::1"), "2001:db8::1")
        self.assertEqual(service_host("BÜCHER.example."), "xn--bcher-kva.example")
        for invalid in ("192.0.2.0/24", "https://example.org", "256.0.0.1", "a b"):
            with self.assertRaises(ValueError):
                service_host(invalid)

    async def test_external_cache_isolation(self):
        with patch("reality_checker.local_tls.local_tls", side_effect=OSError("unreachable")) as transport:
            for host in ("192.0.2.1", "2001:db8::1"):
                result = await asyncio.to_thread(service_report, host, 443, None, 2, False)
                self.assertEqual(result["Service"]["Error"], "unreachable")
                transport.assert_awaited_with(host, 443, None, 2, server_name=host)
            for host in ("192.0.2.1", "2001:db8::1"):
                self.assertEqual(service_report(host, 443, None, 2, True)["Service"]["Host"], host)
            self.assertEqual(transport.await_count, 2)

    async def test_verified_handshake(self):
        await self.verify_service("localhost")

    async def test_domain_sni(self):
        await self.verify_service("service.example")

    async def test_ip_with_verified_sni(self):
        await self.verify_service("service.example", "127.0.0.1")

    def test_numeric_sni_rejected(self):
        for value in ("192.0.2.1", "2001:db8::1", ""):
            with self.assertRaises(ValueError):
                service_report("127.0.0.1", 443, None, 2, True, value)

    async def verify_service(self, host, address=None):
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError:
            self.skipTest("Install requirements.txt for the TLS certificate fixture")

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
                .sign(key, hashes.SHA256()))
        pem = serialization.Encoding.PEM
        ca = self.root / "cert.pem"
        ca.write_bytes(cert.public_bytes(pem))
        private = self.root / "key.pem"
        private.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(ca, private)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["h2"])
        names = []
        context.set_servername_callback(lambda sock, name, ctx: names.append(name))
        async with await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=context) as server:
            port = server.sockets[0].getsockname()[1]
            addresses = socket.getaddrinfo("127.0.0.1", port, type=socket.SOCK_STREAM)
            options = ["--sni", host] if address else []
            if address:
                code, report = await self.run_cli("check", port, "--cafile", str(ca), *options, host=address)
                self.assertEqual(report["Service"]["Host"], address)
                self.assertEqual(report["Service"]["Server name"], host)
            else:
                with patch("socket.getaddrinfo", return_value=addresses):
                    code, report = await self.run_cli("check", port, "--cafile", str(ca), host=host)
            self.assertEqual(code, 0, report)
            self.assertEqual(names, [host])
            self.assertEqual(report["TLS"]["SAN"], host)
            if hasattr(ssl.SSLObject, "group"):
                self.assertTrue(report["TLS"]["Key exchange"])
            self.assertEqual(report["TLS"]["TLS version"], "TLSv1.3")
            self.assertEqual(report["TLS"]["ALPN"], "h2")
            if not address:
                from reality_checker.local_tls import live_matrix
                with patch("reality_checker.port_check.check_listeners", new=AsyncMock(return_value=[
                    {"port": port, "protocol": "TCP", "connect_ms": 0.0}
                ])):
                    observed = await live_matrix("127.0.0.1", (port,), sni=host, timeout=1.0)
                self.assertEqual(len(observed["Observed"]), 1)
                self.assertTrue(observed["Observed"][0]["Self-Signed"])
                self.assertIn(host, observed["Observed"][0]["Actual Cert SAN / CN"])
                names_file = self.root / "sni-names.txt"
                names_file.write_text(host + "\n", encoding="utf-8")
                with redirect_stdout(io.StringIO()) as output:
                    batch_code = await asyncio.to_thread(
                        main, ["check", "127.0.0.1", "--port", str(port), "--sni-file", str(names_file),
                               "--cafile", str(ca), "--format", "json"])
                batch = json.loads(output.getvalue())
                self.assertEqual(batch_code, 0)
                self.assertEqual(batch["Batch"]["Matched"], 1)
                self.assertEqual(batch["Matches"][0]["Server name"], host)
                self.assertEqual(names[-2:], [host, host])
                with redirect_stdout(io.StringIO()) as output:
                    subnet_code = await asyncio.to_thread(
                        main, ["check", "127.0.0.1/32", "--port", str(port), "--sni", host, "--cafile", str(ca),
                               "--format", "json"])
                subnet = json.loads(output.getvalue())
                self.assertEqual(subnet_code, 0)
                self.assertEqual(subnet["Batch"]["Matched"], 1)
            if host == "localhost":
                with redirect_stdout(io.StringIO()) as output:
                    port_code = await asyncio.to_thread(main, ["ports", "127.0.0.1", "--ports", str(port),
                                                              "--format", "json"])
                self.assertEqual(port_code, 0)
                row, = json.loads(output.getvalue())["Open ports"]
                self.assertEqual((row["port"], row["protocol"]), (port, "TLS"))
                self.assertGreaterEqual(row["connect_ms"], 0)
            if address:
                code, mismatch = await self.run_cli("check", port, "--cafile", str(ca),
                                                    "--sni", "wrong.example", host=address)
                self.assertEqual(code, 1)
                self.assertIn("CERTIFICATE_VERIFY_FAILED", mismatch["Service"]["Error"])
                self.assertEqual(names[-1], "wrong.example")
            code, cached = await self.run_cli("dossier", port, "--offline", *options, host=address or host)
            self.assertEqual(code, 0)
            self.assertEqual(cached["TLS"], report["TLS"])
            with patch("socket.getaddrinfo", return_value=addresses):
                code, rejected = await self.run_cli("check", port, host=host)
            self.assertEqual(code, 1)
            self.assertIn("CERTIFICATE_VERIFY_FAILED", rejected.get("Service", rejected.get("Localhost"))["Error"])
