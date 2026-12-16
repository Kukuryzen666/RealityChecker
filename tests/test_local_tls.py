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
from unittest.mock import patch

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
            self.assertTrue(report["TLS"]["Key exchange"])
            self.assertEqual(report["TLS"]["TLS version"], "TLSv1.3")
            self.assertEqual(report["TLS"]["ALPN"], "h2")
            if not address:
                from reality_checker.local_tls import live_matrix
                observed = await live_matrix("127.0.0.1", (port,), sni=host, timeout=1.0)
                self.assertEqual(len(observed["Observed"]), 1)
                self.assertTrue(observed["Observed"][0]["Self-Signed"])
                self.assertIn(host, observed["Observed"][0]["Actual Cert SAN / CN"])
                self.assertEqual([row["port"] for row in observed["Open ports"]], [port])
                self.assertEqual(observed["Open ports"][0]["protocol"], "TLS")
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

    async def test_openssl_group_fallback(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from reality_checker.local_tls import _load_openssl, _negotiated_group, _openssl_group

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
                .sign(key, hashes.SHA256()))
        pem = serialization.Encoding.PEM
        ca = self.root / "group-cert.pem"
        ca.write_bytes(cert.public_bytes(pem))
        private = self.root / "group-key.pem"
        private.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(ca, private)
        sctx.minimum_version = ssl.TLSVersion.TLSv1_3
        cctx = ssl.create_default_context(cafile=str(ca))
        cctx.minimum_version = ssl.TLSVersion.TLSv1_3
        async with await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=sctx) as server:
            port = server.sockets[0].getsockname()[1]
            _, writer = await asyncio.open_connection("127.0.0.1", port, ssl=cctx, server_hostname="localhost")
            try:
                tls = writer.get_extra_info("ssl_object")
                expected = _negotiated_group(tls)
                self.assertTrue(expected)

                class LegacyTLS:
                    _sslobj = tls._sslobj

                self.assertEqual(_openssl_group(tls), expected)
                self.assertEqual(_negotiated_group(LegacyTLS()), expected)
                self.assertIsNone(_negotiated_group(object()))
                with patch("reality_checker.local_tls._load_openssl", return_value=(None, None)):
                    self.assertIsNone(_negotiated_group(LegacyTLS()))
                self.assertIsNotNone(_load_openssl()[0])
            finally:
                writer.close()

    async def test_live_matrix_real_tls_and_non_tls_ports(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from reality_checker.local_tls import live_matrix

        now = datetime.now(timezone.utc)
        pem = serialization.Encoding.PEM

        def write_pair(stem, cert_obj, key_obj):
            cert_path = self.root / f"{stem}.pem"
            key_path = self.root / f"{stem}.key"
            cert_path.write_bytes(cert_obj.public_bytes(pem))
            key_path.write_bytes(key_obj.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            return cert_path, key_path

        # 1) Self-signed TLS server
        self_key = ec.generate_private_key(ec.SECP256R1())
        self_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "self.test")])
        self_cert = (x509.CertificateBuilder().subject_name(self_name).issuer_name(self_name)
                     .public_key(self_key.public_key()).serial_number(1)
                     .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                     .add_extension(x509.SubjectAlternativeName([x509.DNSName("self.test")]), False)
                     .sign(self_key, hashes.SHA256()))
        self_pem, self_key_pem = write_pair("self", self_cert, self_key)
        self_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self_ctx.load_cert_chain(self_pem, self_key_pem)
        self_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self_ctx.set_alpn_protocols(["h2"])

        # 2) CA-signed TLS server (untrusted by default system trust store, trusted via cafile)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Corp Root CA")])
        ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                   .public_key(ca_key.public_key()).serial_number(2)
                   .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
                   .add_extension(
                       x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False),
                       critical=True,
                   )
                   .sign(ca_key, hashes.SHA256()))
        ca_pem, _ = write_pair("corp-ca", ca_cert, ca_key)

        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "edge.test")])
        leaf_cert = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name)
                     .public_key(leaf_key.public_key()).serial_number(3)
                     .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                     .add_extension(x509.SubjectAlternativeName([x509.DNSName("edge.test")]), False)
                     .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
                     .sign(ca_key, hashes.SHA256()))
        leaf_pem, leaf_key_pem = write_pair("edge", leaf_cert, leaf_key)
        ca_leaf_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ca_leaf_ctx.load_cert_chain(leaf_pem, leaf_key_pem)
        ca_leaf_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ca_leaf_ctx.set_alpn_protocols(["h2"])

        # 3) Non-TLS HTTP redirect server
        async def handle_http(reader, writer):
            try:
                await asyncio.wait_for(reader.read(4096), 1.0)
                writer.write(
                    b"HTTP/1.1 301 Moved Permanently\r\n"
                    b"Server: nginx/test\r\n"
                    b"Location: https://edge.test/\r\n\r\n"
                )
                await writer.drain()
            finally:
                writer.close()

        # 4) Raw TCP banner server
        async def handle_tcp(reader, writer):
            try:
                writer.write(b"SSH-2.0-OpenSSH_9.6p1 Test\r\n")
                await writer.drain()
            finally:
                writer.close()

        async with (
            await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=self_ctx) as self_srv,
            await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=ca_leaf_ctx) as ca_srv,
            await asyncio.start_server(handle_http, "127.0.0.1", 0) as http_srv,
            await asyncio.start_server(handle_tcp, "127.0.0.1", 0) as tcp_srv,
        ):
            self_port = self_srv.sockets[0].getsockname()[1]
            ca_port = ca_srv.sockets[0].getsockname()[1]
            http_port = http_srv.sockets[0].getsockname()[1]
            tcp_port = tcp_srv.sockets[0].getsockname()[1]

            trusted = await asyncio.to_thread(service_report, "127.0.0.1", ca_port, ca_pem, 2.0, False, "edge.test", tls13=True)
            self.assertEqual(trusted["TLS"]["Chain and hostname"], "Verified")
            self.assertTrue(trusted["TLS"]["Key exchange"])

            matrix = await live_matrix("127.0.0.1", (self_port, ca_port, http_port, tcp_port), sni="edge.test", timeout=1.5)
            open_by_port = {row["port"]: row for row in matrix["Open ports"]}
            self.assertEqual(set(open_by_port), {self_port, ca_port, http_port, tcp_port})
            self.assertEqual(open_by_port[self_port]["protocol"], "TLS")
            self.assertEqual(open_by_port[ca_port]["protocol"], "TLS")
            self.assertEqual(open_by_port[http_port]["protocol"], "HTTP")
            self.assertEqual(open_by_port[http_port]["Banner"], "HTTP/1.1 301 -> https://edge.test/ (nginx/test)")
            self.assertEqual(open_by_port[tcp_port]["protocol"], "TCP")
            self.assertEqual(open_by_port[tcp_port]["Banner"], "SSH-2.0-OpenSSH_9.6p1 Test")

            obs_by_port = {row["Port"]: row for row in matrix["Observed"]}
            self.assertEqual(set(obs_by_port), {self_port, ca_port})
            self.assertTrue(obs_by_port[self_port]["Self-Signed"])
            self.assertFalse(obs_by_port[ca_port]["Self-Signed"])
            self.assertEqual(obs_by_port[ca_port]["Trust"], "Unverified retry")
            self.assertEqual(obs_by_port[ca_port]["Issuer"], "Corp Root CA")
