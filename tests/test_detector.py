import asyncio
import io
import json
import ssl
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from reality_checker.cli import main
from reality_checker.detector import analyze_tls


class ObservationTests(unittest.TestCase):
    def test_retry_failure_preserves_mismatch(self):
        error = ssl.SSLCertVerificationError(1, "Hostname mismatch")
        error.verify_code = 62
        error.peer_ip = "192.0.2.1"
        with (tempfile.TemporaryDirectory() as home, patch.object(Path, "home", return_value=Path(home)),
              patch("reality_checker.local_tls.local_tls", side_effect=error),
              patch("reality_checker.local_tls._handshake", side_effect=TimeoutError) as retry,
              redirect_stdout(io.StringIO()) as output):
            self.assertEqual(main(["detect", "example.test", "--format", "json"]), 1)
        observation = json.loads(output.getvalue())["TLS observations"]
        self.assertIn("Hostname mismatch", observation["Indicators"][0])
        self.assertIn("timed out", observation["Indicators"][1])
        self.assertEqual(observation["Verdict"], "TLS CHECK FAILED")
        retry.assert_awaited_once()
        peer, port, _, identity, tls13, ctx = retry.await_args.args
        self.assertEqual((peer, port, identity, tls13), ("192.0.2.1", 443, "example.test", True))
        self.assertFalse(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)

    def test_timing_and_missing_values(self):
        for tcp, tls, expected in [(10, 30, False), (10, 30.001, True), (20, 44, False),
                                   (20, 44.001, True), (100, 126, False), (0, 40, False),
                                   (12.2, 32.2, False)]:
            data = analyze_tls({"TLS": {"Version": "TLSv1.3", "TCP connect (ms)": tcp, "TLS handshake (ms)": tls}})
            self.assertEqual(data["Handshake overhead (ms)"], round(tls - tcp, 3))
            self.assertEqual(data["elevated_tls_overhead"], expected)
            self.assertEqual(any("Elevated" in item for item in data["Indicators"]), expected)
            self.assertEqual(data["Verdict"], "TLS OBSERVED")
        for value in (None, float("nan"), float("inf"), -1, True, "20"):
            data = analyze_tls({"TLS": {"Version": "TLSv1.3", "TCP connect (ms)": value, "TLS handshake (ms)": 30}})
            self.assertIsNone(data["TCP RTT (ms)"])
            self.assertIsNone(data["Handshake overhead (ms)"])
            self.assertFalse(data["elevated_tls_overhead"])

    def test_closed_and_legacy_cache(self):
        closed = analyze_tls({"Service": {"Error": "Connection refused"}})
        self.assertEqual(closed["Classification"], "NO TLS / CLOSED")
        legacy = analyze_tls({"TLS": {"Version": "TLSv1.3", "SAN": "127.0.0.1, local.test"}})
        self.assertIsNone(legacy["Cert Domain"])
        self.assertIsNone(legacy["self_signed"])
        self.assertEqual(legacy["Certificate names"], "127.0.0.1, local.test")

    def test_cache_miss(self):
        with (tempfile.TemporaryDirectory() as home, patch.object(Path, "home", return_value=Path(home)),
              patch("socket.getaddrinfo", side_effect=AssertionError), redirect_stdout(io.StringIO()) as out):
            self.assertEqual(main(["detect", "example.test", "--offline", "--format", "json"]), 1)
            self.assertEqual(json.loads(out.getvalue())["TLS observations"]["Verdict"], "NO OBSERVATION")
            self.assertEqual(list(Path(home).iterdir()), [])


@unittest.skipUnless(find_spec("cryptography"), "TLS fixture requires cryptography")
class LocalDetectorTests(unittest.IsolatedAsyncioTestCase):
    def test_self_issued_with_different_signing_key(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from reality_checker.local_tls import _self_signed

        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "local.test")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
                .serial_number(2).not_valid_before(now).not_valid_after(now + timedelta(hours=1))
                .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()))
        self.assertIs(_self_signed(cert.public_bytes(serialization.Encoding.DER)), False)

    async def test_live_cached_and_batch_tls(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "local.test")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(1).not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("local.test"),
                                                            x509.UniformResourceIdentifier("urn:test")]), False)
                .sign(key, hashes.SHA256()))
        with tempfile.TemporaryDirectory() as home, patch.object(Path, "home", return_value=Path(home)):
            ca = Path(home) / "cert.pem"
            private = Path(home) / "key.pem"
            pem = serialization.Encoding.PEM
            ca.write_bytes(cert.public_bytes(pem))
            private.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.set_alpn_protocols(["h2"])
            ctx.load_cert_chain(ca, private)
            async with await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=ctx) as server:
                port = server.sockets[0].getsockname()[1]
                for name, trust in [("local.test", None), ("wrong.test", ca), ("local.test", ca)]:
                    args = ["127.0.0.1", "--port", str(port), "--sni", name, "--offline"]
                    ok = name == "local.test" and trust is not None
                    live = ["detect", *args[:-1], "--timeout", "2", "--format", "json"]
                    if trust:
                        live.extend(["--cafile", str(trust)])
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(await asyncio.to_thread(main, live), 0 if ok else 1)
                    observed = json.loads(output.getvalue())["TLS observations"]
                    self.assertEqual(observed["Source"], "Live")
                    with (patch("reality_checker.local_tls.local_tls", side_effect=AssertionError),
                          redirect_stdout(io.StringIO()) as output):
                        self.assertEqual(main(["detect", *args, "--format", "json"]), 0 if ok else 1)
                    data = json.loads(output.getvalue())["TLS observations"]
                    self.assertEqual(data["Verdict"], "TLS VERIFIED" if ok else "TLS CHECK FAILED")
                    self.assertEqual(data["Source"], "Cached")
                    self.assertEqual(data["Verdict"], observed["Verdict"])
                    self.assertEqual(data["Classification"], "SELF-SIGNED TLS" if name == "local.test" else "TLS CHECK FAILED")
                    if not ok:
                        self.assertIn("CERTIFICATE_VERIFY_FAILED", data["Indicators"][0])
                    if name == "wrong.test":
                        for item in (observed, data):
                            self.assertEqual(item["Cert Domain"], "local.test")
                            self.assertEqual(item["Certificate names"], "local.test, urn:test")
                            self.assertEqual(item["TLS"], "TLSv1.3")
                            self.assertEqual(item["ALPN"], "h2")
                            self.assertIn("Hostname mismatch", item["Indicators"][0])
                            self.assertIn("unverified", item["Indicators"][1])
                            self.assertGreaterEqual(item["TCP RTT (ms)"], 0)
                            self.assertGreaterEqual(item["TLS RTT (ms)"], 0)
                    elif not trust:
                        self.assertIsNone(data["TLS"])
                        self.assertIsNone(data["Cert Domain"])
                self.assertEqual(data["Certificate names"], "local.test, urn:test")
                self.assertEqual(data["Cert Domain"], "local.test")
                self.assertIs(data["self_signed"], True)
                self.assertEqual(data["ALPN"], "h2")
                self.assertEqual(data["TLS"], "TLSv1.3")
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(["dossier", *args, "--format", "json"]), 0)
                self.assertEqual(json.loads(output.getvalue())["TLS observations"], data)
                ip_args = ["127.0.0.1", "--port", str(port), "--cafile", str(ca), "--format", "json"]
                with (patch("reality_checker.cli.enrich_dossier"), patch("reality_checker.cli.add_ports"),
                      patch("reality_checker.cli.auto_sni_report", return_value={}),
                      redirect_stdout(io.StringIO()) as output):
                    self.assertEqual(await asyncio.to_thread(main, ["dossier", *ip_args]), 1)
                dossier = json.loads(output.getvalue())
                self.assertEqual(dossier["Service"]["Verification code"], 64)
                self.assertEqual(dossier["TLS"]["Chain and hostname"], "Unverified retry")
                self.assertEqual(dossier["TLS observations"]["Cert Domain"], "local.test")
                self.assertEqual(dossier["TLS observations"]["Verdict"], "TLS CHECK FAILED")
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(await asyncio.to_thread(main, ["detect", "127.0.0.1", *ip_args]), 1)
                rows = json.loads(output.getvalue())["Results"]
                self.assertEqual(len(rows), 2)
                for row in rows:
                    self.assertIn("IP address mismatch", row["Certificate / error"])
                    self.assertEqual(row["Verdict"], "TLS CHECK FAILED")
                    self.assertEqual(row["Cert Domain"], "local.test")
                    self.assertEqual(row["TLS"], "TLSv1.3")
                    self.assertGreaterEqual(row["TCP ms"], 0)
                    self.assertGreaterEqual(row["TLS ms"], 0)
                for fmt in (["plain", "rich"] if find_spec("rich") else ["plain"]):
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(main(["detect", *args, "--format", fmt, "--no-color"]), 0)
                    self.assertIn("TLS VERIFIED", output.getvalue())
                    self.assertNotIn("\x1b", output.getvalue())
                hosts = Path(home) / "hosts.txt"
                hosts.write_text("# ignored\n\n127.0.0.1 # local\n", encoding="utf-8-sig")
                for command in ("check", "detect"):
                    batch = [command, "bad_host", "--targets-file", str(hosts), *args[1:-1], "--cafile", str(ca)]
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(await asyncio.to_thread(main, [*batch, "--format", "json"]), 1)
                    summary = json.loads(output.getvalue())
                    self.assertEqual(summary["Batch"], {"Targets": 2, "Failed": 1})
                    self.assertEqual([r["Verdict"] for r in summary["Results"]], ["TLS CHECK FAILED", "TLS VERIFIED"])
                    if command == "detect":
                        self.assertEqual(summary["Results"][1]["Classification"], "SELF-SIGNED TLS")
                        self.assertEqual(summary["Results"][1]["Cert Domain"], "local.test")
                    for fmt in ("rich", "plain"):
                        with redirect_stdout(io.StringIO()) as output:
                            self.assertEqual(main([command, "127.0.0.1", "127.0.0.1", *args[1:],
                                                   "--format", fmt, "--width", "150", "--no-color"]), 0)
                        self.assertIn("TLS VERIFIED", output.getvalue())
