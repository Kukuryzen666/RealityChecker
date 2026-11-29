"""
Unit and integration tests for RealityChecker.
"""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, patch
from reality_checker.config import KNOWN_HOSTING_ASNS, SNI_OWNER_ASNS, WEIGHTS
from reality_checker.asn_lookup import ASNResolver, IPNetworkInfo
from reality_checker.db import RealityDatabase
from reality_checker.risk_engine import BanRiskEngine
from reality_checker.sni_matcher import SNIMatcher
from reality_checker.scanner import (
    RealityScanner,
    ScanResult,
    certificate_matches_name,
    clean_and_validate_domain,
    extract_primary_domain,
    is_placeholder_domain,
    parse_der_certificate,
)
from reality_checker.exporter import ReportExporter


class TestConfig(unittest.TestCase):
    def test_weights_sum(self):
        total = sum(WEIGHTS.values())
        self.assertEqual(total, 100, "Risk weights should sum up to 100")

    def test_known_hosting_asns(self):
        self.assertIn(24940, KNOWN_HOSTING_ASNS)  # Hetzner
        self.assertIn(14061, KNOWN_HOSTING_ASNS)  # DigitalOcean
        self.assertIn(16276, KNOWN_HOSTING_ASNS)  # OVH

    def test_sni_owner_asns(self):
        self.assertIn("apple.com", SNI_OWNER_ASNS)
        self.assertIn("microsoft.com", SNI_OWNER_ASNS)
        self.assertIn("cloudflare.com", SNI_OWNER_ASNS)


class TestASNLookup(unittest.TestCase):
    def setUp(self):
        self.resolver = ASNResolver()

    def test_subnet_24_calculation(self):
        self.assertEqual(self.resolver.get_subnet_24("1.2.3.4"), "1.2.3.0/24")
        self.assertEqual(self.resolver.get_subnet_24("192.168.10.55"), "192.168.10.0/24")

    def test_ptr_vps_leak(self):
        self.assertTrue(self.resolver.check_ptr_vps_leak("static.1.clients.your-server.de"))
        self.assertTrue(self.resolver.check_ptr_vps_leak("123.vultrusercontent.com"))
        self.assertTrue(self.resolver.check_ptr_vps_leak("node-01.linode.com"))
        self.assertFalse(self.resolver.check_ptr_vps_leak("mail.google.com"))
        self.assertFalse(self.resolver.check_ptr_vps_leak("mycompany.org"))


class TestRiskEngine(unittest.TestCase):
    def setUp(self):
        self.engine = BanRiskEngine()

    def test_closed_port_443(self):
        res = self.engine.evaluate(
            ip="1.2.3.4",
            sni="gateway.icloud.com",
            port_443_open=False,
            port_80_open=False,
            tls_version=None,
            alpn=None,
            asn=1234,
            asn_org="Test ISP",
            is_hosting=False,
            hosting_risk_factor=0.2,
            ptr=None,
            ptr_vps_leak=False,
            cert_matches_sni=False,
        )
        self.assertIsNone(res.ban_risk_score)
        self.assertEqual(res.ban_risk_level, "UNKNOWN")
        self.assertFalse(res.is_reality_candidate)

    def test_timeout_tls_not_scored_as_active_risk(self):
        res = self.engine.evaluate(
            ip="95.85.235.20",
            sni="Нет ответа TLS",
            port_443_open=True,
            port_80_open=False,
            tls_version="TIMEOUT",
            alpn=None,
            asn=213887,
            asn_org="WAIcore Ltd",
            is_hosting=True,
            hosting_risk_factor=0.85,
            ptr=None,
            ptr_vps_leak=False,
            cert_matches_sni=False,
        )
        self.assertIsNone(res.ban_risk_score)
        self.assertEqual(res.ban_risk_level, "UNKNOWN")
        self.assertFalse(res.is_reality_candidate)

    def test_high_risk_vps_setup(self):
        # Hetzner VPS + Apple SNI (Alien) + closed port 80 + VPS PTR
        res = self.engine.evaluate(
            ip="95.217.1.1",
            sni="gateway.icloud.com",
            port_443_open=True,
            port_80_open=False,
            tls_version="TLSv1.3",
            alpn="h2",
            asn=24940,
            asn_org="Hetzner Online GmbH",
            is_hosting=True,
            hosting_risk_factor=0.85,
            ptr="static.clients.your-server.de",
            ptr_vps_leak=True,
            cert_matches_sni=True,
            handshake_rtt_ms=180.0,
            tcp_rtt_ms=30.0,
            is_from_this_subnet=False,
        )
        self.assertGreaterEqual(res.ban_risk_score, 75.0)
        self.assertEqual(res.ban_risk_level, "CRITICAL")
        self.assertGreaterEqual(res.vless_reality_probability, 80.0)
        self.assertTrue(res.is_reality_candidate)

    def test_native_subnet_site_setup(self):
        # Hetzner VPS + native site belonging to this subnet/hoster + open port 80
        res = self.engine.evaluate(
            ip="95.217.1.2",
            sni="mirror.hetzner.de",
            port_443_open=True,
            port_80_open=True,
            tls_version="TLSv1.3",
            alpn="h2",
            asn=24940,
            asn_org="Hetzner Online GmbH",
            is_hosting=True,
            hosting_risk_factor=0.85,
            ptr="mirror.hetzner.de",
            ptr_vps_leak=False,
            cert_matches_sni=True,
            handshake_rtt_ms=35.0,
            tcp_rtt_ms=32.0,
            port_80_redirects=True,
            is_from_this_subnet=True,
        )
        self.assertLessEqual(res.ban_risk_score, 25.0)
        self.assertEqual(res.ban_risk_level, "LOW")


class TestSNIMatcher(unittest.TestCase):
    def test_hetzner_suggestions(self):
        recs = SNIMatcher.suggest_snis_for_asn(24940, "Hetzner Online GmbH")
        self.assertGreater(len(recs), 0)
        top = recs[0]
        self.assertIn("hetzner", top.domain)
        self.assertEqual(top.risk_level, "VERY_SAFE")


class TestScannerTargets(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.scanner = RealityScanner(db=RealityDatabase(str(Path(directory.name) / "scanner.db")))

    def test_expand_cidr(self):
        ips = RealityScanner.expand_targets("192.168.1.0/30")
        self.assertEqual(len(ips), 2)
        self.assertEqual(ips[0], "192.168.1.1")
        self.assertEqual(ips[1], "192.168.1.2")

    def test_extract_primary_domain(self):
        dom = extract_primary_domain("belka-games.com", ["crt.sectigo.com", "belka-games.com"])
        self.assertEqual(dom, "belka-games.com")

    def test_subnet_match_logic(self):
        scanner = self.scanner
        scanner.resolve_domain_async = AsyncMock(return_value=["1.1.1.1"])
        async def run_check():
            res = await scanner.check_domain_subnet_match("cloudflare-dns.com", "1.1.1.1", 13335, "Cloudflare")
            self.assertTrue(res.is_from_this_subnet)
        asyncio.run(run_check())

    def test_placeholder_domains_rejected(self):
        self.assertTrue(is_placeholder_domain("invalid2.invalid"))
        self.assertTrue(is_placeholder_domain("server.local"))
        self.assertIsNone(clean_and_validate_domain("invalid2.invalid"))
        self.assertIsNone(clean_and_validate_domain("test.localdomain"))
        self.assertEqual(clean_and_validate_domain("*.google-analytics.com"), "google-analytics.com")

    def test_tls_dns_mismatch_does_not_confirm_reality(self):
        scanner = self.scanner
        scanner.resolve_domain_async = AsyncMock(return_value=["104.16.0.1"])

        async def run_check():
            for version in ("TLSv1.2", "TLSv1.3"):
                result = await scanner.verify_sni_affinity(
                    "www.cloudflare.com", "198.51.100.1", version, ["www.cloudflare.com"], target_asn=24940,
                )
                self.assertEqual(result["status"], "DNS_MISMATCH")
                self.assertFalse(result["is_vpn"])
                self.assertFalse(result["is_cdn"])

        asyncio.run(run_check())

    def test_prefix_match_does_not_confirm_host(self):
        self.scanner.resolve_domain_async = AsyncMock(return_value=["198.51.101.4"])
        result = asyncio.run(self.scanner.check_domain_subnet_match("host.example", "198.51.100.4"))
        self.assertEqual(result.match_type, "SUBNET_MATCH_16")
        self.assertIsNone(result.is_from_this_subnet)

    def test_asn_expansion_shares_cidr_limit(self):
        with patch("reality_checker.scanner.fetch_asn_prefixes", return_value=("64512", ["198.0.0.0/15"])):
            self.assertEqual(RealityScanner.expand_targets("AS64512"), [])
        with patch("reality_checker.scanner.MAX_SCAN_TARGETS", 4), patch(
            "reality_checker.scanner.fetch_asn_prefixes",
            return_value=("64512", ["198.51.100.0/30", "198.51.100.4/30", "198.51.100.8/30"]),
        ):
            self.assertEqual(RealityScanner.expand_targets("AS64512"), [])

    def test_certificate_name_matches_only_a_single_wildcard_label(self):
        self.assertTrue(certificate_matches_name("www.host.example", ["*.host.example"]))
        self.assertFalse(certificate_matches_name("a.b.host.example", ["*.host.example"]))
        self.assertFalse(certificate_matches_name("host.example", ["*.host.example"]))

    def test_unresolved_domain_not_marked_reality(self):
        scanner = self.scanner
        async def fake_resolve(_dom):
            return []
        scanner.resolve_domain_async = fake_resolve
        async def run_check():
            res = await scanner.verify_sni_affinity("nonexistent-internal-domain.biz", "198.51.100.10", "TLSv1.3", ["nonexistent-internal-domain.biz"], target_asn=999999)
            self.assertEqual(res["status"], "DNS_UNRESOLVED")
            self.assertFalse(res["is_vpn"])
        asyncio.run(run_check())

    def test_no_sni_stub_triggers_fallback_probe(self):
        import tempfile, os
        from reality_checker.db import RealityDatabase
        with tempfile.TemporaryDirectory() as tmpdir:
            db = RealityDatabase(os.path.join(tmpdir, "test.db"))
            scanner = RealityScanner(db=db)
            async def fake_net_info(ip):
                return IPNetworkInfo(ip=ip, subnet_24="95.85.235.0/24", asn=213887, asn_org="WAIcore Ltd", country="Czechia", is_hosting=True, hosting_risk_factor=0.85)
            async def fake_port80(ip, port):
                return False, None, False, None, None, None
            async def fake_tcp(ip, port):
                return True, 50.0, "OPEN"
            async def fake_tls(ip, port, sni, probe_timeout=None):
                if sni is None:
                    return {"version": "TLSv1.3", "alpn": "h2", "cipher": "TLS_AES_256_GCM_SHA384", "cn": None, "raw_cn": "invalid2.invalid", "sans": [], "issuer": "invalid2.invalid", "is_no_sni_stub": True, "handshake_rtt_ms": 110.0, "http_status": None, "http_server": None, "error": None}
                return {"version": "TLSv1.3", "alpn": "h2", "cipher": "TLS_AES_256_GCM_SHA384", "cn": "google-analytics.com", "raw_cn": "*.google-analytics.com", "sans": ["google-analytics.com"], "issuer": "Google Trust Services", "is_no_sni_stub": False, "handshake_rtt_ms": 120.0, "http_status": None, "http_server": None, "error": None}
            async def fake_resolve(dom):
                return ["142.251.110.104"]

            scanner.asn_resolver.get_network_info = fake_net_info
            scanner._probe_port_80 = fake_port80
            scanner._probe_tcp_connect = fake_tcp
            scanner._probe_tls = fake_tls
            scanner.resolve_domain_async = fake_resolve

            async def scan():
                return [result async for result in scanner.scan_subnet_generator(["95.85.235.19"])]

            res, = asyncio.run(scan())
            self.assertEqual(res.discovered_domain, "google-analytics.com")
            self.assertFalse(res.is_vpn)
            self.assertEqual(res.status, "DNS_MISMATCH")
            self.assertEqual(db.query_servers()["servers"][0]["last_status"], "REALITY_CANDIDATE")
            self.assertGreaterEqual(res.risk.ban_risk_score, 60.0)
            self.assertGreaterEqual(res.risk.vless_reality_probability, 85.0)
            self.assertTrue(res.risk.is_reality_candidate)

    def test_proactor_noise_filter(self):
        import os
        from reality_checker.scanner import install_proactor_noise_filter
        if os.name != "nt":
            return
        forwarded = []
        async def run_check():
            loop = asyncio.get_running_loop()
            loop.set_exception_handler(lambda l, ctx: forwarded.append(ctx))
            install_proactor_noise_filter(loop)
            handler = loop.get_exception_handler()
            handler(loop, {
                "message": "Exception in callback _ProactorBasePipeTransport._call_connection_lost()",
                "exception": ConnectionResetError(10054, "reset"),
            })
            handler(loop, {
                "message": "Real unhandled error",
                "exception": RuntimeError("boom"),
            })
        asyncio.run(run_check())
        self.assertEqual(len(forwarded), 1)
        self.assertIsInstance(forwarded[0]["exception"], RuntimeError)

    def test_ip_cert_is_only_a_san_observation(self):
        import tempfile, os
        from reality_checker.db import RealityDatabase
        with tempfile.TemporaryDirectory() as tmpdir:
            db = RealityDatabase(os.path.join(tmpdir, "test.db"))
            scanner = RealityScanner(db=db)
            async def fake_net_info(ip):
                return IPNetworkInfo(ip=ip, subnet_24="213.176.78.0/24", asn=213887, asn_org="WAIcore Ltd", country="Germany", is_hosting=True, hosting_risk_factor=0.85)
            async def fake_port80(ip, port):
                return True, 301, True, f"https://{ip}/", "nginx", None
            async def fake_tcp(ip, port):
                return True, 45.0, "OPEN"
            async def fake_tls(ip, port, sni, probe_timeout=None):
                return {"version": "TLSv1.3", "alpn": "h2", "cipher": "TLS_AES_256_GCM_SHA384", "cn": None, "raw_cn": None, "sans": [], "cert_ips": ["213.176.78.149"], "issuer": "Let's Encrypt", "is_self_signed": False, "is_no_sni_stub": False, "handshake_rtt_ms": 95.0, "http_status": None, "http_server": None, "error": None}
            scanner.asn_resolver.get_network_info = fake_net_info
            scanner._probe_port_80 = fake_port80
            scanner._probe_tcp_connect = fake_tcp
            scanner._probe_tls = fake_tls

            res = asyncio.run(scanner.scan_single_ip("213.176.78.149"))
            self.assertIsNone(res.is_from_this_subnet)
            self.assertEqual(res.subnet_match_type, "IP_CERT_MATCH")
            self.assertFalse(res.is_vpn)

    def test_ptr_sni_fallback_discovers_hidden_domain_and_fingerprints_non_tls(self):
        import tempfile, os
        from reality_checker.db import RealityDatabase
        with tempfile.TemporaryDirectory() as tmpdir:
            db = RealityDatabase(os.path.join(tmpdir, "test.db"))
            scanner = RealityScanner(db=db)

            # Case 1: Strict SNI Caddy host where PTR reveals the actual cert
            async def fake_net_ptr(ip):
                return IPNetworkInfo(ip=ip, subnet_24="213.176.78.0/24", asn=213887, asn_org="WAIcore Ltd", country="Germany", ptr="node.demo-host.net", is_hosting=True, hosting_risk_factor=0.85, ptr_vps_leak=False)
            async def fake_port80_caddy(ip, port):
                return True, 308, True, f"https://{ip}/", "Caddy", None
            async def fake_tcp_ok(ip, port):
                return True, 40.0, "OPEN"
            async def fake_tls_ptr(ip, port, sni, probe_timeout=None):
                if sni == "node.demo-host.net":
                    return {"version": "TLSv1.3", "alpn": "h2", "cipher": "TLS_AES_256_GCM_SHA384", "cn": "node.demo-host.net", "raw_cn": "node.demo-host.net", "sans": ["node.demo-host.net"], "cert_ips": [], "issuer": "Let's Encrypt", "is_self_signed": False, "is_no_sni_stub": False, "handshake_rtt_ms": 90.0, "http_status": None, "http_server": None, "error": None}
                return {"version": "SSL_ERROR", "alpn": None, "cipher": None, "cn": None, "raw_cn": None, "sans": [], "cert_ips": [], "issuer": None, "is_self_signed": False, "is_no_sni_stub": False, "handshake_rtt_ms": None, "http_status": None, "http_server": None, "error": "SSL Error: internal error"}
            async def fake_resolve_ptr(dom):
                return ["213.176.78.169"]

            scanner.asn_resolver.get_network_info = fake_net_ptr
            scanner._probe_port_80 = fake_port80_caddy
            scanner._probe_tcp_connect = fake_tcp_ok
            scanner._probe_tls = fake_tls_ptr
            scanner.resolve_domain_async = fake_resolve_ptr

            res_ptr = asyncio.run(scanner.scan_single_ip("213.176.78.169"))
            self.assertEqual(res_ptr.discovered_domain, "node.demo-host.net")
            self.assertTrue(res_ptr.is_from_this_subnet)

            # Case 2: Strict SNI Caddy host without matching SNI -> identifies Caddy (нужен SNI)
            async def fake_net_vps(ip):
                return IPNetworkInfo(ip=ip, subnet_24="213.176.78.0/24", asn=213887, asn_org="WAIcore Ltd", country="Germany", ptr="instance1.waicore.network", is_hosting=True, hosting_risk_factor=0.85, ptr_vps_leak=True)
            async def fake_tls_err(ip, port, sni, probe_timeout=None):
                return {"version": "SSL_ERROR", "alpn": None, "cipher": None, "cn": None, "raw_cn": None, "sans": [], "cert_ips": [], "issuer": None, "is_self_signed": False, "is_no_sni_stub": False, "handshake_rtt_ms": None, "http_status": None, "http_server": None, "error": "SSL Error: TLSV1_UNRECOGNIZED_NAME"}

            scanner.asn_resolver.get_network_info = fake_net_vps
            scanner._probe_tls = fake_tls_err
            res_caddy = asyncio.run(scanner.scan_single_ip("213.176.78.105"))
            self.assertEqual(res_caddy.subnet_match_type, "SNI_REQUIRED")
            self.assertIn("Caddy", res_caddy.discovered_domain)

            # Case 3: MikroTik RouterOS detection on port 80
            async def fake_port80_mt(ip, port):
                return True, 200, False, None, None, "RouterOS"
            scanner._probe_port_80 = fake_port80_mt
            res_mt = asyncio.run(scanner.scan_single_ip("213.176.78.27"))
            self.assertEqual(res_mt.subnet_match_type, "HTTP_DEVICE")
            self.assertEqual(res_mt.discovered_domain, "MikroTik RouterOS")

            # Case 4: Port 443 closed + Port 80 open -> HTTP_ONLY
            async def fake_tcp_closed(ip, port):
                return False, None, "REFUSED"
            async def fake_port80_only(ip, port):
                return True, 404, False, None, "nginx", "404 Not Found"
            scanner._probe_tcp_connect = fake_tcp_closed
            scanner._probe_port_80 = fake_port80_only
            res_http = asyncio.run(scanner.scan_single_ip("213.176.78.238"))
            self.assertEqual(res_http.subnet_match_type, "HTTP_ONLY")
            self.assertIn("nginx", res_http.discovered_domain)


class TestExporter(unittest.TestCase):
    def test_html_escapes_values_from_scan(self):
        example = "<b>probe</b>"
        report = ReportExporter.render_html(
            [ScanResult(ip="192.0.2.10", port_80_open=True, discovered_domain=example)], example,
        )
        self.assertNotIn(example, report)
        self.assertIn("&lt;b&gt;probe&lt;/b&gt;", report)

    def test_summary_generation(self):
        engine = BanRiskEngine()
        net_info = IPNetworkInfo(ip="1.1.1.1", subnet_24="1.1.1.0/24", asn=13335, asn_org="Cloudflare")
        r1 = ScanResult(
            ip="1.1.1.1",
            tested_sni="auto",
            discovered_domain="one.one.one.one",
            is_from_this_subnet=True,
            port_443_open=True,
            tls_version="TLSv1.3",
            alpn="h2",
            network_info=net_info,
            risk=engine.evaluate("1.1.1.1", "one.one.one.one", True, True, "TLSv1.3", "h2", 13335, "Cloudflare", False, 0.2, None, False, True, is_from_this_subnet=True)
        )
        summary = ReportExporter.generate_summary([r1])
        self.assertEqual(summary["total_scanned"], 1)
        self.assertEqual(summary["active_https_hosts"], 1)
        self.assertEqual(summary["native_subnet_sites"], 1)
        self.assertEqual(summary["alien_foreign_sites"], 0)
        self.assertIn("subnet_verdict", summary)
        self.assertEqual(summary["subnet_verdict"]["status"], "CLEAN")


class TestSubnetVerdict(unittest.TestCase):
    def setUp(self):
        self.engine = BanRiskEngine()

    def test_clean_subnet_verdict(self):
        net_info = IPNetworkInfo(ip="1.1.1.1", subnet_24="1.1.1.0/24", asn=13335, asn_org="Cloudflare")
        r1 = ScanResult(
            ip="1.1.1.1",
            tested_sni="auto",
            discovered_domain="one.one.one.one",
            is_from_this_subnet=True,
            port_443_open=True,
            port_80_open=True,
            tls_version="TLSv1.3",
            alpn="h2",
            network_info=net_info,
            risk=self.engine.evaluate("1.1.1.1", "one.one.one.one", True, True, "TLSv1.3", "h2", 13335, "Cloudflare", False, 0.2, None, False, True, is_from_this_subnet=True)
        )
        verdict = BanRiskEngine.evaluate_subnet_verdict([r1])
        self.assertEqual(verdict.status, "CLEAN")
        self.assertEqual(verdict.title, "Расхождений не найдено")

    def test_doomed_subnet_verdict_with_alien_sni(self):
        # Hetzner VPS with foreign Apple SNI and closed port 80 -> Doomed ("ПИЗДА ПОДСЕТИ")
        net_info = IPNetworkInfo(ip="95.217.1.1", subnet_24="95.217.1.0/24", asn=24940, asn_org="Hetzner Online GmbH")
        r_alien = ScanResult(
            ip="95.217.1.1",
            tested_sni="auto",
            discovered_domain="gateway.icloud.com",
            is_from_this_subnet=False,
            port_443_open=True,
            port_80_open=False,
            tls_version="TLSv1.3",
            alpn="h2",
            network_info=net_info,
            risk=self.engine.evaluate("95.217.1.1", "gateway.icloud.com", True, False, "TLSv1.3", "h2", 24940, "Hetzner Online GmbH", True, 0.85, "static.clients.your-server.de", True, True, is_from_this_subnet=False)
        )
        verdict = BanRiskEngine.evaluate_subnet_verdict([r_alien])
        self.assertEqual(verdict.status, "DOOMED")
        self.assertEqual(verdict.title, "Заметные расхождения")
        self.assertEqual(verdict.alien_sni_count, 1)

    def test_mixed_24_subnet_verdict_is_warning_with_balanced_risk(self):
        # 17 Reality nodes + 51 native sites + 12 panels + 100 timeouts (254 total) -> WARNING, ~40-50% risk
        net_info = IPNetworkInfo(ip="198.51.100.1", subnet_24="198.51.100.0/24", asn=213887, asn_org="WAIcore Ltd")
        results = []
        for i in range(17):
            results.append(ScanResult(
                ip=f"198.51.100.{i+1}", is_vpn=True, is_from_this_subnet=False,
                port_443_open=True, port_80_open=False, tls_version="TLSv1.3", alpn="h2",
                network_info=net_info,
                risk=self.engine.evaluate(f"198.51.100.{i+1}", "google-analytics.com", True, False, "TLSv1.3", "h2", 213887, "WAIcore Ltd", True, 0.85, None, False, True, is_from_this_subnet=False),
            ))
        for i in range(51):
            results.append(ScanResult(
                ip=f"198.51.100.{i+30}", is_vpn=False, is_from_this_subnet=True,
                port_443_open=True, port_80_open=True, port_80_redirects=True, tls_version="TLSv1.3", alpn="h2",
                network_info=net_info,
                risk=self.engine.evaluate(f"198.51.100.{i+30}", "example.org", True, True, "TLSv1.3", "h2", 213887, "WAIcore Ltd", True, 0.85, None, False, True, port_80_redirects=True, is_from_this_subnet=True),
            ))
        for i in range(12):
            results.append(ScanResult(
                ip=f"198.51.100.{i+90}", is_vpn=False, is_from_this_subnet=None,
                port_443_open=True, port_80_open=True, tls_version="TLSv1.3", alpn="http/1.1",
                network_info=net_info,
                risk=self.engine.evaluate(f"198.51.100.{i+90}", "Без домена", True, True, "TLSv1.3", "http/1.1", 213887, "WAIcore Ltd", True, 0.85, None, False, False, is_from_this_subnet=None),
            ))
        for i in range(100):
            results.append(ScanResult(
                ip=f"198.51.100.{i+120}", port_443_open=True, port_80_open=False, tls_version=None,
                network_info=net_info,
                risk=self.engine.evaluate(f"198.51.100.{i+120}", "Нет ответа TLS", True, False, None, None, 213887, "WAIcore Ltd", True, 0.85, None, False, False),
            ))
        verdict = BanRiskEngine.evaluate_subnet_verdict(results)
        self.assertEqual(verdict.status, "WARNING")
        self.assertGreaterEqual(verdict.avg_ban_risk, 35.0)
        self.assertLess(verdict.avg_ban_risk, 60.0)

    def test_no_tls_means_insufficient_data(self):
        net_info = IPNetworkInfo(ip="198.51.100.1", subnet_24="198.51.100.0/24", asn=213887, asn_org="WAIcore Ltd")
        results = [
            ScanResult(
                ip=f"198.51.100.{i+1}", port_443_open=True, port_80_open=False, tls_version=None,
                network_info=net_info,
                risk=self.engine.evaluate(f"198.51.100.{i+1}", "Нет ответа TLS", True, False, None, None, 213887, "WAIcore Ltd", True, 0.85, None, False, False),
            )
            for i in range(133)
        ]
        verdict = BanRiskEngine.evaluate_subnet_verdict(results)
        self.assertEqual(verdict.status, "INSUFFICIENT_DATA")
        self.assertIsNone(verdict.avg_ban_risk)
        self.assertEqual(verdict.classified_host_count, 0)


if __name__ == "__main__":
    unittest.main()
