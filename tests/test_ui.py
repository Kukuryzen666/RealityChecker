"""Unit tests for the terminal presentation layer and CLI wiring."""

import asyncio
import io
import json
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, Mock, patch

from reality_checker import cli
from reality_checker.asn_lookup import ASNResolver, IPNetworkInfo
from reality_checker.db import RealityDatabase
from reality_checker.exporter import ReportExporter
from reality_checker.risk_engine import BanRiskEngine
from reality_checker.scanner import RealityScanner, ScanResult
from reality_checker.ui import (
    Console,
    HostDetail,
    HostRow,
    MenuOption,
    ProgressReporter,
    classify_result,
)
from reality_checker.ui import render
from reality_checker.ui.console import display_width
from reality_checker.ui.navigation import ListPosition, Navigator
from reality_checker.ui.tokens import PALETTE, STATUS_LABELS, css_variables


class TestDesignTokens(unittest.TestCase):
    def test_palette_has_core_roles(self):
        for key in ("bg", "surface", "border", "text", "accent", "ok", "warn", "bad", "info"):
            self.assertIn(key, PALETTE)
            self.assertTrue(PALETTE[key].startswith("#"))

    def test_css_variables_expose_palette_and_fonts(self):
        css = css_variables()
        self.assertIn("--color-accent:", css)
        self.assertIn("--color-surface-2:", css)
        self.assertIn("--font-sans:", css)
        self.assertTrue(css.strip().startswith(":root {"))

    def test_status_vocabulary_is_complete(self):
        expected = {
            "mismatch", "native", "prefix", "ip_cert", "cdn", "sni_required",
            "device", "self_signed", "panel", "no_sni_stub", "no_domain",
            "tls_error", "sni_failed", "tcp_reset", "offline", "http_only",
            "dns_unresolved", "unknown",
        }
        self.assertEqual(set(STATUS_LABELS), expected)
        for meta in STATUS_LABELS.values():
            self.assertIn(meta["role"], {"ok", "warn", "bad", "info", "muted"})
            self.assertTrue(meta["label"])



class FakeTTY(io.StringIO):
    encoding = "utf-8"

    def isatty(self) -> bool:
        return True


def make_console(width: int = 100, unicode: bool = True, color: bool = False) -> Console:
    return Console(stream=io.StringIO(), width=width, color=color, unicode=unicode)


class TestConsole(unittest.TestCase):
    def test_plain_forces_ascii_without_ansi(self):
        console = Console(stream=io.StringIO(), width=80, color=True, unicode=True, plain=True)
        self.assertFalse(console.color_enabled)
        self.assertFalse(console.unicode)
        self.assertEqual(console.style("x", "bad"), "x")
        self.assertNotIn("\033", console.rule())

    def test_width_is_clamped(self):
        self.assertEqual(Console(stream=io.StringIO(), width=10).width, 40)
        self.assertEqual(Console(stream=io.StringIO(), width=999).width, 160)
        self.assertEqual(Console(stream=io.StringIO()).width, 100)

    def test_fit_and_display_width(self):
        console = make_console(60)
        self.assertEqual(display_width("абв"), 3)
        self.assertEqual(display_width("漢"), 2)
        self.assertEqual(console.fit("abc", 5), "abc  ")
        self.assertEqual(console.fit("abc", 5, "right"), "  abc")
        clipped = console.clip("abcdefgh", 5)
        self.assertLessEqual(display_width(clipped), 5)
        self.assertTrue(clipped.endswith(console.ellipsis))

    def test_box_lines_exactly_width(self):
        console = make_console(50)
        lines = [
            console.box_top("ЗАГОЛОВОК", 50),
            console.box_row_parts([("левая часть", "bad"), (" правая", None)], 50),
            console.box_bottom(50),
        ]
        for line in lines:
            self.assertEqual(display_width(line), 50)

    def test_narrow_box_never_overflows(self):
        console = make_console(40)
        row = console.box_row_parts([("длинный текст " * 5, "strong")], 40)
        self.assertEqual(display_width(row), 40)


class TestRender(unittest.TestCase):
    def _verdict(self):
        return type(
            "Verdict",
            (),
            {
                "status": "WARNING",
                "title": "Есть расхождения",
                "avg_ban_risk": 64.0,
                "explanation": (
                    "TLS получен от 118 из 254 адресов. "
                    "Сопоставлено адресов: 97, расхождений с DNS: 21."
                ),
            },
        )()

    def _rows(self):
        return [
            HostRow("95.217.1.14", 443, "bad", "bad", "Расхождение DNS", "gateway.icloud.com", "91", "TLS1.3 x"),
            HostRow("95.217.1.30", 443, "warn", "warn", "Нужен SNI", "Caddy (нужен SNI)", None, "SSL +"),
            HostRow("95.217.1.41", 443, "ok", "ok", "IP-сертификат", "95.217.1.41 (Let's Encrypt)", "12", "TLS1.3 +"),
        ]

    def test_header_fits_width(self):
        for width in (100, 76, 60, 40):
            console = make_console(width)
            line = render.header(console, version="3.3.0", details="scan 95.217.1.0/24 · 254 цели")
            for part in line.splitlines():
                self.assertLessEqual(display_width(part), width)

    def test_progress_contains_numbers_and_fits(self):
        console = make_console(100)
        line = render.progress(console, 118, 254, rate=47.0, eta="00:02", tls=118, attention=21, spinner="⠹")
        self.assertIn("118/254", line)
        self.assertIn("46%", line)
        self.assertIn("осталось 00:02", line)
        self.assertIn("47/с", line)
        self.assertIn("TLS 118", line)
        self.assertIn("DNS расх. 21", line)
        self.assertLessEqual(display_width(line), 100)

    def test_verdict_card_is_boxed_and_aligned(self):
        console = make_console(100)
        card = render.verdict_card(
            console,
            self._verdict(),
            tls=118,
            total=254,
            matched=97,
            mismatch=21,
            attention=["95.217.1.14", "95.217.1.22", "(+18)"],
        )
        lines = card.splitlines()
        self.assertTrue(lines[0].startswith(console.glyph["tl"]))
        self.assertTrue(lines[-1].startswith(console.glyph["bl"]))
        for line in lines:
            self.assertEqual(display_width(line), 100)
        self.assertIn("Есть расхождения", card)
        self.assertIn("64 / 100", card)
        self.assertIn("(+18)", card)

    def test_table_adapts_to_width(self):
        console = make_console(100)
        wide = render.table(console, self._rows())
        self.assertIn("TLS / 80", wide)
        self.assertIn("Балл", wide)

        narrow_console = make_console(60)
        narrow = render.table(narrow_console, self._rows())
        self.assertNotIn("TLS / 80", narrow)
        for line in narrow.splitlines():
            self.assertLessEqual(display_width(line), 60)

    def test_narrow_table_preserves_ipv6_and_long_status(self):
        console = make_console(40)
        ip = "2001:db8:abcd:1234:5678:90ab:cdef:1234"
        rows = [HostRow(ip, 443, "ok", "ok", "Адрес есть в DNS", "сетевой." + "х" * 43)]
        output = render.table(console, rows)
        self.assertIn(ip, output)
        self.assertIn("Адрес есть в DNS", output)
        self.assertTrue(all(display_width(line) <= 40 for line in output.splitlines()))
        self.assertIn(ip, render.table(make_console(100), rows))

    def test_table_empty_state(self):
        self.assertIn("Нет активных хостов", render.table(make_console(80), []))

    def test_host_details_align_and_wrap(self):
        console = make_console(72)
        detail = HostDetail(
            title="95.217.1.14   AS24940 Hetzner Online GmbH",
            fields=[
                ("TLS", "1.3 · ALPN h2 · TLS_AES_256_GCM_SHA384 · рукопожатие 180 мс"),
                ("DNS", "gateway.icloud.com → 17.253.144.10 · 17.253.145.10"),
            ],
            note="Признаки: расхождение DNS-адресов, закрытый 80",
        )
        text = render.host_details(console, detail)
        lines = text.splitlines()
        self.assertIn("AS24940", lines[0])
        for line in lines[1:]:
            self.assertLessEqual(display_width(line), 72)
        self.assertTrue(any(line.startswith("  TLS") for line in lines))

    def test_single_host_card_omits_empty_domain(self):
        console = make_console(100)
        verdict = classify_result(ScanResult(ip="127.0.0.1"))
        card = render.single_host_card(
            console,
            ip="127.0.0.1",
            provider="провайдер неизвестен",
            verdict=verdict,
            badge="—",
            reason="TCP-соединение не установлено.",
        )
        self.assertIn("Нет TCP", card)
        self.assertNotIn("(—)", card)

    def test_risk_badge_formats_none_and_score(self):
        console = make_console(100)
        self.assertEqual(render.risk_badge(console, "UNKNOWN", None), "—")
        self.assertIn("91.0/100", render.risk_badge(console, "CRITICAL", 91.0))

    def test_menu_renders_options_and_hint(self):
        console = make_console(60)
        text = render.menu(
            console,
            title="Действия",
            options=[MenuOption("1", "Сканировать"), MenuOption("0", "Выход")],
            hint="q — выход",
        )
        self.assertIn("Действия", text)
        self.assertIn("Сканировать", text)
        self.assertIn("q — выход", text)

    def test_plain_output_has_no_ansi(self):
        console = make_console(80, unicode=False)
        console.color_enabled = False
        text = "\n".join(
            [
                render.header(console, version="3.3.0", details="scan"),
                render.progress(console, 1, 2),
                render.table(console, self._rows()),
                render.verdict_card(console, self._verdict(), tls=1, total=2, matched=1, mismatch=1),
            ]
        )
        self.assertNotIn("\033", text)

    def test_multi_host_batch_tables_rich_and_plain(self):
        from reality_checker.ui.console import make_console

        sections = {
            "Batch": {
                "Targets": 2,
                "Target": "alpha.test, beta.test",
                "Open TCP ports": ["alpha.test:443", "beta.test:80", "beta.test:22"],
                "Matched": 1,
            },
            "Matches": [
                {
                    "Host": "alpha.test",
                    "Port": 443,
                    "SNI": "cdn.example",
                    "TLS": "TLSv1.3",
                    "ALPN": "h2",
                    "Key Exchange": "X25519",
                    "TCP RTT (ms)": 4.2,
                    "TLS RTT (ms)": 9.8,
                }
            ],
            "Observed": [
                {
                    "Host": "alpha.test",
                    "Port": 443,
                    "Probed SNI": "cdn.example",
                    "Probe count": 2,
                    "Actual Cert SAN / CN": "edge.test",
                    "TLS": "TLSv1.3",
                    "ALPN": "h2",
                    "TLS RTT (ms)": 9.8,
                    "Self-Signed": False,
                    "Trust": "Unverified retry",
                    "Issuer": "Corp Root CA",
                },
                {
                    "Host": "beta.test",
                    "Port": 8443,
                    "Probed SNI": "beta.test",
                    "Probe count": 1,
                    "Actual Cert SAN / CN": "beta.test",
                    "TLS": "TLSv1.3",
                    "ALPN": "h2",
                    "TLS RTT (ms)": 12.1,
                    "Self-Signed": True,
                    "Trust": "Unverified retry",
                    "Issuer": "beta.test",
                },
            ],
            "Open ports": [
                {"Host": "alpha.test", "port": 443, "protocol": "TLS", "connect_ms": 4.2, "Banner": None},
                {
                    "Host": "beta.test",
                    "port": 80,
                    "protocol": "HTTP",
                    "connect_ms": 1.25,
                    "Banner": "HTTP/1.1 301 -> https://beta.test/ (nginx)",
                },
                {
                    "Host": "beta.test",
                    "port": 22,
                    "protocol": "TCP",
                    "connect_ms": 0.9,
                    "Banner": "SSH-2.0-OpenSSH_9.6",
                },
            ],
        }
        console = make_console("rich", 160, no_color=True)
        console.rich.file = io.StringIO()
        console.rich.record = True
        console.rich.print(render.rich_diagnostics(160, sections, "alpha.test", {}))
        rich_text = console.rich.export_text()
        plain_text = cli.render_diagnostics(sections)

        for rendered in (rich_text, plain_text):
            self.assertIn("Verified Matches", rendered)
            self.assertIn("Observed TLS Endpoints (SAN)", rendered)
            self.assertIn("Open Ports (Non-TLS)", rendered)
            self.assertIn("Host", rendered)
            self.assertIn("Banner / Details", rendered)
            self.assertIn("alpha.test", rendered)
            self.assertIn("beta.test", rendered)
            self.assertIn("edge.test (Untrusted CA: Corp Root CA)", rendered)
            self.assertIn("beta.test (Self-Signed)", rendered)
            self.assertIn("HTTP/1.1 301 -> https://beta.test/ (nginx)", rendered)
            self.assertIn("SSH-2.0-OpenSSH_9.6", rendered)
            self.assertNotIn("Actual Cert SAN / CN=", rendered)
        self.assertIn("----", plain_text)

    def test_check_with_geo_enriches_matches_and_tables(self):
        def fake_matrix(host, ports, *args, **kwargs):
            return {
                "Batch": {
                    "Source": "Live",
                    "Target": host,
                    "Ports checked": len(ports),
                    "Open TCP ports": [443],
                    "Total probes": 1,
                    "Matched": 1,
                    "Unique certs observed": 1,
                },
                "Matches": [
                    {
                        "Port": 443,
                        "SNI": f"{host}.example",
                        "TLS": "TLSv1.3",
                        "ALPN": "h2",
                        "Key Exchange": "X25519",
                        "TCP RTT (ms)": 3.5,
                        "TLS RTT (ms)": 8.1,
                    }
                ],
                "Observed": [
                    {
                        "Host": host,
                        "Port": 443,
                        "Probed SNI": f"{host}.example",
                        "Probe count": 1,
                        "Actual Cert SAN / CN": f"{host}.example",
                        "TLS": "TLSv1.3",
                        "ALPN": "h2",
                        "TLS RTT (ms)": 8.1,
                        "Self-Signed": False,
                        "Trust": "Trusted",
                    }
                ],
                "Open ports": [{"port": 443, "protocol": "TLS", "connect_ms": 3.5, "Banner": None}],
            }

        rdap_records = {
            "192.0.2.10": {
                "RDAP": "Live",
                "Registrant": "Hetzner Online GmbH",
                "Registration country": "DE",
                "Registered origin ASN": "AS24940",
            },
            "198.51.100.20": {
                "RDAP": "Live",
                "Network name": "CLOUDFLARENET",
                "Registration country": "US",
                "Registered origin ASN": "AS13335",
            },
        }
        seen_ips = []

        def fake_registration(ip, offline=False):
            seen_ips.append((str(ip), offline))
            return rdap_records[str(ip)]

        with (
            patch("reality_checker.local_tls.live_matrix", side_effect=fake_matrix),
            patch("reality_checker.rdap.registration", side_effect=fake_registration),
        ):
            with redirect_stdout(io.StringIO()) as out_no_geo:
                self.assertEqual(
                    cli.main(["check", "192.0.2.10", "--ports", "443", "--format", "json"]),
                    0,
                )
            no_geo = json.loads(out_no_geo.getvalue())
            self.assertEqual(seen_ips, [])
            self.assertNotIn("ASN", no_geo["Matches"][0])

            with redirect_stdout(io.StringIO()) as out_json:
                self.assertEqual(
                    cli.main(["check", "192.0.2.10", "198.51.100.20", "192.0.2.10", "--ports", "443", "--with-geo", "--format", "json"]),
                    0,
                )
            payload = json.loads(out_json.getvalue())
            self.assertEqual(seen_ips, [("192.0.2.10", False), ("198.51.100.20", False)])
            self.assertEqual(payload["Matches"][0]["ASN"], "AS24940")
            self.assertEqual(payload["Matches"][0]["Provider"], "Hetzner Online GmbH")
            self.assertEqual(payload["Matches"][0]["Country"], "DE")
            self.assertEqual(payload["Matches"][1]["ASN"], "AS13335")
            self.assertEqual(payload["Matches"][1]["Provider"], "CLOUDFLARENET")
            self.assertEqual(payload["Matches"][1]["Country"], "US")
            self.assertEqual(payload["Observed"][0]["ASN"], "AS24940")

            for fmt in ("plain", "rich"):
                with redirect_stdout(io.StringIO()) as out_tbl:
                    self.assertEqual(
                        cli.main(["check", "192.0.2.10", "198.51.100.20", "--ports", "443", "--with-geo", "--format", fmt, "--width", "160", "--no-color"]),
                        0,
                    )
                text = out_tbl.getvalue()
                self.assertIn("ASN / Country", text)
                self.assertIn("AS24940 / DE", text)
                self.assertIn("AS13335 / US", text)


class TestProgressReporter(unittest.TestCase):
    def test_stopped_scan_does_not_emit_fake_completion(self):
        stream = io.StringIO()
        reporter = ProgressReporter(Console(stream=stream, width=80, plain=True), 100)
        reporter.update(30)
        reporter.finish()
        self.assertIn("30%", stream.getvalue())
        self.assertNotIn("100%", stream.getvalue())

    def test_live_progress_keeps_to_viewport_and_clears_tail(self):
        stream = FakeTTY()
        console = Console(stream=stream, width=100, color=False)
        console.ansi_enabled = True
        reporter = ProgressReporter(console, 18_795)
        with patch.object(console, "viewport", return_value=(40, 24)):
            reporter.update(70, stage="Аудит", attention=0)
            reporter.finish()
        line = stream.getvalue().strip("\r\n")
        self.assertTrue(line.endswith("\x1b[K"))
        self.assertIn("0,4%", line)
        self.assertLessEqual(display_width(line.removesuffix("\x1b[K")), 40)

    def test_quiet_writes_nothing(self):
        stream = io.StringIO()
        console = Console(stream=stream, width=80, plain=True)
        reporter = ProgressReporter(console, 100, quiet=True)
        for done in range(0, 101, 10):
            reporter.update(done, tls=1, attention=0)
        reporter.finish()
        self.assertEqual(stream.getvalue(), "")

    def test_non_tty_prints_milestones(self):
        stream = io.StringIO()
        console = Console(stream=stream, width=80, plain=True)
        reporter = ProgressReporter(console, 100)
        for done in range(0, 101, 10):
            reporter.update(done, tls=1, attention=0)
        reporter.finish()
        output = stream.getvalue()
        self.assertIn("10%", output)
        self.assertIn("100%", output)
        self.assertNotIn("\r", output)
        self.assertNotIn("\033", output)

    def test_live_mode_rewrites_single_line(self):
        stream = FakeTTY()
        console = Console(stream=stream, width=80, color=False, unicode=True)
        reporter = ProgressReporter(console, 100, live=True)
        reporter.update(10, tls=1, attention=0)
        reporter.update(100, tls=2, attention=1)
        self.assertFalse(stream.getvalue().endswith("\n"))
        self.assertGreaterEqual(stream.getvalue().count("\r"), 2)
        reporter.finish()
        self.assertTrue(stream.getvalue().endswith("\n"))


class TestClassify(unittest.TestCase):
    def test_offline_and_failed_states(self):
        verdict = classify_result(ScanResult(ip="1.1.1.1"))
        self.assertEqual((verdict.label, verdict.key), ("Нет TCP", "offline"))
        http_only = classify_result(ScanResult(ip="1.1.1.1", port_80_open=True))
        self.assertEqual(http_only.key, "http_only")
        sni_required = classify_result(
            ScanResult(ip="1.1.1.1", port_443_open=True, tls_version=None,
                       subnet_match_type="SNI_REQUIRED")
        )
        self.assertEqual((sni_required.label, sni_required.key), ("Нужен SNI", "sni_required"))

    def test_dns_mismatch_is_attention(self):
        verdict = classify_result(
            ScanResult(ip="1.1.1.1", port_443_open=True, tls_version="TLSv1.3",
                       is_from_this_subnet=False, discovered_domain="gateway.icloud.com")
        )
        self.assertEqual((verdict.glyph_key, verdict.role), ("bad", "bad"))
        self.assertEqual((verdict.label, verdict.key), ("Расхождение DNS", "mismatch"))

    def test_native_ip_cert_and_device(self):
        native = classify_result(
            ScanResult(ip="1.1.1.1", port_443_open=True, tls_version="TLSv1.3",
                       is_from_this_subnet=True)
        )
        self.assertEqual((native.label, native.key), ("Адрес есть в DNS", "native"))
        ip_cert = classify_result(
            ScanResult(ip="1.1.1.1", port_443_open=True, tls_version="TLSv1.3",
                       subnet_match_type="IP_CERT_MATCH")
        )
        self.assertEqual((ip_cert.label, ip_cert.key), ("IP-сертификат", "ip_cert"))
        device = classify_result(
            ScanResult(ip="1.1.1.1", port_443_open=True, port_80_open=True,
                       subnet_match_type="HTTP_DEVICE", discovered_domain="MikroTik RouterOS")
        )
        self.assertEqual((device.label, device.key), ("Устройство", "device"))


class TestExporterPayload(unittest.TestCase):
    def test_to_dict_matches_json_file(self):
        network = IPNetworkInfo(ip="192.0.2.10", subnet_24="192.0.2.0/24", asn=64500, asn_org="Test")
        result = ScanResult(ip="192.0.2.10", discovered_domain="host.example", network_info=network)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            ReportExporter.to_json([result], str(path))
            on_disk = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk, ReportExporter.to_dict([result]))


class TestHtmlReport(unittest.TestCase):
    def _results(self):
        engine = BanRiskEngine()
        network = IPNetworkInfo(
            ip="95.217.1.14",
            subnet_24="95.217.1.0/24",
            asn=24940,
            asn_org="Hetzner Online GmbH",
            country="Germany",
            ptr="static.14.clients.your-server.de",
        )
        mismatch = ScanResult(
            ip="95.217.1.14",
            discovered_domain="gateway.icloud.com",
            sent_sni="auto",
            port_443_open=True,
            tls_version="TLSv1.3",
            alpn="h2",
            is_from_this_subnet=False,
            subnet_match_type="DNS_MISMATCH",
            subnet_match_details="проверяемого адреса нет среди DNS-ответов",
            resolved_ips=["17.253.144.10"],
            network_info=network,
        )
        mismatch.risk = engine.evaluate(
            "95.217.1.14", "gateway.icloud.com", True, False, "TLSv1.3", "h2",
            24940, "Hetzner Online GmbH", True, 0.85,
            "static.14.clients.your-server.de", True, True, is_from_this_subnet=False,
        )
        native = ScanResult(
            ip="95.217.1.52",
            discovered_domain="mirror.hetzner.de",
            port_443_open=True,
            tls_version="TLSv1.3",
            alpn="h2",
            is_from_this_subnet=True,
            subnet_match_type="DIRECT_MATCH",
            subnet_match_details="Адрес есть в DNS домена",
            network_info=network,
        )
        native.risk = engine.evaluate(
            "95.217.1.52", "mirror.hetzner.de", True, True, "TLSv1.3", "h2",
            24940, "Hetzner Online GmbH", True, 0.85, "mirror.hetzner.de", False,
            True, is_from_this_subnet=True,
        )
        return [mismatch, native]

    def test_report_uses_shared_design_and_browsing_controls(self):
        report = ReportExporter.render_html(self._results(), "95.217.1.0/24")
        self.assertIn("--color-accent:", report)
        self.assertIn('id="report-search"', report)
        self.assertIn('data-filter="attention"', report)
        self.assertIn('data-filter="match"', report)
        self.assertIn('data-sort="score"', report)
        self.assertIn('data-sort="asn"', report)
        self.assertIn("Расхождение DNS", report)
        self.assertIn("Адрес есть в DNS", report)
        self.assertIn("gateway.icloud.com", report)
        self.assertIn('data-cat="attention"', report)
        self.assertIn('data-cat="match"', report)

    def test_report_escapes_target_and_values(self):
        report = ReportExporter.render_html(
            [ScanResult(ip="192.0.2.10", port_80_open=True, discovered_domain="<b>probe</b>")],
            "<b>target</b>",
        )
        self.assertNotIn("<b>probe</b>", report)
        self.assertNotIn("<b>target</b>", report)
        self.assertIn("&lt;b&gt;probe&lt;/b&gt;", report)
        self.assertIn("&lt;b&gt;target&lt;/b&gt;", report)


class TestKeyboardNavigation(unittest.TestCase):
    def test_menu_reaches_export_using_only_arrows_and_enter(self):
        keys = iter(["down", "down", "down", "down", "right", "enter", "escape"])
        console = make_console(80)
        navigator = Navigator(console, lambda: next(keys))
        database = Mock()
        database.get_detailed_stats.return_value = {"saved_addresses": 0}
        args = cli.build_parser().parse_args([])

        with (
            patch.object(Navigator, "for_terminal", return_value=navigator),
            patch.object(navigator, "_input_mode", nullcontext),
            patch.object(navigator, "viewport", return_value=(80, 24)),
            patch("builtins.input", return_value="example.txt") as text_input,
            patch.object(cli, "cmd_export_vpn", side_effect=lambda parsed, *_: cli.EXIT_OK if parsed.export_vpn == "example.txt" else 1) as export,
        ):
            self.assertEqual(cli.interactive_menu(args, console, database), cli.EXIT_OK)

        export.assert_called_once()
        text_input.assert_called_once()
        self.assertIn("> [5]  Экспорт кандидатов в TXT", console.stream.getvalue())

    def test_results_open_scroll_switch_and_return_to_list(self):
        keys = iter(["down", "enter", "down", "left", "escape", "escape"])
        console = make_console(60)
        navigator = Navigator(console, lambda: next(keys))
        hosts = ["192.0.2.1", "192.0.2.2"]

        def detail(index):
            return hosts[index], [f"Строка {n} хоста {hosts[index]}" for n in range(12)]

        with (
            patch.object(navigator, "_input_mode", nullcontext),
            patch.object(navigator, "viewport", return_value=(60, 8)),
        ):
            navigator.browse("Хосты", len(hosts), hosts.__getitem__, detail)

        output = console.stream.getvalue()
        second = output.index("Строка 0 хоста 192.0.2.2")
        self.assertGreater(output.index("Строка 4 хоста 192.0.2.2"), second)
        self.assertGreater(output.index("Строка 0 хоста 192.0.2.1"), second)
        self.assertTrue(output.endswith("\x1b[?25h\x1b[?1049l"))

    def test_table_aligns_rows_and_keeps_actions_visible_while_paging(self):
        keys = iter(("page_down", "escape"))
        console = make_console(70)
        navigator = Navigator(console, lambda: next(keys))
        rows = [("192.0.2.1", "AS64512", 12), ("198.51.100.0/24", "Неизвестен", 3)] * 8
        columns = (("Подсеть", 15, 20, "left"), ("ASN", 10, 12, "left"), ("IP", 4, 4, "right"))
        with (
            patch.object(navigator, "viewport", return_value=(70, 17)),
            patch.object(navigator, "draw") as draw,
        ):
            navigator.choose(
                "Сводка", len(rows) + 1, lambda i: "Сохранить" if i == 0 else rows[i - 1],
                selected=1, columns=columns, actions=1,
            )

        for frame in (call.args[0] for call in draw.call_args_list):
            subnet, asn = next(row for row in frame if "AS64512" in row), next(row for row in frame if "Неизвестен" in row)
            self.assertEqual(subnet.index("AS64512"), asn.index("Неизвестен"))
            self.assertEqual(subnet.rindex("12") + 1, asn.rindex("3"))
            self.assertTrue(any("Сохранить" in row for row in frame))
            self.assertLessEqual(len(frame), 17)

    def test_down_scrolls_one_row_and_reopening_preserves_viewport(self):
        keys = iter(("down", "enter", "escape"))
        navigator = Navigator(make_console(60), lambda: next(keys))
        position = ListPosition()
        with (
            patch.object(navigator, "viewport", return_value=(60, 13)),
            patch.object(navigator, "draw") as draw,
        ):
            choice = navigator.choose("Сводка", 30, lambda i: f"Строка {i}", selected=6, position=position)
            offset = position.first
            navigator.choose("Сводка", 30, lambda i: f"Строка {i}", selected=choice, position=position)
        frames = [call.args[0] for call in draw.call_args_list]
        self.assertEqual(choice, 7)
        self.assertTrue(any("Строка 0" in line for line in frames[0]))
        self.assertFalse(any("Строка 0" in line for line in frames[1]))
        self.assertTrue(any("Строка 1" in line for line in frames[1]))
        self.assertEqual(frames[1], frames[2])
        self.assertEqual(offset, 1)

    def test_detail_continuation_uses_value_indent(self):
        navigator = Navigator(make_console(40), lambda: "escape")
        lines = list(navigator._detail_lines([
            ("Сертификат", "Подробное длинное значение с переносом в следующую строку"),
            ("TLS", "TLSv1.3"),
        ], 40))
        value_column = lines[0].index("Подробное")
        self.assertTrue(lines[1].startswith(" " * value_column))
        self.assertEqual(lines[-1].index("TLSv1.3"), value_column)
        self.assertTrue(all(display_width(line) <= 40 for line in lines))

    def test_frame_redraw_does_not_emit_newlines(self):
        console = make_console()
        navigator = Navigator(console, lambda: "escape")
        navigator.draw(["Меню", "> Сканировать"])
        frame = console.stream.getvalue()
        self.assertNotIn("\n", frame)
        self.assertIn("\x1b[2;1H> Сканировать\x1b[K", frame)

    def test_plain_output_uses_line_input(self):
        console = Console(stream=FakeTTY(), plain=True)
        self.assertIsNone(Navigator.for_terminal(console))


class TestInteractiveStorage(unittest.TestCase):
    def test_interactive_scan_stores_results_only_when_requested(self):
        result = TestHtmlReport()._results()[0]
        for save, keys in (
            (False, ["enter", "escape", "escape", "end", "enter"]),
            (True, ["enter", "escape", "home", "enter", "enter", "down", "down", "enter"]),
        ):
            with self.subTest(save=save), TemporaryDirectory() as directory:
                db = RealityDatabase(str(Path(directory) / "test.db"))
                args = cli.build_parser().parse_args([result.ip, "--quiet"])
                args.subnet = args.target
                console = make_console(72)
                keys = iter(keys)
                navigator = Navigator(console, lambda: next(keys))

                async def probe(*args, **kwargs):
                    self.assertEqual(db.get_stats(), (0, 0))
                    self.assertEqual(db.network_summary(), [])
                    return result

                with (
                    patch.object(navigator, "_input_mode", nullcontext),
                    patch.object(navigator, "viewport", return_value=(72, 18)),
                    patch.object(RealityScanner, "scan_single_ip", new=AsyncMock(side_effect=probe)),
                ):
                    code = asyncio.run(cli.run_cli_scan(args, console, navigator=navigator, session_db=db))

                self.assertEqual(code, cli.EXIT_OK)
                rendered = console.stream.getvalue()
                self.assertIn("Результаты сканирования", rendered)
                self.assertIn("Закрыть результаты?" if not save else "Сохранено в БД", rendered)
                self.assertEqual(db.get_stats(), (int(save), int(save)))
                if save:
                    group, = db.network_summary()
                    self.assertEqual((group["subnet"], group["asn"]), ("95.217.1.0/24", 24940))
                    self.assertEqual(db.query_servers()["servers"][0]["hits"], 1)

    def test_report_export_preserves_results_view_and_does_not_write_database(self):
        result = TestHtmlReport()._results()[0]
        keys = iter(("home", "enter", "down", "enter", "down", "enter"))
        navigator = Navigator(make_console(), lambda: next(keys))
        with TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            with (
                patch.object(navigator, "_input_mode", nullcontext),
                patch.object(navigator, "viewport", return_value=(100, 24)),
                patch("builtins.input", return_value=str(path)),
            ):
                self.assertFalse(cli._browse_results(navigator, [result], 0.1))
            self.assertEqual(len(json.loads(path.read_text(encoding="utf-8"))["results"]), 1)
        rendered = navigator.console.stream.getvalue()
        self.assertIn("Формат отчёта", rendered)
        self.assertIn("Отчёт сохранён", rendered)

    def test_no_save_flag_leaves_no_observation(self):
        result = TestHtmlReport()._results()[0]
        args = cli.build_parser().parse_args([result.ip, "--no-save-db", "--quiet"])
        args.subnet = args.target
        with (
            patch.object(RealityScanner, "scan_single_ip", new=AsyncMock(return_value=result)),
            patch("reality_checker.scanner.RealityDatabase") as auto_database,
            patch("reality_checker.cli.RealityDatabase") as manual_database,
        ):
            code = asyncio.run(cli.run_cli_scan(args, make_console()))
        self.assertEqual(code, cli.EXIT_OK)
        auto_database.assert_not_called()
        manual_database.assert_not_called()

    def test_save_flag_stores_even_a_non_candidate_with_json_stdout(self):
        ip = "192.0.2.20"
        info = IPNetworkInfo(ip=ip, subnet_24="192.0.2.0/24", asn=64512)
        result = ScanResult(ip=ip, network_info=info)
        with TemporaryDirectory() as directory:
            db = RealityDatabase(str(Path(directory) / "test.db"))
            output = io.StringIO()
            with (
                redirect_stdout(output),
                patch("reality_checker.cli.RealityDatabase", return_value=db),
                patch.object(RealityScanner, "scan_single_ip", new=AsyncMock(return_value=result)),
            ):
                code = cli.main([ip, "--format", "json", "--save-db"])
            self.assertEqual(code, cli.EXIT_OK)
            self.assertEqual(len(json.loads(output.getvalue())["results"]), 1)
            self.assertEqual(db.get_stats(), (0, 0))
            group, = db.network_summary()
            self.assertEqual(group["asn"], 64512)

    def test_database_summary_keeps_legacy_addresses_and_groups_ipv6(self):
        with TemporaryDirectory() as directory:
            db = RealityDatabase(str(Path(directory) / "test.db"))
            db.save_vpn_batch([{
                "ip": "192.0.2.8", "port": 443, "tls_version": "TLSv1.3",
                "checks": [{"domain": "legacy.testbed.net", "check": {"is_vpn": True}}],
            }])
            ip = "2001:db8:a::5"
            result = ScanResult(
                ip=ip, network_info=IPNetworkInfo(ip=ip, subnet_24="2001:db8:a::/48", asn=64500, asn_org="Example"),
            )
            db.save_scan([result, ScanResult(ip=ip, port=8443, network_info=result.network_info)])
            db.save_scan([ScanResult(ip=ip)])

            groups = {(group["subnet"], group["asn"]): group for group in db.network_summary()}
            group = groups["2001:db8:a::/48", 64500]
            self.assertEqual(group["address_count"], 1)
            self.assertEqual({row["port"] for row in group["hosts"]}, {443, 8443})
            self.assertEqual(group["asn_org"], "Example")
            self.assertEqual(groups["192.0.2.0/24", None]["hosts"][0]["domain"], "legacy.testbed.net")
            self.assertEqual(db.get_detailed_stats()["saved_addresses"], 2)


class TestAsnRefresh(unittest.TestCase):
    def test_resolver_looks_up_each_public_address_without_ptr_or_subnet_cache(self):
        resolver = ASNResolver()
        resolver._subnet_cache["1.1.1.0/24"] = (64500, "Cached", "", "", "", "", False, 0.2)
        answers = {
            "1.1.1.1": (64501, "First", "", "", "", ""),
            "1.1.1.2": (64502, "Second", "", "", "", ""),
        }
        with (
            patch.object(resolver, "_lookup_ip_api", side_effect=answers.__getitem__) as lookup,
            patch.object(resolver, "resolve_ptr", new=AsyncMock()) as ptr,
        ):
            self.assertEqual(asyncio.run(resolver.lookup_asn("1.1.1.1")), (64501, "First"))
            self.assertEqual(asyncio.run(resolver.lookup_asn("1.1.1.2")), (64502, "Second"))
            self.assertIsNone(asyncio.run(resolver.lookup_asn("127.0.0.1")))
        self.assertEqual(lookup.call_count, 2)
        ptr.assert_not_awaited()

    def test_refresh_groups_legacy_rows_by_individual_asn_and_keeps_observations(self):
        with TemporaryDirectory() as directory:
            db = RealityDatabase(str(Path(directory) / "refresh.db"))
            ips = ["192.0.2.12", "192.0.2.13", "192.0.2.14"]
            for ip in ips:
                db.save_vpn_batch([{
                    "ip": ip, "port": 443, "tls_version": "TLSv1.3",
                    "checks": [{"domain": "legacy.testbed.net", "check": {"is_vpn": True}}],
                }])
            before = db.query_servers()["servers"]
            answers = dict(zip(ips, ((64501, "First"), (64502, "Second"), None)))
            with patch.object(ASNResolver, "lookup_asn", new=AsyncMock(side_effect=answers.__getitem__)):
                message = cli._refresh_db_asns(make_console(), db, ips)
            self.assertIn("Обновлено 2 из 3", message)
            self.assertEqual(db.query_servers()["servers"], before)
            groups = {group["asn"]: group for group in db.network_summary()}
            self.assertEqual(set(groups), {64501, 64502, None})
            self.assertTrue(groups[64501]["hosts"][0]["asn_refreshed_at"])

            with patch.object(ASNResolver, "lookup_asn", new=AsyncMock(return_value=None)):
                cli._refresh_db_asns(make_console(), db, [ips[0]])
            self.assertIn(64501, [group["asn"] for group in db.network_summary()])

    def test_summary_refreshes_selected_subnet_and_redraws_asn(self):
        with TemporaryDirectory() as directory:
            db = RealityDatabase(str(Path(directory) / "refresh.db"))
            ip = "192.0.2.13"
            db.save_scan([ScanResult(ip=ip)])
            keys = iter(("enter", "home", "enter", "escape"))
            console = make_console(80)
            navigator = Navigator(console, lambda: next(keys))
            with (
                patch.object(navigator, "_input_mode", nullcontext),
                patch.object(navigator, "viewport", return_value=(80, 24)),
                patch.object(ASNResolver, "lookup_asn", new=AsyncMock(return_value=(64512, "Test network"))) as lookup,
            ):
                self.assertEqual(cli.cmd_db_summary(cli.build_parser().parse_args([]), console, db, navigator=navigator), 0)
            lookup.assert_awaited_once_with(ip)
            self.assertIn("Обновить ASN подсети", console.stream.getvalue())
            self.assertIn("AS64512", console.stream.getvalue())


    def test_bulk_action_only_updates_unknown_asns_and_searches_refreshed_rows(self):
        with TemporaryDirectory() as directory:
            db = RealityDatabase(str(Path(directory) / "refresh.db"))
            unknown, known = "192.0.2.13", "198.51.100.20"
            db.save_scan([
                ScanResult(ip=unknown),
                ScanResult(ip=known, network_info=IPNetworkInfo(known, "198.51.100.0/24", asn=64513)),
            ])
            keys = iter(("home", "down", "enter", "home", "enter", "escape"))
            console = make_console(80)
            navigator = Navigator(console, lambda: next(keys))
            with (
                patch.object(navigator, "_input_mode", nullcontext),
                patch.object(navigator, "viewport", return_value=(80, 24)),
                patch("builtins.input", return_value="AS64512"),
                patch.object(ASNResolver, "lookup_asn", new=AsyncMock(return_value=(64512, "Test network"))) as lookup,
            ):
                self.assertEqual(cli.cmd_db_summary(cli.build_parser().parse_args([]), console, db, navigator=navigator), 0)
            lookup.assert_awaited_once_with(unknown)
            self.assertIn("Поиск AS64512", console.stream.getvalue())
            self.assertIn("1 группа", console.stream.getvalue())


class TestCliWiring(unittest.TestCase):
    def test_file_scan_is_reachable_from_interactive_menu(self):
        args = cli.build_parser().parse_args([])
        database = Mock()
        database.get_detailed_stats.return_value = {"saved_addresses": 0}
        with (
            patch.object(Navigator, "for_terminal", return_value=None),
            patch("builtins.input", side_effect=["2", '"my targets.txt"', "0"]),
            patch.object(cli, "run_cli_scan", new=AsyncMock(return_value=cli.EXIT_OK)) as scan,
        ):
            self.assertEqual(cli.interactive_menu(args, make_console(), database), cli.EXIT_OK)
        scan.assert_awaited_once()
        self.assertIsNone(args.subnet)
        self.assertEqual(args.file, "my targets.txt")

    def test_settings_validate_and_change_the_next_scan_options(self):
        args = cli.build_parser().parse_args([])
        responses = ["1", "0", "1", "12", "2", "2,5", "3", "host.testbed.net", "4"]
        console = make_console()
        with patch("builtins.input", side_effect=responses):
            cli._edit_scan_settings(args, console, None)
        self.assertEqual((args.threads, args.timeout, args.sni), (12, 2.5, "host.testbed.net"))
        self.assertIn("Параллельность должна быть", console.stream.getvalue())

    def test_parser_defaults(self):
        args = cli.build_parser().parse_args([])
        self.assertEqual(args.format, "auto")
        self.assertFalse(args.no_color)
        self.assertFalse(args.quiet)
        self.assertEqual(args.limit, 0)
        self.assertIsNone(args.width)
        self.assertEqual(args.timeout, 3.5)

    def test_parser_accepts_output_flags(self):
        args = cli.build_parser().parse_args(
            ["--format", "json", "--width", "120", "--limit", "5", "--no-color", "1.1.1.1"]
        )
        self.assertEqual(args.format, "json")
        self.assertEqual(args.width, 120)
        self.assertEqual(args.limit, 5)
        self.assertTrue(args.no_color)
        self.assertEqual(args.subnet, None)

    def test_plain_console_selected_for_plain_format(self):
        args = cli.build_parser().parse_args(["--format", "plain", "1.1.1.1"])
        console = cli.build_console(args)
        self.assertFalse(console.color_enabled)
        self.assertFalse(console.unicode)
        self.assertTrue(console.plain)

    def test_json_without_target_returns_error(self):
        with redirect_stderr(io.StringIO()):
            code = cli.main(["--format", "json"])
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_bad_width_is_a_usage_error(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as context:
            cli.main(["--width", "10", "1.1.1.1"])
        self.assertEqual(context.exception.code, 2)

    def test_missing_file_returns_error(self):
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            code = cli.main(["-f", "definitely-missing-file.txt"])
        self.assertEqual(code, cli.EXIT_ERROR)

    def test_version_exits_zero(self):
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as context:
            cli.main(["--version"])
        self.assertEqual(context.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
