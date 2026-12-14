import asyncio
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from reality_checker.cli import main
from reality_checker.local_tls import live_batch
from reality_checker.port_check import check_listeners
from reality_checker.sni_db import candidate_details
from reality_checker.ui.console import make_console
from reality_checker.ui.navigation import Navigator
from reality_checker.ui.progress import batch_progress


class TTY(io.StringIO):
    def isatty(self):
        return True


class OutputTests(unittest.TestCase):
    def test_auto_fallback(self):
        with redirect_stdout(TTY()), patch.dict(sys.modules, {"rich.console": None}):
            self.assertTrue(make_console().plain)
        with redirect_stdout(io.StringIO()):
            self.assertTrue(make_console().plain)

    def test_json_and_plain(self):
        for fmt in ("json", "plain"):
            with redirect_stdout(TTY()) as out, patch("reality_checker.geo_traceroute.calibration", return_value=None):
                self.assertEqual(main(["calibrate", "--format", fmt]), 0)
            self.assertNotIn("\x1b", out.getvalue())
            if fmt == "json":
                self.assertEqual(json.loads(out.getvalue()), {"Calibration": {"Status": "Not configured"}})
            else:
                self.assertIn("[Calibration]", out.getvalue())

    def test_metadata(self):
        with TemporaryDirectory() as tmp:
            row = dict(domain="host.test", org="Org", asn=64500, country_code="US",
                       hosting_type="direct", rtt_ms=0, reliability_score=99)
            (Path(tmp) / "sni_verified_full.json").write_text(json.dumps([row]))
            self.assertEqual(candidate_details(tmp, "US", 64500, 1), [row])


@unittest.skipUnless(find_spec("rich"), "Rich is optional in plain mode")
class RichTests(unittest.TestCase):
    def render(self, *args, width=100):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main([*args, "--format", "rich", "--no-color", "--width", str(width)]), 0)
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertLessEqual(max(map(len, text.splitlines())), width)
        return text

    def test_calibration(self):
        with patch("reality_checker.geo_traceroute.calibration", return_value=dict(latitude=1, longitude=2, baseline_ms=0)):
            text = self.render("calibrate", width=200)
            self.assertIn("Baseline RTT (ms)", text)
            self.assertIn("calibration.json", text)
            self.render("calibrate", width=40)

    def test_ports(self):
        rows = [dict(port=443, protocol="TLS", connect_ms=1.25)]
        with patch("reality_checker.port_check.check_listeners", return_value=rows) as probe:
            text = self.render("ports", "service.test", "--ports", "443")
            self.assertEqual(probe.await_args.args, ("service.test", (443,)))
            self.assertIn("[TLS]", text)
            self.assertIn("1.250", text)

    def test_check_and_dossier(self):
        data = {"Service": {"Server name": "a.test", "Source": "Cached"},
                "TLS": {"TLS version": "TLSv1.3", "ALPN": "h2", "Chain and hostname": "Verified"}}
        with patch("reality_checker.local_tls.service_report", return_value=data):
            text = self.render("check", "a.test", "--offline")
            self.assertIn("REALITY TLS AUDIT · a.test", text)
            self.assertIn("[OK] Verified", text)
            with patch("reality_checker.port_check.check_listeners") as probe:
                text = self.render("dossier", "a.test", "--offline")
                probe.assert_not_called()
            for title in ("Network & RDAP", "Location & Calibration", "TLS & Reality Audit", "Summary"):
                self.assertIn(title, text)

    def test_batch_sort(self):
        rows = [{"Host": name, "TCP connect (ms)": ms} for name, ms in (("slow.test", 9), ("fast.test", 0))]
        with patch("reality_checker.local_tls.cached_batch", return_value={"Batch": {"Matched": 2}, "Matches": rows}):
            text = self.render("check", "192.0.2.0/31", "--offline")
        self.assertLess(text.index("fast.test"), text.index("slow.test"))
        self.assertEqual(rows[0]["Host"], "slow.test")

    def test_color_and_literal_data(self):
        data = {"Service": {"Source": "Cached"}, "TLS": {"TLS version": "TLSv1.3", "ALPN": "h2",
                                                          "Cipher": "[red]literal[/red]"}}
        with patch.dict(os.environ, TERM="xterm-256color"), redirect_stdout(io.StringIO()) as out:
            os.environ.pop("NO_COLOR", None)
            with patch("reality_checker.local_tls.service_report", return_value=data):
                self.assertEqual(main(["check", "a.test", "--offline", "--format", "rich"]), 0)
        self.assertIn("\x1b[1;92m", out.getvalue())
        self.assertIn("[red]literal[/red]", out.getvalue())

    def test_live_dossier(self):
        data = {"Service": {"Host": "a.test"}, "TLS": {"Peer IP": "192.0.2.1"}}
        details = [dict(domain="candidate.test", org="Org", asn=64500, hosting_type="direct")]
        with (patch("reality_checker.local_tls.service_report", return_value=data),
              patch("reality_checker.rdap.registration", return_value={"RDAP": "Unavailable"}),
              patch("reality_checker.geo_traceroute.live_trace", return_value=""),
              patch("reality_checker.port_check.check_listeners", return_value=[]) as ports,
              patch("reality_checker.sni_db.candidate_details", return_value=details),
              patch("reality_checker.local_tls.local_tls", return_value={
                  "TLS version": "TLSv1.3", "ALPN": "h2", "Chain and hostname": "Verified",
                  "TLS handshake (ms)": 7.25, "Peer IP": "198.51.100.1"})):
            text = self.render("dossier", "a.test", "--auto-sni", width=120)
        ports.assert_awaited_once()
        self.assertIn("Recommended SNI Targets", text)
        self.assertIn("Verified external dest", text)
        self.assertIn("7.25", text)
        self.assertIn("[DIRECT]", text)
        self.assertIn("AS64500", text)
        self.assertIn("Open Ports", text)
        self.assertEqual(text.count("candidate.test"), 2)

    def test_menu_and_progress(self):
        with redirect_stdout(TTY()) as out, patch.dict(os.environ, TERM="xterm-256color"):
            console = make_console(width=80)
            nav = Navigator(console, iter(["down", "enter"]).__next__)
            self.assertEqual(nav.choose("Reality", 2, lambda i: f"[{i}]  Action", shortcuts={"0": 0}), 1)
            with batch_progress(console, "TLS") as update:
                update(1, 2, 1, "a.test")
        self.assertIn("Action", out.getvalue())
        self.assertIn("Matched", out.getvalue())


class CallbackTests(unittest.IsolatedAsyncioTestCase):
    async def test_batch(self):
        events = []

        async def fake(host, *args, **kwargs):
            if host.endswith(".0"):
                await asyncio.sleep(0.02)
            return {"TLS version": "TLSv1.3", "ALPN": "h2"}

        with patch("reality_checker.local_tls.local_tls", fake), patch("reality_checker.geo_traceroute.save_json"):
            result = await live_batch("192.0.2.0/31", 443, on_progress=lambda *args: events.append(args))
        self.assertEqual(events, [(1, 2, 1, "192.0.2.1"), (2, 2, 2, "192.0.2.0")])
        self.assertEqual(result["Matches"][0]["Host"], "192.0.2.0")

    async def test_closed_ports(self):
        events = []
        with patch("asyncio.open_connection", side_effect=OSError):
            rows = await check_listeners("127.0.0.1", (1, 2), lambda *args: events.append(args))
        self.assertEqual(rows, [])
        self.assertEqual([x[:3] for x in events], [(1, 2, 0), (2, 2, 0)])
        self.assertEqual({x[3] for x in events}, {1, 2})
