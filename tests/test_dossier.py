import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import patch

from reality_checker.cli import main
from reality_checker.dossier_builder import build_dossier, render_dossier
from reality_checker.exporter import ReportExporter
from reality_checker.geo_traceroute import assess, calibration, distance_km, trace_rtt
from reality_checker.scanner import ScanResult
from reality_checker.rdap import parse_rdap


class DossierTests(unittest.TestCase):
    def test_registration(self):
        data = {"startAddress": "192.0.2.0", "endAddress": "192.0.2.255", "country": "nl",
                "arin_originas0_originautnums": [64496],
                "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Contact"], ["org", {}, "text", ["Example Network"]]]]}]}
        fields = parse_rdap(data, "192.0.2.9")
        self.assertEqual(fields["Registered CIDR"], "192.0.2.0/24")
        self.assertEqual(fields["Registrant"], "Example Network")
        self.assertEqual(fields["Registration country"], "NL")
        self.assertEqual(fields["Registered origin ASN"], "AS64496")
        with self.assertRaises(ValueError):
            parse_rdap(data, "192.0.2.0/23")
        fields = parse_rdap({"startAddress": "2001:db8::", "endAddress": "2001:db8::ff"}, "2001:db8::1")
        self.assertEqual(fields["Registered CIDR"], "2001:db8::/120")
        self.assertIsNone(fields["Registered origin ASN"])

    def test_tracepath_calibration(self):
        trace = "1: 192.0.2.2 1ms\n2: 192.0.2.1 8.5ms\n3: 192.0.2.1 7.3ms reached"
        result = build_dossier("192.0.2.1", {"results": [{"ip": "192.0.2.1"}]},
                               dict(latitude=0, longitude=0, baseline_ms=2), (0, 1), trace)
        self.assertEqual(result["Location"]["Trace min (ms)"], 7.3)
        self.assertEqual(result["Location"]["Above baseline (ms)"], 5.3)

    def test_unavailable_sources(self):
        with tempfile.TemporaryDirectory() as home, redirect_stdout(io.StringIO()) as output:
            report = Path(home) / "report.json"
            report.write_text('{"results":[{"ip":"192.0.2.1","latency":{"tcp_rtt_ms":1}}]}')
            invalid = Path(home) / "invalid.json"
            invalid.write_text("{")
            code = main(["dossier", "192.0.2.1", str(report), "--rdap", str(invalid),
                         "--trace", str(Path(home) / "missing"), "--format", "json"])
            self.assertEqual(code, 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["Network"]["RDAP"], "Unavailable")
            self.assertEqual(result["Location"]["Trace"], "Unavailable")
            self.assertIsNone(result["Location"]["Trace min (ms)"])

    def test_calibration(self):
        with tempfile.TemporaryDirectory() as home, patch.object(Path, "home", return_value=Path(home)):
            self.assertIsNone(calibration())
            calibration([0, 0, 1])
            saved = calibration([-10, 170, 2])
            for invalid in ([91, 0, 1], [0, 181, 1], [0, 0, -1], [1], [0, 0, float("nan")]):
                with self.assertRaises(ValueError):
                    calibration(invalid)
            self.assertEqual(calibration(), saved)

    def test_distance_and_rtt(self):
        self.assertAlmostEqual(distance_km((0, 179), (0, -179)), 222.39, places=2)
        data = assess(dict(latitude=0, longitude=0, baseline_ms=1), (0, 1), 0.9)
        self.assertEqual(data["Fiber floor (ms)"], 1.112)
        self.assertEqual(data["Location check"], "Below fiber estimate")
        self.assertEqual(assess(None, (0, 1), 1)["Location check"], "Insufficient evidence")

    def test_destination_preferred(self):
        ip = ip_address("192.0.2.1")
        route = "1  192.0.2.10  1 ms\n2 * * *\n"
        self.assertEqual(trace_rtt(route, ip), 1)
        self.assertEqual(trace_rtt(route + "3 host (192.0.2.1) 23.5 ms 12,3 ms", ip), 12.3)
        self.assertEqual(trace_rtt("  4   8 ms  *  7 ms  host [192.0.2.1]", ip), 7)
        self.assertIsNone(trace_rtt("1 <1 ms 192.0.2.1", ip))

    def test_last_hop(self):
        target = "192.0.2.1"
        trace = "1 192.0.2.2 1ms\n2 *\n3 198.51.100.2 20 ms * 12,5 ms\n4 *\n5 *"
        report = {"results": [{"ip": target}]}
        result = build_dossier(target, report, dict(latitude=0, longitude=0, baseline_ms=2), (0, 100), trace)
        location = result["Location"]
        self.assertEqual(location["Trace min (ms)"], 12.5)
        self.assertEqual(location["Trace"], "Saved output (last hop)")
        self.assertEqual(location["Location check"], "Insufficient evidence")
        self.assertNotIn("Above baseline (ms)", location)
        self.assertIsNone(trace_rtt("1 * * *\n2 * * *", target))
        self.assertEqual(trace_rtt("1: 2001:db8::2 2.1ms\n2: no reply", "2001:db8::1"), 2.1)

    def test_subnet(self):
        report = {"results": [{"ip": "192.0.2.1"}, {"ip": "192.0.2.1", "received": {"tls_version": "TLSv1.3"}},
                              {"ip": "192.0.2.2"}, {"ip": "192.0.2.4"}]}
        result = build_dossier("192.0.2.1/30", report)["Subnet"]
        self.assertEqual(result["Observed"], 2)
        self.assertEqual(result["TLS observed"], 1)
        for target in ("192.0.2.1/33", "192.0.2.8/30"):
            with self.assertRaises(ValueError):
                build_dossier(target, report)

    @patch("reality_checker.rdap.registration", return_value={"RDAP": "Unavailable"})
    @patch("reality_checker.geo_traceroute.live_trace", return_value="")
    def test_export_and_cli(self, trace, registration):
        with tempfile.TemporaryDirectory() as home, redirect_stdout(io.StringIO()) as output:
            path = Path(home) / "report.json"
            ReportExporter.to_json([ScanResult("192.0.2.1", port_80_open=True, tcp_rtt_ms=5)], str(path))
            self.assertEqual(main(["dossier", "192.0.2.1", str(path), "--format", "json"]), 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["Recorded services"]["Open TCP"], "80")
            trace.assert_awaited_once_with(ip_address("192.0.2.1"))
            registration.assert_called_once_with(ip_address("192.0.2.1"), False)
            self.assertEqual(result["Location"]["TCP RTT (ms)"], 5)
            self.assertIn("[TLS]", render_dossier(result))
            self.assertIn("Unavailable", render_dossier(result))
            self.assertNotIn("\x1b", render_dossier({"Network": {"Organization": "\x1b[31m"}}))
