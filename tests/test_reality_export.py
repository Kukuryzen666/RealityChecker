import asyncio
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from reality_checker.cli import main
from reality_checker.geo_traceroute import trace_error
from reality_checker.local_tls import probe_sni_candidates
from reality_checker.reality_export import export_reality
from reality_checker.sni_db import candidate_details


TLS = {"TLS version": "TLSv1.3", "ALPN": "h2", "Chain and hostname": "Verified"}


class RealityExportTests(unittest.TestCase):
    def test_trace_error(self):
        self.assertEqual(trace_error("  1  Transmit error: code 5."), "Transmit error: code 5")
        self.assertIsNone(trace_error("1  5 ms  192.0.2.1"))

    def test_database_affinity(self):
        with tempfile.TemporaryDirectory() as root:
            data = [
                dict(domain="neighbor.test", ip="192.0.2.241"),
                dict(domain="exact.test", ip="198.51.100.1", ipv4=["bad", "192.0.2.1"]),
                dict(domain="v6.test", ipv6=["2001:db8::1"]),
                dict(domain="cdn.test", ip="192.0.20.1", hosting_type="cdn"),
            ]
            (Path(root) / "sni_verified_full.json").write_text(json.dumps(data))
            rows = candidate_details(root, target="192.0.2.1")
            self.assertEqual([(r["domain"], r.get("affinity")) for r in rows],
                             [("exact.test", "IP"), ("neighbor.test", "/24"), ("cdn.test", None)])
            self.assertEqual(candidate_details(root, target="2001:db8::1")[0]["domain"], "v6.test")
            self.assertFalse(any(r.get("affinity") for r in candidate_details(root, target="2001:db8::2")))

    def test_local_then_external(self):
        calls = []
        events = []

        async def fake(host, port, cafile, timeout, server_name):
            calls.append((host, port, server_name))
            if server_name == "failed.test":
                raise TimeoutError
            if server_name == "bad.test":
                return {**TLS, "Chain and hostname": "Failed"}
            return {**TLS, "TLS handshake (ms)": 2 if server_name == "fast.test" else 10}

        rows = [dict(domain="slow.test"), dict(domain="self.test", affinity="IP"),
                dict(domain="failed.test"), dict(domain="bad.test"), dict(domain="fast.test", hosting_type="cdn")]
        with patch("reality_checker.local_tls.local_tls", fake):
            result = asyncio.run(probe_sni_candidates(rows, "192.0.2.1", 8443, None, 2,
                                                     lambda *event: events.append(event)))
        self.assertEqual(calls[0], ("192.0.2.1", 8443, "self.test"))
        self.assertTrue(all(host == sni and port == 443 for host, port, sni in calls[1:]))
        self.assertEqual([r["Server name"] for r in result], ["self.test", "fast.test", "slow.test"])
        self.assertEqual(events[-1][:3], (5, 5, 3))
        self.assertEqual(result[1]["Type"], "cdn")
        exported = export_reality({"SNI candidates": {"Matches": result}}, True, True)
        self.assertEqual(exported["Xray-core · server"]["realitySettings"],
                         {"dest": "fast.test:443", "serverNames": ["fast.test"]})
        self.assertEqual(exported["sing-box · server"]["tls"]["reality"]["handshake"],
                         {"server": "fast.test", "server_port": 443})
        self.assertEqual(exported["Xray-core · client"]["realitySettings"]["serverName"], "fast.test")
        self.assertEqual(exported["sing-box · client"]["tls"]["server_name"], "fast.test")

    def test_no_export_for_unverified_or_numeric_name(self):
        for name, tls in (("192.0.2.1", TLS), ("host.test", {}), ("host.test", {**TLS, "ALPN": "http/1.1"})):
            data = {"Service": {"Server name": name, "Port": 443}, "TLS": tls}
            self.assertEqual(list(export_reality(data, True, True)), ["Status"])

    def test_json_offline(self):
        for flag, role in (("--export-server", "server"), ("--export-reality", "server"), ("--export-client", "client")):
            data = {"Service": {"Server name": "a.test", "Port": 8443}, "TLS": TLS}
            with patch("reality_checker.local_tls.service_report", return_value=data), redirect_stdout(io.StringIO()) as out:
                with patch("reality_checker.local_tls.local_tls") as probe:
                    self.assertEqual(main(["check", "a.test", "--offline", "--auto-sni", flag, "--format", "json"]), 0)
                    probe.assert_not_called()
            snippets = json.loads(out.getvalue())["Reality export"]
            self.assertEqual(set(snippets), {f"Xray-core · {role}", f"sing-box · {role}"})
            if role == "server":
                self.assertEqual(snippets["Xray-core · server"]["realitySettings"]["dest"], "a.test:8443")
