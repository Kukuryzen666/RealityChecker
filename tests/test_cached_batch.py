import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from reality_checker.cli import main
from reality_checker.geo_traceroute import save_json
from reality_checker.local_tls import cache_path


class CachedBatchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for mock in (patch.object(Path, "home", return_value=self.root),
                     patch("socket.getaddrinfo", side_effect=AssertionError),
                     patch("reality_checker.local_tls.local_tls", side_effect=AssertionError)):
            mock.start()
            self.addCleanup(mock.stop)

    def save(self, host, name=None, alpn="h2", version="TLSv1.3"):
        identity = name or host
        save_json(cache_path(host, identity, 443), {
            "Host": host, "Server name": identity, "Port": 443, "Checked UTC": "2026-01-01T00:00:00Z",
            "TLS": {"TLS version": version, "Chain and hostname": "Verified", "ALPN": alpn,
                    "Key exchange": "X25519", "TCP connect (ms)": 4.5},
        })

    def report(self, *args):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["check", *args, "--offline", "--format", "json"]), 0)
        return json.loads(output.getvalue())

    def test_sni_file(self):
        host = "192.0.2.7"
        self.save(host, "a.example")
        self.save(host, "b.example", "http/1.1")
        self.save(host, "c.example", version="TLSv1.2")
        names = ["A.EXAMPLE.", "a.example:443", "b.example", "c.example", "missing.example"]
        for filename, text in [("names.txt", "# comment\n" + "\n".join(names)), ("names.json", json.dumps(names))]:
            path = self.root / filename
            path.write_text(text, encoding="utf-8-sig")
            result = self.report(host, "--sni-file", str(path))
            self.assertEqual(result["Batch"]["Total"], 4)
            self.assertEqual(result["Batch"]["Missing"], 1)
            self.assertEqual(result["Batch"]["Incompatible"], 2)
            row, = result["Matches"]
            self.assertEqual(row["Server name"], "a.example")
            self.assertEqual(row["Key exchange"], "X25519")
            self.assertEqual(row["TCP connect (ms)"], 4.5)

    def test_matrix(self):
        host = "192.0.2.7"
        path = self.root / "names.txt"
        path.write_text("wrong.example\ngithub.com\n")
        for port, name in [(443, "github.com"), (443, "wrong.example"), (8443, "wrong.example")]:
            tls = {"TLS version": "TLSv1.3", "ALPN": "h2", "TLS handshake (ms)": 5,
                   "SAN": "github.com", "CN": "", "SHA256": "a" * 64, "Chain and hostname": "Verified"}
            data = {"Host": host, "Server name": name, "Port": port, "TLS": tls}
            if name == "wrong.example":
                data["Error"] = "Hostname mismatch"
            save_json(cache_path(host, name, port), data)
        args = [host, "--ports", "443,8443-8444", "--known-sni", "--sni-file", str(path)]
        report = self.report(*args)
        self.assertEqual(report["Batch"]["Open TCP ports"], [443, 8443])
        self.assertEqual(report["Batch"]["Total probes"], 3)
        self.assertEqual(report["Batch"]["Unique certs observed"], 2)
        self.assertEqual([r["SNI"] for r in report["Matches"]], ["github.com"])
        self.assertEqual([r["Port"] for r in report["Observed"]], [443, 8443])
        self.assertEqual(report["Observed"][1]["Actual Cert SAN / CN"], "github.com")
        for fmt in ("rich", "plain"):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["check", *args, "--offline", "--format", fmt, "--width", "140"]), 0)
            self.assertIn("Observed TLS Endpoints (SAN)", output.getvalue())
            self.assertIn("Verified Matches", output.getvalue())
        with patch("reality_checker.local_tls.live_matrix",
                   return_value={"Batch": {}, "Matches": [], "Observed": []}) as live:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["check", *args]), 0)
            self.assertEqual(live.call_args.args[1], (443, 8443, 8444))

    def test_profile_selection(self):
        host = "192.0.2.7"
        records = [{"domain": f"d{i}.example", "country_code": "DE", "hosting_type": "direct",
                    "reliability_score": i} for i in range(21)]
        (self.root / "sni_verified_full.json").write_text(json.dumps(records))
        for name in ("d0.example", "d20.example", "www.apple.com"):
            self.save(host, name)
        with patch("reality_checker.rdap.registration", return_value={"Registration country": "DE"}):
            report = self.report(host, "--known-sni", "--sni-db", str(self.root))
        self.assertEqual([r["SNI"] for r in report["Matches"]], ["www.apple.com", "d20.example"])

    def test_subnet(self):
        self.save("192.0.2.7", alpn="http/1.1")
        self.save("192.0.2.255")
        self.save("192.0.3.1")
        self.save("192.0.2.8", version="TLSv1.2")
        cache_path("192.0.2.1", "192.0.2.1", 443).write_text("{")
        direct = self.report("192.0.2.7/24")
        combined = self.report("192.0.2.7", "--with-subnet")
        self.assertEqual(direct["Matches"], combined["Matches"])
        self.assertEqual(combined["Batch"]["Target status"], "Matched")
        self.assertEqual(direct["Batch"]["Network"], "192.0.2.0/24")
        self.assertEqual(direct["Batch"]["Total"], 256)
        self.assertEqual(direct["Batch"]["Missing"], 252)
        self.assertEqual(direct["Batch"]["Invalid"], 1)
        self.assertEqual([row["Host"] for row in direct["Matches"]], ["192.0.2.7", "192.0.2.255"])
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["check", "192.0.2.7/24", "--offline"]), 0)
        self.assertIn("X25519", output.getvalue())

    def test_invalid_options(self):
        path = self.root / "bad.json"
        path.write_text('["127.0.0.1"]')
        for args in [["192.0.2.0/23", "--offline"],
                     ["192.0.2.1", "--sni-file", str(path), "--sni", "x.example"],
                     ["localhost", "--with-subnet", "--offline"]]:
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(["check", *args]), 1)
