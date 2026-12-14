import asyncio
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

from reality_checker.cli import main
from reality_checker.geo_traceroute import calibration, live_trace, trace_command
from reality_checker.rdap import registration


IP = "192.0.2.9"
DATA = {"startAddress": "192.0.2.0", "endAddress": "192.0.2.255", "name": "TEST"}


class LiveDossierTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        home = patch.object(Path, "home", return_value=self.home)
        home.start()
        self.addCleanup(home.stop)

    @patch("urllib.request.urlopen")
    def test_cache(self, request):
        request.side_effect = lambda *a, **kw: io.BytesIO(json.dumps(DATA).encode())
        self.assertEqual(registration(IP)["RDAP"], "Live")
        req = request.call_args.args[0]
        self.assertEqual(req.full_url, f"https://rdap.org/ip/{IP}")
        self.assertTrue(req.get_header("User-agent"))
        self.assertEqual(request.call_args.kwargs["timeout"], 5)
        self.assertEqual(registration(IP)["RDAP"], "Cached")
        self.assertEqual(registration(IP, True)["Network name"], "TEST")
        request.assert_called_once()
        cache, = (self.home / ".reality").glob("rdap-*.json")
        self.assertEqual(json.loads(cache.read_text()), DATA)
        os.utime(cache, (1, 1))
        self.assertEqual(registration(IP, True)["RDAP"], "Unavailable")
        request.assert_called_once()
        self.assertEqual(registration(IP)["RDAP"], "Live")
        self.assertEqual(request.call_count, 2)

    @patch("urllib.request.urlopen")
    def test_invalid_registration_not_cached(self, request):
        request.side_effect = [io.BytesIO(json.dumps(DATA).encode()), TimeoutError()]
        for _ in range(2):
            self.assertEqual(registration("192.0.3.1")["RDAP"], "Unavailable")
        self.assertEqual(request.call_count, 2)
        self.assertFalse((self.home / ".reality").exists())

    def test_commands(self):
        with patch("sys.platform", "win32"):
            self.assertEqual(trace_command(IP), ["tracert", "-d", "-h", "20", "-w", "1000", IP])
        with patch("sys.platform", "darwin"), patch("shutil.which", side_effect=lambda n: n):
            self.assertEqual(trace_command(IP), ["traceroute", "-n", "-w", "1", "-q", "1", "-m", "20", IP])
        for uid, mode in ((1000, []), (0, ["-I"])):
            with (self.subTest(uid=uid), patch("sys.platform", "linux"),
                  patch("os.geteuid", return_value=uid, create=True),
                  patch("shutil.which", return_value="/usr/bin/traceroute")):
                self.assertEqual(trace_command(IP),
                                 ["/usr/bin/traceroute", "-n", *mode, "-w", "0.5", "-q", "1", "-m", "16", IP])
        for platform in ("linux", "darwin"):
            with patch("sys.platform", platform), patch("shutil.which", side_effect=[None, "tracepath"]):
                self.assertEqual(trace_command(IP), ["tracepath", "-n", IP])
            with patch("sys.platform", platform), patch("shutil.which", return_value=None):
                self.assertIsNone(trace_command(IP))

    @patch("reality_checker.geo_traceroute.trace_command", return_value=["traceroute", IP])
    @patch("asyncio.create_subprocess_exec")
    def test_timeout(self, spawn, command):
        process = Mock(returncode=None, communicate=AsyncMock(side_effect=asyncio.TimeoutError), wait=AsyncMock())
        spawn.return_value = process
        self.assertEqual(asyncio.run(live_trace(IP)), "")
        process.kill.assert_called_once()
        process.wait.assert_awaited_once()
        spawn.side_effect = FileNotFoundError()
        self.assertEqual(asyncio.run(live_trace(IP)), "")

    def test_last_hop_in_cli(self):
        report = self.home / "report.json"
        report.write_text(json.dumps({"results": [{"ip": IP, "latency": {"tcp_rtt_ms": 1}}]}))
        route = "1 192.0.2.2 1ms\n2 198.51.100.5 9.5 ms 8 ms\n3 *"
        trace = self.home / "trace.txt"
        trace.write_text(route)
        calibration([0, 0, 2])
        args = ["dossier", IP, str(report), "--claimed", "0", "100", "--format", "json"]
        with (patch("reality_checker.rdap.registration", return_value={}),
              patch("reality_checker.geo_traceroute.live_trace", return_value=route) as live):
            for source, options in (("Live", []), ("Saved output", ["--offline", "--trace", str(trace)])):
                with self.subTest(source=source), redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(args + options), 0)
                    location = json.loads(output.getvalue())["Location"]
                    self.assertEqual(location["Trace"], source + " (last hop)")
                    self.assertEqual(location["Trace min (ms)"], 8)
                    self.assertEqual(location["Location check"], "Insufficient evidence")
                    self.assertNotIn("Above baseline (ms)", location)
            live.assert_awaited_once()

    @patch("reality_checker.local_tls.service_report")
    @patch("urllib.request.urlopen")
    @patch("asyncio.create_subprocess_exec")
    @patch("reality_checker.geo_traceroute.trace_command", return_value=["traceroute", IP])
    def test_live_and_offline(self, command, spawn, request, service):
        service.side_effect = lambda *a: {"TLS": {"Peer IP": IP}}
        request.return_value = io.BytesIO(json.dumps(DATA).encode())
        spawn.return_value = Mock(returncode=0, communicate=AsyncMock(return_value=(f"2 {IP} 7 ms".encode(), None)))
        calibration([0, 0, 2])
        args = ["dossier", "service.example", "--claimed", "0", "1", "--format", "json"]
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(args), 0)
        live = json.loads(output.getvalue())
        self.assertEqual(live["Location"]["Above baseline (ms)"], 5)
        self.assertEqual(live["Location"]["Trace"], "Live")
        self.assertEqual(live["Network"]["RDAP"], "Live")
        trace = self.home / "trace.txt"
        trace.write_text(f"2 {IP} 12 ms")
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(args + ["--offline", "--trace-file", str(trace)]), 0)
        saved = json.loads(output.getvalue())
        self.assertEqual(saved["Location"]["Above baseline (ms)"], 10)
        self.assertEqual(saved["Network"]["RDAP"], "Cached")
        spawn.assert_awaited_once()
        request.assert_called_once()
