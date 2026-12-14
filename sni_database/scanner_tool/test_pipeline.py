"""Unit tests for SNI harvester normalization, category inference, and Direct vs CDN classification."""

import sys
import unittest
from pathlib import Path

_TOOL_DIR = Path(__file__).resolve().parent
if str(_TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOL_DIR))

from enricher import EXCLUDED_IP_COUNTRIES, classify_hosting, compute_reliability_score
from harvester import infer_category, normalize_domain


class TestHarvester(unittest.TestCase):
    def test_normalize_excludes_blocked_and_local_zones(self):
        self.assertIsNone(normalize_domain("example.ru"))
        self.assertIsNone(normalize_domain("sub.site.by"))
        self.assertIsNone(normalize_domain("portal.cn"))
        self.assertIsNone(normalize_domain("test.ir"))
        self.assertIsNone(normalize_domain("printer.local"))
        self.assertIsNone(normalize_domain("192.168.1.1"))
        self.assertIsNone(normalize_domain("*.invalid"))

    def test_normalize_cleans_urls_and_wildcards(self):
        self.assertEqual(normalize_domain("https://WWW.GitHub.com:443/user"), "www.github.com")
        self.assertEqual(normalize_domain("*.api.Cloudflare.com"), "api.cloudflare.com")
        self.assertEqual(normalize_domain("icann.org."), "icann.org")

    def test_infer_category(self):
        seeds = {"microsoft.com": "os_updates", "steampowered.com": "gaming"}
        self.assertEqual(infer_category("update.microsoft.com", seeds), "os_updates")
        self.assertEqual(infer_category("store.steampowered.com", seeds), "gaming")
        self.assertEqual(infer_category("ethz.ch", seeds), "regional_ch")
        self.assertEqual(infer_category("mit.edu", seeds), "education_research")


class TestEnricher(unittest.TestCase):
    def test_classify_hosting_cdn_by_headers_cname_and_asn(self):
        self.assertEqual(
            classify_hosting("example.com", 16509, "Amazon", "", "", {"x-amz-cf-id": "abc"}),
            ("cdn", "CloudFront"),
        )
        self.assertEqual(
            classify_hosting("www.nvidia.com", 20940, "Akamai", "www.nvidia.com.edgekey.net", "", {}),
            ("cdn", "Akamai"),
        )
        self.assertEqual(
            classify_hosting("example.org", 13335, "CLOUDFLARENET", "", "cloudflare", {}),
            ("cdn", "Cloudflare"),
        )
        self.assertEqual(
            classify_hosting("spotify.com", 396982, "GOOGLE-CLOUD-PLATFORM", "", "envoy", {"via": "HTTP/2 edgeproxy, 1.1 google"}),
            ("cdn", "Google Cloud CDN"),
        )
        self.assertEqual(
            classify_hosting("www.walmart.com", 1299, "TWELVE99", "www.walmart.com.cdn-wal.net", "", {}),
            ("cdn", "Third-Party CDN"),
        )
        self.assertEqual(
            classify_hosting(
                "zara.com", 1299, "TWELVE99", "", "", {},
                ip="62.115.252.42", ipv6=["2a02:26f0:9500:e::b833:589d"],
            ),
            ("cdn", "Akamai"),
        )
        self.assertEqual(
            classify_hosting("example.com", 59692, "IQWeb", "", "ddos-guard", {}),
            ("cdn", "DDoS-Guard"),
        )

    def test_classify_hosting_direct(self):
        self.assertEqual(
            classify_hosting("github.com", 36459, "GITHUB", "", "github.com", {}),
            ("direct", None),
        )
        self.assertEqual(
            classify_hosting("mirror.init7.net", 13030, "Init7 (Switzerland) Ltd.", "", "nginx", {}),
            ("direct", None),
        )
        # Linode AS63949 is Akamai Connected Cloud VPS, not Akamai shared CDN
        self.assertEqual(
            classify_hosting("myvps.example.de", 63949, "Akamai Connected Cloud", "", "nginx", {}),
            ("direct", None),
        )

    def test_reliability_score(self):
        s_best = compute_reliability_score({
            "http_status": 200,
            "ocsp_stapling": True,
            "http3": True,
            "rtt_ms": 45.0,
            "hello_retry_request": False,
            "stability_probes": 2,
        })
        self.assertEqual(s_best, 100)

    def test_excluded_countries_defined(self):
        for cc in ("RU", "BY", "CN", "IR"):
            self.assertIn(cc, EXCLUDED_IP_COUNTRIES)


if __name__ == "__main__":
    unittest.main()
