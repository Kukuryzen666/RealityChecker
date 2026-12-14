import json
import tempfile
import unittest
from pathlib import Path

from reality_checker.sni_db import candidates


class SniDatabaseTests(unittest.TestCase):
    def test_candidate_priority_and_gold_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sni_verified_full.json").write_text(json.dumps([
                {"domain": "same-asn.test", "asn": 64500, "country_code": "US", "hosting_type": "direct"},
                {"domain": "same-country.test", "asn": 64501, "country_code": "US", "hosting_type": "direct"},
                {"domain": "other.test", "asn": 64500, "country_code": "GB", "hosting_type": "direct"},
                {"domain": "not-direct.test", "asn": 64500, "country_code": "US", "hosting_type": "cdn"},
            ]), encoding="utf-8")
            (root / "sni_direct_gold.txt").write_text("gold.test\nsame-asn.test\n", encoding="utf-8")
            self.assertEqual(candidates(root, "US", 64500),
                             ["same-asn.test", "same-country.test", "gold.test"])
