"""
SNI Suggester and Camouflage Optimizer.
Selects and rates optimal foreign SNIs for a specific IP or ASN to minimize ban risk.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional

from reality_checker.config import POPULAR_FOREIGN_SNIS, SNI_OWNER_ASNS


@dataclass
class RecommendedSNI:
    domain: str
    category: str
    match_score: int  # 0 to 100
    risk_level: str   # 'VERY_SAFE', 'SAFE', 'MODERATE_RISK', 'HIGH_RISK'
    reason: str


# ASN-specific recommended SNIs (domains that natively resolve to or belong to this hoster)
HOSTING_NATIVE_SNIS: Dict[int, List[str]] = {
    24940: ["mirror.hetzner.de", "hetzner.com", "konsoleh.your-server.de"],
    16276: ["mirror.ovh.net", "ovhcloud.com", "soyoustart.com"],
    14061: ["digitalocean.com", "community.digitalocean.com"],
    20473: ["vultr.com", "choopa.com"],
    63949: ["linode.com", "akamai.com"],
    12876: ["scaleway.com", "online.net"],
    16509: ["aws.amazon.com", "s3.amazonaws.com", "cloudfront.net"],
    15169: ["dl.google.com", "fonts.googleapis.com"],
    8075:  ["azure.microsoft.com", "www.microsoft.com"],
    51167: ["contabo.com", "my.contabo.com"],
    60781: ["leaseweb.com", "mirror.leaseweb.com"],
    47583: ["hostinger.com", "cdn.hostinger.com"],
}


class SNIMatcher:
    """Finds best SNI candidates for a given target network."""

    @classmethod
    def suggest_snis_for_asn(cls, asn: Optional[int], asn_org: str, country_code: str = "XX") -> List[RecommendedSNI]:
        """Returns sorted list of SNI recommendations based on ASN alignment."""
        results: List[RecommendedSNI] = []

        # 1. Native / In-ASN matches (The Holy Grail for Reality)
        if asn and asn in HOSTING_NATIVE_SNIS:
            for domain in HOSTING_NATIVE_SNIS[asn]:
                results.append(RecommendedSNI(
                    domain=domain,
                    category="native_asn",
                    match_score=98,
                    risk_level="VERY_SAFE",
                    reason=f"Домен нативно принадлежит ASN {asn} ({asn_org}). Сетевой цензор видит полный консенсус IP и домена.",
                ))

        # 2. General mirrors & open source infrastructure in Europe / US
        for domain in POPULAR_FOREIGN_SNIS["european_mirrors"]:
            if any(r.domain == domain for r in results):
                continue
            results.append(RecommendedSNI(
                domain=domain,
                category="mirror",
                match_score=85,
                risk_level="SAFE",
                reason="Зеркало открытого ПО / дистрибутивов Linux. Часто хостится на европейских VPS и не вызывает подозрений.",
            ))

        # 3. Global Anycast CDNs (Cloudflare / Fastly)
        for domain in ["www.cloudflare.com", "cdnjs.cloudflare.com"]:
            if any(r.domain == domain for r in results):
                continue
            results.append(RecommendedSNI(
                domain=domain,
                category="cdn",
                match_score=75,
                risk_level="SAFE",
                reason="Крупный Anycast CDN. Имеет тысячи Anycast-маршрутов, но при строгой сверке IP датацентра может быть замечен.",
            ))

        # 4. Tech Giants (Apple, Google, Microsoft) - Warning about mismatch
        for domain in ["gateway.icloud.com", "www.microsoft.com", "addons.mozilla.org"]:
            if any(r.domain == domain for r in results):
                continue
            match_score = 40 if (asn and asn in (24940, 14061, 16276, 20473, 51167)) else 65
            risk_level = "HIGH_RISK" if match_score <= 45 else "MODERATE_RISK"
            results.append(RecommendedSNI(
                domain=domain,
                category="tech_giant",
                match_score=match_score,
                risk_level=risk_level,
                reason=f"Популярное иностранное SNI, однако на хостинге {asn_org} домен {domain} никогда легитимно не хостится.",
            ))

        results.sort(key=lambda x: x.match_score, reverse=True)
        return results
