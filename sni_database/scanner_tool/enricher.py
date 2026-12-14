"""Enrich verified TLS records with offline GeoIP/ASN data, Direct vs CDN classification, and exports."""

from __future__ import annotations

import argparse
import bisect
import csv
import gzip
import ipaddress
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from harvester import download_cached

CDN_ASNS: Dict[int, str] = {
    13335: "Cloudflare",
    209242: "Cloudflare",
    54113: "Fastly",
    20940: "Akamai",
    16625: "Akamai",
    12222: "Akamai",
    21342: "Akamai",
    23454: "Akamai",
    23455: "Akamai",
    31107: "Akamai",
    32787: "Akamai",
    34164: "Akamai",
    35993: "Akamai",
    35994: "Akamai",
    36183: "Akamai",
    43639: "Akamai",
    15133: "Edgio",
    22822: "Edgio",
    19551: "Imperva",
    30148: "Sucuri",
    60068: "CDN77",
    212238: "CDN77",
    200325: "BunnyCDN",
    33438: "StackPath",
    12989: "StackPath",
    30081: "CacheFly",
    199524: "G-Core",
    51559: "DDoS-Guard",
    57724: "DDoS-Guard",
    200350: "Qrator",
    34309: "Link11 WAF/CDN",
    35280: "F5 Distributed Cloud",
    2635: "Automattic Edge",
    205585: "ArvanCloud",
}

CNAME_CDN_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("cloudfront.net", "CloudFront"),
    ("awsglobalaccelerator.com", "AWS Global Accelerator"),
    ("cloudflare.net", "Cloudflare"),
    ("cloudflaressl.com", "Cloudflare"),
    ("pages.dev", "Cloudflare"),
    ("workers.dev", "Cloudflare"),
    ("akamaiedge.net", "Akamai"),
    ("akamaized.net", "Akamai"),
    ("edgekey.net", "Akamai"),
    ("edgesuite.net", "Akamai"),
    ("akadns.net", "Akamai"),
    ("akamaihd.net", "Akamai"),
    ("srip.net", "Akamai"),
    ("fastly.net", "Fastly"),
    ("fastlylb.net", "Fastly"),
    ("fastlydns.net", "Fastly"),
    ("azureedge.net", "Azure CDN"),
    ("azurefd.net", "Azure FrontDoor"),
    ("trafficmanager.net", "Azure TrafficManager"),
    ("edgecastcdn.net", "Edgio"),
    ("stackpathdns.com", "StackPath"),
    ("hwcdn.net", "StackPath"),
    ("lldns.net", "Edgio"),
    ("incapdns.net", "Imperva"),
    ("impervadns.net", "Imperva"),
    ("sucuri.net", "Sucuri"),
    ("b-cdn.net", "BunnyCDN"),
    ("kxcdn.com", "KeyCDN"),
    ("cdn77.org", "CDN77"),
    ("gcdn.co", "G-Core"),
    ("vercel-dns.com", "Vercel"),
    ("vercel.app", "Vercel"),
    ("netlify.app", "Netlify"),
    ("netlifyglobalcdn.com", "Netlify"),
    ("myshopify.com", "Shopify"),
    ("ghs.googlehosted.com", "Google Hosted"),
    ("fly.dev", "Fly.io"),
    ("alibabadns.com", "Alibaba Cloud CDN"),
    ("alicdn.com", "Alibaba Cloud CDN"),
    ("bplslb.com", "BytePlus CDN"),
    ("ddos-guard.net", "DDoS-Guard"),
)


EXCLUDED_IP_COUNTRIES = {"RU", "BY", "CN", "IR", "KP"}

# Well-known RU/BY/CN/IR-origin domain brands whose offshore Anycast/CDN endpoints shouldn't pollute foreign SNI lists
EXCLUDED_ROOT_BRANDS = {
    "yandex.com",
    "yandex.st",
    "yastatic.net",
    "vk.com",
    "vkuseraudio.net",
    "vk-cdn.net",
    "mail.ru",
    "ok.ru",
    "deti-online.com",
    "alibaba.com",
    "alibabagroup.com",
    "alibabadns.com",
    "taobao.com",
    "tmall.com",
    "qq.com",
    "baidu.com",
    "bilibili.com",
    "xiaohongshu.com",
    "weibo.com",
    "pinduoduo.com",
}

# IPv4 CIDRs belonging to Akamai / Edge networks even when announced via Tier-1 transit ASNs (e.g. AS1299)
AKAMAI_V4_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "2.16.0.0/13",
        "23.0.0.0/12",
        "23.32.0.0/11",
        "23.64.0.0/14",
        "23.192.0.0/11",
        "62.115.252.0/22",
        "80.239.137.0/24",
        "92.122.0.0/15",
        "96.6.0.0/15",
        "104.64.0.0/10",
        "184.24.0.0/13",
        "184.50.0.0/15",
        "184.84.0.0/14",
    )
)

AKAMAI_V6_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "2a02:26f0::/32",
        "2a02:26f1::/32",
        "2600:1400::/22",
    )
)


class OfflineGeoASN:
    """Fast binary-search lookup over iptoasn IPv4/IPv6 TSVs + DB-IP country fallback."""

    def __init__(self, cache_dir: Path, refresh: bool = False) -> None:
        self.v4_starts: List[int] = []
        self.v4_ends: List[int] = []
        self.v4_meta: List[Tuple[Optional[int], str, str]] = []

        self.v6_starts: List[int] = []
        self.v6_ends: List[int] = []
        self.v6_meta: List[Tuple[Optional[int], str, str]] = []

        self.dbip_starts: List[int] = []
        self.dbip_ends: List[int] = []
        self.dbip_cc: List[str] = []

        self._load(cache_dir, refresh)

    def _load(self, cache_dir: Path, refresh: bool) -> None:
        p4 = download_cached(
            "ip2asn-v4.tsv.gz",
            ["https://iptoasn.com/data/ip2asn-v4.tsv.gz"],
            cache_dir,
            refresh=refresh,
            timeout=45,
        )
        if p4:
            with gzip.open(p4, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) < 5:
                        continue
                    try:
                        s_int = int(ipaddress.IPv4Address(parts[0]))
                        e_int = int(ipaddress.IPv4Address(parts[1]))
                        asn = int(parts[2])
                    except ValueError:
                        continue
                    if asn <= 0:
                        continue
                    cc = parts[3].strip().upper()
                    if cc in ("", "NONE", "ZZ", "UNKNOWN"):
                        cc = "XX"
                    org = parts[4].strip() or "Unknown"
                    self.v4_starts.append(s_int)
                    self.v4_ends.append(e_int)
                    self.v4_meta.append((asn, cc, org))

        p6 = download_cached(
            "ip2asn-v6.tsv.gz",
            ["https://iptoasn.com/data/ip2asn-v6.tsv.gz"],
            cache_dir,
            refresh=refresh,
            timeout=45,
        )
        if p6:
            with gzip.open(p6, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) < 5:
                        continue
                    try:
                        s_int = int(ipaddress.IPv6Address(parts[0]))
                        e_int = int(ipaddress.IPv6Address(parts[1]))
                        asn = int(parts[2])
                    except ValueError:
                        continue
                    if asn <= 0:
                        continue
                    cc = parts[3].strip().upper()
                    if cc in ("", "NONE", "ZZ", "UNKNOWN"):
                        cc = "XX"
                    org = parts[4].strip() or "Unknown"
                    self.v6_starts.append(s_int)
                    self.v6_ends.append(e_int)
                    self.v6_meta.append((asn, cc, org))

        pdbip = download_cached(
            "dbip-country-ipv4.csv",
            ["https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv"],
            cache_dir,
            refresh=refresh,
            timeout=45,
        )
        if pdbip:
            with pdbip.open("r", encoding="utf-8", errors="replace") as f:
                reader = csv.reader(f)
                for row in reader:
                    if len(row) < 3:
                        continue
                    try:
                        s_int = int(ipaddress.IPv4Address(row[0]))
                        e_int = int(ipaddress.IPv4Address(row[1]))
                    except ValueError:
                        continue
                    cc = row[2].strip().upper()
                    if len(cc) == 2:
                        self.dbip_starts.append(s_int)
                        self.dbip_ends.append(e_int)
                        self.dbip_cc.append(cc)

    def _lookup_dbip_cc(self, ip_int: int) -> Optional[str]:
        if not self.dbip_starts:
            return None
        idx = bisect.bisect_right(self.dbip_starts, ip_int) - 1
        if idx >= 0 and ip_int <= self.dbip_ends[idx]:
            return self.dbip_cc[idx]
        return None

    def lookup(self, ip_str: str) -> Tuple[Optional[int], str, str]:
        """Return (asn, org, country_code) for an IPv4 or IPv6 string."""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return None, "Unknown", "XX"

        if addr.version == 4:
            ip_int = int(addr)
            asn: Optional[int] = None
            cc = "XX"
            org = "Unknown"
            idx = bisect.bisect_right(self.v4_starts, ip_int) - 1
            if idx >= 0 and ip_int <= self.v4_ends[idx]:
                asn, cc, org = self.v4_meta[idx]
            if cc in ("XX", "EU", "AP", "ZZ"):
                dbip_cc = self._lookup_dbip_cc(ip_int)
                if dbip_cc and dbip_cc not in ("ZZ", "XX"):
                    cc = dbip_cc
            return asn, org, cc

        ip_int = int(addr)
        idx = bisect.bisect_right(self.v6_starts, ip_int) - 1
        if idx >= 0 and ip_int <= self.v6_ends[idx]:
            asn, cc, org = self.v6_meta[idx]
            return asn, org, cc
        return None, "Unknown", "XX"


def classify_hosting(
    domain: str,
    asn: Optional[int],
    org: str,
    cname: str,
    server_header: str,
    cdn_headers: Dict[str, str],
    ip: str = "",
    ipv6: Optional[List[str]] = None,
) -> Tuple[str, Optional[str]]:
    """Classify hosting_type ('direct' vs 'cdn') and optional cdn_provider using ASN, CNAME, IP edge prefixes, and headers."""
    # 1. HTTP Headers
    hdrs = {k.lower(): str(v).lower() for k, v in (cdn_headers or {}).items()}
    srv = (server_header or "").lower()
    via = hdrs.get("via", "")

    if "cf-ray" in hdrs or "cf-cache-status" in hdrs or srv.startswith("cloudflare"):
        return "cdn", "Cloudflare"
    if "x-amz-cf-id" in hdrs or "x-amz-cf-pop" in hdrs or "cloudfront" in via or "cloudfront" in srv:
        return "cdn", "CloudFront"
    if "1.1 google" in via or "edgeproxy" in via:
        return "cdn", "Google Cloud CDN"
    if "x-fastly-request-id" in hdrs or "cache-" in hdrs.get("x-served-by", "") or "fastly" in via:
        return "cdn", "Fastly"
    if (
        "x-akamai-transformed" in hdrs
        or "akamai-grn" in hdrs
        or "x-akamai-request-id" in hdrs
        or "akamai" in srv
    ):
        return "cdn", "Akamai"
    if "x-azure-ref" in hdrs or "x-fd-int-roxy-purgeid" in hdrs:
        return "cdn", "Azure FrontDoor"
    if "x-vercel-id" in hdrs or srv == "vercel":
        return "cdn", "Vercel"
    if "x-nf-request-id" in hdrs or srv == "netlify":
        return "cdn", "Netlify"
    if "x-sucuri-id" in hdrs or "sucuri" in srv:
        return "cdn", "Sucuri"
    if "x-iinfo" in hdrs or "incapsula" in hdrs.get("x-cdn", "") or "imperva" in hdrs.get("x-cdn", ""):
        return "cdn", "Imperva"
    if "cdn-pullzone" in hdrs or "bunnycdn" in srv:
        return "cdn", "BunnyCDN"
    if "cdn77" in srv:
        return "cdn", "CDN77"
    if "keycdn" in srv:
        return "cdn", "KeyCDN"
    if "fly-request-id" in hdrs or "fly.io" in srv:
        return "cdn", "Fly.io"
    if "ddos-guard" in srv:
        return "cdn", "DDoS-Guard"
    if "tengine" in srv and ("alibaba" in domain or "alibabadns" in (cname or "").lower()):
        return "cdn", "Alibaba Cloud CDN"
    if "byte-nginx" in srv:
        return "cdn", "BytePlus CDN"
    if "x-shopid" in hdrs and not domain.endswith("shopify.com"):
        return "cdn", "Shopify"

    # 2. CNAME chain
    cname_l = (cname or "").lower().rstrip(".")
    if cname_l:
        for suffix, provider in CNAME_CDN_PATTERNS:
            if cname_l == suffix or cname_l.endswith("." + suffix):
                return "cdn", provider
        cname_labels = cname_l.split(".")
        if any(lbl.startswith("cdn-") or lbl == "cdn" for lbl in cname_labels[:-1]):
            return "cdn", "Third-Party CDN"

    # 3. ASN
    if asn is not None and asn in CDN_ASNS:
        return "cdn", CDN_ASNS[asn]

    # 4. Known Anycast/Edge IPv4 & IPv6 blocks (catches Akamai announced over transit AS1299 etc.)
    if ip:
        try:
            addr4 = ipaddress.ip_address(ip)
            if addr4.version == 4 and any(addr4 in net for net in AKAMAI_V4_NETS):
                return "cdn", "Akamai"
        except ValueError:
            pass
    for v6 in ipv6 or []:
        try:
            addr6 = ipaddress.ip_address(v6)
            if addr6.version == 6 and any(addr6 in net for net in AKAMAI_V6_NETS):
                return "cdn", "Akamai"
        except ValueError:
            pass

    # 4. ASN Org string fallback (carefully avoiding Linode / Akamai Connected Cloud VPS AS63949)
    org_l = (org or "").lower()
    if asn != 63949:
        org_patterns = (
            ("cloudflare", "Cloudflare"),
            ("fastly", "Fastly"),
            ("akamai technologies", "Akamai"),
            ("akamai international", "Akamai"),
            ("incapsula", "Imperva"),
            ("imperva", "Imperva"),
            ("sucuri", "Sucuri"),
            ("edgio", "Edgio"),
            ("edgecast", "Edgio"),
            ("limelight networks", "Edgio"),
            ("stackpath", "StackPath"),
            ("cdn77", "CDN77"),
            ("bunnyway", "BunnyCDN"),
            ("cachefly", "CacheFly"),
        )
        for pat, prov in org_patterns:
            if pat in org_l:
                return "cdn", prov

    return "direct", None


def compute_reliability_score(rec: Dict[str, object]) -> int:
    """Score 0..100 prioritizing clean HTTP status, OCSP, HTTP/3, low RTT, and multi-probe stability."""
    score = 60
    status = int(rec.get("http_status") or 0)
    if 200 <= status < 400:
        score += 15
    elif status in (400, 404, 405):
        score += 5
    elif status in (401, 403):
        score += 2

    if rec.get("ocsp_stapling"):
        score += 8
    if rec.get("http3"):
        score += 5

    rtt = float(rec.get("rtt_ms") or 999.0)
    if rtt < 80:
        score += 8
    elif rtt < 160:
        score += 5
    elif rtt < 280:
        score += 2

    if not rec.get("hello_retry_request"):
        score += 2
    if int(rec.get("stability_probes") or 1) >= 2:
        score += 2

    return min(100, score)


def enrich_and_export(
    verified_jsonl: Path,
    out_dir: Path,
    cache_dir: Path,
    refresh_geo: bool = False,
    total_harvested: Optional[int] = None,
    exclude_countries: bool = True,
    stability_files: Optional[List[Path]] = None,
) -> Dict[str, object]:
    """Read raw Go scanner JSONL output, enrich metadata, and generate all database artifacts."""
    geo = OfflineGeoASN(cache_dir=cache_dir, refresh=refresh_geo)

    stable_rtts: Dict[str, float] = {}
    if stability_files:
        for sf in stability_files:
            if not sf.exists():
                continue
            with sf.open("r", encoding="utf-8", errors="replace") as f:
                for ln in f:
                    ln = ln.strip()
                    if not ln:
                        continue
                    try:
                        obj = json.loads(ln)
                        d = str(obj.get("domain", "")).strip().lower()
                        r = obj.get("rtt_ms")
                        if d and r is not None:
                            val = float(r)
                            if d not in stable_rtts or val < stable_rtts[d]:
                                stable_rtts[d] = val
                    except Exception:
                        continue

    enriched: List[Dict[str, object]] = []
    excluded_geo_count = 0
    seen_domains = set()

    with verified_jsonl.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            dom = str(raw.get("domain", "")).strip().lower()
            if not dom or dom in seen_domains:
                continue
            seen_domains.add(dom)

            ip = str(raw.get("ip", "")).strip()
            asn, org, cc = geo.lookup(ip)
            if exclude_countries and (
                cc in EXCLUDED_IP_COUNTRIES
                or any(dom == b or dom.endswith("." + b) for b in EXCLUDED_ROOT_BRANDS)
            ):
                excluded_geo_count += 1
                continue
            cname = str(raw.get("cname") or "")
            srv = str(raw.get("server_header") or "")
            cdn_hdrs = raw.get("cdn_headers") or {}

            hosting_type, cdn_provider = classify_hosting(
                domain=dom,
                asn=asn,
                org=org,
                cname=cname,
                server_header=srv,
                cdn_headers=cdn_hdrs,
                ip=ip,
                ipv6=raw.get("ipv6") or [],
            )

            stab_probes = int(raw.get("stability_probes") or 1)
            rtt_ms = raw.get("rtt_ms")
            if dom in stable_rtts:
                stab_probes = max(stab_probes, 2)
                if rtt_ms is None or stable_rtts[dom] < float(rtt_ms):
                    rtt_ms = stable_rtts[dom]

            record: Dict[str, object] = {
                "domain": dom,
                "ip": ip,
                "ipv4": raw.get("ipv4") or [],
                "ipv6": raw.get("ipv6") or [],
                "asn": asn,
                "org": org,
                "country_code": cc,
                "category": raw.get("category") or "general_web",
                "hosting_type": hosting_type,
                "cdn_provider": cdn_provider,
                "cname": cname or None,
                "tls_version": raw.get("tls_version") or "TLSv1.3",
                "alpn": raw.get("alpn") or "h2",
                "key_exchange": raw.get("key_exchange") or "X25519",
                "cipher_suite": raw.get("cipher_suite") or "",
                "ocsp_stapling": bool(raw.get("ocsp_stapling")),
                "http3": bool(raw.get("http3")),
                "http_status": int(raw.get("http_status") or 0),
                "server": srv or None,
                "cert_issuer": raw.get("cert_issuer") or None,
                "cert_not_after": raw.get("cert_not_after") or None,
                "hello_retry_request": bool(raw.get("hello_retry_request")),
                "tcp_rtt_ms": raw.get("tcp_rtt_ms"),
                "rtt_ms": rtt_ms,
                "stability_probes": stab_probes,
                "sources": raw.get("sources") or [],
                "checked_at": raw.get("checked_at") or "",
            }
            record["reliability_score"] = compute_reliability_score(record)
            enriched.append(record)

    # Sort best-first: direct first, higher reliability score, lower RTT, domain name
    enriched.sort(
        key=lambda r: (
            0 if r["hosting_type"] == "direct" else 1,
            -int(r["reliability_score"]),
            float(r["rtt_ms"] or 9999.0),
            str(r["domain"]),
        )
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    full_json_path = out_dir / "sni_verified_full.json"
    with full_json_path.open("w", encoding="utf-8") as f:
        json.dump(enriched, f, ensure_ascii=False, indent=2)

    # sni_direct_gold.txt: clean direct (non-shared-CDN) SNIs sorted by reliability
    # When 2nd-pass stability files exist, require confirmed 2/2 stability for Gold list
    gold_candidates = [
        r for r in enriched
        if r["hosting_type"] == "direct"
        and 100 <= int(r["http_status"] or 0) < 400
        and (not stable_rtts or int(r["stability_probes"] or 1) >= 2)
    ]
    if len(gold_candidates) < 200:
        gold_candidates = [r for r in enriched if r["hosting_type"] == "direct"]

    gold_candidates.sort(
        key=lambda r: (
            -int(r["reliability_score"]),
            float(r["rtt_ms"] or 9999.0),
            str(r["domain"]),
        )
    )
    gold_path = out_dir / "sni_direct_gold.txt"
    with gold_path.open("w", encoding="utf-8") as f:
        for r in gold_candidates:
            f.write(str(r["domain"]) + "\n")

    # by_country/<CC>.json and <CC>.txt
    by_country_dir = out_dir / "by_country"
    by_country_dir.mkdir(parents=True, exist_ok=True)
    # Clean stale country files if re-running
    for old_f in by_country_dir.glob("*"):
        if old_f.is_file() and old_f.suffix in (".json", ".txt"):
            old_f.unlink()

    country_groups: Dict[str, List[Dict[str, object]]] = defaultdict(list)
    for r in enriched:
        cc = str(r.get("country_code") or "XX").upper()
        country_groups[cc].append(r)

    for cc, items in country_groups.items():
        items.sort(
            key=lambda r: (
                0 if r["hosting_type"] == "direct" else 1,
                -int(r["reliability_score"]),
                float(r["rtt_ms"] or 9999.0),
                str(r["domain"]),
            )
        )
        c_json = by_country_dir / f"{cc}.json"
        c_txt = by_country_dir / f"{cc}.txt"
        with c_json.open("w", encoding="utf-8") as fj:
            json.dump(items, fj, ensure_ascii=False, indent=2)
        with c_txt.open("w", encoding="utf-8") as ft:
            for it in items:
                ft.write(str(it["domain"]) + "\n")

    # Summary statistics
    country_counts = Counter(str(r["country_code"]) for r in enriched)
    asn_counts: Counter[Tuple[Optional[int], str]] = Counter(
        (r["asn"], str(r["org"])) for r in enriched if r["asn"] is not None
    )
    category_counts = Counter(str(r["category"]) for r in enriched)
    direct_count = sum(1 for r in enriched if r["hosting_type"] == "direct")
    cdn_count = sum(1 for r in enriched if r["hosting_type"] == "cdn")
    ocsp_count = sum(1 for r in enriched if r["ocsp_stapling"])
    h3_count = sum(1 for r in enriched if r["http3"])
    ipv6_count = sum(1 for r in enriched if r["ipv6"])
    cdn_prov_counts = Counter(str(r["cdn_provider"]) for r in enriched if r["cdn_provider"])

    summary = {
        "total_harvested": total_harvested,
        "total_verified": len(enriched),
        "excluded_geo_count": excluded_geo_count,
        "direct_count": direct_count,
        "direct_gold_count": len(gold_candidates),
        "cdn_count": cdn_count,
        "ocsp_stapling_count": ocsp_count,
        "http3_quic_count": h3_count,
        "ipv6_capable_count": ipv6_count,
        "countries_total": len(country_groups),
        "top_10_countries": [
            {"country_code": cc, "count": cnt}
            for cc, cnt in country_counts.most_common(10)
        ],
        "top_10_asns": [
            {"asn": asn, "org": org, "count": cnt}
            for (asn, org), cnt in asn_counts.most_common(10)
        ],
        "top_cdn_providers": dict(cdn_prov_counts.most_common(10)),
        "categories": dict(category_counts.most_common()),
    }

    report_lines = [
        "# VLESS-Reality SNI Database Audit Report",
        "",
        f"- **Total Harvested Candidates:** {total_harvested if total_harvested is not None else 'N/A'}",
        f"- **Total Verified Compatible SNIs:** {len(enriched)}",
        f"- **Direct Hosting (Non-Shared-CDN):** {direct_count} (`sni_direct_gold.txt`: {len(gold_candidates)})",
        f"- **Shared CDN Hosting:** {cdn_count}",
        f"- **OCSP Stapling Enabled:** {ocsp_count}",
        f"- **HTTP/3 (QUIC) Supported:** {h3_count}",
        f"- **Dual-Stack (IPv6 Present):** {ipv6_count}",
        f"- **Countries Covered:** {len(country_groups)}",
        "",
        "## Top-10 Countries by Valid SNI Count",
        "",
        "| Rank | Country | Valid SNIs | Direct | CDN |",
        "|---:|:---:|---:|---:|---:|",
    ]
    for idx, (cc, cnt) in enumerate(country_counts.most_common(10), start=1):
        c_dir = sum(1 for x in country_groups[cc] if x["hosting_type"] == "direct")
        c_cdn = cnt - c_dir
        report_lines.append(f"| {idx} | `{cc}` | {cnt} | {c_dir} | {c_cdn} |")

    report_lines.extend([
        "",
        "## Top-10 ASNs by Valid SNI Count",
        "",
        "| Rank | ASN | Organization | Valid SNIs |",
        "|---:|---:|---|---:|",
    ])
    for idx, ((asn, org), cnt) in enumerate(asn_counts.most_common(10), start=1):
        safe_org = org.replace("|", "/")
        report_lines.append(f"| {idx} | AS{asn} | {safe_org} | {cnt} |")

    report_lines.extend([
        "",
        "## Category Breakdown",
        "",
        "| Category | Valid SNIs |",
        "|---|---:|",
    ])
    for cat, cnt in category_counts.most_common():
        report_lines.append(f"| `{cat}` | {cnt} |")

    if cdn_prov_counts:
        report_lines.extend([
            "",
            "## CDN Providers Detected",
            "",
            "| Provider | Count |",
            "|---|---:|",
        ])
        for prov, cnt in cdn_prov_counts.most_common(15):
            report_lines.append(f"| {prov} | {cnt} |")

    report_path = out_dir / "REPORT.md"
    report_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8")

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Enrich and export verified SNI database.")
    parser.add_argument("--input", type=Path, required=True, help="Raw verified.jsonl from scanner")
    parser.add_argument("--out-dir", type=Path, default=_THIS_DIR.parent, help="Output sni_database dir")
    parser.add_argument("--cache-dir", type=Path, default=_THIS_DIR / "cache")
    parser.add_argument("--refresh-geo", action="store_true")
    parser.add_argument("--total-harvested", type=int, default=None)
    parser.add_argument("--stability-jsonl", type=Path, nargs="*", default=None, help="Optional 2nd-pass verified JSONL files")
    args = parser.parse_args()

    summary = enrich_and_export(
        verified_jsonl=args.input,
        out_dir=args.out_dir,
        cache_dir=args.cache_dir,
        refresh_geo=args.refresh_geo,
        total_harvested=args.total_harvested,
        stability_files=args.stability_jsonl,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
