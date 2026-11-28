"""
Module for resolving ASN, ISP, Geolocation, and Reverse DNS (PTR) records
with intelligent subnet-level caching to prevent rate-limiting.
"""

import asyncio
import ipaddress
import json
import logging
import re
import socket
import urllib.request
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from reality_checker.config import KNOWN_HOSTING_ASNS, VPS_PTR_PATTERNS

logger = logging.getLogger("reality_checker.asn")


@dataclass
class IPNetworkInfo:
    ip: str
    subnet_24: str
    asn: Optional[int] = None
    asn_org: str = "Unknown"
    country: str = "Unknown"
    country_code: str = "XX"
    city: str = "Unknown"
    isp: str = "Unknown"
    ptr: Optional[str] = None
    is_hosting: bool = False
    hosting_risk_factor: float = 0.0
    ptr_vps_leak: bool = False


class ASNResolver:
    """Resolves ASN, Geolocation, and PTR information with /24 caching."""

    def __init__(self):
        # Cache keyed by /24 network prefix
        self._subnet_cache: Dict[str, Tuple[Optional[int], str, str, str, str, str, bool, float]] = {}
        # Cache for PTR per IP
        self._ptr_cache: Dict[str, Optional[str]] = {}

    @staticmethod
    def get_subnet_24(ip_str: str) -> str:
        """Returns the /24 CIDR representation of an IPv4 address or /48 for IPv6."""
        try:
            ip = ipaddress.ip_address(ip_str)
            if ip.version == 4:
                net = ipaddress.IPv4Network(f"{ip_str}/24", strict=False)
                return str(net)
            else:
                net = ipaddress.IPv6Network(f"{ip_str}/48", strict=False)
                return str(net)
        except Exception:
            return ip_str

    async def resolve_ptr(self, ip: str) -> Optional[str]:
        """Asynchronously resolve PTR (Reverse DNS) for an IP address."""
        if ip in self._ptr_cache:
            return self._ptr_cache[ip]

        loop = asyncio.get_running_loop()
        try:
            # Run gethostbyaddr in executor to avoid blocking the event loop
            host, _, _ = await asyncio.wait_for(
                loop.run_in_executor(None, socket.gethostbyaddr, ip),
                timeout=2.0
            )
            self._ptr_cache[ip] = host.strip()
            return host.strip()
        except Exception:
            self._ptr_cache[ip] = None
            return None

    def check_ptr_vps_leak(self, ptr: Optional[str]) -> bool:
        """Checks if the PTR record looks like a generic VPS or cloud provider hostname."""
        if not ptr:
            return False
        ptr_lower = ptr.lower()
        return any(pattern in ptr_lower for pattern in VPS_PTR_PATTERNS)

    async def get_network_info(self, ip: str) -> IPNetworkInfo:
        """Fetch ASN and ISP info (cached per /24) and PTR (per IP)."""
        subnet = self.get_subnet_24(ip)
        ptr = await self.resolve_ptr(ip)
        ptr_leak = self.check_ptr_vps_leak(ptr)

        if subnet in self._subnet_cache:
            asn, org, country, country_code, city, isp, is_hosting, risk_factor = self._subnet_cache[subnet]
            return IPNetworkInfo(
                ip=ip,
                subnet_24=subnet,
                asn=asn,
                asn_org=org,
                country=country,
                country_code=country_code,
                city=city,
                isp=isp,
                ptr=ptr,
                is_hosting=is_hosting,
                hosting_risk_factor=risk_factor,
                ptr_vps_leak=ptr_leak,
            )

        # Lookup via IP-API in thread pool to prevent blocking
        loop = asyncio.get_running_loop()
        asn, org, country, country_code, city, isp = await loop.run_in_executor(
            None, self._lookup_ip_api, ip
        )

        # Evaluate hosting provider presence
        is_hosting = False
        risk_factor = 0.2  # default low baseline risk
        org_isp_lower = (org + " " + isp).lower()
        hosting_terms = (
            "hosting", "server", "cloud", "datacenter", "data center", "vps", "vds",
            "colo", "dedicated", "waicore", "stark", "aeza", "pfcloud", "melbikomas",
            "m247", "worldstream", "leaseweb", "datacamp", "frantech", "buyvm", "hetzner",
            "digitalocean", "vultr", "linode", "contabo", "scaleway", "ovh", "selectel",
        )
        if asn and asn in KNOWN_HOSTING_ASNS:
            is_hosting = True
            risk_factor = KNOWN_HOSTING_ASNS[asn].get("risk", 0.75)
        elif any(term in org_isp_lower for term in hosting_terms):
            is_hosting = True
            risk_factor = 0.70

        # Cache subnet
        self._subnet_cache[subnet] = (asn, org, country, country_code, city, isp, is_hosting, risk_factor)

        return IPNetworkInfo(
            ip=ip,
            subnet_24=subnet,
            asn=asn,
            asn_org=org,
            country=country,
            country_code=country_code,
            city=city,
            isp=isp,
            ptr=ptr,
            is_hosting=is_hosting,
            hosting_risk_factor=risk_factor,
            ptr_vps_leak=ptr_leak,
        )

    def _lookup_ip_api(self, ip: str) -> Tuple[Optional[int], str, str, str, str, str]:
        """Fetch IP info from ip-api.com with fallbacks."""
        try:
            url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,org,as"
            req = urllib.request.Request(url, headers={"User-Agent": "RealityChecker/1.0"})
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if data.get("status") == "success":
                    as_str = data.get("as", "")
                    asn_match = re.search(r"AS(\d+)", as_str)
                    asn = int(asn_match.group(1)) if asn_match else None
                    org = data.get("org") or data.get("as") or "Unknown"
                    country = data.get("country", "Unknown")
                    country_code = data.get("countryCode", "XX")
                    city = data.get("city", "Unknown")
                    isp = data.get("isp", "Unknown")
                    return asn, org, country, country_code, city, isp
        except Exception as e:
            logger.debug(f"IP-API lookup failed for {ip}: {e}")

        # Secondary fallback: ipwhois.app
        try:
            url = f"https://ipwhois.app/json/{ip}"
            req = urllib.request.Request(url, headers={"User-Agent": "RealityChecker/1.0"})
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if data.get("success") is not False:
                    asn_str = str(data.get("asn", ""))
                    asn_match = re.search(r"(\d+)", asn_str)
                    asn = int(asn_match.group(1)) if asn_match else None
                    org = data.get("org") or data.get("isp") or "Unknown"
                    country = data.get("country", "Unknown")
                    country_code = data.get("country_code", "XX")
                    city = data.get("city", "Unknown")
                    isp = data.get("isp", "Unknown")
                    return asn, org, country, country_code, city, isp
        except Exception as e:
            logger.debug(f"ipwhois lookup failed for {ip}: {e}")

        # Tertiary fallback: api.ip.sb (HTTPS, includes ASN + Country)
        try:
            url = f"https://api.ip.sb/geoip/{ip}"
            req = urllib.request.Request(url, headers={"User-Agent": "RealityChecker/2.8"})
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if data.get("asn"):
                    asn = int(data["asn"])
                    org = data.get("asn_organization") or data.get("organization") or data.get("isp") or "Unknown"
                    country = data.get("country", "Unknown")
                    country_code = data.get("country_code", "XX")
                    city = data.get("city", "Unknown")
                    isp = data.get("isp") or org
                    return asn, org, country, country_code, city, isp
        except Exception as e:
            logger.debug(f"ip.sb lookup failed for {ip}: {e}")

        # Quaternary fallback: RIPE Stat API (HTTPS, works reliably worldwide)
        try:
            url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}"
            req = urllib.request.Request(url, headers={"User-Agent": "RealityChecker/2.8"})
            with urllib.request.urlopen(req, timeout=3.5) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                asns = data.get("data", {}).get("asns", [])
                if asns:
                    first = asns[0]
                    asn = int(first.get("asn")) if first.get("asn") else None
                    holder = first.get("holder", "Unknown Provider")
                    return asn, holder, "Unknown", "XX", "Unknown", holder
        except Exception as e:
            logger.debug(f"RIPE Stat lookup failed for {ip}: {e}")

        return None, "Unknown Provider", "Unknown", "XX", "Unknown", "Unknown"


def fetch_asn_prefixes(asn_input: str) -> Tuple[str, List[str]]:
    """
    Fetch all IPv4 prefixes/subnets (CIDR) for an ASN using RIPE Stat API and BGPView API.
    Input can be '24940' or 'AS24940'.
    """
    clean_asn = str(asn_input).upper().replace("AS", "").strip()
    if not clean_asn.isdigit():
        return clean_asn, []

    headers = {"User-Agent": "RealityChecker/2.8 (Security Auditor)"}
    prefixes = set()

    # 1. RIPE Stat API
    ripe_url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{clean_asn}"
    try:
        req = urllib.request.Request(ripe_url, headers=headers)
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            for item in data.get("data", {}).get("prefixes", []):
                p = item.get("prefix")
                if p and ":" not in p:
                    prefixes.add(p)
    except Exception:
        pass

    # 2. BGPView API fallback
    if not prefixes:
        bgpview_url = f"https://api.bgpview.io/asn/{clean_asn}/prefixes"
        try:
            req = urllib.request.Request(bgpview_url, headers=headers)
            with urllib.request.urlopen(req, timeout=6.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                for item in data.get("data", {}).get("ipv4_prefixes", []):
                    p = item.get("prefix")
                    if p and ":" not in p:
                        prefixes.add(p)
        except Exception:
            pass

    valid_cidrs = []
    for p in prefixes:
        try:
            net = ipaddress.ip_network(p, strict=False)
            valid_cidrs.append(str(net))
        except ValueError:
            pass

    return clean_asn, sorted(valid_cidrs)

