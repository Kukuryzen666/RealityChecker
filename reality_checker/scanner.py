"""
Asynchronous Network & TLS Scanner for VLESS-Reality and Subnet Ban Risk Analysis.
Built on the proven v1 RealityChecker engine with cryptography.x509 certificate parsing,
deep affinity matching (CDN filtering, direct DNS, /24, /16 subnet checks),
and rich protocol diagnostic tracking.
"""

import asyncio
import ipaddress
import json
import logging
import os
import random
import re
import socket
import ssl
import time
import urllib.request
import warnings
from dataclasses import dataclass, field
from datetime import datetime
from itertools import islice, product
from typing import AsyncGenerator, Callable, Dict, List, Optional, Set, Tuple

# Suppress cryptography deprecation/user warnings
warnings.filterwarnings("ignore")
try:
    from cryptography.utils import CryptographyDeprecationWarning
    warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
    warnings.filterwarnings("ignore", category=UserWarning)
except Exception:
    pass

try:
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

from reality_checker.asn_lookup import ASNResolver, IPNetworkInfo, fetch_asn_prefixes
from reality_checker.config import (
    CDN_ASNS,
    DEFAULT_CONCURRENCY,
    DEFAULT_HTTP_PORT,
    DEFAULT_HTTPS_PORT,
    DEFAULT_TIMEOUT,
    MAX_CONCURRENCY,
    MAX_SCAN_TARGETS,
    PLACEHOLDER_EXACT_DOMAINS,
    PLACEHOLDER_TLDS,
    SNI_OWNER_ASNS,
)
from reality_checker.db import RealityDatabase
from reality_checker.risk_engine import BanRiskEngine, RiskEvaluation

logger = logging.getLogger("reality_checker.scanner")

# CDN Keywords for identifying legitimate Cloud / Edge infrastructure (from v1)
CDN_KEYWORDS = (
    "akamai", "akamaiedge", "edgesuite", "edgekey", "edgeflow", "frontier.amazon",
    "cloudfront", "cloudflare", "fastly", "azureedge", "msecnd", "trafficmanager",
    "googleusercontent", "1e100.net", "qrator", "ddos-guard", "gcore", "imperva",
    "incapdns", "cdngp", "stackpath", "cdn77", "selectel", "vkcdn", "a2z.com"
)

# Common CA and infrastructure domains to filter out when determining primary website domain
CA_INFRA_DOMAINS = {
    "sectigo.com", "digicert.com", "letsencrypt.org", "globalsign.com",
    "identrust.com", "comodoca.com", "trust-provider.com", "pki.goog",
    "amazontrust.com", "usertrust.com", "ssl.com",
}


def is_placeholder_domain(domain: Optional[str]) -> bool:
    """Return True if domain is a reserved/dummy/placeholder name rather than a real website."""
    if not domain or not isinstance(domain, str):
        return False
    d = domain.lstrip("*.").strip().lower().rstrip(".")
    return d in PLACEHOLDER_EXACT_DOMAINS or any(d.endswith(tld) for tld in PLACEHOLDER_TLDS)


def clean_and_validate_domain(raw_name: Optional[str]) -> Optional[str]:
    """Clean domain of wildcards, spaces, and ensure valid public format."""
    if not raw_name or not isinstance(raw_name, str):
        return None

    domain = raw_name.lstrip("*.").strip().lower().rstrip(".")
    if not domain or is_placeholder_domain(domain):
        return None

    try:
        ipaddress.ip_address(domain)
        return None
    except ValueError:
        pass

    if len(domain) > 253 or "." not in domain or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in domain.split(".")
    ):
        return None

    return domain


def parse_der_certificate(der: bytes) -> dict:
    """
    Lightweight parser for DER X.509 certificates.
    Uses cryptography.x509 if available, with regex fallback.
    """
    result = {"cn": None, "raw_cn": None, "issuer": None, "sans": [], "cert_ips": [], "is_self_signed": False, "is_no_sni_stub": False}
    if not der:
        return result

    if HAS_CRYPTOGRAPHY:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                cert = x509.load_der_x509_certificate(der)

                try:
                    result["is_self_signed"] = (cert.subject == cert.issuer)
                except Exception:
                    pass

                raw_cn = None
                ou_vals = []
                try:
                    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
                        val = getattr(attr, "value", None)
                        if val:
                            raw_cn = str(val)
                            result["raw_cn"] = raw_cn
                            clean = clean_and_validate_domain(val)
                            if clean:
                                result["cn"] = clean
                                break
                except Exception:
                    pass

                try:
                    for attr in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME):
                        val = getattr(attr, "value", None)
                        if val:
                            ou_vals.append(str(val))
                except Exception:
                    pass

                # Organization (Issuer)
                try:
                    for attr in cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME):
                        result["issuer"] = str(getattr(attr, "value", ""))
                        break
                    if not result["issuer"]:
                        for attr in cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME):
                            result["issuer"] = str(getattr(attr, "value", ""))
                            break
                except Exception:
                    pass

                stub_text = f"{raw_cn or ''} {' '.join(ou_vals)} {result['issuer'] or ''}".lower()
                if (raw_cn and raw_cn.strip().lower().rstrip(".").endswith(".invalid")) or any(
                    marker in stub_text for marker in ("no sni", "fake certificate", "traefik default")
                ):
                    result["is_no_sni_stub"] = True

                # SANs (domains + IP addresses)
                sans_set = set()
                dns_names = []
                ips_set = set()
                try:
                    san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                    for name in san_ext.value:
                        if isinstance(name, x509.IPAddress):
                            ips_set.add(str(name.value))
                            continue
                        if not isinstance(name, x509.DNSName):
                            continue
                        raw_san = name.value.strip()
                        dns_names.append(raw_san)
                        if raw_san.lower().rstrip(".").endswith(".invalid"):
                            result["is_no_sni_stub"] = True
                        clean = clean_and_validate_domain(raw_san)
                        if clean:
                            sans_set.add(clean)
                except Exception:
                    pass

                result["dns_names"] = dns_names or ([raw_cn] if raw_cn and not ips_set else [])
                result["sans"] = sorted(sans_set)
                result["cert_ips"] = sorted(list(ips_set))
                return result
        except Exception as e:
            logger.debug(f"cryptography parsing error: {e}")

    # Fallback pure-python DER parser
    def extract_oid_value(oid_bytes: bytes, data: bytes) -> Optional[str]:
        idx = data.find(oid_bytes)
        if idx != -1:
            after = data[idx + len(oid_bytes):]
            if len(after) > 2:
                length = after[1]
                if length < len(after):
                    val = after[2:2 + length]
                    return val.decode("utf-8", errors="ignore")
        return None

    cn = extract_oid_value(b"\x55\x04\x03", der)
    if cn:
        clean_cn = clean_and_validate_domain(cn)
        if clean_cn:
            result["cn"] = clean_cn

    org = extract_oid_value(b"\x55\x04\x0a", der)
    if org:
        result["issuer"] = org

    raw_sans = re.findall(rb"([a-zA-Z0-9][-a-zA-Z0-9._*]{1,62}\.[a-zA-Z]{2,10})", der)
    clean_sans = sorted(list(set(
        clean_and_validate_domain(s.decode("ascii", errors="ignore"))
        for s in raw_sans
        if clean_and_validate_domain(s.decode("ascii", errors="ignore"))
    )))
    result["sans"] = clean_sans
    return result


def is_valid_domain(d: Optional[str]) -> bool:
    return clean_and_validate_domain(d) is not None


def certificate_matches_name(hostname: str, names: List[str]) -> bool:
    hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
    label, _, suffix = hostname.partition(".")
    for name in names:
        name = name.lower().rstrip(".")
        if name == hostname:
            return True
        if label and name.startswith("*.") and suffix == name[2:]:
            return True
    return False


def extract_primary_domain(cn: Optional[str], sans: List[str]) -> str:
    """Select the primary user-facing domain from CN and SANs, filtering out CA artifacts."""
    candidates = []
    if cn and is_valid_domain(cn) and not cn.endswith(".crt") and not cn.endswith(".crl"):
        candidates.append(cn.lstrip("*."))
    for san in sans:
        if is_valid_domain(san):
            clean = san.lstrip("*.")
            if clean not in candidates:
                candidates.append(clean)

    filtered = []
    for dom in candidates:
        root = ".".join(dom.split(".")[-2:]) if "." in dom else dom
        if root not in CA_INFRA_DOMAINS and not dom.startswith("ocsp.") and not dom.startswith("crl.") and not dom.startswith("cert."):
            filtered.append(dom)

    if filtered:
        return filtered[0]
    return candidates[0] if candidates else "Без домена"


def is_cdn_indicator(domain: str, real_ips: List[str]) -> bool:
    """Check if domain or IPs match known global CDN providers (from v1)."""
    domain_lower = domain.lower()
    for kw in CDN_KEYWORDS:
        if kw in domain_lower:
            return True
    return False


@dataclass
class SubnetMatchInfo:
    is_from_this_subnet: Optional[bool]
    match_type: str
    details: str
    resolved_ips: List[str] = field(default_factory=list)


@dataclass
class ScanResult:
    ip: str
    port: int = 443
    tested_sni: str = "auto"

    # What was sent in request
    sent_sni: str = "None (без SNI / default fallback)"
    sent_alpn: List[str] = field(default_factory=lambda: ["h2", "http/1.1"])
    sent_ports: List[int] = field(default_factory=lambda: [443, 80])

    # Detection verdicts
    status: str = "UNKNOWN"
    is_vpn: bool = False
    is_cdn: bool = False
    confidence: str = "NONE"

    # What was returned in response
    discovered_domain: str = "Нет ответа TLS"
    all_domains: List[str] = field(default_factory=list)
    resolved_ips: List[str] = field(default_factory=list)
    is_from_this_subnet: Optional[bool] = None
    subnet_match_type: str = "UNKNOWN"
    subnet_match_details: str = "Нет данных"

    # Affinity details
    affinity_status: str = "UNKNOWN"
    affinity_note: str = "Нет данных"

    # Connection and TLS state
    port_443_open: bool = False
    port_80_open: bool = False
    tls_version: Optional[str] = None
    alpn: Optional[str] = None
    cipher: Optional[str] = None
    cert_cn: Optional[str] = None
    cert_sans: List[str] = field(default_factory=list)
    cert_issuer: Optional[str] = None
    cert_matches_sni: bool = False

    # Latencies & HTTP responses
    tcp_rtt_ms: Optional[float] = None
    handshake_rtt_ms: Optional[float] = None
    http_status_443: Optional[int] = None
    http_server_443: Optional[str] = None
    http_status_80: Optional[int] = None
    http_server_80: Optional[str] = None
    http_title_80: Optional[str] = None
    port_80_redirects: bool = False
    port_80_redirect_url: Optional[str] = None

    # Metadata & Evaluation
    network_info: Optional[IPNetworkInfo] = None
    risk: Optional[RiskEvaluation] = None
    error_message: Optional[str] = None
    tcp_443_status: str = "UNKNOWN"


def install_proactor_noise_filter(loop: Optional[asyncio.AbstractEventLoop] = None) -> None:
    """Suppress benign Windows ProactorEventLoop socket shutdown errors on reset/timed-out probes."""
    if os.name != "nt":
        return
    try:
        target_loop = loop or asyncio.get_running_loop()
    except RuntimeError:
        return
    prev_handler = target_loop.get_exception_handler()
    if getattr(prev_handler, "_is_proactor_noise_filter", False):
        return

    def _handler(ev_loop: asyncio.AbstractEventLoop, context: dict) -> None:
        exc = context.get("exception")
        msg = str(context.get("message", ""))
        handle_repr = repr(context.get("handle", ""))
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError)):
            winerr = getattr(exc, "winerror", None)
            if (
                winerr in (10038, 10053, 10054, 121)
                or "_call_connection_lost" in msg
                or "_call_connection_lost" in handle_repr
            ):
                return
        if prev_handler is not None:
            prev_handler(ev_loop, context)
        else:
            ev_loop.default_exception_handler(context)

    _handler._is_proactor_noise_filter = True
    target_loop.set_exception_handler(_handler)


async def _close_writer_quietly(writer: Optional[asyncio.StreamWriter]) -> None:
    """Close an asyncio StreamWriter safely without hanging or raising on reset sockets."""
    if writer is None:
        return
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
    except Exception:
        try:
            if writer.transport is not None:
                writer.transport.abort()
        except Exception:
            pass


class RealityScanner:
    """Collect TCP, TLS and DNS observations and persist heuristic candidates."""

    def __init__(
        self,
        concurrency: int = DEFAULT_CONCURRENCY,
        timeout: float = DEFAULT_TIMEOUT,
        asn_resolver: Optional[ASNResolver] = None,
        risk_engine: Optional[BanRiskEngine] = None,
        db: Optional[RealityDatabase] = None,
    ):
        self.validate_scan_settings(concurrency, timeout)
        self.concurrency = concurrency
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(concurrency)
        self.asn_resolver = asn_resolver or ASNResolver()
        self.risk_engine = risk_engine or BanRiskEngine()
        self.db = db or RealityDatabase()
        self._dns_cache: Dict[str, List[str]] = {}
        self._db_buffer: List[dict] = []
        self._db_lock = asyncio.Lock()
        self._tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._tls_context.check_hostname = False
        self._tls_context.verify_mode = ssl.CERT_NONE
        self._tls_context.set_alpn_protocols(["h2", "http/1.1"])

    async def resolve_domain_async(self, domain: str) -> List[str]:
        """Asynchronously resolve domain into public IPv4 addresses with DoH fallback and caching."""
        if domain in self._dns_cache:
            return self._dns_cache[domain]

        def _filter_public_ips(raw_ips: List[str]) -> List[str]:
            public = []
            for ip_s in raw_ips:
                try:
                    ip_obj = ipaddress.ip_address(ip_s)
                    if ip_obj.version == 4 and not (
                        ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
                        or ip_obj.is_unspecified or ip_obj.is_reserved or ip_obj.is_multicast
                    ):
                        public.append(ip_s)
                except ValueError:
                    pass
            return sorted(list(set(public)))

        def _resolve_sync(host: str) -> List[str]:
            try:
                _, _, ip_list = socket.gethostbyname_ex(host)
                ips = _filter_public_ips(ip_list)
                if ips:
                    return ips
            except Exception:
                pass
            # DoH fallback (protects against ISP/TSPU DNS blocking or NXDOMAIN poisoning)
            for doh_url in (
                f"https://dns.google/resolve?name={host}&type=A",
                f"https://cloudflare-dns.com/dns-query?name={host}&type=A",
            ):
                try:
                    req = urllib.request.Request(
                        doh_url,
                        headers={"Accept": "application/dns-json", "User-Agent": "RealityChecker/2.8"},
                    )
                    with urllib.request.urlopen(req, timeout=2.5) as resp:
                        payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
                        ans = [a.get("data", "") for a in payload.get("Answer", []) if a.get("type") == 1]
                        ips = _filter_public_ips(ans)
                        if ips:
                            return ips
                except Exception:
                    pass
            return []

        loop = asyncio.get_running_loop()
        ips = await loop.run_in_executor(None, _resolve_sync, domain)

        self._dns_cache[domain] = ips
        return ips

    @staticmethod
    def validate_scan_settings(concurrency: int, timeout: float) -> None:
        if type(concurrency) is not int or not 1 <= concurrency <= MAX_CONCURRENCY:
            raise ValueError(f"Параллельность должна быть от 1 до {MAX_CONCURRENCY}.")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 60:
            raise ValueError("Таймаут должен быть от 0.1 до 60 секунд.")

    async def verify_sni_affinity(
        self,
        domain: str,
        scanned_ip: str,
        tls_version: str,
        all_cert_domains: List[str],
        target_asn: Optional[int] = None,
    ) -> dict:
        ip = ipaddress.ip_address(scanned_ip)
        resolved = await self.resolve_domain_async(domain)
        comparable_ips = [address for address in resolved if ipaddress.ip_address(address).version == ip.version]
        owner_asns = SNI_OWNER_ASNS.get(".".join(domain.lower().split(".")[-2:]), ())
        cdn_hint = is_cdn_indicator(domain, comparable_ips) or any(is_cdn_indicator(d, []) for d in all_cert_domains)
        is_cdn = cdn_hint and target_asn in CDN_ASNS
        confidence = "LOW"

        if str(ip) in comparable_ips:
            status, note = "DIRECT_MATCH", "Адрес есть в DNS домена"
        elif not comparable_ips:
            status, note = "DNS_UNRESOLVED", "DNS-адреса нужного семейства не получены"
        elif is_cdn:
            status, note = "CDN_EDGE_NODE", f"Признаки CDN и совпадение с известным CDN ASN AS{target_asn}"
        elif target_asn in owner_asns:
            status, note = "ASN_MATCH", f"Адрес в одном из известных ASN домена (AS{target_asn})"
        else:
            status, note = "DNS_MISMATCH", "Проверяемого адреса нет среди полученных DNS-ответов"
            if ip.version == 4:
                for prefix in (24, 16):
                    network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
                    if any(ipaddress.ip_address(address) in network for address in comparable_ips):
                        status, note = f"SUBNET_MATCH_{prefix}", f"Совпадает префикс /{prefix}, адрес отличается"
                        break

        return {
            "status": status,
            "is_vpn": False,
            "is_cdn": is_cdn and status in ("DIRECT_MATCH", "CDN_EDGE_NODE"),
            "confidence": confidence,
            "real_ips": resolved,
            "note": note,
            "tls_version": tls_version,
        }

    async def check_domain_subnet_match(
        self,
        domain: Optional[str],
        target_ip: str,
        target_asn: Optional[int] = None,
        target_org: str = "",
        tls_ok: bool = True
    ) -> SubnetMatchInfo:
        """Summarize observed DNS and network affinity."""
        if not tls_ok or not domain or domain in ("Unknown", "Без домена", "Нет ответа TLS", "Нет TLS"):
            return SubnetMatchInfo(
                is_from_this_subnet=None,
                match_type="NO_TLS" if not tls_ok else "NO_DOMAIN",
                details="Порт 443 не отдает TLS-сертификат или домен отсутствует.",
            )

        affinity = await self.verify_sni_affinity(domain, target_ip, "TLSv1.3", [domain], target_asn=target_asn)
        is_from_sub = {"DIRECT_MATCH": True, "DNS_MISMATCH": False}.get(affinity["status"])

        return SubnetMatchInfo(
            is_from_this_subnet=is_from_sub,
            match_type=affinity.get("status", "UNKNOWN"),
            details=affinity.get("note", ""),
            resolved_ips=affinity.get("real_ips", []),
        )

    async def scan_single_ip(
        self,
        ip: str,
        sni: Optional[str] = None,
        https_port: int = DEFAULT_HTTPS_PORT,
        http_port: int = DEFAULT_HTTP_PORT,
    ) -> ScanResult:
        """Inspect a single IP address with the v1 TLS probe and full diagnostics."""
        async with self.semaphore:
            actual_sent_sni = sni if (sni and sni != "auto") else "None (без SNI / default fallback)"
            result = ScanResult(
                ip=ip,
                port=https_port,
                tested_sni=sni or "auto",
                sent_sni=actual_sent_sni,
                sent_alpn=["h2", "http/1.1"],
                sent_ports=[https_port, http_port],
            )

            # Step 1: ASN & Network info
            network_info = await self.asn_resolver.get_network_info(ip)
            result.network_info = network_info

            # Step 2: Probe TCP 80
            port_80_open, port_80_status, port_80_redirects, redirect_url, http_srv_80, http_ttl_80 = await self._probe_port_80(ip, http_port)
            result.port_80_open = port_80_open
            result.http_status_80 = port_80_status
            result.http_server_80 = http_srv_80
            result.http_title_80 = http_ttl_80
            result.port_80_redirects = port_80_redirects
            result.port_80_redirect_url = redirect_url

            # Step 3: Probe TCP 443 & TCP RTT
            tcp_ok, tcp_rtt, result.tcp_443_status = await self._probe_tcp_connect(ip, https_port)
            result.port_443_open = tcp_ok
            result.tcp_rtt_ms = tcp_rtt

            if not tcp_ok:
                if port_80_open:
                    srv_lbl = http_srv_80 or http_ttl_80 or f"HTTP {port_80_status or ''}".strip()
                    result.status = "HTTP_ONLY"
                    result.discovered_domain = f"HTTP: {srv_lbl}" if srv_lbl else "HTTP 80"
                    result.subnet_match_type = "HTTP_ONLY"
                    result.subnet_match_details = f"TCP на 443 не установлен. Порт 80 ответил ({srv_lbl})."
                else:
                    result.status = result.tcp_443_status
                    result.error_message = "TCP-соединение отклонено" if result.tcp_443_status == "REFUSED" else "TCP-соединение не установлено"
                    result.subnet_match_type = "NO_TLS"
                    result.subnet_match_details = "TCP-соединение не установлено на проверенных портах."
                result.risk = self.risk_engine.evaluate(
                    ip=ip,
                    sni="none",
                    port_443_open=False,
                    port_80_open=port_80_open,
                    tls_version=None,
                    alpn=None,
                    asn=network_info.asn,
                    asn_org=network_info.asn_org,
                    is_hosting=network_info.is_hosting,
                    hosting_risk_factor=network_info.hosting_risk_factor,
                    ptr=network_info.ptr,
                    ptr_vps_leak=network_info.ptr_vps_leak,
                    cert_matches_sni=False,
                )
                return result

            # Step 4: Perform TLS Handshake (no-SNI first, with multi-stage SNI discovery)
            requested_sni = sni if sni and sni != "auto" else None
            tls_data = await self._probe_tls(ip, https_port, sni=requested_sni)
            effective_sni = requested_sni

            def _extract_domains(td: dict) -> List[str]:
                doms = []
                if td.get("cn") and is_valid_domain(td["cn"]):
                    doms.append(td["cn"])
                for san in td.get("sans", []):
                    if is_valid_domain(san) and san not in doms:
                        doms.append(san)
                return doms

            all_domains = _extract_domains(tls_data)

            # Smart fallback probing when no-SNI fails or yields only a stub/empty cert
            if requested_sni is None and not all_domains and not tls_data.get("cert_ips"):
                need_fallback = (
                    tls_data.get("is_no_sni_stub")
                    or tls_data.get("version") in ("SSL_ERROR", "TIMEOUT", "TCP_RST")
                    or (tls_data.get("version") in ("TLSv1.2", "TLSv1.3"))
                )
                if need_fallback:
                    candidates: List[str] = []
                    if redirect_url:
                        try:
                            from urllib.parse import urlparse
                            redir_host = urlparse(redirect_url).hostname
                            if redir_host and is_valid_domain(redir_host):
                                candidates.append(redir_host)
                        except Exception:
                            pass
                    if network_info.ptr and not network_info.ptr_vps_leak and is_valid_domain(network_info.ptr):
                        if network_info.ptr not in candidates:
                            candidates.append(network_info.ptr)
                    if tls_data.get("version") in ("SSL_ERROR", "TLSv1.2", "TLSv1.3") or tls_data.get("is_no_sni_stub"):
                        if "probe-test-sni.org" not in candidates:
                            candidates.append("probe-test-sni.org")

                    for cand_sni in candidates:
                        probe_res = await self._probe_tls(ip, https_port, sni=cand_sni, probe_timeout=min(self.timeout, 2.0))
                        probe_doms = _extract_domains(probe_res)
                        if probe_doms or probe_res.get("cert_ips"):
                            tls_data = probe_res
                            all_domains = probe_doms
                            effective_sni = cand_sni
                            result.sent_sni = f"{cand_sni} (fallback)"
                            break

                    # If still SNI_REQUIRED (SSL_ERROR), test top strict-SNI Reality targets concurrently
                    if not all_domains and not tls_data.get("cert_ips") and tls_data.get("version") == "SSL_ERROR":
                        strict_snis = ["www.microsoft.com", "www.cloudflare.com", "dl.google.com"]
                        strict_probes = await asyncio.gather(*[
                            self._probe_tls(ip, https_port, sni=st_sni, probe_timeout=min(self.timeout, 1.8))
                            for st_sni in strict_snis
                        ])
                        for st_sni, st_res in zip(strict_snis, strict_probes):
                            st_doms = _extract_domains(st_res)
                            if st_doms or st_res.get("cert_ips"):
                                tls_data = st_res
                                all_domains = st_doms
                                effective_sni = st_sni
                                result.sent_sni = f"{st_sni} (strict-SNI probe)"
                                break

            result.tls_version = tls_data.get("version")
            result.alpn = tls_data.get("alpn")
            result.cipher = tls_data.get("cipher")
            result.cert_cn = tls_data.get("cn")
            result.cert_sans = tls_data.get("sans", [])
            result.cert_issuer = tls_data.get("issuer")
            result.handshake_rtt_ms = tls_data.get("handshake_rtt_ms")
            result.http_status_443 = tls_data.get("http_status")
            result.http_server_443 = tls_data.get("http_server")
            result.error_message = tls_data.get("error")
            result.all_domains = all_domains

            cert_ips = tls_data.get("cert_ips", [])
            raw_cn = tls_data.get("raw_cn")
            is_self_signed = tls_data.get("is_self_signed", False)

            if not result.tls_version or result.tls_version in ("TIMEOUT", "CLOSED", "SSL_ERROR", "NO_CERT", "FAILED", "TCP_RST"):
                orig_ver = result.tls_version or "TIMEOUT"
                result.status = orig_ver
                result.tls_version = None
                result.is_from_this_subnet = None
                result.cert_matches_sni = False

                title_lower = (http_ttl_80 or "").lower()
                srv_str = http_srv_80 or ""
                if "routeros" in title_lower or "mikrotik" in title_lower:
                    result.status = "DEVICE_ROUTER"
                    result.subnet_match_type = "HTTP_DEVICE"
                    result.discovered_domain = "MikroTik RouterOS"
                    result.subnet_match_details = "Роутер MikroTik (веб-интерфейс RouterOS на 80 порту)."
                elif orig_ver == "SSL_ERROR" and "UNRECOGNIZED_NAME" in (result.error_message or "").upper():
                    result.subnet_match_type = "SNI_REQUIRED"
                    if srv_str:
                        result.discovered_domain = f"{srv_str} (нужен SNI)"
                        result.subnet_match_details = f"Сервер {srv_str} (HTTP 80: {port_80_status or 'закрыт'}); 443 отклоняет чужой/пустой SNI."
                    elif http_ttl_80:
                        result.discovered_domain = f"{http_ttl_80} (нужен SNI)"
                        result.subnet_match_details = f"HTTP 80: {http_ttl_80}; порт 443 требует точный домен (SNI)."
                    else:
                        result.discovered_domain = "Строгий SNI (443)"
                        result.subnet_match_details = "Порт 443 требует точный домен (SNI) для выдачи сертификата."
                elif orig_ver == "SSL_ERROR":
                    result.subnet_match_type = "TLS_ERROR"
                    result.discovered_domain = "Ошибка TLS"
                    result.subnet_match_details = result.error_message or "Рукопожатие TLS отклонено."
                elif orig_ver == "TCP_RST":
                    result.subnet_match_type = "TCP_RST"
                    if srv_str:
                        result.discovered_domain = f"Сброс TLS / {srv_str}"
                        result.subnet_match_details = f"Порт 443 сбрасывает TLS (RST); на 80 порту отвечает {srv_str} ({port_80_status})."
                    else:
                        result.discovered_domain = "Сброс TLS (TCP RST)"
                        result.subnet_match_details = "Порт 443 принимает TCP и сразу сбрасывает TLS (не-TLS сервис или анти-сканер)."
                else:
                    result.subnet_match_type = "NO_TLS"
                    if srv_str or http_ttl_80:
                        hint = srv_str or http_ttl_80
                        result.discovered_domain = f"Таймаут TLS / {hint}"
                        result.subnet_match_details = f"Порт 443 молчит на TLS; на 80 порту отвечает {hint} ({port_80_status})."
                    else:
                        result.discovered_domain = "Таймаут TLS (443)"
                        result.subnet_match_details = "Порт 443 открыт, но молчит на ClientHello (не-TLS прокси, тарпит или дроп)."
            elif not all_domains:
                if ip in cert_ips:
                    result.status = "IP_CERT_MATCH"
                    result.discovered_domain = f"{ip} ({result.cert_issuer or 'IP-сертификат'})"
                    result.subnet_match_type = "IP_CERT_MATCH"
                    result.subnet_match_details = f"IP {ip} указан в SAN наблюдаемого сертификата."
                elif tls_data.get("is_no_sni_stub"):
                    result.status = "NO_SNI_STUB"
                    result.discovered_domain = "Без домена"
                    result.is_from_this_subnet = None
                    result.subnet_match_type = "NO_SNI_STUB"
                    result.subnet_match_details = f"Заглушка без SNI ({raw_cn or 'invalid'}). Реальный домен не раскрыт."
                    result.cert_matches_sni = False
                else:
                    result.status = "SELF_SIGNED_CERT" if is_self_signed else "NO_DOMAIN"
                    result.discovered_domain = raw_cn or (cert_ips[0] if cert_ips else "Без домена")
                    result.is_from_this_subnet = None
                    result.subnet_match_type = "NO_DOMAIN"
                    extra = f", IP в SAN: {cert_ips[0]}" if cert_ips else ""
                    if is_self_signed:
                        result.subnet_match_details = f"Самоподписанный сертификат ({raw_cn or result.cert_issuer or 'без имени'}{extra})."
                    else:
                        result.subnet_match_details = f"Сертификат ({result.cert_issuer or 'без имени'}{extra}) без доменного имени (CN/SAN)."
                    result.cert_matches_sni = False
            else:
                # Step 5: Evaluate Affinity using verify_sni_affinity
                if effective_sni:
                    result.cert_matches_sni = certificate_matches_name(effective_sni, tls_data.get("dns_names", []))
                primary_dom = effective_sni.rstrip(".").lower() if result.cert_matches_sni else extract_primary_domain(result.cert_cn, result.cert_sans)
                result.discovered_domain = primary_dom

                affinity_res = await self.verify_sni_affinity(
                    primary_dom, ip, result.tls_version, all_domains, target_asn=network_info.asn
                )

                result.affinity_status = affinity_res["status"]
                result.affinity_note = affinity_res["note"]
                result.is_vpn = affinity_res["is_vpn"]
                result.is_cdn = affinity_res.get("is_cdn", False)
                result.confidence = affinity_res.get("confidence", "NONE")
                result.resolved_ips = affinity_res.get("real_ips", [])

                result.status = affinity_res["status"]
                result.subnet_match_type = result.status
                result.subnet_match_details = affinity_res["note"]
                result.is_from_this_subnet = {"DIRECT_MATCH": True, "DNS_MISMATCH": False}.get(result.status)

            # Step 6: Risk Evaluation
            result.risk = self.risk_engine.evaluate(
                ip=ip,
                sni=result.discovered_domain,
                port_443_open=result.port_443_open,
                port_80_open=result.port_80_open,
                tls_version=result.tls_version,
                alpn=result.alpn,
                asn=network_info.asn,
                asn_org=network_info.asn_org,
                is_hosting=network_info.is_hosting,
                hosting_risk_factor=network_info.hosting_risk_factor,
                ptr=network_info.ptr,
                ptr_vps_leak=network_info.ptr_vps_leak,
                cert_matches_sni=result.cert_matches_sni,
                handshake_rtt_ms=result.handshake_rtt_ms,
                tcp_rtt_ms=result.tcp_rtt_ms,
                http_status=result.http_status_443,
                port_80_redirects=result.port_80_redirects,
                is_from_this_subnet=result.is_from_this_subnet,
            )

            return result

    async def _buffer_vpn_record(self, result: ScanResult):
        """Save a TLS heuristic match in the candidate history."""
        async with self._db_lock:
            record = {
                "ip": result.ip,
                "port": result.port,
                "tls_version": result.tls_version,
                "checks": [
                    {
                        "domain": result.discovered_domain,
                        "check": {
                            "is_candidate": True,
                            "real_ips": result.resolved_ips,
                            "confidence": result.confidence,
                        }
                    }
                ]
            }
            self._db_buffer.append(record)
        if len(self._db_buffer) >= 5:
            await self.flush_db()

    async def flush_db(self):
        """Flush any pending VPN records to database."""
        async with self._db_lock:
            if not self._db_buffer:
                return
            write_task = asyncio.create_task(asyncio.to_thread(self.db.save_vpn_batch, list(self._db_buffer)))
            try:
                await asyncio.shield(write_task)
            except asyncio.CancelledError:
                await write_task
                self._db_buffer.clear()
                raise
            self._db_buffer.clear()

    async def _probe_tcp_connect(self, ip: str, port: int) -> Tuple[bool, Optional[float], str]:
        """Test simple TCP connect and measure SYN/ACK latency."""
        t0 = time.perf_counter()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=min(self.timeout, 2.5)
            )
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return True, rtt_ms, "OPEN"
        except ConnectionRefusedError:
            return False, None, "REFUSED"
        except asyncio.TimeoutError:
            return False, None, "TIMEOUT"
        except OSError:
            return False, None, "ERROR"
        finally:
            await _close_writer_quietly(writer)

    async def _probe_port_80(self, ip: str, port: int) -> Tuple[bool, Optional[int], bool, Optional[str], Optional[str], Optional[str]]:
        """Check port 80 for HTTP status, HTTPS redirect, Server banner, and HTML title."""
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=min(self.timeout, 2.0)
            )
            req = f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
            writer.write(req.encode("ascii"))
            await writer.drain()

            raw_resp = await asyncio.wait_for(reader.read(2048), timeout=1.5)
            resp_text = raw_resp.decode("utf-8", errors="ignore")
            status_code = None
            status_match = re.search(r"HTTP/\d\.\d\s+(\d{3})", resp_text)
            if status_match:
                status_code = int(status_match.group(1))

            redirect_url = None
            loc_match = re.search(r"^Location:\s*([^\r\n]+)", resp_text, re.IGNORECASE | re.MULTILINE)
            if loc_match:
                redirect_url = loc_match.group(1).strip()

            server_hdr = None
            srv_match = re.search(r"^Server:\s*([^\r\n]+)", resp_text, re.IGNORECASE | re.MULTILINE)
            if srv_match:
                server_hdr = srv_match.group(1).strip().split("/")[0].split(" ")[0][:24]

            title_text = None
            ttl_match = re.search(r"<title[^>]*>(.*?)</title>", resp_text, re.IGNORECASE | re.DOTALL)
            if ttl_match:
                clean_title = re.sub(r"\s+", " ", ttl_match.group(1)).strip()
                if clean_title and not clean_title.startswith("301 ") and not clean_title.startswith("308 "):
                    title_text = clean_title[:36]

            redirects = bool(
                status_code in (301, 302, 307, 308) and
                redirect_url and redirect_url.lower().startswith("https://")
            )
            return True, status_code, redirects, redirect_url, server_hdr, title_text
        except Exception:
            return writer is not None, None, False, None, None, None
        finally:
            await _close_writer_quietly(writer)

    async def _probe_tls(self, ip: str, port: int, sni: Optional[str], probe_timeout: Optional[float] = None) -> dict:
        """Perform TLS handshake with or without SNI, and extract cert info."""
        data = {
            "version": None,
            "alpn": None,
            "cipher": None,
            "cn": None,
            "raw_cn": None,
            "sans": [],
            "cert_ips": [],
            "issuer": None,
            "is_self_signed": False,
            "is_no_sni_stub": False,
            "handshake_rtt_ms": None,
            "http_status": None,
            "http_server": None,
            "error": None,
        }

        t0 = time.perf_counter()
        writer = None
        eff_timeout = probe_timeout if probe_timeout is not None else self.timeout
        try:
            # Connect with requested SNI (None for ClientHello default fallback)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=self._tls_context, server_hostname=sni or ""),
                timeout=eff_timeout
            )
            data["handshake_rtt_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj:
                data["version"] = ssl_obj.version()
                cipher_tuple = ssl_obj.cipher()
                data["cipher"] = cipher_tuple[0] if cipher_tuple else None
                try:
                    data["alpn"] = ssl_obj.selected_alpn_protocol()
                except Exception:
                    data["alpn"] = None

                der_cert = ssl_obj.getpeercert(binary_form=True)
                if der_cert:
                    parsed_cert = parse_der_certificate(der_cert)
                    data["cn"] = parsed_cert.get("cn")
                    data["raw_cn"] = parsed_cert.get("raw_cn")
                    data["sans"] = parsed_cert.get("sans", [])
                    data["dns_names"] = parsed_cert.get("dns_names", [])
                    data["cert_ips"] = parsed_cert.get("cert_ips", [])
                    data["issuer"] = parsed_cert.get("issuer")
                    data["is_self_signed"] = parsed_cert.get("is_self_signed", False)
                    data["is_no_sni_stub"] = parsed_cert.get("is_no_sni_stub", False)

        except ssl.SSLError as e:
            data["error"] = f"SSL Error: {e}"
            data["version"] = "SSL_ERROR"
        except asyncio.TimeoutError:
            data["error"] = "TLS Handshake Timeout"
            data["version"] = "TIMEOUT"
        except ConnectionRefusedError:
            data["error"] = "Connection Refused (RST)"
            data["version"] = "CLOSED"
        except (ConnectionResetError, BrokenPipeError, OSError) as e:
            data["error"] = f"TCP Reset ({type(e).__name__})"
            data["version"] = "TCP_RST"
        except Exception as e:
            data["error"] = str(e) or type(e).__name__
            data["version"] = "FAILED"
        finally:
            await _close_writer_quietly(writer)

        return data

    @staticmethod
    def expand_targets(target_spec: str) -> List[str]:
        """Expand one IP, hostname, CIDR, or ASN within the shared scan limit."""
        target_spec = target_spec.strip()
        if not target_spec:
            return []
        clean_asn = target_spec.upper().removeprefix("AS")
        if clean_asn.isascii() and clean_asn.isdecimal() and len(clean_asn) <= 10:
            if not 1 <= int(clean_asn) <= 4294967295:
                return []
            _, prefixes = fetch_asn_prefixes(clean_asn)
        elif "/" in target_spec:
            prefixes = [target_spec]
        else:
            try:
                return [str(ipaddress.ip_address(target_spec))]
            except ValueError:
                try:
                    addresses = socket.gethostbyname_ex(target_spec)[2]
                    if len(addresses) <= MAX_SCAN_TARGETS:
                        return list(dict.fromkeys(addresses))
                except (OSError, UnicodeError):
                    logger.debug("Не удалось разрешить имя %s", target_spec)
                return []

        addresses = {}
        try:
            for prefix in prefixes:
                network = ipaddress.ip_network(prefix, strict=False)
                if network.num_addresses > MAX_SCAN_TARGETS:
                    raise ValueError(f"Лимит целей — {MAX_SCAN_TARGETS}.")
                for address in network.hosts():
                    addresses[str(address)] = None
                    if len(addresses) > MAX_SCAN_TARGETS:
                        raise ValueError(f"Лимит целей — {MAX_SCAN_TARGETS}.")
        except ValueError as exc:
            logger.error("Не удалось развернуть цели: %s", exc)
            return []
        return list(addresses)

    async def scan_subnet_generator(
        self,
        targets: List[str],
        sni: Optional[str] = None,
        ports: Optional[List[int]] = None,
        delay: float = 0.0,
        shuffle: bool = False,
        on_progress: Optional[Callable[[int, int, ScanResult], None]] = None,
    ) -> AsyncGenerator[ScanResult, None]:
        """Yield completed probes using a bounded set of cancellable tasks."""
        scan_ports = ports or [DEFAULT_HTTPS_PORT]
        total = len(targets) * len(scan_ports)
        if total > MAX_SCAN_TARGETS:
            raise ValueError(f"Лимит целей — {MAX_SCAN_TARGETS}.")
        install_proactor_noise_filter()
        items = product(targets, scan_ports)
        if shuffle:
            shuffled = list(items)
            random.shuffle(shuffled)
            items = iter(shuffled)

        async def worker(ip: str, port: int) -> ScanResult:
            if delay > 0:
                await asyncio.sleep(delay * random.uniform(0.7, 1.3))
            return await self.scan_single_ip(ip, sni=sni, https_port=port)

        tasks = {asyncio.create_task(worker(ip, port)) for ip, port in islice(items, self.concurrency)}
        completed = 0
        try:
            while tasks:
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    tasks.remove(task)
                    result = task.result()
                    if result.risk and result.risk.is_reality_candidate:
                        await self._buffer_vpn_record(result)
                    completed += 1
                    if on_progress:
                        on_progress(completed, total, result)
                    yield result
                tasks.update(asyncio.create_task(worker(ip, port)) for ip, port in islice(items, len(done)))
        finally:
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            await self.flush_db()
