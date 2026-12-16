"""Translate a scan observation into one unified verdict row.

The same vocabulary feeds the CLI table, the Web Dashboard badges and the
HTML-report filters (see ``reality_checker.ui.tokens.STATUS_LABELS``).
"""

from __future__ import annotations

from dataclasses import dataclass

from reality_checker.ui.tokens import status_meta


@dataclass(frozen=True)
class HostVerdict:
    """A presentation-level verdict for one scanned host."""

    glyph_key: str
    role: str
    label: str
    domain: str
    reason: str
    key: str = "unknown"


_FAILURE_STATES = ("TIMEOUT", "CLOSED", "SSL_ERROR", "NO_CERT", "FAILED", "TCP_RST")


def _verdict(
    key: str,
    *,
    domain: str = "",
    reason: str = "",
) -> HostVerdict:
    meta = status_meta(key)
    return HostVerdict(
        glyph_key=meta["glyph"],
        role=meta["role"],
        label=meta["label"],
        domain=domain,
        reason=reason,
        key=key,
    )


def classify_result(result) -> HostVerdict:
    """Build a :class:`HostVerdict` from a scanner ``ScanResult``."""

    if not getattr(result, "port_443_open", False):
        if getattr(result, "port_80_open", False):
            return _verdict(
                "http_only",
                domain=getattr(result, "discovered_domain", "") or "HTTP 80",
                reason=getattr(result, "subnet_match_details", ""),
            )
        return _verdict("offline", reason=getattr(result, "subnet_match_details", ""))

    tls_version = getattr(result, "tls_version", None)
    match_type = getattr(result, "subnet_match_type", "")

    if not tls_version or tls_version in _FAILURE_STATES:
        if match_type == "HTTP_DEVICE":
            return _verdict(
                "device",
                domain=getattr(result, "discovered_domain", ""),
                reason=getattr(result, "subnet_match_details", ""),
            )
        if match_type == "SNI_REQUIRED":
            return _verdict(
                "sni_required",
                domain=getattr(result, "discovered_domain", ""),
                reason=getattr(result, "subnet_match_details", ""),
            )
        if match_type == "TCP_RST":
            return _verdict(
                "tcp_reset",
                domain=getattr(result, "discovered_domain", ""),
                reason=getattr(result, "subnet_match_details", ""),
            )
        if match_type == "TLS_ERROR":
            return _verdict(
                "tls_error",
                domain=getattr(result, "discovered_domain", ""),
                reason=getattr(result, "subnet_match_details", ""),
            )
        return _verdict(
            "sni_failed",
            domain=getattr(result, "discovered_domain", ""),
            reason=getattr(result, "subnet_match_details", ""),
        )

    if getattr(result, "is_from_this_subnet", None) is False:
        return _verdict(
            "mismatch",
            domain=getattr(result, "discovered_domain", ""),
            reason=getattr(result, "subnet_match_details", ""),
        )
    if match_type in ("SUBNET_MATCH_24", "SUBNET_MATCH_16", "ASN_MATCH"):
        return _verdict(
            "prefix",
            domain=getattr(result, "discovered_domain", ""),
            reason=getattr(result, "subnet_match_details", ""),
        )
    if match_type == "IP_CERT_MATCH":
        return _verdict(
            "ip_cert",
            domain=getattr(result, "discovered_domain", ""),
            reason=getattr(result, "subnet_match_details", ""),
        )
    if getattr(result, "is_cdn", False):
        return _verdict(
            "cdn",
            domain=getattr(result, "discovered_domain", ""),
            reason=getattr(result, "subnet_match_details", ""),
        )
    if getattr(result, "is_from_this_subnet", None) is True:
        return _verdict(
            "native",
            domain=getattr(result, "discovered_domain", ""),
            reason=getattr(result, "subnet_match_details", ""),
        )
    if match_type == "NO_SNI_STUB":
        return _verdict(
            "no_sni_stub",
            domain="Заглушка (No-SNI)",
            reason=getattr(result, "subnet_match_details", ""),
        )
    if match_type == "NO_DOMAIN":
        if getattr(result, "status", "") == "SELF_SIGNED_CERT":
            label = getattr(result, "discovered_domain", "Без домена")
            if label == "Без домена":
                label = getattr(result, "cert_issuer", "") or "self-signed"
            return _verdict(
                "self_signed",
                domain=label,
                reason=getattr(result, "subnet_match_details", ""),
            )
        return _verdict(
            "panel",
            domain=getattr(result, "cert_issuer", "") or "самоподписанный",
            reason=getattr(result, "subnet_match_details", ""),
        )
    if match_type == "DNS_UNRESOLVED":
        domain = getattr(result, "discovered_domain", "")
        return _verdict(
            "dns_unresolved",
            domain=domain,
            reason=f"Домен '{domain}' не резолвится в публичном DNS.",
        )
    if not getattr(result, "discovered_domain", ""):
        return _verdict(
            "no_domain",
            reason=getattr(result, "subnet_match_details", ""),
        )
    return _verdict(
        "unknown",
        domain=getattr(result, "discovered_domain", ""),
        reason=getattr(result, "subnet_match_details", ""),
    )


def metric_role(key, value):
    if value is None:
        return "muted"
    if key == "Status" and isinstance(value, int):
        if 200 <= value < 300:
            return "ok"
        if 300 <= value < 400:
            return "info"
        if 400 <= value < 500:
            return "warn"
        return "bad"
    if key in ("TCP RTT (ms)", "TLS RTT (ms)", "Connect RTT (ms)", "Base RTT", "Measured RTT (ms)"):
        if isinstance(value, (float, int)):
            return "bad" if value >= 150 else "warn" if value >= 60 else "ok"
    if key in ("Error", "Trace error", "Failed", "Incompatible") and value:
        return "bad"
    if key == "Matched" and value:
        return "ok"
    if value == "TLS VERIFIED":
        return "ok"
    if value in ("NO OBSERVATION", "TLS OBSERVED", "Self-Signed", "Untrusted CA", "Subscription Candidate"):
        return "warn"
    if value is False or value in (
        "TLS CHECK FAILED", "Failed", "Incompatible", "Unavailable",
        "Below fiber estimate", "Cert Mismatch", "Unreachable", "Invalid",
    ):
        return "bad"
    if value in ("cdn", "Cached", "Saved response", "Saved output", "Insufficient evidence", "Template"):
        return "warn"
    if value is True or value in ("Matched", "Verified", "direct", "TLSv1.3", "h2", "X25519", "Consistent with fiber estimate"):
        return "ok"
    if key == "Key Exchange" and value:
        return "ok" if ("X25519" in str(value).upper() or "MLKEM" in str(value).upper()) else ""
    if key in ("TLS", "ALPN"):
        return "bad"
    if value == "Asset":
        return "muted"
    if value == "API Endpoint":
        return "accent"
    return "accent" if key in (
        "Host", "Target", "Peer IP", "SNI", "Domain", "ASN", "Network",
        "Path", "Host:Port", "Normalized URL", "Remark", "Profile title",
        "Token entropy", "URL / Path",
    ) else ""
