"""Collect verified TLS observations or interpret a saved report."""

import math
from decimal import Decimal

from .local_tls import service_report


def _milliseconds(value):
    if type(value) not in (int, float) or value < 0 or (isinstance(value, float) and not math.isfinite(value)):
        return None
    return value


def handshake_relay(tcp, handshake):
    if tcp is None or tcp <= 0 or handshake is None:
        return False
    tcp_ms, tls_ms = Decimal(str(tcp)), Decimal(str(handshake))
    return tls_ms > Decimal("2.2") * tcp_ms and tls_ms - tcp_ms > 20


def analyze_tls(sections):
    service = sections.get("Service") or sections.get("Localhost") or {}
    tls = sections.get("TLS", {})
    version = tls.get("TLS version") or tls.get("Version")
    tcp = _milliseconds(tls.get("TCP connect (ms)"))
    handshake = _milliseconds(tls.get("TLS handshake (ms)"))
    delta = None
    indicators = []
    trailing_app_data = tls.get("trailing_app_data") is True
    if trailing_app_data:
        indicators.append("Trailing application data after TLS close_notify was observed.")
    error = service.get("Error")
    self_signed = tls.get("self_signed")
    names = tls.get("DNS SAN")
    domains = None
    if isinstance(names, list) and all(isinstance(n, str) for n in names):
        domains = ", ".join(dict.fromkeys(names))
    elevated = False
    if error:
        verdict = "TLS CHECK FAILED"
        indicators.append(str(error))
        if tls.get("Chain and hostname") == "Unverified retry":
            indicators.append("Certificate and timings are from a separate unverified TLS connection.")
        if service.get("Observation error"):
            indicators.append(f"Observation failed: {service['Observation error']}")
    elif not version:
        verdict = "NO OBSERVATION"
        indicators.append("No completed TLS handshake was recorded.")
    elif tls.get("Chain and hostname") == "Verified":
        verdict = "TLS VERIFIED"
        indicators.append("The certificate chain and requested identity passed verification.")
    else:
        verdict = "TLS OBSERVED"
        indicators.append("The record does not confirm both chain and hostname verification.")
    if version and not error and tcp is not None and handshake is not None:
        delta = round(handshake - tcp, 3)
        elevated = handshake_relay(tcp, handshake)
        if elevated:
            indicators.append("Elevated TLS handshake time relative to TCP connect.")
    if service.get("Verification code") == 18:
        # OpenSSL X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
        classification = "SELF-SIGNED TLS"
        indicators.append("Reported by the TLS verifier. The leaf signature was not independently checked.")
    elif service.get("Verification code") is not None:
        classification = "TLS CHECK FAILED"
    elif error:
        classification = "NO TLS / CLOSED"
    elif version and self_signed is True:
        classification = "SELF-SIGNED TLS"
    else:
        classification = verdict
    indicators.append("These observations cannot identify VLESS, a proxy or its upstream.")
    return {
        "Verdict": verdict,
        "Classification": classification,
        "Cert Domain": domains or tls.get("CN") or None,
        "trailing_app_data": trailing_app_data,
        "self_signed": self_signed,
        "elevated_tls_overhead": elevated,
        "Source": service.get("Source", "Saved report"),
        "Checked UTC": service.get("Checked UTC"),
        "Requested identity": service.get("Server name") or tls.get("Sent SNI"),
        "Certificate names": tls.get("SAN") or tls.get("Certificate CN"),
        "Peer IP": tls.get("Peer IP"),
        "Trust": service.get("Trust"),
        "TLS": version, "ALPN": tls.get("ALPN"), "Key exchange": tls.get("Key exchange"),
        "TCP RTT (ms)": tcp, "TLS RTT (ms)": handshake, "Handshake overhead (ms)": delta,
        "Indicators": indicators,
    }


def detect(target, port, sni, offline, cafile, timeout):
    try:
        sections = service_report(target, port, cafile, timeout, offline, sni, tls13=True, observe_mismatch=True)
    except FileNotFoundError:
        if not offline:
            raise
        sections = {"Service": {"Source": "Cache miss", "Server name": sni or target}}
    return analyze_tls(sections)
