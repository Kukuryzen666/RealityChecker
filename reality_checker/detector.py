"""Collect verified TLS observations or interpret a saved report."""

import math

from .local_tls import service_report


def _milliseconds(value):
    if type(value) not in (int, float) or value < 0 or (isinstance(value, float) and not math.isfinite(value)):
        return None
    return value


def analyze_tls(sections):
    service = sections.get("Service") or sections.get("Localhost") or {}
    tls = sections.get("TLS", {})
    version = tls.get("TLS version") or tls.get("Version")
    tcp = _milliseconds(tls.get("TCP connect (ms)"))
    handshake = _milliseconds(tls.get("TLS handshake (ms)"))
    delta = None
    indicators = []
    error = service.get("Error")
    if error:
        verdict = "TLS CHECK FAILED"
        indicators.append(str(error))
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
        if (tcp > 0 and handshake > 2.2 * tcp) or handshake - tcp > 25:
            indicators.append("Elevated TLS handshake time relative to TCP connect.")
    indicators.append("These observations cannot identify VLESS, a proxy or its upstream.")
    return {
        "Verdict": verdict,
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
        sections = service_report(target, port, cafile, timeout, offline, sni, tls13=True)
    except FileNotFoundError:
        if not offline:
            raise
        sections = {"Service": {"Source": "Cache miss", "Server name": sni or target}}
    return analyze_tls(sections)
