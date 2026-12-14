import math
from ipaddress import ip_address, ip_network

from .geo_traceroute import assess, trace_measurement


def build_dossier(target, report, profile=None, claimed=None, trace=None):
    subnet = "/" in target
    network = ip_network(target, strict=False)
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError("Expected a Reality JSON export with results")
    hosts = {}
    for row in report["results"]:
        if not isinstance(row, dict) or not isinstance(row.get("ip"), str):
            raise ValueError("Invalid result IP")
        ip = ip_address(row["ip"])
        if ip in network:
            if any(not isinstance(row.get(k, {}), dict) for k in ("network", "received", "sent", "latency")):
                raise ValueError(f"Invalid record for {ip}")
            hosts[ip] = row
    if not hosts:
        raise ValueError("No matching observations in export")
    if subnet:
        if trace is not None or claimed:
            raise ValueError("Location checks require a single IP")
        replies = [r.get("received", {}) for r in hosts.values()]
        return {
            "Reality": {"Target": str(network), "Status": "Recorded observations"},
            "Network": {"ASNs": ", ".join(sorted({str(r["network"]["asn"]) for r in hosts.values()
                                                   if r.get("network", {}).get("asn")}))},
            "Subnet": {
                "Addresses": network.num_addresses,
                "Observed": len(hosts),
                "TCP or TLS response": sum(bool(r.get("port_80_open") or r.get("port_443_open")
                                                or r.get("tls_version") or r.get("http_status_80")) for r in replies),
                "TLS observed": sum(bool(r.get("tls_version")) for r in replies),
                "HTTP/2 observed": sum(r.get("alpn") == "h2" for r in replies),
            },
            "Summary": {"Coverage": "Latest entry per recorded IP. Missing addresses are unverified."},
        }

    ip, row = next(iter(hosts.items()))
    net, rx = row.get("network", {}), row.get("received", {})
    tcp = row.get("latency", {}).get("tcp_rtt_ms")
    if type(tcp) not in (int, float) or not math.isfinite(tcp) or tcp < 0:
        tcp = None
    rtt, last_hop = trace_measurement(trace, ip) if trace is not None else (tcp, False)
    ports = [str(p) for p in (80, 443) if rx.get(f"port_{p}_open") is True
             or rx.get(f"http_status_{p}") or (p == 443 and rx.get("tls_version"))]
    return {
        "Reality": {"Target": str(ip), "Status": "TLS observed" if rx.get("tls_version") else "TLS unverified"},
        "Network": {"ASN": net.get("asn"), "Organization": net.get("org"), "BGP prefix": net.get("prefix"),
                    "RIR": net.get("rir"), "Type": "Hosting" if net.get("hosting") else net.get("type")},
        "Location": {"Country": net.get("country"), "City": net.get("city"),
                     "Trace min (ms)" if trace is not None else "TCP RTT (ms)": rtt,
                     **({"Trace": "Saved output (last hop)"} if last_hop else {}),
                     **assess(profile, claimed, None if last_hop else rtt)},
        "TLS": {"Version": rx.get("tls_version"), "ALPN": rx.get("alpn"), "Cipher": rx.get("cipher"),
                "Key exchange": rx.get("key_exchange"), "Chain valid": rx.get("chain_valid"),
                "Sent SNI": row.get("sent", {}).get("sni"), "Certificate CN": rx.get("cert_cn")},
        "Recorded services": {"Open TCP": ", ".join(ports), "HTTP": rx.get("http_server_80"),
                              "HTTPS": rx.get("http_server_443")},
        "Summary": {"Verification": "RTT alone cannot establish physical location.",
                    "Next step": "Verify missing TLS and location details against operator records."},
    }


def render_dossier(sections):
    lines = []
    for title, fields in sections.items():
        lines.append(f"[{title}]")
        for label, value in fields.items():
            clean = "".join(c if c.isprintable() else " " for c in str(value))
            lines.append(f"  {label:<23} {clean if value is not None and clean else 'Unavailable'}")
        lines.append("")
    return "\n".join(lines).rstrip()
