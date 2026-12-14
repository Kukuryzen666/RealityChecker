from .local_tls import compatible_tls, dns_identity


def export_reality(sections, server, client):
    probes = sections.get("SNI candidates", {}).get("Matches", [])
    service = sections.get("Service") or sections.get("Localhost") or {}
    tls = sections.get("TLS", {})
    choices = [r for r in probes if r["Scope"] == "External"]
    if not service.get("Error") and service.get("Server name"):
        choices.append({**tls, "Server name": service["Server name"], "Port": service["Port"]})
    choices.extend(r for r in probes if r["Scope"] != "External")
    for row in choices:
        if compatible_tls(row) and row.get("Chain and hostname") == "Verified":
            try:
                name = dns_identity(row["Server name"])
            except ValueError:
                continue
            return snippets(name, row["Port"], server, client)
    for row in sections.get("Matches", []):
        if compatible_tls(row):
            try:
                name = dns_identity(row["Server name"])
            except ValueError:
                continue
            return snippets(name, sections["Batch"]["Port"], server, client)
    return {"Status": "No verified DNS name with TLS 1.3 and h2"}


def snippets(name, port, server, client):
    result = {}
    if server:
        result["Xray-core · server"] = {
            "security": "reality",
            "realitySettings": {"dest": f"{name}:{port}", "serverNames": [name]},
        }
        result["sing-box · server"] = {
            "tls": {"enabled": True, "reality": {
                "enabled": True, "handshake": {"server": name, "server_port": port},
            }},
        }
    if client:
        result["Xray-core · client"] = {
            "security": "reality", "realitySettings": {"serverName": name},
        }
        result["sing-box · client"] = {
            "tls": {"enabled": True, "server_name": name, "reality": {"enabled": True}},
        }
    return result
