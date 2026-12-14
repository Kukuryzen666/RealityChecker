import json
import os
from ipaddress import ip_address, ip_network
from pathlib import Path


def database_path(value=None):
    return Path(value or os.environ.get("REALITY_SNI_DB") or "./sni_database")


def candidates(path, country=None, asn=None, limit=30):
    return [row["domain"] for row in candidate_details(path, country, asn, limit)]


def _affinity(row, target, subnet):
    addresses = [row.get("ip")]
    for field in ("ipv4", "ipv6"):
        values = row.get(field)
        if isinstance(values, list):
            addresses.extend(values)
    nearby = False
    for value in addresses:
        if not isinstance(value, str):
            continue
        try:
            address = ip_address(value)
        except ValueError:
            continue
        if address == target:
            return "IP"
        if subnet and address in subnet:
            nearby = True
    return "/24" if nearby else None


def candidate_details(path, country=None, asn=None, limit=30, *, target=None):
    root = database_path(path)
    records = json.loads((root / "sni_verified_full.json").read_text(encoding="utf-8-sig"))
    if not isinstance(records, list):
        raise ValueError("Invalid verified SNI database")
    records = [r for r in records if isinstance(r, dict) and isinstance(r.get("domain"), str)]
    affinity = {}
    if target is not None:
        target = ip_address(target)
        subnet = ip_network(f"{target}/24", strict=False) if target.version == 4 else None
        for row in records:
            match = _affinity(row, target, subnet)
            domain = row["domain"].strip().lower().rstrip(".")
            if match and (match == "IP" or domain not in affinity):
                affinity[domain] = match
    direct = [row for row in records if row.get("hosting_type") == "direct"]
    country = country.upper() if isinstance(country, str) else None
    same = [r for r in direct if country and isinstance(r.get("country_code"), str)
            and r["country_code"].upper() == country
            and asn is not None and r.get("asn") == asn]
    national = [r for r in direct if country and isinstance(r.get("country_code"), str)
                and r["country_code"].upper() == country]
    selected = []
    for row in same + national:
        domain = row["domain"].strip().lower().rstrip(".")
        if domain and domain not in affinity and domain not in selected:
            selected.append(domain)
    gold_path = root / "sni_direct_gold.txt"
    if len(selected) < limit and gold_path.is_file():
        gold = gold_path.read_text(encoding="utf-8-sig")
        for line in gold.splitlines():
            domain = line.strip().lower().rstrip(".")
            if domain and not domain.startswith("#") and domain not in affinity and domain not in selected:
                selected.append(domain)
                if len(selected) >= limit:
                    break
    fields = ("org", "asn", "country_code", "hosting_type", "rtt_ms", "reliability_score")
    lookup = {r["domain"].strip().lower().rstrip("."): r for r in records}
    if target is not None and len(selected) < limit:
        for name, row in lookup.items():
            if name and name not in affinity and name not in selected and row.get("hosting_type") in ("direct", "cdn"):
                selected.append(name)
                if len(selected) >= limit:
                    break
    local = sorted(affinity, key=lambda name: affinity[name] != "IP")[:limit]
    return [{"domain": name, **{k: lookup.get(name, {}).get(k) for k in fields},
             **({"affinity": affinity[name]} if name in affinity else {})}
            for name in local + selected[:limit]]
