import json
import re
import time
import urllib.request
from http.client import HTTPException
from ipaddress import ip_address, ip_network, summarize_address_range
from pathlib import Path

from .geo_traceroute import save_json


CACHE_TTL = 24 * 60 * 60


def registrant(data):
    for entity in data.get("entities") or []:
        if not isinstance(entity, dict) or "registrant" not in (entity.get("roles") or []):
            continue
        card = entity.get("vcardArray")
        if not isinstance(card, list) or len(card) != 2 or not isinstance(card[1], list):
            continue
        for field in ("org", "fn"):
            for entry in card[1]:
                if isinstance(entry, list) and len(entry) >= 4 and entry[0] == field:
                    value = entry[3]
                    if isinstance(value, list) and value:
                        value = value[0]
                    if isinstance(value, str) and value.strip():
                        return value.strip()


def parse_rdap(data, target):
    if not isinstance(data, dict) or "errorCode" in data:
        raise ValueError("Invalid RDAP network response")
    network = ip_network(target, strict=False)
    start = ip_address(data.get("startAddress"))
    end = ip_address(data.get("endAddress"))
    if (start.version != network.version or end.version != network.version
            or start > network.network_address or end < network.broadcast_address):
        raise ValueError("Registration does not cover target")
    origins = data.get("arin_originas0_originautnums") or []
    country = data.get("country")
    return {
        "RDAP": "Saved response",
        "Registrant": registrant(data),
        "Network name": data.get("name") if isinstance(data.get("name"), str) else None,
        "Registered CIDR": ", ".join(map(str, summarize_address_range(start, end))),
        "Registration country": country.upper() if isinstance(country, str) and re.fullmatch("[a-zA-Z]{2}", country) else None,
        "Registered origin ASN": ", ".join(f"AS{n}" for n in origins if type(n) is int and 0 < n < 2**32) or None,
    }


def saved_registration(path, target):
    try:
        return parse_rdap(json.loads(path.read_text(encoding="utf-8-sig")), target)
    except (OSError, ValueError, TypeError, RecursionError):
        return {"RDAP": "Unavailable"}


def registration(target, offline=False):
    ip = ip_address(target)
    cache = Path.home() / ".reality" / f"rdap-{ip.packed.hex()}.json"
    try:
        if 0 <= time.time() - cache.stat().st_mtime < CACHE_TTL:
            fields = saved_registration(cache, ip)
            if fields["RDAP"] != "Unavailable":
                return {**fields, "RDAP": "Cached"}
    except OSError:
        pass
    if offline or ip.is_loopback or (ip.version == 6 and ip.scope_id):
        return {"RDAP": "Unavailable"}
    request = urllib.request.Request(
        f"https://rdap.org/ip/{ip}",
        headers={"User-Agent": "Reality", "Accept": "application/rdap+json, application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            data = json.loads(response.read(4 * 1024 * 1024))
        fields = parse_rdap(data, ip)
    except (OSError, HTTPException, ValueError, TypeError, RecursionError):
        return {"RDAP": "Unavailable"}
    try:
        save_json(cache, data)
    except OSError:
        pass
    return {**fields, "RDAP": "Live"}
