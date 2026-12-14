import asyncio
import json
import math
import os
import re
import shutil
import sys
from ipaddress import ip_address
from pathlib import Path
from tempfile import NamedTemporaryFile


def coordinates(lat, lon):
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError("Invalid latitude or longitude")
    return lat, lon


def calibration(values=None):
    path = Path.home() / ".reality" / "calibration.json"
    if values is None:
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid calibration profile")
        values = [data.get(k) for k in ("latitude", "longitude", "baseline_ms")]
    elif len(values) != 3:
        raise ValueError("Expected LAT LON BASELINE_MS")
    else:
        return save_json(path, profile(*values))
    return profile(*values)


def profile(lat, lon, baseline):
    if not all(type(v) in (float, int) and math.isfinite(v) for v in (lat, lon, baseline)) or baseline < 0:
        raise ValueError("Expected finite coordinates and a nonnegative baseline")
    coordinates(lat, lon)
    return dict(latitude=lat, longitude=lon, baseline_ms=baseline)


def save_json(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temp = Path(file.name)
    try:
        temp.write_text(json.dumps(data), encoding="utf-8")
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    return data


def distance_km(origin, claimed):
    a, b = map(math.radians, origin)
    c, d = map(math.radians, claimed)
    h = math.sin((a-c)/2)**2 + math.cos(a)*math.cos(c)*math.sin((b-d)/2)**2
    return 12742 * math.asin(math.sqrt(min(1, h)))


def trace_command(target):
    address = str(ip_address(target))
    if sys.platform == "win32":
        return ["tracert", "-d", "-h", "20", "-w", "1000", address]
    program = shutil.which("traceroute")
    if program:
        if sys.platform.startswith("linux"):
            mode = ["-I"] if os.geteuid() == 0 else []
            return [program, "-n", *mode, "-w", "0.5", "-q", "1", "-m", "16", address]
        return [program, "-n", "-w", "1", "-q", "1", "-m", "20", address]
    program = shutil.which("tracepath")
    return [program, "-n", address] if program else None


async def live_trace(target):
    command = trace_command(target)
    if not command:
        return ""
    try:
        process = await asyncio.create_subprocess_exec(
            *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            output, _ = await asyncio.wait_for(process.communicate(), timeout=15)
        finally:
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
    except (OSError, asyncio.TimeoutError, NotImplementedError):
        return ""
    if process.returncode:
        return ""
    return output.decode("oem" if sys.platform == "win32" else "utf-8", errors="replace")


def trace_error(trace):
    match = re.search(r"(?:Transmit error:\s*code|Ошибка передачи[.:]?\s*код)\s+(\d{1,10})", trace, re.I)
    return f"Transmit error: code {match[1]}" if match else None


def trace_measurement(trace, target):
    """Return minimum RTT and whether it came from a transit hop."""
    target = ip_address(target)
    destination = transit = None
    last_hop = 0
    for line in trace.splitlines():
        hop = re.match(r"^\s*([0-9]{1,3}):?\s+", line)
        if not hop or not 1 <= (number := int(hop[1])) <= 255:
            continue
        addresses = set()
        for token in line.split()[1:]:
            try:
                addresses.add(ip_address(token.strip("[]()")))
            except ValueError:
                continue
        if not addresses:
            continue
        samples = re.findall(r"(?<!\S)(\d+(?:[.,]\d+)?)\s*(?:ms|мс)\b", line)
        values = (float(sample.replace(",", ".")) for sample in samples)
        minimum = min(filter(math.isfinite, values), default=None)
        if minimum is None:
            continue
        if addresses == {target}:
            destination = minimum if destination is None else min(destination, minimum)
        elif target not in addresses and number >= last_hop:
            transit = minimum if number > last_hop else min(transit, minimum)
            last_hop = number
    if destination is not None:
        return destination, False
    return transit, transit is not None


def trace_rtt(trace, target):
    return trace_measurement(trace, target)[0]


def assess(profile, claimed, rtt):
    if not profile or rtt is None:
        return {"Location check": "Insufficient evidence"}
    baseline = round(rtt - profile["baseline_ms"], 3)
    if not claimed:
        return {"Location check": "Insufficient evidence", "Above baseline (ms)": baseline}
    distance = distance_km((profile["latitude"], profile["longitude"]), claimed)
    floor = distance / 100
    return {
        "Claimed coordinates": f"{claimed[0]}, {claimed[1]}",
        "Distance (km)": round(distance, 2),
        "Fiber floor (ms)": round(floor, 3),
        "RTT minus floor (ms)": round(rtt - floor, 3),
        "Above baseline (ms)": baseline,
        "Location check": "Below fiber estimate" if rtt < floor else "Consistent with fiber estimate",
    }
