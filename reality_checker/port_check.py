import asyncio
import os
import re
import ssl
import subprocess
import sys
from pathlib import Path

from .batch import collect_results
from .config import COMMON_PORTS


DEFAULT_PORTS = (22, 80, 443, 8080, 8443)
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


def parse_ports(value):
    if value.strip().lower() == "all":
        return tuple(range(1, 65536))
    ports = []
    for token in value.split(","):
        item = token.strip().lower()
        if item == "common":
            group = COMMON_PORTS
        else:
            match = re.fullmatch(r"([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?", item)
            if not match:
                raise ValueError("Expected a TCP port, range or common")
            first, last = int(match[1]), int(match[2] or match[1])
            if not 1 <= first <= last <= 65535:
                raise ValueError("Expected ascending TCP ports in 1..65535")
            group = range(first, last + 1)
        ports.extend(group)
    return tuple(dict.fromkeys(ports))


def listening_ports():
    if sys.platform == "win32":
        netstat = Path(os.environ["SystemRoot"]) / "System32" / "netstat.exe"
        output = subprocess.check_output([netstat, "-an"], timeout=5, text=True, errors="replace")
        return {int(row[1].rsplit(":", 1)[1]) for line in output.splitlines()
                if len(row := line.split()) == 4 and row[0] == "TCP" and row[3] == "LISTENING"}
    if sys.platform.startswith("linux"):
        ports = set()
        for path in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
            if path.name == "tcp6" and not path.exists():
                continue
            for line in path.read_text().splitlines()[1:]:
                row = line.split()
                if len(row) >= 4 and row[3] == "0A":
                    ports.add(int(row[1].split(":")[1], 16))
        return ports
    raise OSError("Local listener inventory supports Windows and Linux")


def listener_report(ports=DEFAULT_PORTS):
    fields = {"Scope": "Local machine, all interfaces", "Checked": list(ports)}
    try:
        active = listening_ports()
        fields["Listening"] = [port for port in ports if port in active]
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        fields["Error"] = str(exc)
    return fields


async def check_listeners(target, ports, on_progress=None):
    if not ports:
        raise ValueError("Expected at least one TCP port")
    addresses = ("127.0.0.1", "::1") if target == "localhost" else (target,)
    limit = asyncio.Semaphore(512)
    loop = asyncio.get_running_loop()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2", "http/1.1"])
    authority = f"[{target}]" if ":" in target else target
    head = f"HEAD / HTTP/1.0\r\nHost: {authority}\r\n\r\n".encode("ascii")

    async def close(writer):
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 0.25)
        except (OSError, asyncio.TimeoutError):
            writer.transport.abort()

    async def http(address, port):
        reader, writer = await asyncio.open_connection(address, port, limit=8192)
        try:
            writer.write(head)
            await writer.drain()
            return bool(re.match(rb"HTTP/1\.[01] [1-5]\d\d\b", await reader.readline()))
        finally:
            await close(writer)

    async def check(port):
        async with limit:
            for address in addresses:
                start = loop.time()
                try:
                    reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), 0.6)
                except (OSError, asyncio.TimeoutError):
                    continue
                elapsed = round((loop.time() - start) * 1000, 3)
                protocol = "TCP"
                if reader.at_eof():
                    await close(writer)
                    return {"port": port, "protocol": protocol, "connect_ms": elapsed}
                try:
                    if hasattr(writer, "start_tls"):
                        await asyncio.wait_for(writer.start_tls(context, server_hostname=target), 1.5)
                    else:
                        await close(writer)
                        _, writer = await asyncio.wait_for(
                            asyncio.open_connection(address, port, ssl=context, server_hostname=target), 1.5)
                    protocol = "TLS"
                except (OSError, asyncio.TimeoutError, ssl.SSLError):
                    pass
                finally:
                    await close(writer)
                if protocol == "TCP":
                    try:
                        if await asyncio.wait_for(http(address, port), 1.5):
                            protocol = "HTTP"
                    except (OSError, asyncio.TimeoutError, ValueError):
                        pass
                return {"port": port, "protocol": protocol, "connect_ms": elapsed}

    rows = await collect_results(ports, check, on_progress)
    return [row for row in rows if row]
