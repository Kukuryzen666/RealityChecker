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


def _clean_banner(data, limit=160):
    """Sanitize raw service banner bytes into a single printable line."""
    text = data.decode("utf-8", "replace")
    line = text.splitlines()[0] if text else ""
    clean = " ".join("".join(ch if ch.isprintable() else " " for ch in line).split())
    if not clean:
        return None
    return f"{clean[:limit - 3]}..." if len(clean) > limit else clean


def _format_http_banner(first_line, header_lines):
    """Format an HTTP status line with Location and Server headers."""
    status = _clean_banner(first_line, 120)
    if not status:
        return None
    headers = {}
    for raw in header_lines:
        line = raw.decode("latin-1", "replace").strip()
        if ":" in line:
            key, value = line.split(":", 1)
            headers.setdefault(key.strip().lower(), _clean_banner(value.encode("utf-8"), 120))
    location = headers.get("location")
    server = headers.get("server")
    if location:
        parts = status.split(None, 2)
        base = " ".join(parts[:2]) if len(parts) >= 2 else status
        banner = f"{base} -> {location}"
    else:
        banner = status
    if server:
        banner = f"{banner} ({server})"
    return _clean_banner(banner.encode("utf-8"))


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

    async def inspect_tcp(address, port):
        reader, writer = await asyncio.open_connection(address, port, limit=8192)
        try:
            try:
                greeting = await asyncio.wait_for(reader.read(1024), 0.15)
            except asyncio.TimeoutError:
                greeting = None
            if greeting is not None:
                if not greeting:
                    return "TCP", None
                lines = greeting.splitlines()
                if not re.match(rb"HTTP/1\.[01] [1-5]\d\d\b", lines[0]):
                    return "TCP", _clean_banner(lines[0])
                return "HTTP", _format_http_banner(lines[0], lines[1:])
            writer.write(head)
            await writer.drain()
            buf = await asyncio.wait_for(reader.read(2048), 1.5)
            if not buf:
                return "TCP", None
            if not re.match(rb"HTTP/1\.[01] [1-5]\d\d\b", buf):
                return "TCP", _clean_banner(buf)
            while len(buf) < 8192 and b"\r\n\r\n" not in buf and b"\n\n" not in buf:
                try:
                    chunk = await asyncio.wait_for(reader.read(2048), 0.5)
                except asyncio.TimeoutError:
                    break
                if not chunk:
                    break
                buf += chunk
            header_block = buf.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
            lines = header_block.splitlines()
            return "HTTP", _format_http_banner(lines[0], lines[1:])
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
                banner = None
                if reader.at_eof():
                    await close(writer)
                    return {"port": port, "protocol": protocol, "connect_ms": elapsed, "Banner": None}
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
                        protocol, banner = await asyncio.wait_for(inspect_tcp(address, port), 2.0)
                    except (OSError, asyncio.TimeoutError, ValueError):
                        pass
                return {"port": port, "protocol": protocol, "connect_ms": elapsed, "Banner": banner}

    rows = await collect_results(ports, check, on_progress)
    return [row for row in rows if row]
