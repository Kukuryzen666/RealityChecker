"""Asynchronous HTTP route and subscription prober using Python stdlib only."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import ipaddress
import json
import math
import re
import secrets
import socket
import ssl
import string
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

USER_AGENT = "v2rayNG/1.9.0"
MAX_BODY_BYTES = 1024 * 1024
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
PROXY_SCHEMES = ("vless", "trojan", "ss", "vmess", "hysteria2", "hy2", "tuic")

DEFAULT_SUB_PATHS = (
    "/sub",
    "/sub/",
    "/api",
    "/api/v1",
    "/api/sub",
    "/subscribe",
    "/client/subscribe",
    "/clash",
    "/singbox",
    "/v2ray",
    "/json",
    "/docs",
    "/openapi.json",
    "/health",
    "/status",
    "/login",
    "/robots.txt",
)

INTERESTING_HEADERS = (
    "subscription-userinfo",
    "profile-title",
    "profile-update-interval",
    "profile-web-page-url",
    "support-url",
    "content-disposition",
    "location",
    "www-authenticate",
    "server",
)

_TOKEN_ALPHABET = string.ascii_letters + string.digits
_BYTES_PER_GB = 1024 ** 3
_STATIC_ROUTE_NAMES = frozenset({
    "sub", "subscribe", "api", "v1", "v2", "v3", "clash", "singbox", "sing-box",
    "v2ray", "xray", "json", "yaml", "yml", "txt", "docs", "openapi.json",
    "health", "status", "login", "robots.txt", "client", "profile", "config",
})
_STATIC_EXTENSIONS = (
    ".html", ".htm", ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".php",
)
_COMMENT_HEADER_RE = re.compile(
    r"^\s*(?:#|//)\s*(profile-title|subscription-userinfo|profile-update-interval|profile-web-page-url|support-url)\s*:\s*(.+?)\s*$",
    re.IGNORECASE,
)
_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
_PROXY_URI_RE = re.compile(
    r"(?im)^\s*((?:vless|trojan|ss|vmess|hysteria2|hy2|tuic)://[^\s'\"<>#]+(?:#[^\r\n\"<>]*)?)",
)
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from automatically following HTTP 3xx redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


@dataclass(frozen=True)
class _HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class _BaselineSignature:
    status: int
    size: int
    sha256: str
    content_type: str
    canonical_sha256: str


def _first_non_empty(mapping: dict[str, list[str]], *keys: str) -> Optional[str]:
    for key in keys:
        values = mapping.get(key)
        if values:
            val = values[0].strip()
            if val:
                return val
    return None


def _format_host_port(host: Optional[str], port: Optional[int]) -> Optional[str]:
    if not host:
        return None
    if port is None:
        return host
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _clean_text(value: bytes | str, limit: int = 160) -> Optional[str]:
    text = value.decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else str(value)
    cleaned = " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())
    if not cleaned:
        return None
    return f"{cleaned[:limit - 3]}..." if len(cleaned) > limit else cleaned


def _decode_b64_bytes(text: str, *, min_len: int = 16) -> Optional[bytes]:
    compact = "".join(text.split())
    if len(compact) < min_len or not _B64_CHARS_RE.fullmatch(compact):
        return None
    padded = compact + "=" * (-len(compact) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded, validate=True) if decoder is base64.b64decode else decoder(padded)
            if raw:
                return raw
        except (binascii.Error, ValueError):
            continue
    return None


def decode_profile_title(raw_value: Optional[str]) -> Optional[str]:
    """Decode ``base64:...`` profile-title headers used by V2Ray clients when valid."""
    if not raw_value:
        return None
    if raw_value.strip().lower().startswith("base64:"):
        payload = raw_value.split(":", 1)[1].strip()
        decoded = _decode_b64_bytes(payload, min_len=2)
        if decoded:
            text = _clean_text(decoded, 120)
            if text:
                return text
    return _clean_text(raw_value, 120)


def decode_subscription_userinfo(raw_value: Optional[str]) -> Optional[dict[str, Any]]:
    """Decode ``subscription-userinfo`` header into byte counts, GB traffic, remaining, and UTC expiry."""
    if not raw_value:
        return None
    pairs = re.findall(r"([A-Za-z_]+)\s*=\s*(-?\d+)", raw_value)
    if not pairs:
        return None
    parsed: dict[str, int] = {}
    for key, val in pairs:
        k = key.strip().lower()
        if k in ("upload", "download", "total", "expire"):
            try:
                num = int(val)
            except ValueError:
                continue
            if num >= 0:
                parsed[k] = num
    if not parsed:
        return None

    upload_bytes = parsed.get("upload")
    download_bytes = parsed.get("download")
    total_bytes = parsed.get("total")
    expire_ts = parsed.get("expire")

    used_bytes: Optional[int] = None
    if upload_bytes is not None or download_bytes is not None:
        used_bytes = (upload_bytes or 0) + (download_bytes or 0)

    used_gb = round(used_bytes / _BYTES_PER_GB, 2) if used_bytes is not None else None
    unlimited_traffic = total_bytes == 0
    total_gb = round(total_bytes / _BYTES_PER_GB, 2) if total_bytes is not None and total_bytes > 0 else None

    remaining_bytes: Optional[int] = None
    remaining_gb: Optional[float] = None
    if total_bytes is not None and total_bytes > 0:
        remaining_bytes = max(0, total_bytes - (used_bytes or 0))
        remaining_gb = round(remaining_bytes / _BYTES_PER_GB, 2)

    if used_gb is not None and total_gb is not None:
        traffic_display = f"{used_gb:.2f} / {total_gb:.2f} GB"
        remaining_display = f"{remaining_gb:.2f} GB"
    elif used_gb is not None and unlimited_traffic:
        traffic_display = f"{used_gb:.2f} GB / Unlimited"
        remaining_display = "Unlimited"
    elif used_gb is not None:
        traffic_display = f"{used_gb:.2f} GB used"
        remaining_display = None
    elif total_gb is not None:
        traffic_display = f"- / {total_gb:.2f} GB"
        remaining_display = f"{total_gb:.2f} GB"
    elif unlimited_traffic:
        traffic_display = "Unlimited"
        remaining_display = "Unlimited"
    else:
        traffic_display = None
        remaining_display = None

    expire_utc: Optional[str] = None
    expired: Optional[bool] = None
    expire_display: Optional[str] = None
    if expire_ts is not None:
        if expire_ts == 0:
            expire_utc = "Never"
            expired = False
            expire_display = "Never"
        else:
            try:
                dt = datetime.fromtimestamp(expire_ts, tz=timezone.utc)
                expire_utc = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                expired = dt <= datetime.now(timezone.utc)
                expire_display = f"{expire_utc} (EXPIRED)" if expired else expire_utc
            except (OverflowError, OSError, ValueError):
                expire_utc = f"Invalid ({expire_ts})"
                expire_display = expire_utc

    return {
        "upload_bytes": upload_bytes,
        "download_bytes": download_bytes,
        "used_bytes": used_bytes,
        "total_bytes": total_bytes,
        "remaining_bytes": remaining_bytes,
        "used_gb": used_gb,
        "total_gb": total_gb,
        "remaining_gb": remaining_gb,
        "unlimited": unlimited_traffic,
        "expire_timestamp": expire_ts,
        "expire_utc": expire_utc,
        "expired": expired,
        "traffic": traffic_display,
        "remaining": remaining_display,
        "expire": expire_display,
    }


def decode_profile_update_interval(raw_value: Optional[str]) -> Optional[str]:
    """Decode ``profile-update-interval`` (hours) into a readable cadence string."""
    if not raw_value:
        return None
    cleaned = raw_value.strip()
    if not cleaned:
        return None
    if cleaned.isdigit():
        hours = int(cleaned)
        if hours > 0 and hours % 24 == 0:
            return f"{hours}h ({hours // 24}d)"
        return f"{hours}h"
    return _clean_text(cleaned, 64)


def decode_content_disposition(raw_value: Optional[str]) -> Optional[str]:
    """Extract RFC 5987 ``filename*=`` or ``filename=`` from ``content-disposition``."""
    if not raw_value:
        return None
    ext_match = re.search(r"filename\*\s*=\s*([^;\r\n]+)", raw_value, re.IGNORECASE)
    if ext_match:
        value = ext_match.group(1).strip().strip('"').strip("'")
        if "''" in value:
            charset, _, encoded = value.split("'", 2)
            enc = charset.strip() or "utf-8"
            try:
                decoded = urllib.parse.unquote(encoded, encoding=enc, errors="replace")
            except LookupError:
                decoded = urllib.parse.unquote(encoded, encoding="utf-8", errors="replace")
            if cleaned := _clean_text(decoded, 120):
                return cleaned
        if cleaned := _clean_text(urllib.parse.unquote(value), 120):
            return cleaned

    fn_match = re.search(r'filename\s*=\s*(?:"([^"]*)"|([^;\r\n]+))', raw_value, re.IGNORECASE)
    if fn_match:
        candidate = (fn_match.group(1) or fn_match.group(2) or "").strip()
        if cleaned := _clean_text(candidate, 120):
            return cleaned
    return _clean_text(raw_value, 120)


def analyze_token(token: str) -> dict[str, Any]:
    """Analyze token length, character class, and bit entropy."""
    length = len(token)
    if _UUID_RE.fullmatch(token):
        charset = "UUID"
        alphabet_size = 16
        entropy_bits = round(32 * math.log2(16), 1)
    elif token.isdigit():
        charset = "[0-9]"
        alphabet_size = 10
        entropy_bits = round(length * math.log2(alphabet_size), 1)
    elif re.fullmatch(r"[0-9a-f]+", token):
        charset = "[0-9a-f]"
        alphabet_size = 16
        entropy_bits = round(length * math.log2(alphabet_size), 1)
    elif re.fullmatch(r"[0-9A-Fa-f]+", token):
        charset = "[0-9A-Fa-f]"
        alphabet_size = 16
        entropy_bits = round(length * math.log2(alphabet_size), 1)
    elif re.fullmatch(r"[A-Za-z0-9]+", token):
        charset = "[A-Za-z0-9]"
        alphabet_size = 62
        entropy_bits = round(length * math.log2(alphabet_size), 1)
    elif re.fullmatch(r"[A-Za-z0-9_-]+", token):
        charset = "[A-Za-z0-9_-]"
        alphabet_size = 64
        entropy_bits = round(length * math.log2(alphabet_size), 1)
    else:
        charset = "custom"
        alphabet_size = max(len(set(token)), 1)
        entropy_bits = round(length * math.log2(alphabet_size), 1)

    counts = Counter(token)
    shannon_per_char = -sum((c / length) * math.log2(c / length) for c in counts.values()) if length else 0.0
    shannon_bits = round(shannon_per_char * length, 1)
    low_diversity = length >= 8 and len(counts) <= 2
    effective_bits = min(entropy_bits, shannon_bits) if low_diversity else entropy_bits
    if effective_bits < 64:
        strength = "weak"
    elif effective_bits < 96:
        strength = "moderate"
    else:
        strength = "strong"
    suffix = ", low diversity" if low_diversity else ""
    return {
        "token": token,
        "length": length,
        "charset": charset,
        "alphabet_size": alphabet_size,
        "entropy_bits": entropy_bits,
        "shannon_bits": shannon_bits,
        "strength": strength,
        "format": f"{length} chars {charset}",
        "entropy": f"{entropy_bits:.1f} bits ({length} chars, {charset}, {strength}{suffix})",
    }


def extract_token_from_url(raw_url: str) -> Optional[dict[str, Any]]:
    """Extract and analyze a subscription token from a URL path when present."""
    try:
        normalized = normalize_target_url(raw_url)
    except ValueError:
        return None
    parsed = urllib.parse.urlsplit(normalized)
    if parsed.path in DEFAULT_SUB_PATHS:
        return None
    segments = [seg for seg in parsed.path.split("/") if seg]
    if not segments:
        return None
    candidate = segments[-1]
    lower = candidate.lower()
    if lower in _STATIC_ROUTE_NAMES or lower.endswith(_STATIC_EXTENSIONS):
        return None
    if not _UUID_RE.fullmatch(candidate) and len(candidate) < 6:
        return None
    prefix = "/" + "/".join(segments[:-1]) if len(segments) > 1 else ""
    return {
        **analyze_token(candidate),
        "prefix": prefix,
    }


def normalize_target_url(raw_url: str) -> str:
    """Validate and normalize a base subscription URL without trailing slashes."""
    text = (raw_url or "").strip()
    if not text:
        raise ValueError("Expected a non-empty subscription URL")
    if "://" not in text:
        text = f"https://{text}"
    parsed = urllib.parse.urlsplit(text)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")
    if not parsed.hostname:
        raise ValueError(f"URL does not contain a host: {raw_url}")
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = 80 if scheme == "http" else 443
    netloc = f"{host}:{port}" if port is not None and port != default_port else host
    base_path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, netloc, base_path, "", ""))


def analyze_sample_url(sample_url: str) -> dict[str, Any]:
    """Extract the path token, its prefix, length, character class, and entropy from a sample URL."""
    normalized = normalize_target_url(sample_url)
    parsed = urllib.parse.urlsplit(normalized)
    segments = [seg for seg in parsed.path.split("/") if seg]
    if not segments:
        raise ValueError("Sample URL does not contain a path token")
    token = segments[-1]
    prefix = "/" + "/".join(segments[:-1]) if len(segments) > 1 else ""
    return {
        **analyze_token(token),
        "prefix": prefix,
    }


def _normalize_path(path: str) -> str:
    cleaned = path.strip()
    if not cleaned:
        return ""
    if "://" in cleaned:
        parsed = urllib.parse.urlsplit(cleaned)
        cleaned = parsed.path or "/"
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned


def _load_lines(file_path: str | Path) -> list[str]:
    path = Path(file_path)
    with path.open(encoding="utf-8-sig") as source:
        return [
            item
            for line in source
            if (item := line.partition("#")[0].strip())
        ]


def _build_ssl_context(insecure: bool) -> ssl.SSLContext:
    if insecure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context()


def _decompress_body(raw: bytes, encoding: str) -> bytes:
    enc = encoding.strip().lower()
    if not raw or not enc:
        return raw
    try:
        if "gzip" in enc:
            return zlib.decompress(raw, 16 + zlib.MAX_WBITS)
        if "deflate" in enc:
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
    except zlib.error:
        return raw
    return raw


def _sync_http_get(url: str, *, timeout: float, ssl_context: ssl.SSLContext) -> _HttpResponse:
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        },
    )
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl_context),
    )

    def read_payload(resp) -> _HttpResponse:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        raw = resp.read(MAX_BODY_BYTES + 1)[:MAX_BODY_BYTES]
        body = _decompress_body(raw, headers.get("content-encoding", ""))
        return _HttpResponse(status=int(resp.status), headers=headers, body=body)

    try:
        with opener.open(request, timeout=timeout) as response:
            return read_payload(response)
    except urllib.error.HTTPError as exc:
        try:
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            raw = exc.read(MAX_BODY_BYTES + 1)[:MAX_BODY_BYTES]
            body = _decompress_body(raw, headers.get("content-encoding", ""))
            return _HttpResponse(status=int(exc.code), headers=headers, body=body)
        finally:
            exc.close()


def _normalize_content_type(raw_ct: Optional[str]) -> str:
    if not raw_ct:
        return ""
    return raw_ct.split(";", 1)[0].strip().lower()


def _canonical_hash(body: bytes, probe_path: str) -> str:
    token = probe_path.strip("/")
    normalized = body
    if token:
        token_bytes = token.encode("utf-8", "ignore")
        if token_bytes in body:
            normalized = body.replace(token_bytes, b"<PROBE>")
    return hashlib.sha256(normalized).hexdigest()


def _make_signature(resp: _HttpResponse, probe_path: str) -> _BaselineSignature:
    ct = _normalize_content_type(resp.headers.get("content-type"))
    sha256 = hashlib.sha256(resp.body).hexdigest()
    return _BaselineSignature(
        status=resp.status,
        size=len(resp.body),
        sha256=sha256,
        content_type=ct,
        canonical_sha256=_canonical_hash(resp.body, probe_path),
    )


def _random_token(length: int, excluded: set[str]) -> str:
    size = max(8, length)
    while True:
        candidate = "".join(secrets.choice(_TOKEN_ALPHABET) for _ in range(size))
        if candidate not in excluded:
            return candidate


def _parse_retry_after(raw_value: Optional[str], attempt: int) -> float:
    if raw_value:
        try:
            parsed = float(raw_value.strip())
            if parsed >= 0:
                return max(0.05, min(30.0, parsed))
        except ValueError:
            pass
    return min(15.0, 1.5 * (2 ** attempt))


def _resolve_endpoint_type(
    protocol: str,
    security: Optional[str],
    transport: Optional[str],
) -> tuple[str, str, Optional[str]]:
    sec = (security or "").strip().lower() or None
    tr = (transport or "").strip().lower() or None
    proto = protocol.lower()

    if sec is None and proto in ("trojan", "hysteria2", "tuic", "hysteria"):
        sec = "tls"

    if tr and tr not in ("tcp", "raw", "none"):
        ep_type = tr
    elif sec in ("reality", "tls"):
        ep_type = sec
    elif tr:
        ep_type = tr
    elif proto in ("trojan", "hysteria2", "tuic", "hysteria"):
        ep_type = "tls"
    else:
        ep_type = "tcp"

    return ep_type, (sec or "none"), tr


def _make_endpoint(
    source_path: str,
    protocol: str,
    host: Optional[str],
    port: Optional[int],
    *,
    sni: Optional[str] = None,
    pbk: Optional[str] = None,
    sid: Optional[str] = None,
    fp: Optional[str] = None,
    remark: Optional[str] = None,
    security: Optional[str] = None,
    transport: Optional[str] = None,
    flow: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    if not host:
        return None
    try:
        port_int = int(port) if port is not None and str(port).strip() else None
    except (TypeError, ValueError):
        port_int = None
    inferred_security = security or ("reality" if pbk else None)
    ep_type, resolved_security, resolved_transport = _resolve_endpoint_type(
        protocol,
        inferred_security,
        transport,
    )
    cleaned_remark = _clean_text(remark, 120) if remark else None
    cleaned_flow = _clean_text(flow, 64) if flow else None
    return {
        "path": source_path,
        "remark": cleaned_remark,
        "protocol": protocol.lower(),
        "type": ep_type,
        "security": resolved_security,
        "transport": resolved_transport,
        "flow": cleaned_flow,
        "host:port": _format_host_port(host, port_int),
        "host": host,
        "port": port_int,
        "sni": sni or None,
        "pbk": pbk or None,
        "sid": sid or None,
        "fp": fp or None,
    }


def _parse_proxy_uri(uri: str, source_path: str) -> Optional[dict[str, Any]]:
    parsed = urllib.parse.urlsplit(uri.strip())
    scheme = parsed.scheme.lower()
    if scheme not in PROXY_SCHEMES:
        return None
    fragment_remark = urllib.parse.unquote(parsed.fragment).strip() or None

    if scheme == "vmess":
        payload_b64 = uri.split("://", 1)[1].split("#", 1)[0].strip()
        raw = _decode_b64_bytes(payload_b64)
        if raw:
            try:
                data = json.loads(raw.decode("utf-8"))
                if isinstance(data, dict):
                    tls_raw = str(data.get("tls") or "").strip().lower()
                    sec = "reality" if tls_raw == "reality" else ("tls" if tls_raw in ("tls", "xtls") else "none")
                    return _make_endpoint(
                        source_path,
                        "vmess",
                        data.get("add"),
                        data.get("port"),
                        sni=data.get("sni") or data.get("host"),
                        pbk=data.get("pbk"),
                        sid=data.get("sid"),
                        fp=data.get("fp"),
                        remark=data.get("ps") or fragment_remark,
                        security=sec,
                        transport=data.get("net"),
                        flow=data.get("flow"),
                    )
            except (UnicodeDecodeError, ValueError):
                pass

    if scheme == "ss" and "@" not in parsed.netloc:
        encoded = parsed.netloc or parsed.path.lstrip("/")
        raw = _decode_b64_bytes(encoded, min_len=4)
        if raw:
            decoded = raw.decode("utf-8", "replace")
            if "@" in decoded:
                host_port = decoded.rsplit("@", 1)[1]
                pseudo = urllib.parse.urlsplit(f"ss://user@{host_port}")
                params = urllib.parse.parse_qs(parsed.query)
                plugin_val = (_first_non_empty(params, "plugin") or "").lower()
                sec = _first_non_empty(params, "security") or ("tls" if "tls" in plugin_val else "none")
                return _make_endpoint(
                    source_path,
                    "ss",
                    pseudo.hostname,
                    pseudo.port,
                    sni=_first_non_empty(params, "sni", "peer", "host"),
                    pbk=_first_non_empty(params, "pbk"),
                    sid=_first_non_empty(params, "sid"),
                    fp=_first_non_empty(params, "fp"),
                    remark=fragment_remark,
                    security=sec,
                    transport=_first_non_empty(params, "type", "net"),
                    flow=_first_non_empty(params, "flow"),
                )

    params = urllib.parse.parse_qs(parsed.query)
    proto = "hysteria2" if scheme == "hy2" else scheme
    plugin_val = (_first_non_empty(params, "plugin") or "").lower() if scheme == "ss" else ""
    sec = _first_non_empty(params, "security")
    if sec is None and scheme == "ss":
        sec = "tls" if "tls" in plugin_val else "none"
    return _make_endpoint(
        source_path,
        proto,
        parsed.hostname,
        parsed.port,
        sni=_first_non_empty(params, "sni", "peer", "host"),
        pbk=_first_non_empty(params, "pbk"),
        sid=_first_non_empty(params, "sid"),
        fp=_first_non_empty(params, "fp"),
        remark=fragment_remark,
        security=sec,
        transport=_first_non_empty(params, "type", "net"),
        flow=_first_non_empty(params, "flow"),
    )


def _extract_from_json_config(data: Any, source_path: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return results

    for item in data.get("outbounds", []) if isinstance(data.get("outbounds"), list) else []:
        if not isinstance(item, dict):
            continue
        proto = str(item.get("type") or item.get("protocol") or "").lower()
        if proto in ("direct", "block", "dns", "selector", "urltest", "freedom", "blackhole", ""):
            continue
        if "server" in item:
            tls = item.get("tls") if isinstance(item.get("tls"), dict) else {}
            utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
            reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
            transport_obj = item.get("transport") if isinstance(item.get("transport"), dict) else {}
            if reality.get("enabled") is True or reality.get("public_key"):
                sec = "reality"
            elif tls.get("enabled") is True or tls.get("server_name") or proto in ("trojan", "hysteria2", "hysteria", "tuic"):
                sec = "tls"
            else:
                sec = "none"
            ep = _make_endpoint(
                source_path,
                proto,
                item.get("server"),
                item.get("server_port") or item.get("port"),
                sni=tls.get("server_name") or item.get("sni") or item.get("servername"),
                pbk=reality.get("public_key"),
                sid=reality.get("short_id"),
                fp=utls.get("fingerprint") or item.get("client-fingerprint"),
                remark=item.get("tag"),
                security=sec,
                transport=transport_obj.get("type"),
                flow=item.get("flow"),
            )
            if ep:
                results.append(ep)
            continue

        settings = item.get("settings") if isinstance(item.get("settings"), dict) else {}
        stream = item.get("streamSettings") if isinstance(item.get("streamSettings"), dict) else {}
        reality = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
        tls = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
        sec = stream.get("security") or ("reality" if reality else ("tls" if tls else None))
        targets = settings.get("vnext") or settings.get("servers") or []
        if isinstance(targets, list):
            for node in targets:
                if not isinstance(node, dict):
                    continue
                users = node.get("users") if isinstance(node.get("users"), list) else []
                user0 = users[0] if users and isinstance(users[0], dict) else {}
                ep = _make_endpoint(
                    source_path,
                    proto,
                    node.get("address") or node.get("host"),
                    node.get("port"),
                    sni=reality.get("serverName") or tls.get("serverName"),
                    pbk=reality.get("publicKey"),
                    sid=reality.get("shortId"),
                    fp=reality.get("fingerprint") or tls.get("fingerprint"),
                    remark=item.get("tag"),
                    security=sec,
                    transport=stream.get("network"),
                    flow=node.get("flow") or user0.get("flow") or item.get("flow"),
                )
                if ep:
                    results.append(ep)

    for item in data.get("proxies", []) if isinstance(data.get("proxies"), list) else []:
        if not isinstance(item, dict):
            continue
        ep = _extract_clash_proxy_dict(item, source_path)
        if ep:
            results.append(ep)
    return results


def _extract_clash_proxy_dict(item: dict[str, Any], source_path: str) -> Optional[dict[str, Any]]:
    raw_proto = str(item.get("type") or "").lower()
    if not raw_proto:
        return None
    proto = "hysteria2" if raw_proto == "hy2" else raw_proto
    reality = item.get("reality-opts") if isinstance(item.get("reality-opts"), dict) else {}
    ws_opts = item.get("ws-opts") if isinstance(item.get("ws-opts"), dict) else {}
    ws_headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
    ws_host = item.get("_ws_host") or ws_headers.get("Host") or ws_headers.get("host")
    sni = item.get("servername") or item.get("sni") or ws_host
    pbk = reality.get("public-key")
    sid = reality.get("short-id")
    tls_raw = item.get("tls")
    if isinstance(tls_raw, bool):
        tls_enabled = tls_raw
    elif tls_raw is not None:
        tls_enabled = str(tls_raw).strip().lower() in ("true", "1", "yes")
    else:
        tls_enabled = None

    if pbk or sid:
        sec = "reality"
    elif tls_enabled is True or proto in ("trojan", "hysteria2", "hysteria", "tuic"):
        sec = "tls"
    elif tls_enabled is False:
        sec = "none"
    elif sni and proto in ("vless", "vmess"):
        sec = "tls"
    else:
        sec = "none"

    return _make_endpoint(
        source_path,
        proto,
        item.get("server"),
        item.get("port"),
        sni=sni,
        pbk=pbk,
        sid=sid,
        fp=item.get("client-fingerprint"),
        remark=item.get("name"),
        security=sec,
        transport=item.get("network"),
        flow=item.get("flow"),
    )


def _strip_yaml_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end]
    return re.sub(r"\s+#.*$", "", value).strip()


def _split_flow_items(inner: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: Optional[str] = None
    for ch in inner:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch in ("{", "["):
            depth += 1
            buf.append(ch)
        elif ch in ("}", "]"):
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf))
            buf.clear()
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


def _parse_flow_mapping(text: str) -> dict[str, Any]:
    """Parse an inline YAML flow mapping (Clash ``- {name: ..., server: ...}``) via stdlib."""
    stripped = text.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return {}
    try:
        loaded = json.loads(stripped)
        if isinstance(loaded, dict):
            return loaded
    except ValueError:
        pass
    result: dict[str, Any] = {}
    for part in _split_flow_items(stripped[1:-1]):
        if ":" not in part:
            continue
        key, val = part.split(":", 1)
        k = _strip_yaml_quotes(key)
        raw_v = val.strip()
        if raw_v.startswith("{") and raw_v.endswith("}"):
            result[k] = _parse_flow_mapping(raw_v)
            continue
        v = _strip_yaml_quotes(raw_v)
        if k and v:
            result[k] = v
    return result


def _extract_from_clash_yaml(text: str, source_path: str) -> list[dict[str, Any]]:
    """Extract proxy endpoints from Clash/Mihomo YAML ``proxies:`` blocks using stdlib only."""
    lines = text.splitlines()
    in_proxies = False
    proxies_indent = -1
    entries: list[dict[str, Any]] = []
    current: Optional[dict[str, Any]] = None
    item_dash_indent = -1
    item_key_indent: Optional[int] = None
    nested_section: Optional[str] = None
    nested_indent = -1

    def flush():
        nonlocal current, item_key_indent, nested_section, nested_indent
        if current:
            ep = _extract_clash_proxy_dict(current, source_path)
            if ep:
                entries.append(ep)
            current = None
        item_key_indent = None
        nested_section = None
        nested_indent = -1

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if not in_proxies:
            if re.match(r"^proxies\s*:\s*(?:#.*)?$", stripped):
                in_proxies = True
                proxies_indent = indent
            continue
        if indent <= proxies_indent and not stripped.startswith("-"):
            flush()
            in_proxies = False
            continue
        if stripped.startswith("- ") or stripped == "-":
            flush()
            item_dash_indent = indent
            rest = stripped[2:].strip() if stripped.startswith("- ") else ""
            if rest.startswith("{"):
                parsed_flow = _parse_flow_mapping(rest)
                ep = _extract_clash_proxy_dict(parsed_flow, source_path)
                if ep:
                    entries.append(ep)
                continue
            current = {}
            if ":" in rest:
                key, val = rest.split(":", 1)
                current[_strip_yaml_quotes(key)] = _strip_yaml_quotes(val)
                item_key_indent = indent + 2
            continue
        if current is None or indent <= item_dash_indent:
            continue
        if item_key_indent is None:
            item_key_indent = indent
        if nested_section and indent <= nested_indent:
            nested_section = None
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        k = _strip_yaml_quotes(key)
        raw_v = val.strip()
        v = _strip_yaml_quotes(raw_v)

        if indent > item_key_indent:
            if nested_section == "reality-opts":
                opts = current.setdefault("reality-opts", {})
                if isinstance(opts, dict) and k:
                    opts[k] = v
            elif nested_section == "ws-opts" and k.lower() == "host" and v:
                current.setdefault("_ws_host", v)
            continue

        if k in ("reality-opts", "ws-opts", "grpc-opts", "h2-opts", "http-opts"):
            if raw_v.startswith("{"):
                parsed_nested = _parse_flow_mapping(raw_v)
                current[k] = parsed_nested
            else:
                if k == "reality-opts":
                    current.setdefault("reality-opts", {})
                nested_section = k
                nested_indent = indent
        elif k:
            current[k] = v

    flush()
    return entries


def _payload_candidates(body: bytes) -> tuple[str, list[str]]:
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return "", []
    candidates = [text]
    stripped_comments = "\n".join(
        line for line in text.splitlines()
        if not line.lstrip().startswith(("#", "//"))
    ).strip()
    b64_source = stripped_comments or text
    decoded = _decode_b64_bytes(b64_source)
    if decoded:
        try:
            decoded_text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            decoded_text = ""
        if decoded_text.strip():
            candidates.append(decoded_text.strip())
    return text, candidates


def extract_comment_headers(body: bytes) -> dict[str, str]:
    """Extract optional ``#profile-title:`` / ``#subscription-userinfo:`` comment headers."""
    if not body:
        return {}
    _, candidates = _payload_candidates(body)
    found: dict[str, str] = {}
    for candidate in candidates:
        for line in candidate.splitlines():
            match = _COMMENT_HEADER_RE.match(line)
            if match:
                found.setdefault(match.group(1).lower(), match.group(2).strip())
    return found


def detect_payload_format(body: bytes) -> str:
    """Identify subscription payload format for diagnostics."""
    text, candidates = _payload_candidates(body)
    if not text:
        return "empty"
    if len(candidates) > 1:
        inner = candidates[1]
        if inner.startswith("{"):
            return "base64 (json)"
        if "proxies:" in inner:
            return "base64 (clash-yaml)"
        if _PROXY_URI_RE.search(inner):
            return "base64 (uri-list)"
        return "base64"
    if text.startswith("{"):
        try:
            loaded = json.loads(text)
            if isinstance(loaded, dict):
                if "outbounds" in loaded:
                    return "singbox-json"
                if "proxies" in loaded:
                    return "clash-json"
                return "json"
        except ValueError:
            pass
    if "proxies:" in text:
        return "clash-yaml"
    if _PROXY_URI_RE.search(text):
        return "uri-list"
    return "text"


def extract_subscription_endpoints(body: bytes, source_path: str = "/") -> list[dict[str, Any]]:
    """Decode Base64/URI/JSON/YAML subscription payloads and extract Reality/proxy endpoints."""
    if not body:
        return []
    text, candidates = _payload_candidates(body)
    if not text:
        return []

    raw_endpoints: list[dict[str, Any]] = []
    for candidate in candidates:
        uri_matches = _PROXY_URI_RE.findall(candidate)
        for uri in uri_matches:
            ep = _parse_proxy_uri(uri, source_path)
            if ep:
                raw_endpoints.append(ep)
        if candidate.startswith("{"):
            try:
                loaded = json.loads(candidate)
            except ValueError:
                loaded = None
            if loaded is not None:
                raw_endpoints.extend(_extract_from_json_config(loaded, source_path))
        elif "proxies:" in candidate:
            raw_endpoints.extend(_extract_from_clash_yaml(candidate, source_path))

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for ep in raw_endpoints:
        key = (
            ep["path"],
            ep["protocol"],
            ep["host"],
            ep["port"],
            ep["sni"],
            ep["pbk"],
            ep["sid"],
            ep["fp"],
            ep["type"],
            ep["security"],
            ep["flow"],
            ep["remark"],
        )
        if key not in seen:
            seen.add(key)
            deduped.append(ep)
    return deduped


def parse_subscription_headers(
    headers: dict[str, str],
    token_info: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Decode subscription response headers into structured metadata."""
    meta: dict[str, Any] = {}
    if title := decode_profile_title(headers.get("profile-title")):
        meta["profile_title"] = title
    if userinfo := decode_subscription_userinfo(headers.get("subscription-userinfo")):
        meta["userinfo"] = userinfo
    if interval := decode_profile_update_interval(headers.get("profile-update-interval")):
        meta["update_interval"] = interval
    if filename := decode_content_disposition(headers.get("content-disposition")):
        meta["filename"] = filename
    if web_url := _clean_text(headers.get("profile-web-page-url") or "", 160):
        meta["web_page"] = web_url
    if support := _clean_text(headers.get("support-url") or "", 160):
        meta["support_url"] = support
    if token_info:
        meta["token"] = {
            "token": token_info["token"],
            "length": token_info["length"],
            "charset": token_info["charset"],
            "alphabet_size": token_info["alphabet_size"],
            "entropy_bits": token_info["entropy_bits"],
            "shannon_bits": token_info["shannon_bits"],
            "strength": token_info["strength"],
            "entropy": token_info["entropy"],
        }
    return meta


def build_subscription_metadata(
    findings: Sequence[dict[str, Any]],
    *,
    token_info: Optional[dict[str, Any]] = None,
    payload_format: Optional[str] = None,
) -> dict[str, Any]:
    """Build flat human-readable ``Subscription Metadata`` card fields."""
    card: dict[str, Any] = {}
    if payload_format:
        card["Payload format"] = payload_format

    chosen: dict[str, Any] = {}
    for item in findings:
        parsed = item.get("Metadata")
        if isinstance(parsed, dict) and parsed:
            for key, value in parsed.items():
                if key not in chosen and value is not None:
                    chosen[key] = value

    if title := chosen.get("profile_title"):
        card["Profile title"] = title
    userinfo = chosen.get("userinfo")
    if isinstance(userinfo, dict):
        if userinfo.get("traffic"):
            card["Traffic"] = userinfo["traffic"]
        if userinfo.get("remaining"):
            card["Remaining"] = userinfo["remaining"]
        if userinfo.get("expire"):
            card["Expires (UTC)"] = userinfo["expire"]
    if interval := chosen.get("update_interval"):
        card["Update interval"] = interval
    if filename := chosen.get("filename"):
        card["Filename"] = filename
    if web_page := chosen.get("web_page"):
        card["Web page"] = web_page
    if support_url := chosen.get("support_url"):
        card["Support URL"] = support_url

    tok = token_info or chosen.get("token")
    if isinstance(tok, dict) and tok.get("token"):
        card["Token"] = tok["token"]
        card["Token entropy"] = tok["entropy"]
    return card


def _cert_matches_sni(sni: str, actual_cert: Optional[str]) -> Optional[bool]:
    if not actual_cert:
        return None
    target = sni.rstrip(".").lower()
    candidates = [
        part.strip().rstrip(".").lower()
        for chunk in actual_cert.split("/")
        for part in chunk.split(",")
        if part.strip()
    ]
    if not candidates:
        return None
    for pattern in candidates:
        if pattern == target:
            return True
        if pattern.startswith("*.") and len(pattern) > 2:
            suffix = pattern[1:]
            if target.endswith(suffix) and "." not in target[:-len(suffix)] and len(target) > len(suffix):
                return True
    return False


async def _resolve_host_ip(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError:
            return None
        for info in infos:
            try:
                return ipaddress.ip_address(info[4][0])
            except (ValueError, IndexError):
                continue
        return None


async def _enrich_nodes_geo(rows: list[dict[str, Any]]) -> None:
    from . import rdap

    unique_hosts = list(dict.fromkeys(row["Host"] for row in rows if row.get("Host")))
    limit = asyncio.Semaphore(8)
    ip_tasks: dict[str, asyncio.Task[dict[str, Any]]] = {}

    async def fetch_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict[str, Any]:
        async with limit:
            return await asyncio.to_thread(rdap.registration, ip_obj, False)

    async def lookup(host: str) -> tuple[str, dict[str, Any]]:
        ip_obj = await _resolve_host_ip(host)
        if ip_obj is None:
            return host, {"ASN": None, "Provider": None, "Country": None}
        key = str(ip_obj)
        task = ip_tasks.get(key)
        if task is None:
            task = asyncio.create_task(fetch_ip(ip_obj))
            ip_tasks[key] = task
        info = await task
        return host, {
            "ASN": info.get("Registered origin ASN") or info.get("ASN"),
            "Provider": info.get("Registrant") or info.get("Organization") or info.get("Network name"),
            "Country": info.get("Registration country") or info.get("Country"),
        }

    geo_by_host = dict(await asyncio.gather(*(lookup(host) for host in unique_hosts)))
    for row in rows:
        geo = geo_by_host.get(row.get("Host") or "")
        if geo:
            row.update(geo)


async def verify_subscription_nodes(
    endpoints: Sequence[dict[str, Any]],
    *,
    concurrency: int = 10,
    timeout: float = 5.0,
    with_geo: bool = False,
    on_progress: Optional[Callable[[int, int, int, str], None]] = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Verify extracted nodes that define ``host``, ``port``, and ``sni`` via live TLS handshake."""
    from . import local_tls

    if concurrency < 1:
        raise ValueError("Expected concurrency >= 1")
    if timeout <= 0:
        raise ValueError("Expected positive timeout")

    candidates: list[dict[str, Any]] = []
    skipped = 0
    for ep in endpoints:
        host = ep.get("host")
        port = ep.get("port")
        sni = ep.get("sni")
        if not host or not isinstance(port, int) or not 1 <= port <= 65535 or not sni:
            skipped += 1
            continue
        candidates.append(ep)

    unique_jobs: list[tuple[str, int, str]] = []
    seen_jobs: set[tuple[str, int, str]] = set()
    invalid_reasons: dict[int, str] = {}
    normalized_targets: dict[int, tuple[str, int, str]] = {}

    for idx, ep in enumerate(candidates):
        try:
            norm_host = local_tls.service_host(str(ep["host"]))
            norm_sni = local_tls.dns_identity(str(ep["sni"]))
            key = (norm_host, int(ep["port"]), norm_sni)
            normalized_targets[idx] = key
            if key not in seen_jobs:
                seen_jobs.add(key)
                unique_jobs.append(key)
        except ValueError as exc:
            invalid_reasons[idx] = str(exc)

    semaphore = asyncio.Semaphore(concurrency)
    probe_cache: dict[tuple[str, int, str], tuple[Optional[dict[str, Any]], Optional[dict[str, Any]]]] = {}

    async def probe_one(key: tuple[str, int, str]) -> tuple[tuple[str, int, str], Optional[dict[str, Any]], Optional[dict[str, Any]]]:
        norm_host, port, norm_sni = key
        async with semaphore:
            batch = await local_tls.probe_tls(norm_host, port, [norm_sni], timeout)
        match, observation = batch[0] if batch else (None, None)
        return key, match, observation

    if unique_jobs:
        tasks = [asyncio.create_task(probe_one(job)) for job in unique_jobs]
        alive_hits = 0
        try:
            for done, future in enumerate(asyncio.as_completed(tasks), 1):
                key, match, observation = await future
                probe_cache[key] = (match, observation)
                if match is not None or observation is not None:
                    alive_hits += 1
                if on_progress is not None:
                    on_progress(done, len(unique_jobs), alive_hits, f"{key[0]}:{key[1]}")
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    rows: list[dict[str, Any]] = []
    counts = {
        "probed": len(candidates),
        "alive": 0,
        "verified": 0,
        "self_signed": 0,
        "untrusted": 0,
        "mismatch": 0,
        "unreachable": 0,
        "invalid": 0,
        "skipped": skipped,
    }

    for idx, ep in enumerate(candidates):
        base_row: dict[str, Any] = {
            "Remark": ep.get("remark"),
            "Proto": ep.get("protocol"),
            "Host": ep.get("host"),
            "Port": ep.get("port"),
            "Host:Port": ep.get("host:port"),
            "SNI": ep.get("sni"),
        }
        if idx in invalid_reasons:
            counts["invalid"] += 1
            rows.append({
                **base_row,
                "Status": "Invalid",
                "TLS": None,
                "ALPN": None,
                "Key Exchange": None,
                "TCP RTT (ms)": None,
                "TLS RTT (ms)": None,
                "Actual Cert SAN / CN": None,
                "Self-Signed": None,
                "Issuer": None,
                "Trust": None,
                "Error": invalid_reasons[idx],
            })
            continue

        key = normalized_targets[idx]
        match, observation = probe_cache.get(key, (None, None))
        if match is None and observation is None:
            counts["unreachable"] += 1
            rows.append({
                **base_row,
                "Host": key[0],
                "SNI": key[2],
                "Status": "Unreachable",
                "TLS": None,
                "ALPN": None,
                "Key Exchange": None,
                "TCP RTT (ms)": None,
                "TLS RTT (ms)": None,
                "Actual Cert SAN / CN": None,
                "Self-Signed": None,
                "Issuer": None,
                "Trust": None,
                "Error": "No TLS response or connection failed",
            })
            continue

        counts["alive"] += 1
        src_match = match or {}
        src_obs = observation or {}
        actual_cert = src_obs.get("Actual Cert SAN / CN")
        self_signed = src_obs.get("Self-Signed")
        if match is not None:
            status = "Verified"
            counts["verified"] += 1
        else:
            name_ok = _cert_matches_sni(key[2], actual_cert)
            if name_ok is False:
                status = "Cert Mismatch"
                counts["mismatch"] += 1
            elif self_signed is True:
                status = "Self-Signed"
                counts["self_signed"] += 1
            else:
                status = "Untrusted CA"
                counts["untrusted"] += 1

        rows.append({
            **base_row,
            "Host": key[0],
            "SNI": key[2],
            "Status": status,
            "TLS": src_match.get("TLS") or src_obs.get("TLS"),
            "ALPN": src_match.get("ALPN") or src_obs.get("ALPN"),
            "Key Exchange": src_match.get("Key Exchange") or src_obs.get("Key Exchange"),
            "TCP RTT (ms)": src_match.get("TCP RTT (ms)") if src_match.get("TCP RTT (ms)") is not None else src_obs.get("TCP RTT (ms)"),
            "TLS RTT (ms)": src_match.get("TLS RTT (ms)") if src_match.get("TLS RTT (ms)") is not None else src_obs.get("TLS RTT (ms)"),
            "Actual Cert SAN / CN": actual_cert,
            "Self-Signed": self_signed,
            "Issuer": src_obs.get("Issuer"),
            "Trust": src_obs.get("Trust") or ("Trusted" if match is not None else None),
        })

    if with_geo and rows:
        await _enrich_nodes_geo(rows)

    return rows, counts


def _apply_verification_summary(summary: dict[str, Any], stats: dict[str, int]) -> None:
    summary["Nodes verified"] = stats["probed"]
    summary["Nodes alive (TLS)"] = stats["alive"]
    summary["Nodes verified (CA)"] = stats["verified"]
    if stats["mismatch"]:
        summary["Nodes cert mismatch"] = stats["mismatch"]
    if stats["unreachable"]:
        summary["Nodes unreachable"] = stats["unreachable"]
    if stats["skipped"]:
        summary["Nodes skipped (no host/port/SNI)"] = stats["skipped"]


async def inspect_subscription_file(
    file_path: str | Path,
    *,
    sample_url: Optional[str] = None,
    verify_nodes: bool = False,
    with_geo: bool = False,
    concurrency: int = 10,
    timeout: float = 5.0,
    on_verify_progress: Optional[Callable[[int, int, int, str], None]] = None,
) -> dict[str, Any]:
    """Inspect a local subscription file (Base64, URI list, JSON, or Clash YAML)."""
    if concurrency < 1:
        raise ValueError("Expected concurrency >= 1")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Expected positive finite timeout")

    path = Path(file_path)
    body = await asyncio.to_thread(path.read_bytes)
    payload_format = detect_payload_format(body)
    headers = extract_comment_headers(body)
    source_name = path.name or str(path)
    extracted = extract_subscription_endpoints(body, source_path=source_name)
    token_info = analyze_sample_url(sample_url) if sample_url else None
    parsed_meta = parse_subscription_headers(headers, token_info=token_info)

    finding: dict[str, Any] = {
        "Path": source_name,
        "File": str(path),
        "Status": "File",
        "Content-Type": payload_format,
        "Size": len(body),
        "SHA-256": hashlib.sha256(body).hexdigest(),
        "Headers": headers,
        "Preview": _clean_text(body),
    }
    if parsed_meta:
        finding["Metadata"] = parsed_meta
    if extracted:
        finding["Extracted endpoints"] = extracted

    findings = [finding]
    metadata = build_subscription_metadata(
        findings,
        token_info=token_info,
        payload_format=payload_format,
    )
    summary: dict[str, Any] = {
        "Source": "File",
        "Input file": str(path),
        "Payload format": payload_format,
        "Size": len(body),
        "Findings count": 1,
        "Extracted endpoints count": len(extracted),
    }
    if token_info:
        summary["Sample token"] = f"{token_info['token']} ({token_info['format']})"

    result: dict[str, Any] = {
        "Subscription Probe": summary,
        "Findings": findings,
        "Extracted endpoints": extracted,
    }
    if metadata:
        result["Subscription Metadata"] = metadata

    if verify_nodes:
        live_rows, stats = await verify_subscription_nodes(
            extracted,
            concurrency=concurrency,
            timeout=timeout,
            with_geo=with_geo,
            on_progress=on_verify_progress,
        )
        _apply_verification_summary(summary, stats)
        result["Live Verification"] = live_rows

    return result


async def _resolve_base_url(
    raw_url: str,
    *,
    timeout: float,
    ssl_context: ssl.SSLContext,
) -> tuple[str, str]:
    """Normalize input URL and check HTTP -> HTTPS redirect when input uses ``http://``."""
    normalized = normalize_target_url(raw_url)
    parsed = urllib.parse.urlsplit(normalized)
    if parsed.scheme != "http":
        return normalized, "HTTPS input (not checked)"

    probe_url = normalized + "/"
    raw_parsed = urllib.parse.urlsplit(raw_url.strip() if "://" in raw_url else f"http://{raw_url}")
    explicit_non_80 = raw_parsed.port is not None and raw_parsed.port != 80

    try:
        resp = await asyncio.to_thread(_sync_http_get, probe_url, timeout=min(timeout, 5.0), ssl_context=ssl_context)
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        if explicit_non_80:
            raise OSError(f"HTTP endpoint unreachable at {probe_url}: {exc}") from exc
        https_url = urllib.parse.urlunsplit(("https", parsed.netloc, parsed.path, "", ""))
        return https_url, "Port 80 unreachable, normalized to HTTPS"

    if resp.status in REDIRECT_STATUSES and (location := resp.headers.get("location")):
        target = urllib.parse.urljoin(probe_url, location)
        target_parts = urllib.parse.urlsplit(target)
        if target_parts.scheme.lower() == "https":
            clean_target = normalize_target_url(target)
            label = f"http -> https ({resp.status})" if explicit_non_80 else f"80 -> 443 ({resp.status})"
            return clean_target, label

    if explicit_non_80:
        return normalized, f"No redirect ({resp.status}), kept HTTP"

    https_url = urllib.parse.urlunsplit(("https", parsed.netloc, parsed.path, "", ""))
    return https_url, f"No 80 -> 443 redirect ({resp.status}), normalized to HTTPS"


async def probe_subscription(
    base_url: str,
    *,
    paths: Optional[Sequence[str]] = None,
    wordlist: Optional[str | Path] = None,
    tokens_file: Optional[str | Path] = None,
    sample_url: Optional[str] = None,
    concurrency: int = 10,
    timeout: float = 5.0,
    insecure: bool = False,
    verify_nodes: bool = False,
    with_geo: bool = False,
    on_progress: Optional[Callable[[int, int, int, str], None]] = None,
    on_verify_progress: Optional[Callable[[int, int, int, str], None]] = None,
) -> dict[str, Any]:
    """Probe subscription routes/URLs with soft-404 baseline filtering and metadata decoding."""
    if concurrency < 1:
        raise ValueError("Expected concurrency >= 1")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Expected positive timeout")

    raw_text = (base_url or "").strip()
    if raw_text and "://" not in raw_text:
        raw_text = f"https://{raw_text}"
    raw_parts = urllib.parse.urlsplit(raw_text) if raw_text else urllib.parse.urlsplit("")

    ssl_context = _build_ssl_context(insecure)
    normalized_url, redirect_info = await _resolve_base_url(base_url, timeout=timeout, ssl_context=ssl_context)
    norm_parts = urllib.parse.urlsplit(normalized_url)
    direct_mode = bool(
        (norm_parts.path or raw_parts.query)
        and paths is None
        and wordlist is None
        and tokens_file is None
        and sample_url is None
    )
    fetch_root = (
        urllib.parse.urlunsplit((norm_parts.scheme, norm_parts.netloc, "", "", ""))
        if direct_mode
        else normalized_url
    )

    sample_info = analyze_sample_url(sample_url) if sample_url else None
    url_token_info = extract_token_from_url(normalized_url)

    tokens: list[str] = []
    if sample_info:
        tokens.append(sample_info["token"])
    if tokens_file is not None:
        for line in _load_lines(tokens_file):
            cleaned = line.strip("/")
            if cleaned and cleaned not in tokens:
                tokens.append(cleaned)

    candidate_paths: list[str] = []
    if direct_mode:
        direct_path = norm_parts.path or "/"
        if raw_parts.query:
            direct_path = f"{direct_path}?{raw_parts.query}"
        candidate_paths.append(direct_path)
    else:
        base_paths: Iterable[str] = paths if paths is not None else DEFAULT_SUB_PATHS
        for item in base_paths:
            norm = _normalize_path(item)
            if norm and norm not in candidate_paths:
                candidate_paths.append(norm)

        if wordlist is not None:
            for line in _load_lines(wordlist):
                norm = _normalize_path(line)
                if norm and norm not in candidate_paths:
                    candidate_paths.append(norm)

        for token in tokens:
            token_paths = [f"/sub/{token}", f"/{token}"]
            if sample_info and sample_info["prefix"] and sample_info["prefix"] != "/sub":
                token_paths.append(f"{sample_info['prefix']}/{token}")
            for item in token_paths:
                if item not in candidate_paths:
                    candidate_paths.append(item)

    semaphore = asyncio.Semaphore(concurrency)
    rate_limit_lock = asyncio.Lock()
    pause_until = 0.0
    rate_limit_hits = 0
    loop = asyncio.get_running_loop()

    async def fetch_with_backoff(path: str) -> tuple[Optional[_HttpResponse], Optional[str]]:
        nonlocal pause_until, rate_limit_hits
        target_url = fetch_root.rstrip("/") + path
        last_error: Optional[str] = None
        for attempt in range(3):
            async with rate_limit_lock:
                wait = pause_until - loop.time()
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                async with semaphore:
                    resp = await asyncio.to_thread(
                        _sync_http_get,
                        target_url,
                        timeout=timeout,
                        ssl_context=ssl_context,
                    )
            except (OSError, urllib.error.URLError, TimeoutError, ssl.SSLError) as exc:
                last_error = str(exc)
                return None, last_error
            if resp.status == 429 and attempt < 2:
                rate_limit_hits += 1
                delay = _parse_retry_after(resp.headers.get("retry-after"), attempt)
                async with rate_limit_lock:
                    pause_until = max(pause_until, loop.time() + delay)
                continue
            return resp, None
        return None, last_error

    token_len = sample_info["length"] if sample_info else (url_token_info["length"] if url_token_info else 16)
    used_tokens = set(tokens)
    if url_token_info:
        used_tokens.add(url_token_info["token"])
    control_tokens: list[str] = []
    for _ in range(2):
        tok = _random_token(token_len, used_tokens)
        used_tokens.add(tok)
        control_tokens.append(tok)

    baseline_paths = [f"/{tok}" for tok in control_tokens]
    baseline_results = await asyncio.gather(*(fetch_with_backoff(p) for p in baseline_paths))

    baselines: list[_BaselineSignature] = []
    baseline_errors: list[str] = []
    for path, (resp, err) in zip(baseline_paths, baseline_results):
        if resp is not None:
            baselines.append(_make_signature(resp, path))
        elif err:
            baseline_errors.append(err)

    if not baselines and not direct_mode:
        detail = baseline_errors[0] if baseline_errors else "Unknown connection error"
        raise OSError(f"Baseline probe failed for {normalized_url}: {detail}")

    exact_signatures = {(b.status, b.size, b.sha256, b.content_type) for b in baselines}
    canonical_signatures: set[tuple[int, str, str]] = set()
    if (
        len(baselines) >= 2
        and len({b.sha256 for b in baselines}) > 1
        and len({(b.status, b.content_type, b.canonical_sha256) for b in baselines}) == 1
    ):
        b0 = baselines[0]
        canonical_signatures.add((b0.status, b0.content_type, b0.canonical_sha256))

    def matches_baseline(resp: _HttpResponse, path: str) -> bool:
        if resp.status == 404:
            return True
        if not baselines:
            return False
        sig = _make_signature(resp, path)
        if (sig.status, sig.size, sig.sha256, sig.content_type) in exact_signatures:
            return True
        if canonical_signatures and (sig.status, sig.content_type, sig.canonical_sha256) in canonical_signatures:
            return True
        return False

    total = len(candidate_paths)
    findings_by_index: list[Optional[dict[str, Any]]] = [None] * total
    probe_errors = 0
    direct_error: Optional[str] = None
    hits = 0

    async def probe_one(index: int, path: str) -> tuple[int, str, Optional[dict[str, Any]], bool]:
        nonlocal probe_errors, direct_error
        resp, err = await fetch_with_backoff(path)
        if resp is None:
            probe_errors += 1
            if direct_mode and err:
                direct_error = err
            return index, path, None, False
        extracted = extract_subscription_endpoints(resp.body, source_path=path)
        headers = {
            name: val
            for name in INTERESTING_HEADERS
            if (val := resp.headers.get(name)) is not None
        }
        for key, val in extract_comment_headers(resp.body).items():
            headers.setdefault(key, val)
        has_sub_signals = bool(
            extracted
            or any(k in headers for k in ("subscription-userinfo", "profile-title", "profile-update-interval"))
        )
        if matches_baseline(resp, path) and not (direct_mode and has_sub_signals):
            return index, path, None, False

        content_type = resp.headers.get("content-type")
        path_token = extract_token_from_url(fetch_root.rstrip("/") + path)
        parsed_meta = parse_subscription_headers(headers, token_info=path_token)
        finding: dict[str, Any] = {
            "Path": path,
            "URL": fetch_root.rstrip("/") + path,
            "Status": resp.status,
            "Content-Type": content_type,
            "Size": len(resp.body),
            "SHA-256": hashlib.sha256(resp.body).hexdigest(),
            "Headers": headers,
            "Preview": _clean_text(resp.body),
        }
        if parsed_meta:
            finding["Metadata"] = parsed_meta
        if extracted:
            finding["Extracted endpoints"] = extracted
        return index, path, finding, True

    tasks = [asyncio.create_task(probe_one(i, p)) for i, p in enumerate(candidate_paths)]
    try:
        for done, future in enumerate(asyncio.as_completed(tasks), 1):
            index, path, finding, matched = await future
            findings_by_index[index] = finding
            if matched:
                hits += 1
            if on_progress is not None:
                on_progress(done, total, hits, path)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    if direct_mode and not baselines and direct_error is not None:
        raise OSError(f"HTTP probe failed for {normalized_url}: {direct_error}")

    findings = [item for item in findings_by_index if item is not None]
    all_endpoints: list[dict[str, Any]] = []
    for item in findings:
        all_endpoints.extend(item.get("Extracted endpoints", ()))

    primary_token = sample_info or url_token_info
    if primary_token is None:
        for item in findings:
            tok = (item.get("Metadata") or {}).get("token")
            if isinstance(tok, dict) and tok.get("token"):
                primary_token = tok
                break

    if baselines:
        b0 = baselines[0]
        ct_display = b0.content_type or "-"
        baseline_summary = f"{b0.status} · {b0.size} B · {ct_display}"
    else:
        baseline_summary = "unavailable (direct URL)"

    summary: dict[str, Any] = {
        "Input URL": base_url,
        "Normalized URL": normalized_url,
        "HTTP->HTTPS redirect": redirect_info,
        "Baseline": baseline_summary,
        "Baseline probes": len(baselines),
        "Paths probed": total,
        "Findings count": len(findings),
        "Extracted endpoints count": len(all_endpoints),
    }
    if sample_info:
        summary["Sample token"] = f"{sample_info['token']} ({sample_info['format']})"
    elif url_token_info:
        summary["URL token"] = f"{url_token_info['token']} ({url_token_info['format']})"
    if rate_limit_hits:
        summary["Rate limits (429)"] = rate_limit_hits
    if probe_errors:
        summary["Request errors"] = probe_errors

    metadata = build_subscription_metadata(findings, token_info=primary_token)

    result: dict[str, Any] = {
        "Subscription Probe": summary,
        "Findings": findings,
        "Extracted endpoints": all_endpoints,
    }
    if metadata:
        result["Subscription Metadata"] = metadata

    if verify_nodes:
        live_rows, stats = await verify_subscription_nodes(
            all_endpoints,
            concurrency=concurrency,
            timeout=timeout,
            with_geo=with_geo,
            on_progress=on_verify_progress,
        )
        _apply_verification_summary(summary, stats)
        result["Live Verification"] = live_rows

    return result


async def inspect_subscription_url(
    url: str,
    *,
    concurrency: int = 10,
    timeout: float = 5.0,
    insecure: bool = False,
    verify_nodes: bool = False,
    with_geo: bool = False,
    on_progress: Optional[Callable[[int, int, int, str], None]] = None,
    on_verify_progress: Optional[Callable[[int, int, int, str], None]] = None,
) -> dict[str, Any]:
    """Inspect a single subscription URL and optionally verify extracted nodes."""
    return await probe_subscription(
        url,
        concurrency=concurrency,
        timeout=timeout,
        insecure=insecure,
        verify_nodes=verify_nodes,
        with_geo=with_geo,
        on_progress=on_progress,
        on_verify_progress=on_verify_progress,
    )
