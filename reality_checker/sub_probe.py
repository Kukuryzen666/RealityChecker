"""Asynchronous HTTP route and subscription prober using Python stdlib only."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import re
import secrets
import ssl
import string
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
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
_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
_PROXY_URI_RE = re.compile(
    r"(?im)^\s*((?:vless|trojan|ss|vmess|hysteria2|hy2|tuic)://[^\s'\"<>]+)",
)
_B64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{16,}$")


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


def _decode_b64_bytes(text: str) -> Optional[bytes]:
    compact = "".join(text.split())
    if not compact or not _B64_CANDIDATE_RE.fullmatch(compact):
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
    if raw_value.lower().startswith("base64:"):
        payload = raw_value.split(":", 1)[1].strip()
        decoded = _decode_b64_bytes(payload)
        if decoded:
            text = _clean_text(decoded, 120)
            if text:
                return text
    return _clean_text(raw_value, 120)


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
    """Extract the path token, its prefix, length, and character class from a sample URL."""
    normalized = normalize_target_url(sample_url)
    parsed = urllib.parse.urlsplit(normalized)
    segments = [seg for seg in parsed.path.split("/") if seg]
    if not segments:
        raise ValueError("Sample URL does not contain a path token")
    token = segments[-1]
    prefix = "/" + "/".join(segments[:-1]) if len(segments) > 1 else ""
    if _UUID_RE.fullmatch(token):
        charset = "UUID"
    elif token.isdigit():
        charset = "[0-9]"
    elif re.fullmatch(r"[0-9a-f]+", token):
        charset = "[0-9a-f]"
    elif re.fullmatch(r"[0-9A-Fa-f]+", token):
        charset = "[0-9A-Fa-f]"
    elif re.fullmatch(r"[A-Za-z0-9]+", token):
        charset = "[A-Za-z0-9]"
    elif re.fullmatch(r"[A-Za-z0-9_-]+", token):
        charset = "[A-Za-z0-9_-]"
    else:
        charset = "custom"
    return {
        "token": token,
        "length": len(token),
        "charset": charset,
        "format": f"{len(token)} chars {charset}",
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
) -> Optional[dict[str, Any]]:
    if not host:
        return None
    try:
        port_int = int(port) if port is not None and str(port).strip() else None
    except (TypeError, ValueError):
        port_int = None
    return {
        "path": source_path,
        "protocol": protocol.lower(),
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

    if scheme == "vmess":
        payload_b64 = uri.split("://", 1)[1].split("#", 1)[0].strip()
        raw = _decode_b64_bytes(payload_b64)
        if raw:
            try:
                data = json.loads(raw.decode("utf-8"))
                if isinstance(data, dict):
                    return _make_endpoint(
                        source_path,
                        "vmess",
                        data.get("add"),
                        data.get("port"),
                        sni=data.get("sni") or data.get("host"),
                        fp=data.get("fp"),
                    )
            except (UnicodeDecodeError, ValueError):
                pass

    if scheme == "ss" and "@" not in parsed.netloc:
        encoded = parsed.netloc or parsed.path.lstrip("/")
        raw = _decode_b64_bytes(encoded)
        if raw:
            decoded = raw.decode("utf-8", "replace")
            if "@" in decoded:
                host_port = decoded.rsplit("@", 1)[1]
                pseudo = urllib.parse.urlsplit(f"ss://user@{host_port}")
                params = urllib.parse.parse_qs(parsed.query)
                return _make_endpoint(
                    source_path,
                    "ss",
                    pseudo.hostname,
                    pseudo.port,
                    sni=_first_non_empty(params, "sni", "peer", "host"),
                    pbk=_first_non_empty(params, "pbk"),
                    sid=_first_non_empty(params, "sid"),
                    fp=_first_non_empty(params, "fp"),
                )

    params = urllib.parse.parse_qs(parsed.query)
    return _make_endpoint(
        source_path,
        "hysteria2" if scheme == "hy2" else scheme,
        parsed.hostname,
        parsed.port,
        sni=_first_non_empty(params, "sni", "peer", "host"),
        pbk=_first_non_empty(params, "pbk"),
        sid=_first_non_empty(params, "sid"),
        fp=_first_non_empty(params, "fp"),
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
            ep = _make_endpoint(
                source_path,
                proto,
                item.get("server"),
                item.get("server_port") or item.get("port"),
                sni=tls.get("server_name") or item.get("sni") or item.get("servername"),
                pbk=reality.get("public_key"),
                sid=reality.get("short_id"),
                fp=utls.get("fingerprint") or item.get("client-fingerprint"),
            )
            if ep:
                results.append(ep)
            continue

        settings = item.get("settings") if isinstance(item.get("settings"), dict) else {}
        stream = item.get("streamSettings") if isinstance(item.get("streamSettings"), dict) else {}
        reality = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
        tls = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
        targets = settings.get("vnext") or settings.get("servers") or []
        if isinstance(targets, list):
            for node in targets:
                if not isinstance(node, dict):
                    continue
                ep = _make_endpoint(
                    source_path,
                    proto,
                    node.get("address") or node.get("host"),
                    node.get("port"),
                    sni=reality.get("serverName") or tls.get("serverName"),
                    pbk=reality.get("publicKey"),
                    sid=reality.get("shortId"),
                    fp=reality.get("fingerprint") or tls.get("fingerprint"),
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
    proto = str(item.get("type") or "").lower()
    if not proto:
        return None
    reality = item.get("reality-opts") if isinstance(item.get("reality-opts"), dict) else {}
    return _make_endpoint(
        source_path,
        proto,
        item.get("server"),
        item.get("port"),
        sni=item.get("servername") or item.get("sni"),
        pbk=reality.get("public-key"),
        sid=reality.get("short-id"),
        fp=item.get("client-fingerprint"),
    )


def _strip_yaml_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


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
    nested_match = re.search(r"reality-opts\s*:\s*\{([^}]*)\}", stripped)
    if nested_match:
        result["reality-opts"] = _parse_flow_mapping("{" + nested_match.group(1) + "}")
        stripped = stripped[:nested_match.start()] + stripped[nested_match.end():]
    for part in stripped[1:-1].split(","):
        if ":" not in part:
            continue
        key, val = part.split(":", 1)
        k = _strip_yaml_quotes(key)
        v = _strip_yaml_quotes(val)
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
    in_reality_opts = False
    reality_indent = -1

    def flush():
        nonlocal current
        if current:
            ep = _extract_clash_proxy_dict(current, source_path)
            if ep:
                entries.append(ep)
            current = None

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if not in_proxies:
            if re.match(r"^proxies\s*:\s*$", stripped):
                in_proxies = True
                proxies_indent = indent
            continue
        if indent <= proxies_indent and not stripped.startswith("-"):
            flush()
            in_proxies = False
            continue
        if stripped.startswith("- "):
            flush()
            in_reality_opts = False
            rest = stripped[2:].strip()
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
            continue
        if current is None:
            continue
        if in_reality_opts and indent <= reality_indent:
            in_reality_opts = False
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        k = _strip_yaml_quotes(key)
        v = _strip_yaml_quotes(val)
        if k == "reality-opts":
            if v.startswith("{"):
                current["reality-opts"] = _parse_flow_mapping(v)
            else:
                current.setdefault("reality-opts", {})
                in_reality_opts = True
                reality_indent = indent
        elif in_reality_opts:
            opts = current.setdefault("reality-opts", {})
            if isinstance(opts, dict):
                opts[k] = v
        else:
            current[k] = v

    flush()
    return entries


def extract_subscription_endpoints(body: bytes, source_path: str = "/") -> list[dict[str, Any]]:
    """Decode Base64/URI/JSON/YAML subscription payloads and extract Reality/proxy endpoints."""
    if not body:
        return []
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return []

    candidates = [text]
    decoded = _decode_b64_bytes(text)
    if decoded:
        try:
            decoded_text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            decoded_text = ""
        if decoded_text.strip():
            candidates.append(decoded_text.strip())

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
        )
        if key not in seen:
            seen.add(key)
            deduped.append(ep)
    return deduped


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
    on_progress: Optional[Callable[[int, int, int, str], None]] = None,
) -> dict[str, Any]:
    """Probe subscription routes and token endpoints with soft-404 baseline filtering."""
    if concurrency < 1:
        raise ValueError("Expected concurrency >= 1")
    if timeout <= 0:
        raise ValueError("Expected positive timeout")

    ssl_context = _build_ssl_context(insecure)
    normalized_url, redirect_info = await _resolve_base_url(base_url, timeout=timeout, ssl_context=ssl_context)

    sample_info = analyze_sample_url(sample_url) if sample_url else None

    tokens: list[str] = []
    if sample_info:
        tokens.append(sample_info["token"])
    if tokens_file is not None:
        for line in _load_lines(tokens_file):
            cleaned = line.strip("/")
            if cleaned and cleaned not in tokens:
                tokens.append(cleaned)

    candidate_paths: list[str] = []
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
        target_url = normalized_url.rstrip("/") + path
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

    token_len = sample_info["length"] if sample_info else 16
    used_tokens = set(tokens)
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

    if not baselines:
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
        sig = _make_signature(resp, path)
        if (sig.status, sig.size, sig.sha256, sig.content_type) in exact_signatures:
            return True
        if canonical_signatures and (sig.status, sig.content_type, sig.canonical_sha256) in canonical_signatures:
            return True
        return False

    total = len(candidate_paths)
    findings_by_index: list[Optional[dict[str, Any]]] = [None] * total
    probe_errors = 0
    hits = 0

    async def probe_one(index: int, path: str) -> tuple[int, str, Optional[dict[str, Any]], bool]:
        nonlocal probe_errors
        resp, _err = await fetch_with_backoff(path)
        if resp is None:
            probe_errors += 1
            return index, path, None, False
        if matches_baseline(resp, path):
            return index, path, None, False

        headers = {
            name: val
            for name in INTERESTING_HEADERS
            if (val := resp.headers.get(name)) is not None
        }
        content_type = resp.headers.get("content-type")
        extracted = extract_subscription_endpoints(resp.body, source_path=path)
        finding: dict[str, Any] = {
            "Path": path,
            "URL": normalized_url.rstrip("/") + path,
            "Status": resp.status,
            "Content-Type": content_type,
            "Size": len(resp.body),
            "SHA-256": hashlib.sha256(resp.body).hexdigest(),
            "Headers": headers,
            "Preview": _clean_text(resp.body),
        }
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

    findings = [item for item in findings_by_index if item is not None]
    all_endpoints: list[dict[str, Any]] = []
    for item in findings:
        all_endpoints.extend(item.get("Extracted endpoints", ()))

    b0 = baselines[0]
    ct_display = b0.content_type or "-"
    baseline_summary = f"{b0.status} · {b0.size} B · {ct_display}"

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
    if rate_limit_hits:
        summary["Rate limits (429)"] = rate_limit_hits
    if probe_errors:
        summary["Request errors"] = probe_errors

    return {
        "Subscription Probe": summary,
        "Findings": findings,
        "Extracted endpoints": all_endpoints,
    }
