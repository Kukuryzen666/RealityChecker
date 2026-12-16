"""Passive OSINT URL, subscription candidate, and frontend JS route discovery using Python stdlib only."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Callable, Optional, Sequence

USER_AGENT = "Mozilla/5.0 (compatible; RealityChecker/4.0)"
MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_JS_BUNDLES = 20

WAYBACK_CDX_URL = (
    "https://web.archive.org/cdx/search/cdx"
    "?url=*.{domain}/*&output=json&fl=original,statuscode,mimetype&collapse=urlkey&limit=500"
)
URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100"

CATEGORY_ORDER = (
    "Subscription Candidate",
    "API Endpoint",
    "Web Page",
    "Asset",
)

_ASSET_EXTENSIONS = (
    ".js", ".mjs", ".cjs", ".css", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg",
    ".pdf", ".zip", ".gz", ".tar", ".wasm",
)
_ASSET_MIME_PREFIXES = ("image/", "font/", "video/", "audio/")
_ASSET_MIMES = frozenset({"text/css", "application/javascript", "text/javascript", "application/x-javascript"})

_SUB_KEYWORDS = (
    "/sub/", "/sub", "/subscribe", "/subscription", "/client/subscribe",
    "/clash", "/singbox", "/sing-box", "/v2ray", "/xray",
)
_API_KEYWORDS = (
    "/api/", "/api", "/v1/", "/v2/", "/v3/", "/v4/",
    "/graphql", "/rest/", "/rpc/", "/oauth/", "/auth/",
    "/webhook/", "/webhooks/", "/openapi.json", "/swagger",
)
_NON_TOKEN_SLUGS = frozenset({
    "index", "home", "about", "contact", "contacts", "privacy", "privacy-policy",
    "terms", "terms-of-service", "tos", "faq", "help", "support", "docs",
    "documentation", "pricing", "plans", "blog", "news", "login", "logout",
    "register", "signup", "signin", "dashboard", "panel", "admin", "status",
    "health", "robots.txt", "sitemap.xml", "favicon.ico", "manifest.json",
})
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

_JS_PREFIX_ROUTE_RE = re.compile(
    r"""(['"`])(/(?:api|sub|subscribe|subscription|client|v[1-9]|auth|oauth|login|logout|register|user|users|account|profile|panel|admin|node|nodes|server|servers|clash|singbox|sing-box|v2ray|xray|hysteria|config|configs|payment|payments|billing|order|orders|webhook|webhooks|health|status|docs|openapi|swagger|graphql|rpc)(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}$-]*)?)\1"""
)
_JS_TEMPLATE_PREFIX_RE = re.compile(
    r"""`\$\{[^}]+\}(/(?:api|sub|subscribe|subscription|client|v[1-9]|auth|oauth|login|logout|register|user|users|account|profile|panel|admin|node|nodes|server|servers|clash|singbox|sing-box|v2ray|xray|hysteria|config|configs|payment|payments|billing|order|orders|webhook|webhooks|health|status|docs|openapi|swagger|graphql|rpc)(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}$-]*)?)`"""
)
_JS_CONCAT_ROUTE_RE = re.compile(
    r"""(['"`])(/(?:api|sub|subscribe|subscription|client|v[1-9]|auth|user|users|profile|panel|clash|singbox|v2ray|config)(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)*)\1\s*\+\s*([A-Za-z_$][A-Za-z0-9_$.]*)"""
)
_JS_FULL_URL_RE = re.compile(
    r"""(['"`])(https?://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}$-]+))\1"""
)


@dataclass(frozen=True)
class _HttpResult:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes


class _HtmlScriptExtractor(HTMLParser):
    """Extract external ``<script src>``, ``modulepreload`` links, and inline scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.script_srcs: list[str] = []
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs if v is not None}
        if tag_l == "script":
            src = attr_map.get("src", "").strip()
            if src:
                self.script_srcs.append(src)
            else:
                self._in_script = True
                self._buf.clear()
        elif tag_l == "link":
            rel = attr_map.get("rel", "").lower()
            href = attr_map.get("href", "").strip()
            if href and ("modulepreload" in rel or ("preload" in rel and attr_map.get("as", "").lower() == "script")):
                self.script_srcs.append(href)

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            text = "".join(self._buf).strip()
            if text:
                self.inline_scripts.append(text)
            self._in_script = False
            self._buf.clear()


def normalize_domain(raw_domain: str) -> str:
    """Validate and normalize a domain name (stripping scheme/path if pasted)."""
    text = (raw_domain or "").strip()
    if not text:
        raise ValueError("Expected a non-empty domain name")
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        text = parsed.hostname or ""
    else:
        text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in text and not text.startswith("["):
            text = text.split(":", 1)[0]
    text = text.strip().rstrip(".").lower()
    if not text:
        raise ValueError(f"Invalid domain name: {raw_domain}")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        raise ValueError(f"Expected a domain name, not an IP address: {raw_domain}")

    try:
        ascii_domain = text.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Invalid domain name: {raw_domain}") from exc

    if (
        len(ascii_domain) > 253
        or "." not in ascii_domain
        or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in ascii_domain.split(".")
        )
    ):
        raise ValueError(f"Invalid domain name: {raw_domain}")
    return ascii_domain


def _domain_matches(host: Optional[str], domain: str, extra_hosts: Sequence[str] = ()) -> bool:
    if not host:
        return False
    h = host.strip().rstrip(".").lower()
    if h == domain or h.endswith("." + domain):
        return True
    return h in {item.lower() for item in extra_hosts if item}


def _build_ssl_context(insecure: bool = False) -> ssl.SSLContext:
    if insecure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def _decompress_body(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or "").strip().lower()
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


def _sync_http_get(
    url: str,
    *,
    timeout: float = 10.0,
    ssl_context: Optional[ssl.SSLContext] = None,
    accept: str = "application/json, text/html, */*",
) -> _HttpResult:
    ctx = ssl_context or _build_ssl_context(False)
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": accept,
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        },
    )
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

    def read_resp(resp, final_url: str) -> _HttpResult:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        raw = resp.read(MAX_BODY_BYTES + 1)[:MAX_BODY_BYTES]
        body = _decompress_body(raw, headers.get("content-encoding", ""))
        return _HttpResult(url=final_url, status=int(resp.status), headers=headers, body=body)

    try:
        with opener.open(req, timeout=timeout) as response:
            return read_resp(response, response.geturl() or url)
    except urllib.error.HTTPError as exc:
        try:
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            raw = exc.read(MAX_BODY_BYTES + 1)[:MAX_BODY_BYTES]
            body = _decompress_body(raw, headers.get("content-encoding", ""))
            return _HttpResult(url=exc.geturl() or url, status=int(exc.code), headers=headers, body=body)
        finally:
            exc.close()


def _looks_like_token_segment(segment: str) -> bool:
    if not segment or segment.lower() in _NON_TOKEN_SLUGS:
        return False
    if any(segment.lower().endswith(ext) for ext in _ASSET_EXTENSIONS):
        return False
    if segment.lower().endswith((".html", ".htm", ".php", ".asp", ".aspx", ".xml")):
        return False
    if _UUID_RE.fullmatch(segment):
        return True
    if "${" in segment or (segment.startswith("{") and segment.endswith("}")):
        return True
    if not re.fullmatch(r"[A-Za-z0-9_-]{10,128}", segment):
        return False
    has_digit = any(ch.isdigit() for ch in segment)
    has_upper = any(ch.isupper() for ch in segment)
    has_lower = any(ch.islower() for ch in segment)
    if re.fullmatch(r"[0-9a-fA-F]{12,}", segment) and has_digit and (has_lower or has_upper):
        return True
    if has_digit and has_upper and has_lower:
        return True
    if "-" not in segment and "_" not in segment and has_digit and len(segment) >= 12:
        return True
    return False


def classify_url(url: str, *, mimetype: Optional[str] = None) -> str:
    """Classify a discovered URL/path into ``Subscription Candidate``, ``API Endpoint``, ``Web Page``, or ``Asset``."""
    parsed = urllib.parse.urlsplit(url.strip())
    path = parsed.path or "/"
    lower_path = path.lower()
    lower_query = parsed.query.lower()
    segments = [seg for seg in path.split("/") if seg]
    mime = (mimetype or "").split(";", 1)[0].strip().lower()

    if any(lower_path.endswith(ext) for ext in _ASSET_EXTENSIONS) or mime.startswith(_ASSET_MIME_PREFIXES) or mime in _ASSET_MIMES:
        return "Asset"

    has_sub_prefix = any(
        lower_path == kw or lower_path.startswith(kw.rstrip("/") + "/")
        for kw in _SUB_KEYWORDS
    )
    has_sub_query = any(k in lower_query for k in ("token=", "sub=", "subscribe=", "subscription="))
    has_api_sub = "/sub" in lower_path and ("/api/" in lower_path or "/client/" in lower_path)
    last_seg = segments[-1] if segments else ""

    if has_sub_prefix or has_api_sub:
        if len(segments) >= 2 or has_sub_query or "${" in lower_path or "{" in lower_path or lower_path in (
            "/sub", "/subscribe", "/subscription", "/client/subscribe", "/clash", "/singbox", "/v2ray"
        ):
            return "Subscription Candidate"

    if has_sub_query and len(segments) >= 1:
        return "Subscription Candidate"

    is_api_path = any(
        lower_path == kw or lower_path.startswith(kw.rstrip("/") + "/")
        for kw in _API_KEYWORDS
    ) or (parsed.hostname and parsed.hostname.lower().startswith("api."))

    if last_seg and _looks_like_token_segment(last_seg) and not is_api_path:
        return "Subscription Candidate"

    if is_api_path or mime == "application/json":
        return "API Endpoint"

    return "Web Page"


def parse_wayback_cdx(body: bytes, domain: str) -> list[dict[str, Any]]:
    """Parse Wayback Machine CDX JSON output into normalized URL records."""
    if not body:
        return []
    payload = json.loads(body.decode("utf-8", "replace"))
    if not isinstance(payload, list) or not payload:
        return []

    rows = payload
    start_idx = 0
    if isinstance(rows[0], list) and rows[0] and str(rows[0][0]).lower() == "original":
        start_idx = 1

    entries: list[dict[str, Any]] = []
    for row in rows[start_idx:]:
        if not isinstance(row, list) or not row:
            continue
        raw_url = str(row[0] or "").strip()
        if not raw_url:
            continue
        parsed = urllib.parse.urlsplit(raw_url)
        if not _domain_matches(parsed.hostname, domain):
            continue
        raw_status = str(row[1]).strip() if len(row) > 1 and row[1] is not None else ""
        status: Any = int(raw_status) if raw_status.isdigit() else None
        raw_mime = str(row[2]).strip() if len(row) > 2 and row[2] is not None else ""
        mimetype = None if raw_mime in ("", "-") else raw_mime
        entries.append({
            "url": raw_url,
            "path": (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else ""),
            "status": status,
            "mimetype": mimetype,
            "source": "Wayback CDX",
        })
    return entries


def _collect_urlscan_urls(node: Any, out: list[tuple[str, Optional[int], Optional[str]]]) -> None:
    if isinstance(node, str) and node.startswith(("http://", "https://")):
        out.append((node, None, None))
    elif isinstance(node, list):
        for item in node:
            _collect_urlscan_urls(item, out)
    elif isinstance(node, dict):
        url_val = node.get("url")
        if isinstance(url_val, str) and url_val.startswith(("http://", "https://")):
            status = node.get("status")
            status_int = int(status) if isinstance(status, (int, str)) and str(status).isdigit() else None
            mime = node.get("mimeType") or node.get("mimetype")
            out.append((url_val, status_int, str(mime) if mime else None))
        for key in ("request", "response", "requests", "urls"):
            if key in node:
                _collect_urlscan_urls(node[key], out)


def parse_urlscan_results(body: bytes, domain: str) -> list[dict[str, Any]]:
    """Parse URLScan.io public search JSON into normalized URL records."""
    if not body:
        return []
    payload = json.loads(body.decode("utf-8", "replace"))
    if not isinstance(payload, dict):
        return []
    results = payload.get("results")
    if not isinstance(results, list):
        return []

    entries: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        task = item.get("task") if isinstance(item.get("task"), dict) else {}
        page = item.get("page") if isinstance(item.get("page"), dict) else {}
        page_status = page.get("status")
        status_int = int(page_status) if isinstance(page_status, (int, str)) and str(page_status).isdigit() else None
        page_mime = page.get("mimeType") or page.get("mimetype")

        raw_candidates: list[tuple[str, Optional[int], Optional[str]]] = []
        if isinstance(task.get("url"), str):
            raw_candidates.append((task["url"], status_int, str(page_mime) if page_mime else None))
        if isinstance(page.get("url"), str):
            raw_candidates.append((page["url"], status_int, str(page_mime) if page_mime else None))
        if isinstance(page.get("redirected"), str) and page["redirected"].startswith(("http://", "https://")):
            raw_candidates.append((page["redirected"], status_int, None))

        for extra_key in ("requests", "lists", "data"):
            if extra_key in item:
                _collect_urlscan_urls(item[extra_key], raw_candidates)

        for raw_url, cand_status, cand_mime in raw_candidates:
            cleaned = raw_url.strip()
            if not cleaned:
                continue
            parsed = urllib.parse.urlsplit(cleaned)
            if not _domain_matches(parsed.hostname, domain):
                continue
            entries.append({
                "url": cleaned,
                "path": (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else ""),
                "status": cand_status,
                "mimetype": cand_mime,
                "source": "URLScan.io",
            })
    return entries


def _is_noisy_js_route(route: str) -> bool:
    if not route or len(route) > 220 or any(ch.isspace() or ch in "<>\\" for ch in route):
        return True
    parsed = urllib.parse.urlsplit(route if "://" in route else f"https://dummy.local{route}")
    lower_path = (parsed.path or "/").lower()
    if lower_path in ("/", "//") or lower_path.startswith("//"):
        return True
    if any(lower_path.endswith(ext) for ext in _ASSET_EXTENSIONS):
        return True
    return False


def extract_routes_from_js(
    js_text: str,
    *,
    base_url: str,
    target_domain: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Extract relative and absolute API/subscription routes from JavaScript bundle text."""
    if not js_text:
        return []
    base_parts = urllib.parse.urlsplit(base_url)
    extra_hosts = [base_parts.hostname] if base_parts.hostname else []
    domain = target_domain or (base_parts.hostname or "")

    concat_templates: dict[str, str] = {}
    for match in _JS_CONCAT_ROUTE_RE.finditer(js_text):
        prefix = match.group(2)
        var_name = match.group(3)
        if _is_noisy_js_route(prefix):
            continue
        template = f"{prefix}{{{var_name}}}" if prefix.endswith("/") else f"{prefix}/{{{var_name}}}"
        concat_templates[prefix.rstrip("/")] = template

    raw_routes: list[str] = []
    for match in _JS_PREFIX_ROUTE_RE.finditer(js_text):
        route = match.group(2)
        if route.rstrip("/") in concat_templates and route.endswith("/"):
            continue
        raw_routes.append(route)
    for match in _JS_TEMPLATE_PREFIX_RE.finditer(js_text):
        raw_routes.append(match.group(1))
    raw_routes.extend(concat_templates.values())
    for match in _JS_FULL_URL_RE.finditer(js_text):
        full = match.group(2)
        parsed = urllib.parse.urlsplit(full)
        if _domain_matches(parsed.hostname, domain, extra_hosts=extra_hosts):
            raw_routes.append(full)

    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    origin = urllib.parse.urlunsplit((base_parts.scheme, base_parts.netloc, "", "", ""))
    for route in raw_routes:
        if _is_noisy_js_route(route):
            continue
        is_template = "${" in route or ("{" in route and "}" in route)
        if route.startswith(("http://", "https://")):
            full_url = route
            parsed = urllib.parse.urlsplit(full_url)
            rel_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        else:
            rel_path = route
            full_url = origin.rstrip("/") + rel_path
        if full_url in seen:
            continue
        seen.add(full_url)
        entries.append({
            "url": full_url,
            "path": rel_path,
            "status": "Template" if is_template else None,
            "mimetype": None,
            "source": "Frontend JS",
        })
    return entries


def _normalize_url_key(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = 80 if scheme == "http" else (443 if scheme == "https" else None)
    netloc = f"{host}:{port}" if port is not None and port != default_port else host
    path = parsed.path or "/"
    if len(path) > 1:
        path = path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, ""))


def _merge_records(raw_records: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for item in raw_records:
        url = item["url"]
        key = _normalize_url_key(url)
        category = classify_url(url, mimetype=item.get("mimetype"))
        existing = merged.get(key)
        if existing is None:
            merged[key] = {
                "Category": category,
                "Source": item["source"],
                "_sources": [item["source"]],
                "URL": url,
                "Path": item.get("path") or "/",
                "Status": item.get("status"),
                "MimeType": item.get("mimetype"),
            }
            continue
        if item["source"] not in existing["_sources"]:
            existing["_sources"].append(item["source"])
            existing["Source"] = ", ".join(existing["_sources"])
        if existing["Status"] is None and item.get("status") is not None:
            existing["Status"] = item["status"]
        if not existing["MimeType"] and item.get("mimetype"):
            existing["MimeType"] = item["mimetype"]
        if CATEGORY_ORDER.index(category) < CATEGORY_ORDER.index(existing["Category"]):
            existing["Category"] = category

    rows = []
    for entry in merged.values():
        entry.pop("_sources", None)
        rows.append(entry)

    rank = {cat: idx for idx, cat in enumerate(CATEGORY_ORDER)}
    rows.sort(key=lambda r: (rank.get(r["Category"], 99), r["URL"]))
    return rows


async def _host_resolves(host: str) -> bool:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return bool(infos)
    except OSError:
        return False


async def _frontend_entry_urls(domain: str) -> list[str]:
    entries = [f"https://{domain}"]
    for sub in ("lk", "shop"):
        candidate_host = f"{sub}.{domain}"
        if candidate_host == domain:
            continue
        if await _host_resolves(candidate_host):
            entries.append(f"https://{candidate_host}")
    return entries


async def _fetch_wayback(domain: str, timeout: float) -> tuple[list[dict[str, Any]], Optional[str]]:
    url = WAYBACK_CDX_URL.format(domain=urllib.parse.quote(domain, safe="."))
    try:
        resp = await asyncio.to_thread(_sync_http_get, url, timeout=timeout, accept="application/json")
    except (OSError, urllib.error.URLError, TimeoutError, ssl.SSLError) as exc:
        return [], f"Wayback CDX: {exc}"
    if resp.status >= 400:
        return [], f"Wayback CDX: HTTP {resp.status}"
    try:
        return parse_wayback_cdx(resp.body, domain), None
    except (ValueError, UnicodeDecodeError) as exc:
        return [], f"Wayback CDX: invalid JSON ({exc})"


async def _fetch_urlscan(domain: str, timeout: float) -> tuple[list[dict[str, Any]], Optional[str]]:
    url = URLSCAN_SEARCH_URL.format(domain=urllib.parse.quote(domain, safe="."))
    try:
        resp = await asyncio.to_thread(_sync_http_get, url, timeout=timeout, accept="application/json")
    except (OSError, urllib.error.URLError, TimeoutError, ssl.SSLError) as exc:
        return [], f"URLScan.io: {exc}"
    if resp.status >= 400:
        return [], f"URLScan.io: HTTP {resp.status}"
    try:
        return parse_urlscan_results(resp.body, domain), None
    except (ValueError, UnicodeDecodeError) as exc:
        return [], f"URLScan.io: invalid JSON ({exc})"


async def _fetch_frontend_js(
    domain: str,
    *,
    timeout: float,
    insecure: bool = False,
    entry_urls: Optional[Sequence[str]] = None,
) -> tuple[list[dict[str, Any]], int, Optional[str]]:
    ssl_ctx = _build_ssl_context(insecure)
    urls = list(entry_urls) if entry_urls is not None else await _frontend_entry_urls(domain)
    entries: list[dict[str, Any]] = []
    js_bundle_urls: list[tuple[str, str]] = []
    seen_js: set[str] = set()
    errors: list[str] = []

    async def inspect_page(entry_url: str) -> None:
        try:
            resp = await asyncio.to_thread(
                _sync_http_get,
                entry_url,
                timeout=timeout,
                ssl_context=ssl_ctx,
                accept="text/html,application/xhtml+xml,*/*",
            )
        except (OSError, urllib.error.URLError, TimeoutError, ssl.SSLError) as exc:
            errors.append(f"{entry_url}: {exc}")
            return
        if resp.status >= 400:
            return
        final_parts = urllib.parse.urlsplit(resp.url)
        entries.append({
            "url": resp.url,
            "path": (final_parts.path or "/") + (f"?{final_parts.query}" if final_parts.query else ""),
            "status": resp.status,
            "mimetype": resp.headers.get("content-type", "").split(";", 1)[0].strip() or None,
            "source": "Frontend JS",
        })
        html_text = resp.body.decode("utf-8", "replace")
        parser = _HtmlScriptExtractor()
        parser.feed(html_text)
        parser.close()

        extra_hosts = [final_parts.hostname] if final_parts.hostname else []
        for inline in parser.inline_scripts:
            entries.extend(extract_routes_from_js(inline, base_url=resp.url, target_domain=domain))
        for src in parser.script_srcs:
            abs_src = urllib.parse.urljoin(resp.url, src)
            src_parts = urllib.parse.urlsplit(abs_src)
            if src_parts.scheme not in ("http", "https"):
                continue
            if not _domain_matches(src_parts.hostname, domain, extra_hosts=extra_hosts):
                continue
            if abs_src not in seen_js and len(js_bundle_urls) < MAX_JS_BUNDLES:
                seen_js.add(abs_src)
                js_bundle_urls.append((abs_src, resp.url))

    await asyncio.gather(*(inspect_page(u) for u in urls))

    semaphore = asyncio.Semaphore(6)

    async def inspect_bundle(js_url: str, page_url: str) -> None:
        async with semaphore:
            try:
                resp = await asyncio.to_thread(
                    _sync_http_get,
                    js_url,
                    timeout=timeout,
                    ssl_context=ssl_ctx,
                    accept="application/javascript, text/javascript, */*",
                )
            except (OSError, urllib.error.URLError, TimeoutError, ssl.SSLError) as exc:
                errors.append(f"{js_url}: {exc}")
                return
        if resp.status >= 400:
            return
        js_parts = urllib.parse.urlsplit(resp.url)
        entries.append({
            "url": resp.url,
            "path": (js_parts.path or "/") + (f"?{js_parts.query}" if js_parts.query else ""),
            "status": resp.status,
            "mimetype": resp.headers.get("content-type", "").split(";", 1)[0].strip() or "application/javascript",
            "source": "Frontend JS",
        })
        js_text = resp.body.decode("utf-8", "replace")
        entries.extend(extract_routes_from_js(js_text, base_url=page_url, target_domain=domain))

    if js_bundle_urls:
        await asyncio.gather(*(inspect_bundle(js_u, page_u) for js_u, page_u in js_bundle_urls))

    error_summary = "; ".join(errors[:2]) if errors and not entries else None
    return entries, len(js_bundle_urls), error_summary


def _is_concrete_http_url(url: str) -> bool:
    if "${" in url or ("{" in url and "}" in url) or "<" in url or ">" in url:
        return False
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


async def _verify_subscription_candidates(
    records: list[dict[str, Any]],
    *,
    timeout: float,
    insecure: bool,
    concurrency: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    from . import sub_probe

    candidates = [
        row for row in records
        if row["Category"] == "Subscription Candidate" and _is_concrete_http_url(row["URL"])
    ]
    if not candidates:
        return [], []

    semaphore = asyncio.Semaphore(min(concurrency, 4))

    async def verify_one(row: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        url = row["URL"]
        try:
            async with semaphore:
                res = await sub_probe.inspect_subscription_url(
                    url,
                    concurrency=concurrency,
                    timeout=timeout,
                    insecure=insecure,
                    verify_nodes=True,
                )
        except (OSError, ValueError, TimeoutError, ssl.SSLError) as exc:
            return {
                "URL": url,
                "Profile title": None,
                "Traffic": None,
                "Endpoints": 0,
                "Alive TLS": 0,
                "Status": f"Error: {exc}",
            }, []

        meta = res.get("Subscription Metadata") or {}
        probe = res.get("Subscription Probe") or {}
        live_nodes = res.get("Live Verification") or []
        endpoints = res.get("Extracted endpoints") or []
        alive = int(probe.get("Nodes alive (TLS)") or 0)
        findings = res.get("Findings") or []
        if row.get("Status") is None and findings:
            row["Status"] = findings[0].get("Status")
        tagged_nodes = [{"Subscription URL": url, **node} for node in live_nodes]
        status_label = "Verified" if alive > 0 else ("Parsed" if endpoints else "Empty")
        return {
            "URL": url,
            "Profile title": meta.get("Profile title"),
            "Traffic": meta.get("Traffic"),
            "Endpoints": len(endpoints),
            "Alive TLS": alive,
            "Status": status_label,
        }, tagged_nodes

    results = await asyncio.gather(*(verify_one(row) for row in candidates))
    verified_subs = [sub for sub, _ in results]
    all_live_nodes = [node for _, nodes in results for node in nodes]
    return verified_subs, all_live_nodes


async def discover_domain_urls(
    domain: str,
    *,
    timeout: float = 10.0,
    scan_js: bool = True,
    verify_subs: bool = False,
    concurrency: int = 8,
    insecure: bool = False,
    frontend_urls: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Passively collect indexed URLs, API routes, and subscription candidates for a domain."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Expected positive finite timeout")
    if concurrency < 1:
        raise ValueError("Expected concurrency >= 1")

    clean_domain = normalize_domain(domain)
    sources_used = ["Wayback CDX", "URLScan.io"]
    if scan_js:
        sources_used.append("Frontend JS")

    tasks: list[Any] = [
        _fetch_wayback(clean_domain, timeout),
        _fetch_urlscan(clean_domain, timeout),
    ]
    if scan_js:
        tasks.append(
            _fetch_frontend_js(
                clean_domain,
                timeout=timeout,
                insecure=insecure,
                entry_urls=frontend_urls,
            )
        )

    gathered = await asyncio.gather(*tasks)
    wb_rows, wb_err = gathered[0]
    us_rows, us_err = gathered[1]

    raw_records: list[dict[str, Any]] = [*wb_rows, *us_rows]
    source_errors = [err for err in (wb_err, us_err) if err]
    js_bundles_scanned = 0
    if scan_js:
        js_rows, js_bundles_scanned, js_err = gathered[2]
        raw_records.extend(js_rows)
        if js_err:
            source_errors.append(f"Frontend JS: {js_err}")

    records = _merge_records(raw_records)

    counts = {cat: 0 for cat in CATEGORY_ORDER}
    for row in records:
        counts[row["Category"]] = counts.get(row["Category"], 0) + 1

    summary: dict[str, Any] = {
        "Domain": clean_domain,
        "Sources": ", ".join(sources_used),
        "Total unique URLs": len(records),
        "Subscription candidates": counts["Subscription Candidate"],
        "API endpoints": counts["API Endpoint"],
        "Web pages": counts["Web Page"],
        "Assets": counts["Asset"],
    }
    if scan_js:
        summary["JS bundles scanned"] = js_bundles_scanned
    if source_errors:
        summary["Source errors"] = "; ".join(source_errors)

    payload: dict[str, Any] = {
        "Passive OSINT Discovery": summary,
        "Discovered URLs & Routes": records,
    }

    if verify_subs:
        verified_subs, live_nodes = await _verify_subscription_candidates(
            records,
            timeout=timeout,
            insecure=insecure,
            concurrency=concurrency,
        )
        summary["Verified subscriptions"] = len(verified_subs)
        summary["Alive TLS nodes"] = sum(item["Alive TLS"] for item in verified_subs)
        payload["Verified Subscriptions"] = verified_subs
        if live_nodes:
            payload["Live Verification"] = live_nodes

    return payload
