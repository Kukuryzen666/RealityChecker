"""Pure renderers for CLI screens.

Scanner screens return strings. Diagnostic screens return Rich renderables.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

from reality_checker.ui.console import Console, char_width, display_width, visible_text
from reality_checker.ui.tokens import (
    MENU_WIDTH,
    RISK_LABELS,
    RISK_ROLES,
    VERDICT_GLYPHS,
    VERDICT_ROLES,
)


@dataclass
class HostRow:
    ip: str
    port: int
    glyph_key: str
    role: str
    label: str
    domain: str
    score: Optional[str] = None
    proto: str = ""


@dataclass
class HostDetail:
    title: str
    fields: List[Tuple[str, str]] = field(default_factory=list)
    note: Optional[str] = None


@dataclass
class MenuOption:
    key: str
    label: str


def _short_number(value: int) -> str:
    return f"{value:,}".replace(",", " ")


def header(console: Console, *, version: str, details: str, width: Optional[int] = None) -> str:
    """One-line brand/context header; falls back to two lines on narrow terminals."""
    width = width or console.width
    if console.rich:
        from rich.panel import Panel
        from rich.text import Text

        return capture(console, Panel(Text(visible_text(details)), title=f"Reality  v{version}",
                                      border_style="accent", width=width, title_align="left"))
    mark = console.glyph["vbar"]
    brand = f"{mark} Reality  v{version}"
    label = console.style(f"{mark} Reality", "title") + console.style(f"  v{version}", "muted")
    gap = width - display_width(brand) - display_width(details)
    if not details:
        return label
    if gap >= 4:
        return label + " " * gap + console.style(details, "muted")
    return label + "\n" + "\n".join(
        "  " + console.style(line, "muted") for line in wrap_text(details, width - 2)
    )


def rule(console: Console, heavy: bool = True) -> str:
    return console.rule(heavy=heavy)


def risk_badge(console: Console, level: str, score: Optional[float]) -> str:
    if score is None:
        return console.style("—", "muted")
    role = RISK_ROLES.get(level, "muted")
    label = RISK_LABELS.get(level, level)
    return console.style(f"{score:.1f}/100 {label}", role)


def progress(
    console: Console,
    done: int,
    total: int,
    *,
    stage: str = "",
    rate: Optional[float] = None,
    eta: Optional[str] = None,
    tls: Optional[int] = None,
    attention: Optional[int] = None,
    spinner: Optional[str] = None,
    width: Optional[int] = None,
) -> str:
    width = width or console.width
    percent = max(0.0, min(100.0, done * 100 / total)) if total else 100.0
    if 0 < percent < 0.05:
        percentage = "<0,1%"
    elif 0 < percent < 1:
        percentage = f"{percent:.1f}%".replace(".", ",")
    else:
        percentage = f"{int(percent)}%"
    counter = f"{_short_number(done)}/{_short_number(total)}  {percentage:>5}"
    if display_width(counter) + 3 >= width:
        return console.clip(counter, width)
    prefix = f"{spinner} " if spinner else ""
    if stage and display_width(prefix + stage + "  " + counter) <= width - 10:
        prefix += stage + "  "
    tail = []
    if tls is not None:
        tail.append(f"TLS {tls}")
    if attention is not None:
        tail.append(f"DNS расх. {attention}")
    if rate is not None:
        tail.append(f"{rate:.0f}/с")
    if eta:
        tail.append(f"осталось {eta}")

    head_width = display_width(prefix + counter)
    available = width - head_width - 3
    notes = ""
    for part in tail:
        candidate = f"{notes}  {part}"
        if display_width(candidate) > available - 8:
            continue
        notes = candidate

    bar_width = max(0, min(28, available - display_width(notes)))
    filled = int(bar_width * percent / 100)
    bar = console.style(console.glyph["full"] * filled, "accent")
    bar += console.style(console.glyph["empty"] * (bar_width - filled), "muted")
    return console.style(prefix, "accent") + console.style(counter, "strong") + "  " + bar + console.style(notes, "muted")


def milestone(
    console: Console,
    done: int,
    total: int,
    *,
    tls: Optional[int] = None,
    attention: Optional[int] = None,
) -> str:
    """Non-interactive progress line for pipes and log files."""
    percent = (done / total * 100.0) if total else 100.0
    tail = []
    if tls is not None:
        tail.append(f"TLS {tls}")
    if attention is not None:
        tail.append(f"DNS расх. {attention}")
    line = f"[{percent:3.0f}%] {_short_number(done)}/{_short_number(total)}"
    if tail:
        line += " · " + " · ".join(tail)
    return console.style(line, "muted")


def verdict_card(
    console: Console,
    verdict,
    *,
    tls: int,
    total: int,
    matched: int,
    mismatch: int,
    attention: Sequence[str] = (),
) -> str:
    status = verdict.status
    role = VERDICT_ROLES.get(status, "muted")
    glyph = console.glyph[VERDICT_GLYPHS.get(status, "info")]
    score = verdict.avg_ban_risk
    score_text = f"{score:.0f} / 100" if score is not None else "—"
    content_width = console.width - 4
    title = f"{glyph}  {verdict.title}"
    width_left = content_width - display_width(title) - display_width(score_text)
    lines = [console.box_top("Итог проверки")]
    if width_left >= 2:
        lines.append(console.box_row_parts([(title, role), (" " * width_left, None), (score_text, role)]))
    else:
        lines.extend(console.box_row(line, role=role) for line in wrap_text(title, content_width))
        if score is not None:
            lines.append(console.box_row(f"Балл  {score_text}", role=role))

    label = f"TLS  {_short_number(tls)}/{_short_number(total)}"
    percent = f"{tls * 100 // total if total else 0}%"
    bar_width = min(30, content_width - display_width(f"{label}  {percent}") - 2)
    if bar_width >= 6:
        filled = bar_width * tls // total if total else 0
        lines.append(console.box_row_parts([
            (f"{label}  ", None),
            (console.glyph["full"] * filled, "accent"),
            (console.glyph["empty"] * (bar_width - filled), "muted"),
            (f"  {percent}", "muted"),
        ]))
    else:
        lines.append(console.box_row(f"{label}  {percent}"))

    dns_summary = f"DNS  {matched} совп. / {mismatch} расх."
    lines.extend(console.box_row(line) for line in wrap_text(dns_summary, content_width))
    if attention:
        separator = f" {console.glyph['bullet']} "
        for line in wrap_text("Расхождения  " + separator.join(attention), content_width):
            lines.append(console.box_row(line, role="muted"))
    lines.append(console.box_bottom())
    return "\n".join(lines)


def table(console: Console, rows: Sequence[HostRow]) -> str:
    if not rows:
        return console.style("Нет активных хостов для отображения.", "muted")

    width = console.width
    address_width = max(15, max(display_width(row.ip) for row in rows))
    if width < max(72, address_width + 50):
        lines = [console.style("Хосты", "strong"), console.rule(heavy=False)]
        for index, row in enumerate(rows):
            if index:
                lines.append("")
            mark = console.glyph[row.glyph_key]
            title = f"{row.ip}  {mark} {row.label}"
            if display_width(title) <= width:
                lines.append(console.style(row.ip, "strong") + "  " + console.style(f"{mark} {row.label}", row.role))
            else:
                lines.extend(console.style(line, "strong") for line in wrap_text(row.ip, width))
                lines.extend("  " + console.style(line, row.role) for line in wrap_text(f"{mark} {row.label}", width - 2))
            if row.domain and row.domain not in ("-", "—"):
                lines.extend("  " + line for line in wrap_text(row.domain, width - 2))
            if row.score is not None:
                lines.append("  " + console.style(f"Балл  {row.score} / 100", "muted"))
        return "\n".join(lines)

    include_proto = width >= max(92, address_width + 65)
    columns = [("Адрес", address_width), ("Статус", 18), ("Домен / сервис", None), ("Балл", 7)]
    if include_proto:
        columns.append(("TLS / 80", 12))
    domain_width = width - 2 - 2 * (len(columns) - 1) - sum(size or 0 for _, size in columns)
    sizes = [size or domain_width for _, size in columns]
    headers = [
        console.fit(label, size, "right" if label == "Балл" else "left")
        for (label, _), size in zip(columns, sizes)
    ]
    lines = ["  " + console.style("  ".join(headers).rstrip(), "muted"), console.rule(heavy=False)]
    for row in rows:
        mark = console.style(console.glyph[row.glyph_key], row.role)
        status_text = console.fit(row.label, sizes[1])
        cells = [
            console.fit(row.ip, sizes[0]),
            console.style(status_text, row.role),
            console.fit(row.domain, sizes[2]),
            console.fit(row.score if row.score is not None else "—", sizes[3], "right"),
        ]
        if include_proto:
            cells.append(console.fit(row.proto, sizes[4]))
        lines.append(f"{mark} " + "  ".join(cells).rstrip())
    return "\n".join(lines)


def column_widths(columns, width):
    specs = list(columns)
    while specs and sum(item[1] for item in specs) + 2 * (len(specs) - 1) > width:
        if len(specs) == 1:
            return [(max(0, width), specs[0][3])]
        specs.pop()
    sizes = [minimum for _, minimum, _, _ in specs]
    extra = width - sum(sizes) - 2 * max(0, len(sizes) - 1)
    for index, (_, _, preferred, _) in enumerate(specs):
        if preferred is not None:
            add = min(extra, max(0, preferred - sizes[index]))
            sizes[index] += add
            extra -= add
    for index, (_, _, preferred, _) in enumerate(specs):
        if preferred is None:
            sizes[index] += extra
            break
    return [(size, spec[3]) for size, spec in zip(sizes, specs)]

def column_line(console, values, specs):
    return "  ".join(
        console.fit(visible_text(str(value)), width, align)
        for value, (width, align) in zip(values, specs)
    ).rstrip()


def wrap_text(text: str, width: int) -> List[str]:
    lines = []
    current = ""
    for word in text.split():
        candidate = f"{current} {word}" if current else word
        if display_width(candidate) <= width:
            current = candidate
            continue
        if current:
            lines.append(current)
        start = 0
        cells = 0
        for index, char in enumerate(word):
            size = char_width(char)
            if cells + size > width:
                lines.append(word[start:index])
                start, cells = index, 0
            cells += size
        current = word[start:]
    if current or not lines:
        lines.append(current)
    return lines


def host_details(console: Console, detail: HostDetail) -> str:
    """Aligned key/value block used by ``-v``."""
    key_width = min(11, max((display_width(key) for key, _ in detail.fields), default=0) + 2)
    lines = [console.style(line, "strong") for line in wrap_text(detail.title, console.width)]
    for key, value in detail.fields:
        prefix = "  " + console.fit(key, key_width)
        available = max(12, console.width - display_width(prefix))
        wrapped = wrap_text(str(value), available)
        lines.append(prefix + wrapped[0])
        lines.extend(" " * display_width(prefix) + continuation for continuation in wrapped[1:])
    if detail.note:
        lines.extend("  " + console.style(line, "muted") for line in wrap_text(detail.note, console.width - 2))
    return "\n".join(lines)


def single_host_card(
    console: Console,
    *,
    ip: str,
    provider: str,
    verdict,
    badge: Optional[str],
    reason: str,
) -> str:
    role = verdict.role
    glyph = console.glyph[verdict.glyph_key]
    domain = verdict.domain
    width = min(console.width, 88)
    content_width = width - 4
    lines = [console.box_top("Хост", width=width)]
    for line in wrap_text(ip, content_width):
        lines.append(console.box_row(line, width=width, role="strong"))
    for line in wrap_text(provider, content_width):
        lines.append(console.box_row(line, width=width, role="muted"))
    lines.append(console.box_row(width=width))
    for line in wrap_text(f"{glyph}  {verdict.label}", content_width):
        lines.append(console.box_row(line, width=width, role=role))
    if domain and domain not in ("—", "-"):
        for line in wrap_text(domain, content_width):
            lines.append(console.box_row(line, width=width))
    if badge and badge != "—":
        lines.append(console.box_row("Балл  " + badge, width=width))
    for line in wrap_text(reason, content_width):
        lines.append(console.box_row(line, width=width, role="muted"))
    lines.append(console.box_bottom(width=width))
    return "\n".join(lines)


def footer(console: Console, lines: Sequence[str]) -> str:
    return "\n".join(console.style(line, "muted") for text in lines for line in wrap_text(text, console.width))


def menu(
    console: Console,
    *,
    title: str,
    options: Sequence[MenuOption],
    hint: Optional[str] = None,
) -> str:
    width = min(console.width, MENU_WIDTH)
    if console.rich:
        return capture(console, hotkeys(title, [(o.key, o.label) for o in options], width, hint))
    lines = [console.box_top(title, width=width)]
    for index, option in enumerate(options):
        if index == 1 or option.key == "0":
            lines.append(console.box_row(width=width))
        key = f"[{option.key}]  "
        for line_index, label in enumerate(wrap_text(option.label, width - 4 - display_width(key))):
            lines.append(console.box_row_parts([
                (key if line_index == 0 else " " * display_width(key), "accent" if index == 0 else "muted"),
                (label, "strong" if index == 0 else None),
            ], width=width))
    lines.append(console.box_bottom(width=width))
    if hint:
        lines.extend(console.style("  " + line, "muted") for line in wrap_text(hint, width - 2))
    return "\n".join(lines)


__all__ = [
    "HostDetail",
    "HostRow",
    "MenuOption",
    "footer",
    "header",
    "host_details",
    "menu",
    "milestone",
    "progress",
    "risk_badge",
    "rule",
    "single_host_card",
    "table",
    "verdict_card",
]


def capture(console, content):
    with console.rich.capture() as result:
        console.rich.print(content)
    return result.get().rstrip()


def hotkeys(title, options, width, hint=None, selected=None):
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    grid = Table.grid(padding=(0, 1), expand=True)
    grid.add_column(style="heading")
    grid.add_column(ratio=1, no_wrap=selected is not None)
    for index, (key, label) in enumerate(options):
        active = selected == index
        grid.add_row(("› " if active else "  ") + f"[{key}]", Text(label),
                     style="bold reverse" if active else "")
    return Panel(grid, title=Text(title, "heading"), subtitle=Text(hint, "muted") if hint else None,
                 border_style="cyan", width=width, title_align="left")


def _geo_summary(row):
    """Format compact ASN / Country string for table display."""
    return " / ".join(filter(None, (row.get("ASN"), row.get("Country")))) or None


def observed_tables(sections, target=""):
    """Build structured (title, headers, rows) tables for multi-port observations."""
    hosts = {r.get("Host") for key in ("Matches", "Observed", "Open ports")
             for r in sections.get(key, ()) if r.get("Host")}
    multi = sections.get("Batch", {}).get("Targets", 1) > 1 or len(hosts) > 1
    prefix = ("Host",) if multi else ()
    has_geo = any(k in row for row in sections["Matches"] for k in ("ASN", "Provider", "Country"))
    geo_col = ("ASN / Country",) if has_geo else ()
    verified = (*prefix, *geo_col, "Port", "SNI", "TLS", "ALPN", "Key Exchange", "TCP RTT (ms)", "TLS RTT (ms)")
    observed = (*prefix, "Port", "Probed SNI / Probes", "Actual Cert SAN / CN", "TLS", "ALPN", "TLS RTT (ms)")

    def observed_row(row):
        sni = row.get("Probed SNI") or "-"
        probes = row.get("Probe count", 1)
        cert = row.get("Actual Cert SAN / CN") or "-"
        if row.get("self_signed") is True or row.get("Self-Signed") is True:
            cert += " (Self-Signed)"
        elif row.get("Trust") == "Unverified retry":
            issuer = row.get("Issuer")
            cert += f" (Untrusted CA: {issuer})" if issuer else " (Untrusted CA)"
        cols = [row.get("Port"), f"{sni} ({probes} probes)", cert,
                row.get("TLS"), row.get("ALPNs") or row.get("ALPN"), row.get("TLS RTT (ms)")]
        return [row.get("Host") or target, *cols] if multi else cols

    def match_cell(row, key):
        if key == "Host":
            return row.get("Host") or target
        if key == "ASN / Country":
            return _geo_summary(row)
        return row.get(key)

    tls_ports = {(r.get("Host") or target, r.get("Port")) for r in sections["Observed"]}
    open_ports = [r for r in sections.get("Open ports", [])
                  if (r.get("Host") or target, r.get("port", r.get("Port"))) not in tls_ports]
    tables = [
        ("Verified Matches", verified,
         [[match_cell(r, k) for k in verified] for r in sections["Matches"]]),
        ("Observed TLS Endpoints (SAN)", observed,
         [observed_row(r) for r in sections["Observed"]]),
    ]
    if open_ports:
        tables.append((
            "Open Ports (Non-TLS)",
            (*prefix, "Port", "Protocol", "Connect RTT (ms)", "Banner / Details"),
            [([r.get("Host") or target] if multi else []) + [
                r.get("port", r.get("Port")),
                r.get("protocol", r.get("Protocol")),
                r.get("connect_ms", r.get("Connect RTT (ms)")),
                r.get("Banner", r.get("banner")),
            ] for r in open_ports],
        ))
    return tables


def _format_sub_details(finding):
    """Build compact Details / Headers summary for one subscription route finding."""
    from reality_checker.sub_probe import decode_profile_title, decode_subscription_userinfo

    parts = []
    headers = finding.get("Headers") or {}
    if endpoints := finding.get("Extracted endpoints"):
        protos = ", ".join(dict.fromkeys(ep.get("protocol") or "proxy" for ep in endpoints))
        parts.append(f"{len(endpoints)} endpoint(s) [{protos}]")
    if location := headers.get("location"):
        parts.append(f"location: {location}")
    if title := decode_profile_title(headers.get("profile-title")):
        parts.append(f"title: {title}")
    if raw_ui := headers.get("subscription-userinfo"):
        parsed_ui = decode_subscription_userinfo(raw_ui)
        if parsed_ui and parsed_ui.get("traffic"):
            parts.append(f"traffic: {parsed_ui['traffic']}")
        else:
            parts.append(f"userinfo: {raw_ui}")
    if auth := headers.get("www-authenticate"):
        parts.append(f"auth: {auth}")
    if not parts and (server := headers.get("server")):
        parts.append(f"server: {server}")
    if not parts and (preview := finding.get("Preview")):
        parts.append(preview)
    text = "; ".join(parts)
    if len(text) > 120:
        return text[:117] + "..."
    return text or "-"


def _format_endpoint_security(ep):
    sec = ep.get("security")
    tr = ep.get("transport")
    ep_type = ep.get("type")
    flow = ep.get("flow")
    if sec and sec != "none":
        if tr and tr not in ("tcp", "raw", "quic") and tr != sec:
            base = f"{sec} ({tr})"
        else:
            base = sec
    else:
        base = ep_type or tr or "none"
    return f"{base} / {flow}" if flow else base


def _format_pbk_sid(ep):
    pbk = ep.get("pbk")
    sid = ep.get("sid")
    if pbk and sid:
        return f"{pbk} / {sid}"
    if pbk:
        return pbk
    if sid:
        return f"- / {sid}"
    return "-"


def _format_live_cert_cell(row):
    status = row.get("Status")
    if status in ("Unreachable", "Invalid"):
        return row.get("Error") or "-"
    cert = row.get("Actual Cert SAN / CN") or "-"
    if status == "Self-Signed":
        return f"{cert} (Self-Signed)"
    if status == "Untrusted CA":
        issuer = row.get("Issuer")
        return f"{cert} (Untrusted CA: {issuer})" if issuer else f"{cert} (Untrusted CA)"
    if status == "Cert Mismatch":
        issuer = row.get("Issuer")
        return f"{cert} (Mismatch; CA: {issuer})" if issuer else f"{cert} (Mismatch)"
    return cert


def _live_verification_table(live_rows):
    has_geo = any(k in row for row in live_rows for k in ("ASN", "Provider", "Country"))
    geo_cols = ("ASN / Country",) if has_geo else ()
    headers = (
        "Remark", "Host:Port", "SNI", "Status", "TLS", "ALPN",
        "Key Exchange", "TLS RTT (ms)", *geo_cols, "Actual Cert SAN / CN",
    )
    rows = []
    for row in live_rows:
        rows.append([
            row.get("Remark") or "-",
            row.get("Host:Port") or "-",
            row.get("SNI") or "-",
            row.get("Status") or "-",
            row.get("TLS") or "-",
            row.get("ALPN") or "-",
            row.get("Key Exchange") or "-",
            row.get("TLS RTT (ms)"),
            *((_geo_summary(row),) if has_geo else ()),
            _format_live_cert_cell(row),
        ])
    return ("Live Node Verification", headers, rows)


def sub_tables(sections):
    """Build structured tables for ``reality sub`` findings, extracted endpoints, and live node checks."""
    findings = sections.get("Findings") or []
    path_rows = []
    for row in findings:
        ctype = (row.get("Content-Type") or "").split(";", 1)[0].strip() or "-"
        path_rows.append([
            row.get("Path") or "-",
            row.get("Status"),
            row.get("Size"),
            ctype,
            _format_sub_details(row),
        ])

    tables = [
        ("Found Paths", ("Path", "Status", "Size", "Type", "Details / Headers"), path_rows),
    ]
    endpoints = sections.get("Extracted endpoints") or []
    if endpoints:
        tables.append((
            "Extracted Reality / Proxy Endpoints",
            ("Remark", "Proto", "Host:Port", "Security", "SNI", "FP", "PBK / SID"),
            [[
                ep.get("remark") or "-",
                ep.get("protocol") or "-",
                ep.get("host:port") or "-",
                _format_endpoint_security(ep),
                ep.get("sni") or "-",
                ep.get("fp") or "-",
                _format_pbk_sid(ep),
            ] for ep in endpoints],
        ))
    if "Live Verification" in sections:
        tables.append(_live_verification_table(sections.get("Live Verification") or []))
    return tables


def osint_tables(sections):
    """Build structured tables for ``reality osint`` discovered routes and verified subscriptions."""
    records = sections.get("Discovered URLs & Routes") or []
    rows = [
        [
            row.get("Category") or "-",
            row.get("Source") or "-",
            row.get("URL") or row.get("Path") or "-",
            row.get("Status"),
        ]
        for row in records
    ]
    tables = [
        ("Discovered URLs & Routes", ("Category", "Source", "URL / Path", "Status"), rows),
    ]
    if "Verified Subscriptions" in sections:
        sub_rows = [
            [
                item.get("URL") or "-",
                item.get("Profile title") or "-",
                item.get("Traffic") or "-",
                item.get("Endpoints", 0),
                item.get("Alive TLS", 0),
                item.get("Status") or "-",
            ]
            for item in (sections.get("Verified Subscriptions") or [])
        ]
        tables.append((
            "Verified Subscriptions",
            ("URL", "Profile Title", "Traffic", "Endpoints", "Alive TLS", "Status"),
            sub_rows,
        ))
    if sections.get("Live Verification"):
        tables.append(_live_verification_table(sections["Live Verification"]))
    return tables


def rich_diagnostics(width, sections, target, details):
    from pathlib import Path
    from rich import box
    from rich.columns import Columns
    from rich.console import Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from .classify import metric_role

    def cell(key, value):
        role = metric_role(key, value)
        text = visible_text(str(value)) if value is not None else "—"
        if key == "Connect RTT (ms)" and isinstance(value, (int, float)):
            text = f"{value:.3f}"
        if value in ("Matched", "Verified"):
            text = "[OK] " + text
        elif value in ("direct", "cdn", "TLS", "HTTP", "TCP"):
            text = f"[{text.upper()}]"
            if key == "Protocol":
                role = {"TLS": "ok", "HTTP": "warn", "TCP": "accent"}[value]
        return Text(text, style=role)

    def card(title, fields, size=None):
        grid = Table.grid(padding=(0, 2), expand=True)
        grid.add_column(style="muted", max_width=max(14, (size or width) // 2 - 3))
        grid.add_column(ratio=1, overflow="fold")
        for key, value in fields.items():
            grid.add_row(Text(key), cell(key, value))
        return Panel(grid, title=Text(visible_text(title), "heading"), title_align="left",
                     border_style="cyan", width=size)

    def listing(title, headers, rows):
        if not rows and len(headers) > 3:
            return card(title, {"Results": "None"})
        if width < 78 and len(headers) > 3:
            return Group(*(card(title, dict(zip(headers, row))) for row in rows))
        table = Table(title=Text(visible_text(title), "heading"), title_justify="left",
                      box=box.SIMPLE_HEAD, border_style="muted", header_style="bold cyan",
                      padding=(0, 1), expand=True)
        for idx, key in enumerate(headers):
            numeric = key == "#" or "RTT" in key or key in ("Score", "Port", "Size", "Endpoints", "Alive TLS") or (
                key == "Status" and bool(rows) and all(isinstance(r[idx], int) or r[idx] is None for r in rows)
            )
            table.add_column(key, overflow="fold", justify="right" if numeric else "left")
        if not rows:
            table.add_row("—", "None", "—")
        for row in rows:
            table.add_row(*(cell(k, v) for k, v in zip(headers, row)))
        return table

    def matches(rows):
        ordered = sorted(rows, key=lambda r: (r.get("TCP connect (ms)") is None, r.get("TCP connect (ms)")))
        has_geo = any(k in r for r in ordered for k in ("ASN", "Provider", "Country"))
        geo_col = ("ASN / Country",) if has_geo else ()
        headers = ("#", "Host", *geo_col, "Server Name (SNI)", "TLS", "ALPN", "Key Exchange", "TCP RTT (ms)")
        return listing("Matched", headers,
                       [(i, r.get("Host", target), *((_geo_summary(r),) if has_geo else ()),
                         r.get("Server name"), r.get("TLS version"),
                         r.get("ALPN"), r.get("Key exchange"), r.get("TCP connect (ms)"))
                        for i, r in enumerate(ordered, 1)])

    def export_panels():
        import json
        from rich.json import JSON

        for title, snippet in sections.get("Reality export", {}).items():
            if isinstance(snippet, dict):
                content = JSON(json.dumps(snippet), indent=2)
                yield Panel(content, title=f"REALITY · {title}", title_align="left", border_style="cyan")
            else:
                yield card("REALITY export", {title: snippet})

    if "Calibration" in sections:
        profile = sections["Calibration"]
        return card("Calibration", {
            **({"Status": profile["Status"]} if "Status" in profile else {}),
            "Latitude": profile.get("latitude"), "Longitude": profile.get("longitude"),
            "Baseline RTT (ms)": profile.get("baseline_ms"),
            "Profile": Path.home() / ".reality" / "calibration.json",
        })
    if "Subscription Probe" in sections:
        sub_blocks = [card("Subscription Probe", sections["Subscription Probe"])]
        if sections.get("Subscription Metadata"):
            sub_blocks.append(card("Subscription Metadata", sections["Subscription Metadata"]))
        sub_blocks.extend(listing(title, headers, rows) for title, headers, rows in sub_tables(sections))
        return Group(*sub_blocks)
    if "Passive OSINT Discovery" in sections:
        osint_blocks = [card("Passive OSINT Discovery", sections["Passive OSINT Discovery"])]
        osint_blocks.extend(listing(title, headers, rows) for title, headers, rows in osint_tables(sections))
        return Group(*osint_blocks)
    if "Results" in sections:
        rows = sections["Results"]
        return Group(card("Batch Summary", sections["Batch"]),
                     listing("TLS observations", tuple(rows[0]), [tuple(row.values()) for row in rows]))
    if "Observed" in sections:
        return Group(
            card("Batch Summary", sections["Batch"]),
            *(listing(title, headers, rows) for title, headers, rows in observed_tables(sections, target)),
        )
    if "Batch" in sections:
        return Group(card("Batch Summary", sections["Batch"]), matches(sections["Matches"]), *export_panels())

    blocks = []
    service = sections.get("Service") or sections.get("Localhost") or sections.get("Reality", {})
    tls = sections.get("TLS", {})
    version = tls.get("TLS version") or tls.get("Version")
    status = service.get("Status") or "Unavailable"
    if service.get("Error"):
        status = "Failed"
    elif version and not service.get("Status"):
        status = "Matched" if version == "TLSv1.3" and tls.get("ALPN") == "h2" else "Incompatible"
    dossier = "Network" in sections
    if dossier:
        blocks.append(card("REALITY DOSSIER", {"Target": target, "Reality": status,
                                               "Checked UTC": service.get("Checked UTC")}))
        net = sections["Network"]
        loc = sections.get("Location", {})
        size = (width - 2) // 2 if width >= 92 else width
        network = card("Network & RDAP", {
            "ASN": net.get("ASN") or net.get("ASNs") or net.get("Registered origin ASN"),
            "Organization": net.get("Organization"), "Network name": net.get("Network name"),
            "Registrant": net.get("Registrant"), "Registered CIDR": net.get("Registered CIDR"),
            "Country": net.get("Registration country") or loc.get("Country"), "RDAP Source": net.get("RDAP"),
            **{k: net[k] for k in ("BGP prefix", "RIR", "Type") if k in net},
        }, size)
        if "Subnet" in sections:
            other = card("Subnet", sections["Subnet"], size)
        else:
            other = card("Location & Calibration", {
                "Claimed Coords": loc.get("Claimed coordinates"), "Distance (km)": loc.get("Distance (km)"),
                "Fiber Floor (ms)": loc.get("Fiber floor (ms)"), "Trace": loc.get("Trace"),
                "Measured RTT (ms)": loc.get("Trace min (ms)", loc.get("TCP RTT (ms)")),
                "Delta (ms)": loc.get("RTT minus floor (ms)"), "Location check": loc.get("Location check"),
                **{k: loc[k] for k in ("City", "Calibration", "Above baseline (ms)", "Trace error") if k in loc},
            }, size)
        blocks.append(Columns([network, other], padding=(0, 2)) if width >= 92 else Group(network, other))

    if "TLS" in sections:
        fields = {"Status": status, "Host": service.get("Host", target), "Peer IP": tls.get("Peer IP"), "Port": service.get("Port"),
                  "SNI": service.get("Server name", tls.get("Sent SNI")),
                  "TLS": version, "ALPN": tls.get("ALPN"), "Key Exchange": tls.get("Key exchange"),
                  "TCP RTT (ms)": tls.get("TCP connect (ms)"), "TLS RTT (ms)": tls.get("TLS handshake (ms)"),
                  "Chain and hostname": tls.get("Chain and hostname"), "Expires": tls.get("Expires"),
                  "Source": service.get("Source", "Saved response" if "Reality" in sections else None)}
        fields.update({k: tls[k] for k in ("Certificate CN", "Chain valid", "Cipher") if k in tls})
        if "Error" in service:
            fields["Error"] = service["Error"]
        blocks.append(card("TLS & Reality Audit" if dossier else f"REALITY TLS AUDIT · {target}", fields))
    if "TLS observations" in sections:
        analysis = sections["TLS observations"]
        fields = {k: v for k, v in analysis.items() if k != "Indicators" and v is not None}
        if dossier:
            fields = {k: fields[k] for k in ("Verdict", "Classification", "Cert Domain",
                                             "Handshake overhead (ms)", "elevated_tls_overhead") if k in fields}
        fields.update({f"Indicator {i}": item for i, item in enumerate(analysis["Indicators"], 1)})
        blocks.append(card(f"TLS OBSERVATIONS · {target}", fields))
    if "Recorded services" in sections:
        blocks.append(card("Recorded services", sections["Recorded services"]))
    inventory = sections.get("Local TCP listeners", {})
    if "Error" in inventory:
        blocks.append(card("Local TCP listeners", inventory))
    if "Open ports" in sections:
        open_rows = sections["Open ports"]
        has_banner = any(r.get("Banner", r.get("banner")) for r in open_rows)
        headers = ("Port", "Protocol", "Connect RTT (ms)", "Banner / Details") if has_banner else ("Port", "Protocol", "Connect RTT (ms)")
        blocks.append(listing("Open Ports · " + target, headers,
                              [(r["port"], r["protocol"], r["connect_ms"], r.get("Banner", r.get("banner"))) if has_banner
                               else (r["port"], r["protocol"], r["connect_ms"])
                               for r in open_rows]))
    if "SNI candidates" in sections:
        probes = sections["SNI candidates"]
        blocks.append(card("SNI · Batch Summary", {k: v for k, v in probes.items() if k != "Matches"}))
        for external, title in ((False, "Local SNI · steal-oneself"), (True, "Verified external dest")):
            rows = []
            for row in probes.get("Matches", []):
                if (row["Scope"] == "External") != external:
                    continue
                rows.append((row["Server name"], row["Peer IP"] if external else row["Scope"],
                             row["TLS handshake (ms)"], f"AS{row['ASN']}" if row["ASN"] else None,
                             row["Country"], row["Type"]))
            if rows:
                blocks.append(listing(title, ("Domain", "Peer IP" if external else "Match",
                                              "TLS RTT (ms)", "ASN", "Country", "Type"), rows))
    if details and dossier:
        rows = []
        for r in details[:10]:
            provider = " / ".join(str(v) for v in (r.get("org"), f"AS{r['asn']}" if r.get("asn") else "") if v)
            rows.append((r["domain"], provider or None, r.get("country_code"), r.get("hosting_type"),
                         r.get("rtt_ms"), r.get("reliability_score")))
        blocks.append(listing("Recommended SNI Targets · database", ("Domain", "Provider / ASN", "Country",
                                                                    "Type", "Base RTT", "Score"), rows))
    if dossier:
        advice = ("Confirm the certificate and location against operator records." if status == "Matched"
                  else "Check the service address, SNI and certificate before retrying.")
        blocks.append(card("Summary", sections.get("Summary") or {"Reality": status, "Next step": advice}))
    return Group(*blocks, *export_panels())
