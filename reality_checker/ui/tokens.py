"""Design tokens: semantic palette, glyphs and human labels shared by CLI screens."""

# ANSI SGR codes by semantic role. Roles are named after meaning, not colour.
ROLE_CODES = {
    "title": "\033[1;96m",
    "accent": "\033[96m",
    "ok": "\033[92m",
    "warn": "\033[93m",
    "bad": "\033[91m",
    "info": "\033[94m",
    "muted": "\033[90m",
    "strong": "\033[1m",
    "reset": "\033[0m",
}

UNICODE_GLYPHS = {
    "ok": "+",
    "bad": "×",
    "warn": "!",
    "info": "i",
    "unknown": "~",
    "offline": "·",
    "bullet": "·",
    "arrow": "→",
    "up": "↑",
    "down": "↓",
    "full": "█",
    "empty": "░",
    "hbar": "─",
    "hheavy": "━",
    "vbar": "│",
    "tl": "╭",
    "tr": "╮",
    "bl": "╰",
    "br": "╯",
    "ellipsis": "…",
    "spinner": "|/-\\",
}

ASCII_GLYPHS = {
    "ok": "+",
    "bad": "x",
    "warn": "!",
    "info": "i",
    "unknown": "~",
    "offline": ".",
    "bullet": "-",
    "arrow": "->",
    "up": "^",
    "down": "v",
    "full": "#",
    "empty": "-",
    "hbar": "-",
    "hheavy": "=",
    "vbar": "|",
    "tl": "+",
    "tr": "+",
    "bl": "+",
    "br": "+",
    "ellipsis": "...",
    "spinner": "|/-\\",
}

# Risk levels -> role used for colouring and a short Russian label.
RISK_ROLES = {
    "LOW": "ok",
    "MODERATE": "warn",
    "HIGH": "warn",
    "CRITICAL": "bad",
    "UNKNOWN": "muted",
}
RISK_LABELS = {
    "LOW": "НИЗКИЙ",
    "MODERATE": "СРЕДНИЙ",
    "HIGH": "ВЫСОКИЙ",
    "CRITICAL": "КРИТИЧЕСКИЙ",
    "UNKNOWN": "НЕТ ДАННЫХ",
}

# Subnet verdict statuses -> role.
VERDICT_ROLES = {
    "DOOMED": "bad",
    "WARNING": "warn",
    "CLEAN": "ok",
    "INSUFFICIENT_DATA": "muted",
}
VERDICT_GLYPHS = {
    "DOOMED": "warn",
    "WARNING": "warn",
    "CLEAN": "ok",
    "INSUFFICIENT_DATA": "info",
}

# Risk factor names -> short Russian captions for the -v score breakdown.
FACTOR_LABELS = {
    "subnet_origin": "DNS",
    "port_80_asymmetry": "Порт 80",
    "port_80_closed": "Порт 80",
    "ptr_vps_leak": "PTR",
    "tls_compliance": "TLS",
    "hosting_reputation": "Хостинг",
    "fallback_anomaly": "RTT",
}

DEFAULT_WIDTH = 100
MENU_WIDTH = 68
MIN_WIDTH = 40
MAX_WIDTH = 160

# --------------------------------------------------------------------------- #
# Shared visual language for every surface: CLI (roles above), Web Dashboard
# and the static HTML report (hex palette below). Keep new colours here only.
# --------------------------------------------------------------------------- #
PALETTE = {
    "bg": "#080c14",
    "surface": "#0f1724",
    "surface-2": "#152033",
    "border": "#223148",
    "border-soft": "#1a2638",
    "text": "#eef4fb",
    "text-sub": "#9fb0c7",
    "text-muted": "#6b7d96",
    "accent": "#38bdf8",
    "accent-strong": "#0ea5e9",
    "ok": "#34d399",
    "warn": "#fbbf24",
    "bad": "#f87171",
    "info": "#60a5fa",
}

ROLE_HEX = {
    "title": PALETTE["accent"],
    "accent": PALETTE["accent"],
    "ok": PALETTE["ok"],
    "warn": PALETTE["warn"],
    "bad": PALETTE["bad"],
    "info": PALETTE["info"],
    "muted": PALETTE["text-sub"],
    "strong": PALETTE["text"],
}

FONT_STACK = (
    '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, '
    '"Helvetica Neue", Arial, sans-serif'
)
MONO_STACK = (
    'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, '
    '"Liberation Mono", monospace'
)

# One verdict vocabulary for CLI badges, Web UI badges and HTML-report filters.
STATUS_LABELS = {
    "mismatch": {"label": "Расхождение DNS", "role": "bad", "glyph": "bad"},
    "native": {"label": "Адрес есть в DNS", "role": "ok", "glyph": "ok"},
    "prefix": {"label": "Префикс / ASN", "role": "warn", "glyph": "warn"},
    "ip_cert": {"label": "IP-сертификат", "role": "ok", "glyph": "ok"},
    "cdn": {"label": "CDN / Edge", "role": "info", "glyph": "info"},
    "sni_required": {"label": "Нужен SNI", "role": "warn", "glyph": "warn"},
    "device": {"label": "Устройство", "role": "info", "glyph": "info"},
    "self_signed": {"label": "Самоподписан", "role": "info", "glyph": "info"},
    "panel": {"label": "Панель / Хостинг", "role": "info", "glyph": "info"},
    "no_sni_stub": {"label": "Заглушка No-SNI", "role": "info", "glyph": "info"},
    "no_domain": {"label": "Без домена", "role": "muted", "glyph": "unknown"},
    "tls_error": {"label": "Ошибка TLS", "role": "warn", "glyph": "warn"},
    "sni_failed": {"label": "Таймаут TLS", "role": "muted", "glyph": "offline"},
    "tcp_reset": {"label": "Сброс TLS", "role": "muted", "glyph": "offline"},
    "offline": {"label": "Нет TCP", "role": "muted", "glyph": "offline"},
    "http_only": {"label": "Только HTTP", "role": "muted", "glyph": "unknown"},
    "dns_unresolved": {"label": "Не опр. (DNS)", "role": "warn", "glyph": "warn"},
    "unknown": {"label": "Не определено", "role": "muted", "glyph": "unknown"},
}

STATUS_ATTENTION = frozenset({"mismatch", "prefix", "dns_unresolved", "tls_error", "sni_required"})
STATUS_MATCH = frozenset({"native", "ip_cert", "cdn"})


def css_variables() -> str:
    """CSS custom properties generated from the shared palette."""
    lines = [":root {"]
    for name, value in PALETTE.items():
        lines.append(f"  --color-{name}: {value};")
    lines.append(f"  --font-sans: {FONT_STACK};")
    lines.append(f"  --font-mono: {MONO_STACK};")
    lines.append("  --radius-sm: 8px;")
    lines.append("  --radius-md: 12px;")
    lines.append("  --radius-lg: 16px;")
    lines.append("}")
    return "\n".join(lines)


def status_meta(key: str) -> dict:
    """Label/role/glyph for a status key, falling back to the unknown entry."""
    return STATUS_LABELS.get(key, STATUS_LABELS["unknown"])



def diagnostic_theme():
    from rich.theme import Theme

    return Theme({
        "ok": "bold bright_green", "warn": "yellow", "bad": "bold red",
        "accent": "bright_cyan", "heading": "bold bright_cyan", "muted": "dim",
    })
