"""Console abstraction: terminal detection plus width/colour/unicode aware layout helpers."""

from __future__ import annotations

import os
import shutil
import sys
import unicodedata
from typing import Optional, Sequence, Tuple

from reality_checker.ui.tokens import (
    ASCII_GLYPHS,
    DEFAULT_WIDTH,
    MAX_WIDTH,
    MIN_WIDTH,
    ROLE_CODES,
    UNICODE_GLYPHS,
)


def char_width(char: str) -> int:
    """Return the number of terminal cells a single character occupies."""
    if unicodedata.category(char) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def display_width(text: str) -> int:
    """Return the printable width of a string, ignoring ANSI escape sequences."""
    width = 0
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\033":
            # Skip CSI/SGR sequences: ESC [ ... m
            end = text.find("m", index)
            index = length if end == -1 else end + 1
            continue
        width += char_width(char)
        index += 1
    return width


def visible_text(value: str) -> str:
    return "".join(char if char.isprintable() else " " for char in value)


def _is_tty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _enable_virtual_terminal(stream) -> bool:
    if os.name != "nt":
        return os.environ.get("TERM") not in ("dumb", "")

    import ctypes
    import msvcrt
    from ctypes import wintypes

    try:
        handle = wintypes.HANDLE(msvcrt.get_osfhandle(stream.fileno()))
    except (AttributeError, OSError, ValueError):
        return False
    mode = wintypes.DWORD()
    api = ctypes.windll.kernel32
    if not api.GetConsoleMode(handle, ctypes.byref(mode)):
        return False
    return bool(api.SetConsoleMode(handle, mode.value | 0x0004))


def _supports_unicode(stream) -> bool:
    encoding = getattr(stream, "encoding", None)
    if not encoding:
        return True
    try:
        "╭─│".encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


class Console:
    """Width/colour aware output surface used by every CLI screen."""

    def __init__(
        self,
        stream=None,
        width: Optional[int] = None,
        color: Optional[bool] = None,
        unicode: Optional[bool] = None,
        plain: bool = False,
    ):
        self.stream = stream if stream is not None else sys.stdout
        self.rich = None
        self.is_tty = _is_tty(self.stream)
        self.plain = plain
        self.ansi_enabled = self.is_tty and not plain and _enable_virtual_terminal(self.stream)

        if width is None:
            if self.is_tty:
                width = shutil.get_terminal_size(fallback=(DEFAULT_WIDTH, 24)).columns
            else:
                width = DEFAULT_WIDTH
        self.width = max(MIN_WIDTH, min(MAX_WIDTH, int(width)))

        if plain:
            color = False
            unicode = False
        if color is None:
            color = (
                self.ansi_enabled
                and os.environ.get("NO_COLOR") is None
            )
        self.color_enabled = bool(color)

        if unicode is None:
            unicode = _supports_unicode(self.stream)
        self.unicode = bool(unicode) and not plain
        self.glyph = dict(UNICODE_GLYPHS if self.unicode else ASCII_GLYPHS)
        self.ellipsis = self.glyph["ellipsis"]

    # ------------------------------------------------------------------ basic
    def style(self, text: str, role: Optional[str] = None) -> str:
        if not text or not role or not self.color_enabled:
            return text
        code = ROLE_CODES.get(role)
        if not code:
            return text
        return f"{code}{text}{ROLE_CODES['reset']}"

    def write(self, text: str = "", end: str = "\n") -> None:
        self.stream.write(text + end)

    def flush(self) -> None:
        try:
            self.stream.flush()
        except (AttributeError, ValueError, OSError):
            pass

    def viewport(self) -> Tuple[int, int]:
        if not self.is_tty:
            return self.width, 24
        size = shutil.get_terminal_size(fallback=(self.width + 1, 24))
        return min(self.width, max(1, size.columns - 1)), max(1, size.lines)

    # --------------------------------------------------------------- fitting
    def clip(self, text: str, width: int) -> str:
        """Truncate text to width cells, appending an ellipsis when shortened."""
        text = str(text)
        if width <= 0:
            return ""
        if display_width(text) <= width:
            return text
        ellipsis = self.ellipsis
        budget = max(0, width - display_width(ellipsis))
        out = []
        used = 0
        for char in text:
            cells = char_width(char)
            if used + cells > budget:
                break
            out.append(char)
            used += cells
        return "".join(out) + ellipsis

    def fit(self, text: str, width: int, align: str = "left") -> str:
        """Clip or pad text to exactly ``width`` cells."""
        text = self.clip(str(text), width)
        gap = max(0, width - display_width(text))
        if align == "right":
            return " " * gap + text
        if align == "center":
            left = gap // 2
            return " " * left + text + " " * (gap - left)
        return text + " " * gap

    # ---------------------------------------------------------------- layout
    def rule(self, width: Optional[int] = None, heavy: bool = True) -> str:
        cells = width if width is not None else self.width
        char = self.glyph["hheavy"] if heavy else self.glyph["hbar"]
        return self.style(char * max(0, cells), "muted")

    def box_top(self, title: Optional[str] = None, width: Optional[int] = None) -> str:
        cells = width if width is not None else self.width
        inner = max(4, cells - 2)
        glyph = self.glyph
        if not title:
            return glyph["tl"] + self.style(glyph["hbar"] * inner, "muted") + glyph["tr"]
        label = f" {title} "
        if display_width(label) > inner - 4:
            label = f" {self.clip(title, max(1, inner - 5))} "
        remaining = inner - 1 - display_width(label)
        return (
            glyph["tl"]
            + self.style(glyph["hbar"], "muted")
            + self.style(label, "strong")
            + self.style(glyph["hbar"] * max(0, remaining), "muted")
            + glyph["tr"]
        )

    def box_row(self, content: str = "", width: Optional[int] = None, role: Optional[str] = None) -> str:
        return self.box_row_parts([(content, role)], width=width)

    def box_row_parts(
        self,
        parts: Sequence[Tuple[str, Optional[str]]],
        width: Optional[int] = None,
    ) -> str:
        cells = width if width is not None else self.width
        inner = max(4, cells - 2)
        content_width = sum(display_width(text) for text, _ in parts)
        max_content = max(1, inner - 2)
        if content_width > max_content:
            parts = self._clip_parts(parts, max_content)
            content_width = sum(display_width(text) for text, _ in parts)
        rendered = "".join(
            self.style(text, role) if role else text for text, role in parts
        )
        padding = max(0, inner - 1 - content_width)
        border = self.style(self.glyph["vbar"], "muted")
        return border + " " + rendered + " " * padding + border

    def box_bottom(self, width: Optional[int] = None) -> str:
        cells = width if width is not None else self.width
        inner = max(4, cells - 2)
        glyph = self.glyph
        return glyph["bl"] + self.style(glyph["hbar"] * inner, "muted") + glyph["br"]

    def _clip_parts(
        self,
        parts: Sequence[Tuple[str, Optional[str]]],
        max_width: int,
    ) -> list:
        out = []
        used = 0
        for text, role in parts:
            remaining = max_width - used
            if remaining <= 0:
                break
            clipped = self.clip(text, remaining)
            out.append((clipped, role))
            used += display_width(clipped)
            if display_width(clipped) < display_width(text):
                break
        return out


def make_console(fmt="auto", width=None, no_color=False):
    if fmt in ("plain", "json") or (fmt == "auto" and not _is_tty(sys.stdout)):
        return Console(width=width, plain=True)
    try:
        from rich.console import Console as RichConsole
        from .tokens import diagnostic_theme
    except ImportError:
        if fmt == "rich":
            raise ValueError("Install rich>=13.7.0 for --format rich") from None
        return Console(width=width, plain=True)

    color = not no_color and "NO_COLOR" not in os.environ
    output = Console(width=width, color=color)
    if width is not None:
        output.width = width
    forced = fmt == "rich" and not output.is_tty
    output.rich = RichConsole(file=output.stream, width=output.width, theme=diagnostic_theme(),
                              force_terminal=output.is_tty or (fmt == "rich" and color), markup=False,
                              force_interactive=output.is_tty, legacy_windows=False if forced else None,
                              color_system=("standard" if forced else "auto") if color else None, highlight=False)
    return output
