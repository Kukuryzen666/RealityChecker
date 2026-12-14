"""Keyboard navigation for an interactive terminal."""

import os
import sys
from contextlib import contextmanager
from dataclasses import dataclass

from reality_checker.ui.console import display_width, visible_text
from reality_checker.ui.render import capture, column_line, column_widths, hotkeys, wrap_text


_WINDOWS_KEYS = {
    "H": "up", "P": "down", "K": "left", "M": "right",
    "G": "home", "O": "end", "I": "page_up", "Q": "page_down",
}
_ESCAPE_KEYS = {
    b"A": "up", b"B": "down", b"C": "right", b"D": "left",
    b"H": "home", b"F": "end", b"1~": "home", b"4~": "end",
    b"5~": "page_up", b"6~": "page_down",
}
_COMMON_KEYS = {"\r": "enter", "\n": "enter", "\x1b": "escape", "\x04": "escape", "\t": "tab"}


def _read_windows_key():
    import msvcrt
    import time

    while not msvcrt.kbhit():
        time.sleep(0.02)
    key = msvcrt.getwch()
    if key in ("\x00", "\xe0"):
        return _WINDOWS_KEYS.get(msvcrt.getwch(), "")
    return _COMMON_KEYS.get(key, key)


def _read_posix_key(fd):
    import select

    raw = os.read(fd, 1)
    if raw != b"\x1b":
        key = raw.decode("ascii", errors="ignore") if raw else "\x04"
        return _COMMON_KEYS.get(key, key)

    if not select.select([fd], [], [], 0.05)[0]:
        return "escape"
    if os.read(fd, 1) not in (b"[", b"O"):
        return ""

    sequence = bytearray()
    while len(sequence) < 12 and select.select([fd], [], [], 0.05)[0]:
        char = os.read(fd, 1)
        if not char:
            break
        sequence.extend(char)
        if b"@" <= char <= b"~":
            return _ESCAPE_KEYS.get(bytes(sequence), "")
    return ""


@dataclass
class ListPosition:
    first: int = 0


class Navigator:
    def __init__(self, console, read_key):
        self.console = console
        self.read_key = read_key

    @classmethod
    def for_terminal(cls, console):
        if not console.ansi_enabled or not sys.stdin.isatty():
            return None
        if os.name == "nt":
            return cls(console, _read_windows_key)
        try:
            read_fd = sys.stdin.fileno()
        except (OSError, ValueError):
            return None
        return cls(console, lambda: _read_posix_key(read_fd))

    @contextmanager
    def screen(self):
        with self._input_mode():
            try:
                self.console.write("\x1b[?1049h\x1b[?25l", end="")
                yield
            finally:
                self.console.write("\x1b[?25h\x1b[?1049l", end="")
                self.console.flush()

    @staticmethod
    @contextmanager
    def _input_mode():
        if os.name == "nt":
            yield
            return

        import termios
        import tty

        fd = sys.stdin.fileno()
        mode = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd, termios.TCSANOW)
            yield
        finally:
            termios.tcsetattr(fd, termios.TCSANOW, mode)

    def viewport(self):
        return self.console.viewport()

    def draw(self, lines):
        frame = "".join(f"\x1b[{row};1H{text}\x1b[K" for row, text in enumerate(lines, 1))
        self.console.write(frame + "\x1b[J", end="")
        self.console.flush()

    def choose(self, title, count, label, *, selected=0, subtitle="", shortcuts=None,
               action_hint="", columns=(), actions=0, position=None):
        if not count:
            return None
        arrows = "↑↓" if self.console.unicode else "Вверх/вниз"
        hint = f"{arrows} Выбор · Enter Открыть · Esc Назад"
        if shortcuts is not None:
            hint += " · Tab Ввод цели"
        if action_hint:
            hint += f" · {action_hint}"
        page_start = position.first if position is not None else actions

        while True:
            width, height = self.viewport()
            help_lines = wrap_text(hint, width)
            head = [self.console.style(self.console.clip(visible_text(title), width), "title")]
            if subtitle:
                meta = [part for line in subtitle.splitlines() for part in wrap_text(visible_text(line), width)]
                head.extend(meta[:max(1, height // 3)])
            available_rows = max(1, height - len(head) - len(help_lines) - 4)

            specs = column_widths(columns, width - 2)
            show_heading = bool(specs) and count > actions and available_rows >= 4
            page_size = available_rows - (2 if show_heading else 0)
            pinned = actions if actions and count > actions and page_size > actions + 1 else 0
            if pinned:
                page_size -= pinned + 1
            last_start = max(pinned, count - page_size)
            page_start = min(last_start, max(pinned, page_start))
            if selected >= pinned:
                page_start = min(page_start, selected)
                page_start = max(page_start, selected - page_size + 1)
            if position is not None:
                position.first = page_start

            def row(index):
                current = index == selected
                marker = ("> " if current else "  ")[:width]
                item = label(index)
                if isinstance(item, str):
                    text = self.console.clip(visible_text(item), width - len(marker))
                else:
                    text = column_line(self.console, item, specs)
                text = marker + text
                return self.console.style(text, "title") if current else text

            body = []
            if pinned:
                body.extend(row(index) for index in range(pinned))
                body.append("")
            if show_heading and page_start >= actions:
                heading = column_line(self.console, (spec[0] for spec in columns), specs)
                body.append("  " + self.console.style(heading, "strong"))
                table_width = sum(size for size, _ in specs) + 2 * len(specs)
                body.append(self.console.rule(table_width, heavy=False))
            body.extend(row(index) for index in range(page_start, min(count, page_start + page_size)))
            if columns:
                body.extend([""] * max(0, available_rows - len(body)))
            if columns and selected < actions:
                counter = "Действия"
            elif columns:
                counter = f"Запись {selected - actions + 1} / {count - actions}"
            else:
                counter = f"{selected + 1} / {count}"
            if self.console.rich and shortcuts and not columns and width >= 40 and height >= 10:
                items = [label(i).split("  ", 1) for i in range(page_start, min(count, page_start + page_size))]
                options = [(item[0].strip("[]"), item[-1]) for item in items]
                panel = hotkeys(title, options, width, subtitle, selected - page_start)
                self.draw([*capture(self.console, panel).splitlines(), counter, *help_lines][:height])
            else:
                self.draw([*head, "", *body, "", counter, *help_lines][:height])

            key = self.read_key()
            if key in ("enter", "right"):
                return selected
            if key in ("escape", "left", "q"):
                return None
            if key == "tab" and shortcuts is not None:
                return -1
            if shortcuts is not None and key in shortcuts:
                selected = shortcuts[key]
            elif key == "home":
                selected = 0
                page_start = pinned
            elif key == "end":
                selected = count - 1
            else:
                step = {"up": -1, "down": 1, "page_up": -page_size, "page_down": page_size}.get(key, 0)
                new_selection = min(count - 1, max(0, selected + step))
                if key in ("page_up", "page_down"):
                    page_start += new_selection - selected
                selected = new_selection

    def _detail_lines(self, rows, width):
        field_width = min(18, max(
            (display_width(row[0]) for row in rows if isinstance(row, tuple)),
            default=0,
        ))
        for row in rows:
            if not isinstance(row, tuple):
                yield from wrap_text(visible_text(row), width)
                continue
            name, value = (visible_text(str(part)) for part in row)
            if width < field_width + 14:
                yield from wrap_text(name, width)
                yield from ("  " + part for part in wrap_text(value, max(1, width - 2)))
                continue
            prefix = self.console.fit(name, field_width) + "  "
            values = wrap_text(value, width - field_width - 2)
            yield prefix + values[0]
            yield from (" " * (field_width + 2) + part for part in values[1:])

    def details(self, title, lines, *, has_previous=False, has_next=False):
        scroll = 0
        horizontal = "←→" if self.console.unicode else "Влево/вправо"
        vertical = "↑↓" if self.console.unicode else "Вверх/вниз"
        navigation = f"{horizontal} Записи · " if has_previous or has_next else ""
        hint = f"{navigation}{vertical} Прокрутка · Esc К списку"
        while True:
            width, height = self.viewport()
            help_lines = wrap_text(hint, width)
            body = list(self._detail_lines(lines, width))
            page_size = max(1, height - len(help_lines) - 3)
            last_page = max(0, len(body) - page_size)
            scroll = min(scroll, last_page)
            visible = body[scroll:scroll + page_size]
            visible.extend([""] * (page_size - len(visible)))
            heading = self.console.style(self.console.clip(visible_text(title), width), "title")
            self.draw([heading, "", *visible, "", *help_lines][:height])

            key = self.read_key()
            if key in ("escape", "enter", "q"):
                return 0
            if key == "left":
                return -1 if has_previous else 0
            if key == "right" and has_next:
                return 1
            if key == "home":
                scroll = 0
            elif key == "end":
                scroll = last_page
            else:
                step = {"up": -1, "down": 1, "page_up": -page_size, "page_down": page_size}.get(key, 0)
                scroll = max(0, scroll + step)

    def browse(self, title, count, label, detail, *, subtitle=""):
        if not count:
            self.pause()
            return
        selected = 0
        position = ListPosition()
        with self.screen():
            while True:
                chosen = self.choose(title, count, label, selected=selected, subtitle=subtitle, position=position)
                if chosen is None:
                    return
                selected = self.inspect(count, detail, chosen)

    def inspect(self, count, detail, selected):
        while True:
            heading, lines = detail(selected)
            movement = self.details(
                heading, lines, has_previous=selected > 0, has_next=selected + 1 < count,
            )
            if not movement:
                return selected
            selected += movement

    def pause(self):
        self.console.write("Enter или Esc — к меню")
        self.console.flush()
        with self._input_mode():
            while self.read_key() not in ("enter", "escape", "left", "q"):
                pass
