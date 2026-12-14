"""Live/non-interactive progress reporting that never corrupts piped output."""

from __future__ import annotations

from contextlib import contextmanager
import time
from typing import Optional

from reality_checker.ui.console import Console, display_width
from reality_checker.ui.render import milestone, progress


def format_eta(seconds: Optional[float]) -> Optional[str]:
    if seconds is None or seconds < 0:
        return None
    total = int(round(seconds))
    hours, remainder = divmod(total, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


class ProgressReporter:
    """TTY: one rewritten line. Pipe: 10% milestones. ``quiet``: nothing."""

    def __init__(
        self,
        console: Console,
        total: int,
        *,
        live: bool = True,
        quiet: bool = False,
    ):
        self.console = console
        self.total = max(0, total)
        self.live = live and console.is_tty and not console.plain and not quiet
        self.quiet = bool(quiet)
        self._started = time.monotonic()
        self._last_line_width = 0
        self._last_draw_time = None
        self._last_bucket = -1
        self._frames = console.glyph["spinner"]
        self._frame = 0
        self._rich = None

    def _stats(self, done: int, elapsed: float) -> tuple[Optional[float], Optional[str]]:
        rate = (done / elapsed) if done and elapsed > 0 else None
        eta = None
        if rate and self.total:
            eta = format_eta(max(0.0, (self.total - done) / rate))
        return rate, eta

    def update(
        self,
        done: int,
        *,
        stage: str = "",
        tls: Optional[int] = None,
        attention: Optional[int] = None,
    ) -> None:
        if self.quiet:
            return
        if self.live and self.console.rich:
            counters = "  ".join(f"{label} {count}" for label, count in (("TLS", tls), ("!", attention))
                                 if count is not None)
            if self._rich is None:
                self._rich = rich_progress(self.console)
                self._task = self._rich.add_task(stage, total=self.total, counters=counters)
                self._rich.start()
            self._rich.update(self._task, completed=done, description=stage, counters=counters)
            return
        if self.live:
            now = time.monotonic()
            if self._last_draw_time is not None and now - self._last_draw_time < 0.10 and done < self.total:
                return
            self._last_draw_time = now
            rate, eta = self._stats(done, now - self._started)
            complete = done >= self.total
            spinner = " " if complete else self._frames[self._frame % len(self._frames)]
            self._frame += 1
            viewport_width, _ = self.console.viewport()
            line = progress(
                self.console,
                done,
                self.total,
                stage=stage,
                rate=None if complete else rate,
                eta=None if complete else eta,
                tls=tls,
                attention=attention,
                spinner=spinner, width=viewport_width,
            )
            width = display_width(line)
            if self.console.ansi_enabled:
                clear_tail = "\x1b[K"
            else:
                clear_tail = " " * max(0, min(self._last_line_width, viewport_width) - width)
            self.console.stream.write("\r" + line + clear_tail)
            self.console.flush()
            self._last_line_width = width
            return

        percent = (done / self.total * 100.0) if self.total else 100.0
        bucket = min(10, int(percent // 10))
        if bucket > self._last_bucket:
            self._last_bucket = bucket
            self.console.write(
                milestone(self.console, done, self.total, tls=tls, attention=attention)
            )
            self.console.flush()

    def finish(self) -> None:
        if self.quiet:
            return
        if self._rich is not None:
            self._rich.stop()
            self._rich = None
        if self.live and self._last_line_width:
            self.console.write()
            self.console.flush()
            self._last_line_width = 0


def rich_progress(console):
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

    return Progress(SpinnerColumn(), TextColumn("{task.description}", style="accent"),
                    BarColumn(bar_width=None, complete_style="cyan", finished_style="ok"),
                    MofNCompleteColumn(), TextColumn("{task.fields[counters]}", style="ok"),
                    TimeElapsedColumn(), console=console.rich, transient=True, expand=True)


@contextmanager
def batch_progress(console, label, total=None):
    if not console.rich:
        yield None
        return
    with rich_progress(console) as progress:
        task = progress.add_task(label, total=total, counters="Matched 0")

        def update(done, total, matched, current_item):
            progress.update(task, completed=done, total=total, counters=f"Matched {matched}")

        yield update
