"""
Terminal presentation layer for Reality.

The package is deliberately dependency-free: it renders plain strings and lets
the CLI decide where to write them. That keeps every screen testable with
fixed width / colour settings.
"""

from reality_checker.ui.classify import HostVerdict, classify_result
from reality_checker.ui.console import Console, display_width
from reality_checker.ui.progress import ProgressReporter
from reality_checker.ui.render import (
    HostDetail,
    HostRow,
    MenuOption,
    footer,
    header,
    host_details,
    menu,
    milestone,
    progress,
    risk_badge,
    rule,
    single_host_card,
    table,
    verdict_card,
)

__all__ = [
    "Console",
    "HostDetail",
    "HostRow",
    "HostVerdict",
    "MenuOption",
    "ProgressReporter",
    "classify_result",
    "display_width",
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
