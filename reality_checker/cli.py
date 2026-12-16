"""
Command-Line Interface for Reality.

Compact, width-aware screens: one-line context header, live progress, subnet
verdict card, adaptive host table and aligned verbose details. Rendering lives
in ``reality_checker.ui``; this module only wires data, flags and exit codes.
"""

import argparse
import asyncio
import ipaddress
import json
import logging
import math
import os
import sqlite3
import socket
import sys
import textwrap
import time
import traceback
from pathlib import Path
from contextlib import aclosing, nullcontext
from dataclasses import asdict
from datetime import datetime
from typing import List

from reality_checker import __version__
from reality_checker.asn_lookup import ASNResolver
from reality_checker.config import DEFAULT_CONCURRENCY, DEFAULT_TIMEOUT, MAX_SCAN_TARGETS
from reality_checker.db import RealityDatabase
from reality_checker.exporter import ReportExporter
from reality_checker.risk_engine import BanRiskEngine
from reality_checker.scanner import RealityScanner, ScanResult, clean_and_validate_domain
from reality_checker.sni_matcher import SNIMatcher
from reality_checker.ui import (
    Console,
    HostDetail,
    HostRow,
    MenuOption,
    ProgressReporter,
    classify_result,
    footer,
    header,
    host_details,
    menu,
    risk_badge,
    rule,
    single_host_card,
    table,
    verdict_card,
)
from reality_checker.ui.console import make_console
from reality_checker.ui.progress import batch_progress
from reality_checker.ui.navigation import ListPosition, Navigator
from reality_checker.ui.render import column_line, column_widths, rich_diagnostics
from reality_checker.ui.tokens import FACTOR_LABELS, MENU_WIDTH

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INTERRUPTED = 130

EXAMPLES = """\
Примеры:
  reality.py check HOST [--sni NAME] [--port 443] [--cafile CA.pem] [--offline]
  reality.py detect [HOST ...] [--targets-file FILE] [--offline]  проверка TLS 1.3
  reality.py ports [TARGET] [--ports 22,80,443,8080,8443]
  reality.py sub [URL] [--file FILE] [--sample-url URL] [--verify-nodes] [--with-geo]
  reality.py osint DOMAIN [--no-js] [--verify-subs] [--timeout 10]
  reality.py calibrate [LAT LON BASELINE_MS]
  reality.py dossier HOST [--port 443] [--offline]
  reality.py dossier IP_OR_CIDR REPORT.json [--claimed LAT LON] [--trace-file FILE] [--rdap FILE] [--offline]
  main.py 95.217.1.0/24                      базовая проверка подсети
  main.py --asn 24940 -v                     ASN с подробностями по каждому хосту
  main.py -s host.example --sni gateway.icloud.com
  main.py -f targets.txt --out-html reports/audit.html
  main.py --web                              локальный Web Dashboard
  main.py --check-fixed                      повторная проверка базы
  main.py --format json 1.1.1.1 > scan.json  машинный вывод для скриптов
"""


def build_console(args) -> Console:
    """Build the output surface honouring ``--format``/``--no-color``/``--width``."""
    return make_console(args.format, args.width, args.no_color)


def _print_error(console: Console, message: str) -> None:
    print(f"{console.style('ошибка:', 'bad')} {message}", file=sys.stderr)


# --------------------------------------------------------------------------- #
# Rendering helpers
# --------------------------------------------------------------------------- #
def _plural(number: int, one: str, few: str, many: str) -> str:
    """Pick a Russian noun form for ``number``."""
    value = abs(int(number)) % 100
    if 11 <= value <= 14:
        return many
    last = value % 10
    if last == 1:
        return one
    if 2 <= last <= 4:
        return few
    return many


def _provider_label(result: ScanResult) -> str:
    network = result.network_info
    if not network:
        return "провайдер неизвестен"
    parts = []
    if network.asn:
        parts.append(f"AS{network.asn} {network.asn_org}")
    elif network.asn_org and network.asn_org != "Unknown":
        parts.append(network.asn_org)
    if network.country and network.country not in ("Unknown", "XX"):
        parts.append(network.country)
    return " · ".join(parts) or "провайдер неизвестен"


def _proto_label(result: ScanResult, console: Console) -> str:
    if result.tls_version:
        tls = result.tls_version.replace("TLSv", "TLS")
    else:
        tls = "—"
    if result.port_80_redirects:
        port_80 = console.glyph["arrow"]
    elif result.port_80_open:
        port_80 = console.glyph["ok"]
    else:
        port_80 = console.glyph["bad"]
    return f"{tls} {port_80}"


def _host_row(result: ScanResult, console: Console) -> HostRow:
    verdict = classify_result(result)
    score = None
    if result.risk and result.risk.ban_risk_score is not None:
        score = f"{result.risk.ban_risk_score:.1f}"
    return HostRow(
        ip=result.ip,
        port=result.port,
        glyph_key=verdict.glyph_key,
        role=verdict.role,
        label=verdict.label,
        domain=verdict.domain,
        score=score,
        proto=_proto_label(result, console),
    )


def _host_detail(result: ScanResult) -> HostDetail:
    network = result.network_info
    title_parts = [result.ip]
    if network:
        if network.asn:
            title_parts.append(f"AS{network.asn} {network.asn_org}")
        elif network.asn_org and network.asn_org != "Unknown":
            title_parts.append(network.asn_org)
        if network.country and network.country not in ("Unknown", "XX"):
            title_parts.append(network.country)
        if network.ptr:
            title_parts.append(f"PTR {network.ptr}")

    sent_sni = result.sent_sni
    if not sent_sni or sent_sni.startswith("None"):
        sent_sni = "без SNI"
    fields = [
        ("SNI", f"отправлен {sent_sni} · наблюдалось {result.discovered_domain}"),
    ]

    tls_bits = [result.tls_version or "нет TLS", f"ALPN {result.alpn or '—'}"]
    if result.cipher:
        tls_bits.append(result.cipher)
    if result.handshake_rtt_ms is not None:
        tls_bits.append(f"рукопожатие {result.handshake_rtt_ms:.0f} мс")
    if result.tcp_rtt_ms is not None:
        tls_bits.append(f"TCP {result.tcp_rtt_ms:.0f} мс")
    fields.append(("TLS", " · ".join(tls_bits)))

    cert_bits = []
    if result.cert_cn:
        cert_bits.append(f"CN={result.cert_cn}")
    if result.cert_issuer:
        cert_bits.append(f"Issuer={result.cert_issuer}")
    if result.cert_sans:
        cert_bits.append(f"SAN {len(result.cert_sans)}")
    fields.append(("Сертификат", " · ".join(cert_bits) or "нет"))

    if result.subnet_match_type == "IP_CERT_MATCH":
        dns = "— (IP-сертификат)"
    else:
        dns = ", ".join(result.resolved_ips[:4]) if result.resolved_ips else (
            "не резолвится" if result.tls_version else "— (TLS не получен)"
        )
    fields.append(("DNS", dns))

    port_bits = []
    if result.port_443_open:
        port_bits.append("443 " + ("TLS" if result.tls_version else f"TCP ({result.tcp_443_status})"))
    else:
        port_bits.append(f"443 закрыт ({result.tcp_443_status})")
    if result.port_80_redirects:
        redirect = f"80 редирект {result.port_80_redirect_url or ''}".strip()
        port_bits.append(redirect)
    elif result.port_80_open:
        port_bits.append(f"80 открыт ({result.http_status_80 or 'HTTP'})")
    else:
        port_bits.append("80 закрыт")
    fields.append(("Порты", " · ".join(port_bits)))

    if result.error_message:
        fields.append(("Ошибка", result.error_message))

    note = None
    if result.risk:
        if result.risk.ban_risk_score is not None:
            breakdown = [
                f"{FACTOR_LABELS.get(factor.factor_name, factor.factor_name)} {factor.score:g}"
                for factor in result.risk.factors
                if factor.score > 0
            ]
            value = f"{result.risk.ban_risk_score:.1f} / 100"
            if breakdown:
                value += " · " + " · ".join(breakdown)
            fields.append(("Балл", value))
        else:
            fields.append(("Балл", "— (нет TLS-данных)"))
        notes = [result.risk.summary]
        if result.risk.recommendations:
            notes.append("Совет: " + result.risk.recommendations[0])
        note = " · ".join(part for part in notes if part)
    return HostDetail(title="   ".join(title_parts), fields=fields, note=note)


def _attention_ips(results: List[ScanResult]) -> List[str]:
    mismatches = [r for r in results if r.is_from_this_subnet is False]
    mismatches.sort(
        key=lambda r: -(r.risk.ban_risk_score if r.risk and r.risk.ban_risk_score is not None else 0.0)
    )
    attention = [r.ip for r in mismatches[:3]]
    if len(mismatches) > 3:
        attention.append(f"(+{len(mismatches) - 3})")
    return attention


def _sort_bucket(result: ScanResult) -> int:
    if result.is_from_this_subnet is False:
        return 0
    if result.port_443_open and result.tls_version:
        return 1
    if result.subnet_match_type in ("HTTP_DEVICE", "SNI_REQUIRED"):
        return 2
    if result.port_443_open:
        return 3
    if result.port_80_open:
        return 4
    return 5


def _ip_sort_key(result: ScanResult) -> int:
    try:
        return int(ipaddress.ip_address(result.ip))
    except ValueError:
        return 0


REPORT_FORMATS = ("CSV", "JSON", "HTML")


def _write_report(report_format, results, path, target_name):
    if report_format == "HTML":
        ReportExporter.to_html(results, path, target_name=target_name)
    elif report_format == "CSV":
        ReportExporter.to_csv(results, path)
    else:
        ReportExporter.to_json(results, path)


def _write_exports(args, results: List[ScanResult], console: Console, *, quiet: bool) -> bool:
    target_name = args.subnet or args.file or "scan"
    ok = True
    for label in REPORT_FORMATS:
        path = getattr(args, f"out_{label.lower()}")
        if not path:
            continue
        try:
            _write_report(label, results, path, target_name)
        except (OSError, ValueError) as exc:
            _print_error(console, f"не удалось сохранить {label} в {path}: {exc}")
            ok = False
            continue
        if not quiet:
            console.write(console.style("✓ ", "ok") + f"{label}: " + console.style(path, "accent"))
    return ok


def _path_input(prompt):
    path = input(prompt).strip()
    if len(path) >= 2 and path[0] == path[-1] == '"':
        return path[1:-1]
    return path


def _save_report_from_view(report_format, results, target_name):
    default = os.path.join(
        "reports", f"audit-{datetime.now():%Y%m%d-%H%M%S-%f}.{report_format.lower()}",
    )
    try:
        path = _path_input(f"  Файл [{default}] > ") or default
        if os.path.exists(path) and input(f"  Заменить файл {path}? [д/Н] > ").strip().lower() not in ("д", "да"):
            return "Экспорт отменён."
        _write_report(report_format, results, path, target_name)
    except (EOFError, KeyboardInterrupt):
        return "Экспорт отменён."
    except (OSError, ValueError) as exc:
        return f"Не удалось записать отчёт. {exc}"
    return f"Отчёт сохранён в {path}"


def _scan_server_name(value):
    if value == "auto":
        return None
    if clean_and_validate_domain(value) != value.lower().rstrip("."):
        raise ValueError("Для SNI укажите доменное имя или auto.")
    return value


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
async def run_suggest_sni(args, console: Console, *, navigator=None) -> int:
    target = (args.subnet or args.target or "").strip()
    if not target:
        _print_error(console, "укажите IP, подсеть или ASN (например: -s 95.217.1.1 или --asn 24940).")
        return EXIT_ERROR

    machine = args.format == "json"
    asn = None
    org = "Unknown Provider"
    country = ""
    asn_candidate = target.upper().removeprefix("AS").strip()
    if asn_candidate.isdigit() and "/" not in target:
        asn = int(asn_candidate)
        from reality_checker.config import KNOWN_HOSTING_ASNS

        known = KNOWN_HOSTING_ASNS.get(asn, {})
        org = known.get("name") or f"AS{asn}"
    else:
        ip = target.split("/")[0]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            _print_error(console, f"'{target}' не является IP-адресом, подсетью или ASN.")
            return EXIT_ERROR
        network_info = await ASNResolver().get_network_info(ip)
        asn = network_info.asn
        org = network_info.asn_org
        country = network_info.country

    recommendations = SNIMatcher.suggest_snis_for_asn(asn, org, "")
    if machine:
        print(
            json.dumps(
                {
                    "target": target,
                    "asn": asn,
                    "asn_org": org,
                    "country": country,
                    "recommendations": [asdict(rec) for rec in recommendations],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return EXIT_OK

    if navigator:
        def detail(index):
            item = recommendations[index]
            return item.domain, [f"Балл  {item.match_score} / 100", "", item.reason]

        navigator.browse(
            "Подбор SNI", len(recommendations),
            lambda index: f"{recommendations[index].domain}   {recommendations[index].match_score}/100",
            detail, subtitle=org,
        )
        return EXIT_OK

    if not args.no_banner:
        console.write(header(console, version=__version__, details=f"sni suggest {target}"))
        console.write(rule(console))
    meta = [f"ASN: AS{asn}" if asn else "ASN: —", f"Провайдер: {org}"]
    if country and country not in ("Unknown", "XX"):
        meta.append(country)
    console.write("  " + console.style(" · ".join(meta), "muted"))
    console.write()

    for index, recommendation in enumerate(recommendations[:8], start=1):
        role = (
            "ok"
            if recommendation.risk_level == "VERY_SAFE"
            else ("info" if recommendation.risk_level == "SAFE" else "warn")
        )
        domain_width = max(16, min(30, console.width - 24))
        console.write(
            f" {index:2d}. "
            + console.style(console.fit(recommendation.domain, domain_width), "strong")
            + "  "
            + console.style(f"{recommendation.match_score}/100", role)
        )
        for line in textwrap.wrap(recommendation.reason, width=max(20, console.width - 6)):
            console.write("     " + console.style(console.clip(line, console.width - 5), "muted"))

    console.write()
    console.write(
        footer(
            console,
            ["Эвристика: перед сменой SNI проверьте сертификат и DNS выбранного домена."],
        )
    )
    return EXIT_OK


async def run_cli_scan(args, console: Console, *, navigator=None, session_db=None) -> int:
    if args.suggest_sni:
        return await run_suggest_sni(args, console, navigator=navigator)

    machine = args.format == "json"
    targets = {}
    if args.subnet:
        targets.update(dict.fromkeys(RealityScanner.expand_targets(args.subnet)))
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8-sig") as handle:
                for line in handle:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    targets.update(dict.fromkeys(RealityScanner.expand_targets(line)))
                    if len(targets) > MAX_SCAN_TARGETS:
                        _print_error(console, f"лимит целей — {MAX_SCAN_TARGETS}.")
                        return EXIT_ERROR
        except FileNotFoundError:
            _print_error(console, f"файл {args.file} не найден.")
            return EXIT_ERROR
        except (OSError, UnicodeError) as exc:
            _print_error(console, f"Не удалось прочитать файл {args.file}. {exc}")
            return EXIT_ERROR

    if not targets:
        _print_error(
            console,
            "цель недоступна. Проверьте IP, CIDR, домен, ASN или список в файле.",
        )
        return EXIT_ERROR

    try:
        tested_sni = _scan_server_name(args.sni)
    except ValueError as exc:
        _print_error(console, str(exc))
        return EXIT_ERROR

    total = len(targets)
    target_label = args.subnet or args.file
    if not machine and not args.no_banner:
        console.write(
            header(
                console,
                version=__version__,
                details=(
                    f"{target_label} · {total} {_plural(total, 'цель', 'цели', 'целей')} · "
                    f"{args.threads} {_plural(args.threads, 'поток', 'потока', 'потоков')} · "
                    f"таймаут {args.timeout} с"
                ),
            )
        )
        console.write(rule(console))

    save_db = getattr(args, "save_db", None)
    offer_save = save_db is None and (navigator is not None or session_db is not None)
    auto_candidates = not offer_save and save_db is None
    scanner = RealityScanner(concurrency=args.threads, timeout=args.timeout, db=session_db)
    results: List[ScanResult] = []
    active_live = 0
    mismatch_live = 0
    reporter = ProgressReporter(console, total, live=not machine, quiet=args.quiet or machine)

    def progress_callback(done: int, total_count: int, result: ScanResult) -> None:
        nonlocal active_live, mismatch_live
        if result.port_443_open and result.tls_version:
            active_live += 1
        if result.is_from_this_subnet is False:
            mismatch_live += 1
        reporter.update(done, stage="Проверка", tls=active_live, attention=mismatch_live)

    started = time.monotonic()
    if console.is_tty and not console.plain:
        reporter.update(0, stage="Проверка", tls=0, attention=0)
    try:
        async with aclosing(
            scanner.scan_subnet_generator(
                list(targets), sni=tested_sni, on_progress=progress_callback,
                save_candidates=auto_candidates,
            )
        ) as stream:
            async for result in stream:
                results.append(result)
    finally:
        reporter.finish()
    elapsed = round(time.monotonic() - started, 2)

    def persist():
        database = session_db or RealityDatabase()
        database.save_scan(results)

    stored = False
    storage_error = ""
    if save_db is True and results:
        try:
            await asyncio.to_thread(persist)
            stored = True
        except (OSError, sqlite3.Error) as exc:
            storage_error = f"Не удалось сохранить проверку в БД. {exc}"
            _print_error(console, storage_error)

    if machine:
        print(json.dumps(ReportExporter.to_dict(results), ensure_ascii=False, indent=2))
        exported = _write_exports(args, results, console, quiet=True)
        return EXIT_OK if exported and (not storage_error or stored) else EXIT_ERROR

    if navigator:
        exported = _write_exports(args, results, console, quiet=args.quiet)
        stored = _browse_results(
            navigator, results, elapsed,
            save=persist if offer_save or storage_error else None,
            stored=stored, save_error=storage_error, target_name=target_label,
        )
    else:
        _print_report(args, console, results, elapsed)
        exported = _write_exports(args, results, console, quiet=args.quiet)
        if stored and not args.quiet:
            console.write(f"Сохранено в БД {len(results)} результатов.")
        if session_db is not None and results:
            while True:
                actions = ["Enter Закрыть результаты", "2 Сохранить отчёт в файл"]
                if offer_save and not stored:
                    actions.insert(1, "1 Сохранить в БД")
                answer = input(" · ".join(actions) + " > ").strip()
                if answer == "2":
                    for index, report_format in enumerate(REPORT_FORMATS, 1):
                        console.write(f"  {index} {report_format}")
                    format_choice = input("  Формат > ").strip()
                    if format_choice in ("1", "2", "3"):
                        message = _save_report_from_view(REPORT_FORMATS[int(format_choice) - 1], results, target_label)
                        console.write(message)
                elif answer == "1" and offer_save and not stored:
                    try:
                        persist()
                    except (OSError, sqlite3.Error) as exc:
                        _print_error(console, f"Не удалось сохранить проверку в БД. {exc}")
                    else:
                        stored = True
                        console.write(f"Сохранено в БД {len(results)} результатов.")
                else:
                    break
    return EXIT_OK if exported and (not storage_error or stored) else EXIT_ERROR


def _host_order(result):
    score = result.risk.ban_risk_score if result.risk else None
    return (_sort_bucket(result), -(score or 0.0), _ip_sort_key(result))


def _browse_results(navigator, results: List[ScanResult], elapsed: float, *, save=None, stored=False, save_error="", target_name="scan") -> bool:
    ordered = sorted(results, key=_host_order)
    verdict = BanRiskEngine.evaluate_subnet_verdict(results)
    score = verdict.avg_ban_risk
    score_text = f" · Балл {score:g}/100" if score is not None else ""
    overview = (
        f"{verdict.title}{score_text} · {elapsed:g} с\n"
        f"TLS {verdict.active_https_count}/{len(results)} · DNS-расхождения {verdict.alien_sni_count}"
    )
    can_save = save is not None and bool(results)
    export_index = int(can_save) if ordered else None
    close_index = int(can_save) + int(bool(ordered))
    action_count = close_index + 1
    address_width = max(15, min(40, max((len(result.ip) for result in ordered), default=15)))
    columns = (("Адрес", 15, address_width, "left"), ("Статус", 12, 20, "left"), ("Домен", 10, None, "left"))

    def label(index):
        if can_save and index == 0:
            return "Сохранено в БД" if stored else "Сохранить результаты в БД"
        if index == close_index:
            return "Закрыть результаты" if stored or not can_save else "Выйти без сохранения"
        if index == export_index:
            return "Сохранить отчёт в CSV, JSON или HTML"
        result = ordered[index - action_count]
        host = classify_result(result)
        return result.ip, host.label, host.domain

    def detail(index):
        result = ordered[index]
        host = classify_result(result)
        data = _host_detail(result)
        rows = [("Статус", host.label)]
        if data.title != result.ip:
            rows.append(("Сеть", data.title.removeprefix(result.ip).strip()))
        rows.extend(data.fields)
        if data.note:
            rows.append(("Итог", data.note))
        return result.ip, rows

    def persist():
        nonlocal stored, save_error
        try:
            save()
        except (OSError, sqlite3.Error) as exc:
            save_error = f"Ошибка сохранения. {exc}"
            return
        stored, save_error = True, ""

    selected = action_count if ordered else 0
    position = ListPosition()
    report_message = ""
    while True:
        with navigator.screen():
            while True:
                if stored:
                    state = f"В БД · {len(ordered)} IP"
                else:
                    state = "Не сохранено в БД" if can_save else "Без записи в БД"
                subtitle = f"{overview} · {save_error or state}"
                if report_message:
                    subtitle += f"\n{report_message}"
                choice = navigator.choose(
                    "Результаты сканирования", action_count + len(ordered), label,
                    subtitle=subtitle, selected=selected, action_hint="Home К действиям",
                    columns=columns, actions=action_count, position=position,
                )
                if choice is None:
                    if not can_save or stored:
                        return stored
                    options = ["Продолжить просмотр", "Сохранить и выйти", "Выйти без сохранения"]
                    decision = navigator.choose("Закрыть результаты?", len(options), options.__getitem__)
                    if decision == 2:
                        return stored
                    if decision == 1:
                        persist()
                        if stored:
                            return True
                    continue
                selected = choice
                if choice == close_index:
                    return stored
                if choice == export_index:
                    index = navigator.choose("Формат отчёта", len(REPORT_FORMATS), REPORT_FORMATS.__getitem__)
                    if index is not None:
                        report_format = REPORT_FORMATS[index]
                        break
                elif can_save and choice == 0:
                    if not stored:
                        persist()
                else:
                    selected = action_count + navigator.inspect(len(ordered), detail, choice - action_count)
        report_message = _save_report_from_view(report_format, results, target_name)


def _print_report(args, console: Console, results: List[ScanResult], elapsed: float) -> None:
    if not results:
        console.write(console.style("  Нет результатов: цели недоступны.", "muted"))
        return
    if len(results) == 1:
        _print_single_host(args, console, results[0], elapsed)
        return
    _print_subnet(args, console, results, elapsed)


def _print_single_host(args, console: Console, result: ScanResult, elapsed: float) -> None:
    verdict = classify_result(result)
    level = result.risk.ban_risk_level if result.risk else "UNKNOWN"
    score = result.risk.ban_risk_score if result.risk else None
    badge = risk_badge(console, level, score) if score is not None else None
    if not result.port_443_open and not result.port_80_open:
        reason = "TCP-соединение не установлено. Недостаточно данных."
    else:
        reason = verdict.reason or "—"
    console.write(
        single_host_card(
            console,
            ip=result.ip,
            provider=_provider_label(result),
            verdict=verdict,
            badge=badge,
            reason=reason,
        )
    )
    console.write(
        "  " + console.style(f"Проверено за {elapsed} с", "muted")
    )
    if args.verbose:
        console.write()
        console.write(host_details(console, _host_detail(result)))


def _print_subnet(args, console: Console, results: List[ScanResult], elapsed: float) -> None:
    verdict = BanRiskEngine.evaluate_subnet_verdict(results)
    tls_count = sum(1 for r in results if r.port_443_open and r.tls_version)
    active = [r for r in results if r.port_443_open or r.port_80_open]
    attention = _attention_ips(results)

    console.write(
        verdict_card(
            console,
            verdict,
            tls=tls_count,
            total=len(results),
            matched=verdict.native_sni_count,
            mismatch=verdict.alien_sni_count,
            attention=attention,
        )
    )
    console.write(footer(console, [
        f"Активных адресов {len(active)} из {len(results)}  ·  {elapsed} с",
    ]))
    console.write()

    display_hosts = list(results) if args.verbose else active
    if not display_hosts:
        console.write(console.style("  Активных хостов не найдено.", "muted"))
        return

    display_hosts.sort(key=_host_order)
    shown = display_hosts[: args.limit] if args.limit else display_hosts
    console.write(table(console, [_host_row(r, console) for r in shown]))

    footer_lines = []
    if not args.quiet:
        if len(shown) < len(display_hosts):
            footer_lines.append(
                f"Хосты {len(shown)} из {len(display_hosts)} · все строки с --limit 0"
            )
        elif not args.verbose:
            footer_lines.append(
                "Подробности по TLS и DNS доступны с -v"
            )
    if footer_lines:
        console.write()
        console.write(footer(console, footer_lines))

    if args.verbose:
        console.write()
        for result in active:
            console.write(host_details(console, _host_detail(result)))
            console.write()


def cmd_web(args, console: Console) -> int:
    from reality_checker.web_server import WebDashboardServer

    machine = args.format == "json"
    if not machine and not args.no_banner:
        console.write(
            header(
                console,
                version=__version__,
                details=f"web {args.host}:{args.port}",
            )
        )
        console.write(rule(console))
        console.write()
    try:
        asyncio.run(WebDashboardServer(host=args.host, port=args.port).start())
    except KeyboardInterrupt:
        if not machine:
            console.write()
            console.write(console.style("Веб-сервер остановлен.", "muted"))
    except OSError as exc:
        _print_error(console, f"не удалось запустить веб-сервер на {args.host}:{args.port}: {exc}")
        return EXIT_ERROR
    return EXIT_OK


def cmd_db_audit(args, console: Console, *, navigator=None) -> int:
    from reality_checker.web_server import WebDashboardServer

    machine = args.format == "json"
    if not machine and not args.no_banner:
        console.write(
            header(
                console,
                version=__version__,
                details="Повторная проверка базы",
            )
        )
        console.write(rule(console))

    server = WebDashboardServer()

    class DummyWriter:
        def write(self, *arguments):
            return None

        async def drain(self):
            return None

    async def run() -> int:
        await server._handle_db_audit_start(DummyWriter())
        total = int(server.audit_progress.get("total") or 0)
        if not total:
            return 0
        reporter = ProgressReporter(
            console, total, live=not machine, quiet=args.quiet or machine
        )
        if console.is_tty and not console.plain:
            reporter.update(0, stage="Аудит")
        try:
            while server.is_auditing:
                await asyncio.sleep(0.25)
                state = server.audit_progress
                reporter.update(
                    int(state.get("checked") or 0),
                    stage="Аудит",
                    attention=int(state.get("same_reality") or 0),
                )
        finally:
            reporter.finish()
        return total

    try:
        total = asyncio.run(run())
    except KeyboardInterrupt:
        server.is_auditing = False
        if server.active_audit_task and not server.active_audit_task.done():
            server.active_audit_task.cancel()
        if not machine:
            console.write()
            console.write(console.style("Аудит остановлен; проверенные записи сохранены.", "warn"))
        return EXIT_INTERRUPTED

    if not total:
        if not machine:
            console.write(console.style("В базе нет наблюдений для проверки.", "muted"))
        if navigator:
            navigator.pause()
        return EXIT_OK

    progress = server.audit_progress
    if machine:
        print(json.dumps(progress, ensure_ascii=False))
        return EXIT_OK
    console.write()
    console.write(console.style(f"Проверено {progress['checked']} из {progress['total']}", "strong"))
    console.write(footer(console, [
        f"Адрес в DNS {progress['fixed']}  ·  CDN {progress['cdn']}  ·  нет TCP {progress['offline']}",
        f"Расхождения {progress['same_reality']}  ·  недостаточно данных {progress['inconclusive']}",
    ]))
    if navigator:
        events = list(reversed(server.audit_events))

        def detail(index):
            event = events[index]
            return f"{event['ip']}:{event['port']}", [event["desc"]]

        navigator.browse(
            "Журнал аудита", len(events),
            lambda index: f"{events[index]['ip']}   {events[index]['desc']}",
            detail, subtitle=f"Последние события · проверено {progress['checked']} из {progress['total']}",
        )
    return EXIT_OK


def _refresh_db_asns(console, db, ips):
    if not ips:
        return "Нет адресов для обновления."

    console.write(f"Обновление ASN для {len(ips)} IP · Ctrl+C остановить")
    resolver = ASNResolver()
    reporter = ProgressReporter(console, len(ips))
    checked = updated = 0

    async def run():
        nonlocal checked, updated
        try:
            reporter.update(0, stage="Обновление ASN")
            for offset in range(0, len(ips), 4):
                batch = ips[offset:offset + 4]
                answers = await asyncio.gather(*(resolver.lookup_asn(ip) for ip in batch))
                records = [(ip, *answer) for ip, answer in zip(batch, answers) if answer is not None]
                if records:
                    db.save_ip_asns(records)
                checked += len(batch)
                updated += len(records)
                reporter.update(checked, stage="Обновление ASN")
        finally:
            reporter.finish()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        return f"Обновление прервано. Сохранено {updated} из {len(ips)}."
    except (OSError, sqlite3.Error) as exc:
        return f"Обновление остановлено. Сохранено {updated} из {len(ips)}. {exc}"
    return f"Обновлено {updated} из {checked} · без данных {checked - updated}"


def _asn_label(asn):
    return f"AS{asn}" if asn is not None else "Неизвестен"


def _summary_group_row(group):
    return group["subnet"], _asn_label(group["asn"]), group["address_count"]


def _summary_columns(groups):
    subnet_width = max(18, min(43, max((len(group["subnet"]) for group in groups), default=18)))
    counts_width = max(4, max((len(str(group["address_count"])) for group in groups), default=4))
    return (
        ("Подсеть", 15, subnet_width, "left"),
        ("ASN", 10, 12, "left"),
        ("IP", counts_width, counts_width, "right"),
    )


def _host_endpoint(host):
    ip = f"[{host['ip']}]" if ":" in host["ip"] else host["ip"]
    return f"{ip}:{host['port']}"


def _browse_summary_group(navigator, group, search=""):
    hosts = group["hosts"]
    subnet, asn, count = _summary_group_row(group)
    title = f"{subnet} · {asn} · {count} IP"
    columns = (
        ("Адрес и порт", 18, min(46, max(len(_host_endpoint(host)) for host in hosts)), "left"),
        ("Домен", 10, None, "left"),
    )

    def label(index):
        if index == 0:
            return "Обновить ASN подсети"
        host = hosts[index - 1]
        return _host_endpoint(host), host["domain"] or "—"

    def detail(index):
        host = hosts[index]
        return _host_endpoint(host), [
            ("Подсеть", subnet),
            ("ASN", asn),
            ("Провайдер", host["asn_org"] or "—"),
            ("Обновление ASN", host["asn_refreshed_at"] or "—"),
            ("Домен", host["domain"] or "—"),
            ("TLS", host["tls_version"] or "—"),
            ("Статус", host["status"] or "—"),
            ("Дата наблюдения", host["observed_at"] or "—"),
            ("Детали", host["details"] or "—"),
        ]

    position = ListPosition()
    selected = 1 + next((i for i, host in enumerate(hosts) if search in host["ip"].casefold()), 0)
    while True:
        choice = navigator.choose(
            title, len(hosts) + 1, label, selected=selected,
            subtitle=group["asn_org"] or "", columns=columns, actions=1, position=position,
        )
        if choice is None:
            return False
        if choice == 0:
            return True
        selected = 1 + navigator.inspect(len(hosts), detail, choice - 1)


def _browse_db_summary(console, db, navigator, groups):
    query = message = ""
    focus = None
    position = ListPosition()
    actions = ("Найти подсеть, IP или ASN", "Заполнить неизвестные ASN в базе")

    while True:
        needle = query.casefold()
        visible = [
            group for group in groups
            if not needle or needle in group["subnet"].casefold()
            or (group["asn"] is not None and needle in f"as{group['asn']}")
            or any(needle in host["ip"].casefold() for host in group["hosts"])
        ]
        count = len(visible)
        count_label = _plural(count, "группа", "группы", "групп")
        overview = f"Подсети IPv4 /24 и IPv6 /48 · {count} {count_label}"
        status = " · ".join(item for item in (f"Поиск {query}" if query else "", message) if item)
        if not status:
            status = "Откройте подсеть для обновления ASN" if visible else "Подходящих записей нет."
        subtitle = f"{overview}\n{status}"

        def label(index):
            return actions[index] if index < len(actions) else _summary_group_row(visible[index - len(actions)])

        selected = 0
        if visible:
            selected = next((
                i for i, group in enumerate(visible) if (group["subnet"], group["asn"]) == focus
            ), None)
            if selected is None:
                selected = next((i for i, group in enumerate(visible) if focus and group["subnet"] == focus[0]), 0)
            selected += len(actions)
        with navigator.screen():
            subnet = None
            while True:
                choice = navigator.choose(
                    "Сводка базы по подсетям и ASN", len(actions) + len(visible), label,
                    selected=selected, subtitle=subtitle,
                    columns=_summary_columns(visible), actions=len(actions), position=position,
                    action_hint="Home К действиям",
                )
                if choice is None:
                    return
                if choice < len(actions):
                    break
                selected = choice
                group = visible[choice - len(actions)]
                focus = group["subnet"], group["asn"]
                if _browse_summary_group(navigator, group, needle):
                    subnet = group["subnet"]
                    break

        if choice == 0:
            try:
                query = input(f"  Подсеть, IP или ASN [{query or 'все'}] (Enter — сброс) > ").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            focus = None
            position.first = 0
            message = ""
            continue

        ips = list(dict.fromkeys(
            host["ip"]
            for group in groups
            if group["subnet"] == subnet or (subnet is None and group["asn"] is None)
            for host in group["hosts"]
        ))
        message = _refresh_db_asns(console, db, ips)
        groups = db.network_summary()


def cmd_db_summary(args, console: Console, db, *, navigator=None) -> int:
    groups = db.network_summary()
    if args.format == "json":
        print(json.dumps({"networks": groups}, ensure_ascii=False, indent=2))
        return EXIT_OK

    if not groups:
        console.write("В базе пока нет сохранённых адресов.")
        if navigator:
            navigator.pause()
        return EXIT_OK

    if navigator:
        _browse_db_summary(console, db, navigator, groups)
    else:
        console.write("Сводка базы по подсетям и ASN")
        columns = _summary_columns(groups)
        specs = column_widths(columns, console.width)
        console.write(column_line(console, (column[0] for column in columns), specs))
        for group in groups:
            console.write(column_line(console, _summary_group_row(group), specs))
            if args.verbose:
                for host in group["hosts"]:
                    console.write(f"  {_host_endpoint(host)}   {host['domain'] or '—'}")
        if console.is_tty:
            console.flush()
    return EXIT_OK


def cmd_export_vpn(args, db, console: Console) -> int:
    try:
        lines = db.export_active_vpn_lines()
        with open(args.export_vpn, "w", encoding="utf-8") as handle:
            for line in lines:
                handle.write(line + "\n")
    except OSError as exc:
        _print_error(console, f"не удалось сохранить {args.export_vpn}: {exc}")
        return EXIT_ERROR
    if args.format != "json":
        console.write(
            console.style("✓ ", "ok")
            + f"Экспортировано {len(lines)} наблюдений: "
            + console.style(args.export_vpn, "accent")
        )
    return EXIT_OK


# --------------------------------------------------------------------------- #
# Interactive mode
# --------------------------------------------------------------------------- #
def _edit_scan_settings(args, console, navigator):
    fields = ("threads", "timeout", "sni")
    names = ("Потоки", "Таймаут в секундах", "SNI")
    parsers = (int, lambda value: float(value.replace(",", ".")), str)
    selected = 0
    message = ""
    while True:
        labels = [f"{name}  {getattr(args, field)}" for name, field in zip(names, fields)] + ["Назад"]
        if navigator:
            with navigator.screen():
                choice = navigator.choose(
                    "Настройки сканирования", len(labels), labels.__getitem__,
                    selected=selected, subtitle=message or "Действуют до закрытия CLI",
                )
        else:
            console.write(menu(
                console, title="Настройки сканирования",
                options=[MenuOption(str(i), label) for i, label in enumerate(labels, 1)],
                hint=message or "Действуют до закрытия CLI",
            ))
            answer = input("  Параметр > ").strip()
            choice = int(answer) - 1 if answer in ("1", "2", "3", "4") else None
        if choice is None or choice == len(fields):
            return
        selected = choice
        field = fields[choice]
        answer = input(f"  {names[choice]} [{getattr(args, field)}] > ").strip()
        if not answer:
            continue
        try:
            value = parsers[choice](answer)
        except ValueError:
            message = "Введите целое число потоков." if field == "threads" else "Введите таймаут числом, например 3,5."
            continue
        try:
            if field == "sni":
                _scan_server_name(value)
            else:
                RealityScanner.validate_scan_settings(
                    value if field == "threads" else args.threads,
                    value if field == "timeout" else args.timeout,
                )
        except ValueError as exc:
            message = str(exc)
            continue
        setattr(args, field, value)
        message = f"Применено · {names[choice]} {value}"


def interactive_menu(args, console: Console, db) -> int:
    options = [
        MenuOption("1", "Сканировать адрес или сеть"),
        MenuOption("2", "Сканировать список из файла"),
        MenuOption("3", "Перепроверить кандидатов"),
        MenuOption("4", "Подбор SNI"),
        MenuOption("5", "Экспорт кандидатов в TXT"),
        MenuOption("6", "Сводка базы по подсетям и ASN"),
        MenuOption("7", "Настройки сканирования"),
        MenuOption("0", "Выход"),
    ]

    def context() -> str:
        stats = db.get_detailed_stats()
        return f"База  {stats['saved_addresses']} сохранённых IP"

    navigator = Navigator.for_terminal(console)
    session_db = db if navigator or console.is_tty else None
    selected = 0
    shortcuts = {option.key: index for index, option in enumerate(options)}

    while True:
        try:
            if navigator:
                title = "Действия" if args.no_banner else f"Reality  v{__version__}"
                with navigator.screen():
                    index = navigator.choose(
                        title, len(options), lambda i: f"[{options[i].key}]  {options[i].label}",
                        subtitle=context(), selected=selected, shortcuts=shortcuts,
                    )
                if index is None:
                    return EXIT_OK
                if index == -1:
                    choice = input(console.style("  Цель или команда > ", "accent")).strip()
                else:
                    selected = index
                    choice = options[index].key
            else:
                if not args.no_banner:
                    console.write(header(console, version=__version__, details=context(), width=min(console.width, MENU_WIDTH)))
                    console.write()
                console.write(menu(
                    console, title="Действия", options=options,
                    hint="Можно сразу ввести IP, CIDR, домен или ASN.",
                ))
                choice = input(console.style("  Цель или команда > ", "accent")).strip()
        except (EOFError, KeyboardInterrupt):
            console.write()
            return EXIT_OK

        if choice in ("0", "q", "quit", "exit") or (not choice and not navigator):
            return EXIT_OK
        if not choice:
            continue

        try:
            if choice in ("1", "4"):
                prompt = "IP, CIDR, домен или ASN" if choice == "1" else "IP, CIDR или ASN"
                target = input(console.style(f"  {prompt} > ", "accent")).strip()
                if not target:
                    continue
                args.subnet, args.file, args.suggest_sni = target, None, choice == "4"
                status = asyncio.run(run_cli_scan(args, console, navigator=navigator, session_db=session_db))
            elif choice == "2":
                path = _path_input("  Путь к файлу со списком целей > ")
                if not path:
                    continue
                args.subnet, args.file, args.suggest_sni = None, path, False
                status = asyncio.run(run_cli_scan(args, console, navigator=navigator, session_db=session_db))
            elif choice == "3":
                status = cmd_db_audit(args, console, navigator=navigator)
            elif choice == "6":
                status = cmd_db_summary(args, console, db, navigator=navigator)
                if session_db and not navigator:
                    input("Enter — к меню > ")
            elif choice == "7":
                _edit_scan_settings(args, console, navigator)
                status = EXIT_OK
            elif choice == "5":
                filename = input(console.style("  Файл [active_vpns.txt] > ", "accent")).strip() or "active_vpns.txt"
                args.export_vpn = filename
                status = cmd_export_vpn(args, db, console)
            else:
                args.subnet, args.file, args.suggest_sni = choice, None, False
                status = asyncio.run(run_cli_scan(args, console, navigator=navigator, session_db=session_db))
        except EOFError:
            console.write()
            return EXIT_OK
        except KeyboardInterrupt:
            status = EXIT_INTERRUPTED
            console.write()
            console.write(console.style("Операция прервана.", "warn"))
        finally:
            args.suggest_sni = False
            args.export_vpn = None
        if navigator and (status != EXIT_OK or choice == "5"):
            try:
                navigator.pause()
            except KeyboardInterrupt:
                pass
        console.write()


# --------------------------------------------------------------------------- #
# Argument parsing / entry point
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Reality — проверка TCP, TLS, DNS и сертификатов в подсетях.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EXAMPLES,
    )

    parser.add_argument("target", nargs="?", default=None, help="IP-адрес или подсеть CIDR (например: 185.220.101.0/24)")
    parser.add_argument("-s", "--subnet", type=str, help="IP-адрес, подсеть CIDR или домен")
    parser.add_argument("--asn", type=str, help="Номер автономной системы (например: 24940)")
    parser.add_argument("-f", "--file", type=str, help="Файл со списком IP / подсетей")
    parser.add_argument("--sni", type=str, default="auto", help="Отправляемый SNI в ClientHello (по умолчанию: auto - автоопределение без SNI)")
    parser.add_argument("-t", "--threads", type=int, default=DEFAULT_CONCURRENCY, help=f"Количество потоков (по умолчанию: {DEFAULT_CONCURRENCY})")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Таймаут в секундах (по умолчанию: {DEFAULT_TIMEOUT})")
    parser.add_argument("--suggest-sni", action="store_true", help="Определить ASN и подобрать безопасные иностранные SNI")
    parser.add_argument("--check-fixed", action="store_true", help="Повторная проверка сохранённых наблюдений")
    parser.add_argument("--db-summary", action="store_true", help="Сводка сохранённых адресов по подсетям и ASN")
    parser.add_argument("--save-db", action=argparse.BooleanOptionalAction, default=None,
                        help="Сохранить все результаты в БД или запретить запись для этой проверки")
    parser.add_argument("--export-vpn", type=str, help="Экспорт актуальных наблюдений в текстовый файл")
    parser.add_argument("-w", "--web", action="store_true", help="Запустить Web Dashboard")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Хост веб-сервера (по умолчанию: 127.0.0.1)")
    parser.add_argument("-p", "--port", type=int, default=8080, help="Порт веб-сервера (по умолчанию: 8080)")
    parser.add_argument("--out-csv", type=str, help="Сохранить результаты в CSV")
    parser.add_argument("--out-json", type=str, help="Сохранить результаты в JSON")
    parser.add_argument("--out-html", type=str, help="Сохранить интерактивный HTML-отчет")
    parser.add_argument("-v", "--verbose", action="store_true", help="Подробный лог и детали по каждому хосту")

    output = parser.add_argument_group("оформление вывода")
    output.add_argument("--format", choices=("auto", "rich", "pretty", "plain", "json"), default="auto",
                        help="auto: красивый в TTY и plain в пайпе (по умолчанию); json: машинный вывод")
    output.add_argument("--no-color", action="store_true", help="Отключить ANSI-цвета (также уважается NO_COLOR)")
    output.add_argument("--no-banner", action="store_true", help="Не печатать заголовок экрана")
    output.add_argument("--width", type=int, default=None, help="Ширина вывода в колонках (40–400)")
    output.add_argument("--limit", type=int, default=0, help="Сколько строк таблицы показать (0 — все)")
    output.add_argument("--quiet", action="store_true", help="Без прогресса и подсказок")
    output.add_argument("--version", action="version", version=f"Reality {__version__}")

    return parser


def _dispatch(args, console: Console) -> int:

    if args.export_vpn:
        return cmd_export_vpn(args, RealityDatabase(), console)
    if args.db_summary:
        navigator = Navigator.for_terminal(console)
        return cmd_db_summary(args, console, RealityDatabase(), navigator=navigator)
    if args.check_fixed:
        return cmd_db_audit(args, console, navigator=Navigator.for_terminal(console))
    if args.web:
        return cmd_web(args, console)

    if args.target and not args.subnet:
        args.subnet = args.target
    if args.asn and not args.subnet:
        args.subnet = f"AS{args.asn.upper().replace('AS', '')}"

    if not args.subnet and not args.file and not args.suggest_sni:
        if args.format == "json":
            _print_error(console, "для --format json укажите цель сканирования.")
            return EXIT_ERROR
        return interactive_menu(args, console, RealityDatabase())

    navigator = Navigator.for_terminal(console) if not args.quiet else None
    return asyncio.run(run_cli_scan(args, console, navigator=navigator))


def enrich_dossier(args, sections, claimed, console=None):
    from .geo_traceroute import assess, calibration, live_trace, trace_error, trace_measurement
    from .rdap import registration, saved_registration

    network = sections.setdefault("Network", {})
    if "/" in args.target:
        if args.rdap:
            network.update(saved_registration(args.rdap, args.target))
        return
    try:
        ip = ipaddress.ip_address(sections.get("TLS", {}).get("Peer IP") or args.target)
    except ValueError:
        network["RDAP"] = "Unavailable"
        sections["Location"] = {"Trace": "Unavailable"}
        return

    network.update(saved_registration(args.rdap, ip) if args.rdap else registration(ip, args.offline))
    location = sections.setdefault("Location", {})
    if args.trace:
        try:
            trace = args.trace.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError):
            trace = ""
    elif not args.offline:
        with console.rich.status("Traceroute …") if console and console.rich else nullcontext():
            trace = asyncio.run(live_trace(ip))
    else:
        trace = None

    location["Trace"] = "Unavailable"
    if trace is None:
        rtt = location.get("TCP RTT (ms)")
    else:
        rtt, last_hop = trace_measurement(trace, ip)
        location["Trace min (ms)"] = rtt
        if rtt is not None:
            location["Trace"] = "Saved output" if args.trace else "Live"
            if last_hop:
                location["Trace"] += " (last hop)"
                rtt = None
        elif error := trace_error(trace):
            location["Trace error"] = error
    try:
        profile = calibration() if rtt is not None else None
    except (OSError, ValueError, OverflowError):
        profile = None
        location["Calibration"] = "Unavailable"
    location.update(assess(profile, claimed, rtt))


def add_ports(sections, target, ports, console):
    from .local_tls import service_host
    from .port_check import LOCAL_HOSTS, check_listeners, listener_report

    host = service_host(target)
    if host in LOCAL_HOSTS:
        sections["Local TCP listeners"] = listener_report(ports)
    with batch_progress(console, "TCP", len(ports)) as update:
        sections["Open ports"] = asyncio.run(check_listeners(host, ports, on_progress=update))


def print_diagnostics(args, console, sections, details):
    if getattr(args, "export_server", False) or getattr(args, "export_client", False):
        from .reality_export import export_reality

        sections["Reality export"] = export_reality(sections, args.export_server, args.export_client)
    if args.format == "json":
        print(json.dumps(sections, indent=2, ensure_ascii=False))
    elif console.rich:
        console.rich.print(rich_diagnostics(console.width, sections, getattr(args, "target", ""), details))
    else:
        print(render_diagnostics(sections))
        for title, snippet in sections.get("Reality export", {}).items():
            print(f"\n[{title}]")
            print(json.dumps(snippet, indent=2) if isinstance(snippet, dict) else snippet)


def _ascii_table(headers, rows):
    """Format aligned plain-text columns with header underlines for piped/non-Rich output."""
    if not rows:
        return "  None"
    right = {
        i for i, key in enumerate(headers)
        if key == "#" or "RTT" in key or key in ("Score", "Port", "Size", "Endpoints", "Alive TLS")
        or (key == "Status" and bool(rows) and all(isinstance(r[i], int) or r[i] is None for r in rows))
    }
    formatted = []
    for row in rows:
        cells = []
        for i, value in enumerate(row):
            if value is None:
                text = "-"
            elif headers[i] == "Connect RTT (ms)" and isinstance(value, (int, float)):
                text = f"{value:.3f}"
            else:
                text = "".join(c if c.isprintable() else " " for c in str(value))
            cells.append(text)
        formatted.append(cells)
    all_rows = [list(headers), *formatted]
    widths = [max(len(val) for val in col) for col in zip(*all_rows)]
    lines = [
        "  ".join(val.rjust(w) if i in right else val.ljust(w) for i, (val, w) in enumerate(zip(row, widths))).rstrip()
        for row in all_rows
    ]
    lines.insert(1, "  ".join("-" * w for w in widths))
    return "\n".join(lines)


def render_diagnostics(sections):
    from .dossier_builder import render_dossier

    if "Subscription Probe" in sections:
        from .ui.render import sub_tables

        parts = [render_dossier({"Subscription Probe": sections["Subscription Probe"]})]
        if sections.get("Subscription Metadata"):
            parts.append(render_dossier({"Subscription Metadata": sections["Subscription Metadata"]}))
        for title, headers, rows in sub_tables(sections):
            parts.append(f"[{title}]\n{_ascii_table(headers, rows)}")
        return "\n\n".join(parts)

    if "Passive OSINT Discovery" in sections:
        from .ui.render import osint_tables

        parts = [render_dossier({"Passive OSINT Discovery": sections["Passive OSINT Discovery"]})]
        for title, headers, rows in osint_tables(sections):
            parts.append(f"[{title}]\n{_ascii_table(headers, rows)}")
        return "\n\n".join(parts)

    if "Batch" in sections:
        text = render_dossier({"Batch": sections["Batch"]})
        if "Observed" in sections:
            from .ui.render import observed_tables

            target = "" if sections["Batch"].get("Targets", 1) > 1 else sections["Batch"].get("Target", "")
            parts = [text]
            for title, headers, rows in observed_tables(sections, target):
                parts.append(f"[{title}]\n{_ascii_table(headers, rows)}")
            return "\n\n".join(parts)
        results = sections.get("Results", sections.get("Matches"))
        if not results:
            return text
        columns = list(results[0])
        rows = [columns]
        for match in results:
            rows.append([str(match[k]) if match[k] is not None else "-" for k in columns])
        widths = [max(map(len, column)) for column in zip(*rows)]
        table = ["  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip() for row in rows]
        return text + "\n\n" + "\n".join(table)
    fields = {name: data for name, data in sections.items()
              if name not in ("Open ports", "Reality export", "SNI candidates")}
    if "TLS observations" in fields:
        analysis = fields["TLS observations"].copy()
        indicators = analysis.pop("Indicators")
        analysis.update({f"Indicator {i}": item for i, item in enumerate(indicators, 1)})
        fields["TLS observations"] = {k: v for k, v in analysis.items() if v is not None}
    if "SNI candidates" in sections:
        probes = sections["SNI candidates"]
        fields["SNI candidates"] = {k: v for k, v in probes.items() if k != "Matches"}
        for row in probes.get("Matches", []):
            fields["SNI candidates"][row["Server name"]] = (
                f"{row['Scope']}  TLS RTT {row['TLS handshake (ms)']} ms  "
                f"{'AS' + str(row['ASN']) if row['ASN'] else '-'}  {row['Country'] or '-'}  "
                f"[{(row['Type'] or 'unknown').upper()}]")
    text = render_dossier(fields)
    if "Open ports" not in sections:
        return text
    rows = [
        f"  {row['port']:>5}  {row['protocol']:<8}  {row['connect_ms']:>12.3f}"
        + (f"  {row['Banner']}" if row.get("Banner") else "")
        for row in sections["Open ports"]
    ]
    heading = "[Open ports]\n   Port  Protocol  Connect (ms)\n"
    return (text + "\n\n" if text else "") + heading + "\n".join(rows or ["  None"])


def auto_sni_report(args, sections, console, details):
    from .local_tls import probe_sni_candidates
    from .rdap import registration
    from .sni_db import candidate_details

    host = sections.get("TLS", {}).get("Peer IP") or args.target
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.getaddrinfo(host, args.port, type=socket.SOCK_STREAM)[0][4][0])
        except (OSError, ValueError, IndexError):
            return {"Status": "Target did not resolve to an IP address"}
    network = sections.get("Network", {})
    rdap = network or registration(ip, args.offline)
    country = rdap.get("Registration country")
    asn_text = rdap.get("Registered origin ASN") or ""
    asn = int(asn_text.split(",", 1)[0].strip().removeprefix("AS")) if asn_text else None
    rows = candidate_details(args.sni_db, country, asn, target=ip)
    if not args.auto_sni:
        details.extend(rows)
        return {"Target": str(ip), "Candidates": len(rows), "Status": "Database only"}
    with batch_progress(console, "SNI", len(rows)) as update:
        matches = asyncio.run(probe_sni_candidates(rows, ip, args.port, args.cafile, args.timeout, update))
    verified = {r["Server name"] for r in matches if r["Scope"] == "External"}
    details.extend(r for r in rows if r["domain"] in verified)
    return {"Target": str(ip), "Candidates": len(rows), "Matched": len(matches),
            "Local": sum(row["Scope"] != "External" for row in matches), "Matches": matches}


def tls_summary(command, args):
    from .detector import analyze_tls, detect
    from .local_tls import service_report

    rows = []
    failed = 0
    for target in args.targets:
        try:
            if command == "detect":
                result = detect(target, args.port, args.sni, args.offline, args.cafile, args.timeout)
            else:
                result = analyze_tls(service_report(target, args.port, args.cafile, args.timeout, args.offline, args.sni))
        except (OSError, ValueError, OverflowError) as exc:
            result = {"Verdict": "TLS CHECK FAILED", "Indicators": [str(exc)]}
        error = result["Verdict"] in ("NO OBSERVATION", "TLS CHECK FAILED")
        failed += error
        rows.append({"Host": target, "Verdict": result["Verdict"], "TLS": result.get("TLS"),
                     "TCP ms": result.get("TCP RTT (ms)"), "TLS ms": result.get("TLS RTT (ms)"),
                     "Certificate / error": result["Indicators"][0] if error else result["Certificate names"]})
        if command == "detect":
            rows[-1]["Classification"] = result.get("Classification", result["Verdict"])
            rows[-1]["Cert Domain"] = result.get("Cert Domain")
    return {"Batch": {"Targets": len(rows), "Failed": failed}, "Results": rows}


async def _resolve_ip(host):
    """Return an IPv4/IPv6 address for a host string, resolving DNS asynchronously if needed."""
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


async def _geo_for_hosts(hosts, offline=False):
    """Fetch RDAP ASN, provider, and country metadata concurrently for unique hosts."""
    from .rdap import registration

    unique_hosts = list(dict.fromkeys(hosts))
    limit = asyncio.Semaphore(8)
    ip_tasks = {}

    async def fetch_ip(ip):
        async with limit:
            return await asyncio.to_thread(registration, ip, offline)

    async def lookup(host):
        ip = await _resolve_ip(host)
        if ip is None:
            return host, {"ASN": None, "Provider": None, "Country": None}
        key = str(ip)
        task = ip_tasks.get(key)
        if task is None:
            task = asyncio.create_task(fetch_ip(ip))
            ip_tasks[key] = task
        rdap = await task
        return host, {
            "ASN": rdap.get("Registered origin ASN") or rdap.get("ASN"),
            "Provider": rdap.get("Registrant") or rdap.get("Organization") or rdap.get("Network name"),
            "Country": rdap.get("Registration country") or rdap.get("Country"),
        }

    return dict(await asyncio.gather(*(lookup(host) for host in unique_hosts)))


def _apply_geo(rows, geo_by_host, default_host=""):
    """Attach ASN, Provider, and Country fields to each matching row."""
    for row in rows:
        geo = geo_by_host.get(row.get("Host") or default_host)
        if geo:
            row.update(geo)


def diagnostic_command(argv):
    from .dossier_builder import build_dossier
    from .detector import analyze_tls, detect
    from .geo_traceroute import calibration, coordinates
    from .port_check import DEFAULT_PORTS, parse_ports

    command = argv[0]
    description = "Verify TLS 1.3 or inspect saved observations with --offline." if command == "detect" else None
    parser = argparse.ArgumentParser(prog=f"reality {command}", description=description)
    parser.add_argument("--format", choices=("auto", "rich", "plain", "json"), default="auto")
    parser.add_argument("--width", type=int)
    parser.add_argument("--no-color", action="store_true")
    if command == "check":
        parser.add_argument("--known-sni", action="store_true", help="Include built-in and regional SNI profiles")
        parser.add_argument("--sni-file", type=Path, help="Probe domain names from a TXT or JSON file")
        parser.add_argument("--with-subnet", action="store_true", help="Probe the target IPv4 /24")
        parser.add_argument("--with-geo", action="store_true", help="Enrich batch targets with RDAP ASN and country")
    if command in ("check", "dossier"):
        parser.add_argument("--auto-sni", action="store_true", help="Verify local SNI and external destinations")
        parser.add_argument("--export-reality", "--export-server", dest="export_server", action="store_true",
                            help="Include server-side Xray and sing-box REALITY JSON fragments")
        parser.add_argument("--export-client", action="store_true", help="Include client-side REALITY SNI fragments")
        parser.add_argument("--sni-db", type=Path, help="SNI database directory (or REALITY_SNI_DB)")
    if command in ("check", "dossier", "detect"):
        parser.add_argument("--offline", action="store_true", help="Read cached data or a supplied export")
        parser.add_argument("--port", type=int, default=443, help="TLS service port")
        parser.add_argument("--sni", metavar="NAME", help="DNS name for TLS SNI and certificate verification")
        parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Seconds per connection phase")
        parser.add_argument("--cafile", type=Path, help="Trusted local CA bundle")
    if command in ("ports", "dossier", "check", "detect"):
        parser.add_argument("--ports", help="Ports, ranges, common or all")
    if command == "ports":
        parser.add_argument("target", nargs="?", default="localhost")
    elif command in ("check", "detect"):
        parser.add_argument("targets", nargs="*", metavar="HOST")
        parser.add_argument("--targets-file", type=Path, help="UTF-8 file with one host or IP per line")
    elif command == "calibrate":
        parser.add_argument("values", nargs="*", type=float, metavar="N",
                            help="LAT LON BASELINE_MS, or omit to show the current profile")
    elif command == "sub":
        parser.add_argument("url", nargs="?", help="Subscription URL or base domain")
        parser.add_argument("-f", "--file", type=Path, help="Local subscription file (Base64, URI list, JSON, or Clash YAML)")
        parser.add_argument("--wordlist", type=Path, help="UTF-8 file with extra paths to probe")
        parser.add_argument("--tokens-file", type=Path, help="UTF-8 file with candidate subscription tokens")
        parser.add_argument("--sample-url", help="Sample subscription URL to infer token format and candidate")
        parser.add_argument("--verify-nodes", action="store_true", help="Verify extracted nodes via live TLS/Reality handshake")
        parser.add_argument("--with-geo", action="store_true", help="Enrich verified nodes with RDAP ASN and country")
        parser.add_argument("--concurrency", type=int, default=10, help="Concurrent HTTP/TLS requests (default: 10)")
        parser.add_argument("--timeout", type=float, default=5.0, help="Seconds per HTTP/TLS request (default: 5.0)")
        parser.add_argument("--insecure", action="store_true", help="Ignore TLS certificate and hostname errors")
    elif command == "osint":
        parser.add_argument("domain", help="Target domain name (e.g. example.com)")
        parser.add_argument("--no-js", action="store_true", help="Disable frontend HTML/JS bundle route extraction")
        parser.add_argument("--verify-subs", action="store_true", help="Verify discovered Subscription Candidate URLs via live TLS")
        parser.add_argument("--timeout", type=float, default=10.0, help="Seconds per HTTP/TLS request (default: 10.0)")
        parser.add_argument("--insecure", action="store_true", help="Ignore TLS certificate and hostname errors for frontend fetch")
    else:
        parser.add_argument("target", help="TLS host or IP, or cached CIDR with --offline" if command == "check" else "TLS host or saved report IP/CIDR")
    if command == "dossier":
        parser.add_argument("report", nargs="?", type=Path, help="Local Reality JSON export (use --offline to disable live lookups)")
        parser.add_argument("--claimed", nargs=2, type=float, metavar=("LAT", "LON"))
        parser.add_argument("--trace-file", "--trace", dest="trace", type=Path, help="Saved traceroute, tracepath or tracert output")
        parser.add_argument("--rdap", type=Path, help="Saved RDAP IP network JSON")
    args = parser.parse_intermixed_args(argv[1:]) if command in ("check", "detect") else parser.parse_args(argv[1:])
    status = EXIT_OK
    details = []
    try:
        if args.width is not None and not 40 <= args.width <= 400:
            raise ValueError("--width must be between 40 and 400")
        console = build_console(args)
        claimed = coordinates(*args.claimed) if command == "dossier" and args.claimed else None
        if command in ("check", "detect", "dossier") and not getattr(args, "report", None):
            if not 1 <= args.port <= 65535 or not math.isfinite(args.timeout) or args.timeout <= 0:
                raise ValueError("Expected port 1–65535 and a positive finite timeout")
            if args.offline and args.cafile:
                raise ValueError("Cached results cannot be reverified with --cafile")
        if command in ("check", "detect"):
            if args.targets_file:
                with args.targets_file.open(encoding="utf-8-sig") as source:
                    args.targets.extend(host for line in source if (host := line.partition("#")[0].strip()))
            if not args.targets:
                raise ValueError("Provide at least one host or --targets-file")
            args.target = args.targets[0]
            if command in ("check", "detect") and (args.ports is not None or (command == "check" and args.known_sni)):
                from .local_tls import cached_matrix, live_matrix
                if (getattr(args, "with_subnet", False) or getattr(args, "auto_sni", False)
                        or getattr(args, "export_server", False) or getattr(args, "export_client", False)
                        or (command == "check" and (getattr(args, "sni_file", None) or getattr(args, "sni_db", None)) and len(args.targets) > 1)
                        or (command == "check" and getattr(args, "sni_db", None) and not getattr(args, "known_sni", False))):
                    raise ValueError("SNI file, subnet, discovery and export options require one target; "
                                     "--sni-db requires --known-sni")
                ports = parse_ports(args.ports) if args.ports is not None else (args.port,)
                combined = {
                    "Batch": {"Targets": len(args.targets), "Target": ", ".join(args.targets), "Open TCP ports": []},
                    "Matches": [], "Observed": [], "Open ports": [],
                }
                for host in args.targets:
                    if args.offline:
                        result = cached_matrix(host, ports, getattr(args, "sni_file", None), args.sni,
                                               getattr(args, "known_sni", False), getattr(args, "sni_db", None))
                    else:
                        result = asyncio.run(live_matrix(host, ports, getattr(args, "sni_file", None), args.sni,
                                                         getattr(args, "known_sni", False), getattr(args, "sni_db", None), args.timeout))
                    for key in ("Matches", "Observed", "Open ports"):
                        combined[key].extend({"Host": host, **row} for row in result.get(key, []))
                    batch = result.get("Batch", {})
                    for port in batch.get("Open TCP ports", ()):
                        combined["Batch"]["Open TCP ports"].append(f"{host}:{port}" if len(args.targets) > 1 else port)
                    for key, value in batch.items():
                        if key in ("Target", "Open TCP ports"):
                            continue
                        if isinstance(value, int):
                            combined["Batch"][key] = combined["Batch"].get(key, 0) + value
                        elif key not in combined["Batch"]:
                            combined["Batch"][key] = value
                if command == "check" and getattr(args, "with_geo", False):
                    geo_by_host = asyncio.run(_geo_for_hosts(args.targets, args.offline))
                    _apply_geo(combined["Matches"], geo_by_host)
                    _apply_geo(combined["Observed"], geo_by_host)
                sections = combined
                print_diagnostics(args, console, sections, details)
                return EXIT_OK
            if len(args.targets) > 1 or args.targets_file:
                if command == "check" and (args.sni_file or args.with_subnet or args.auto_sni or args.sni_db
                                           or args.export_server or args.export_client or any("/" in t for t in args.targets)):
                    raise ValueError("CIDR, subnet, SNI discovery and export options require a single positional target")
                sections = tls_summary(command, args)
                if command == "check" and getattr(args, "with_geo", False):
                    geo_by_host = asyncio.run(_geo_for_hosts(args.targets, args.offline))
                    _apply_geo(sections["Results"], geo_by_host)
                print_diagnostics(args, console, sections, details)
                return EXIT_ERROR if sections["Batch"]["Failed"] else EXIT_OK
        if command == "detect":
            analysis = detect(args.target, args.port, args.sni, args.offline, args.cafile, args.timeout)
            sections = {"TLS observations": analysis}
            if analysis["Verdict"] in ("NO OBSERVATION", "TLS CHECK FAILED"):
                status = EXIT_ERROR
        elif command == "ports":
            ports = parse_ports(args.ports) if args.ports is not None else DEFAULT_PORTS
            sections = {}
            add_ports(sections, args.target, ports, console)
            if "Error" in sections.get("Local TCP listeners", {}):
                status = EXIT_ERROR
        elif command == "calibrate":
            sections = {"Calibration": calibration(args.values or None) or {"Status": "Not configured"}}
        elif command == "sub":
            from .sub_probe import inspect_subscription_file, probe_subscription

            if args.concurrency < 1 or not math.isfinite(args.timeout) or args.timeout <= 0:
                raise ValueError("Expected --concurrency >= 1 and a positive finite --timeout")
            if bool(args.url) == bool(args.file):
                raise ValueError("Provide either a subscription URL or --file")
            if args.with_geo and not args.verify_nodes:
                raise ValueError("--with-geo requires --verify-nodes")
            if args.file and (args.wordlist or args.tokens_file):
                raise ValueError("--wordlist and --tokens-file require a subscription URL")
            if args.file:
                args.target = str(args.file)
                with batch_progress(console, "Verify") if args.verify_nodes else nullcontext() as update:
                    sections = asyncio.run(inspect_subscription_file(
                        args.file,
                        sample_url=args.sample_url,
                        verify_nodes=args.verify_nodes,
                        with_geo=args.with_geo,
                        concurrency=args.concurrency,
                        timeout=args.timeout,
                        on_verify_progress=update if args.verify_nodes else None,
                    ))
            else:
                args.target = args.url
                with batch_progress(console, "Sub") as update:
                    sections = asyncio.run(probe_subscription(
                        args.url,
                        wordlist=args.wordlist,
                        tokens_file=args.tokens_file,
                        sample_url=args.sample_url,
                        concurrency=args.concurrency,
                        timeout=args.timeout,
                        insecure=args.insecure,
                        verify_nodes=args.verify_nodes,
                        with_geo=args.with_geo,
                        on_progress=update,
                    ))
        elif command == "osint":
            from .osint_finder import discover_domain_urls

            if not math.isfinite(args.timeout) or args.timeout <= 0:
                raise ValueError("Expected a positive finite --timeout")
            args.target = args.domain
            sections = asyncio.run(discover_domain_urls(
                args.domain,
                timeout=args.timeout,
                scan_js=not args.no_js,
                verify_subs=args.verify_subs,
                insecure=args.insecure,
            ))
        elif command == "dossier" and args.report:
            if args.ports is not None:
                raise ValueError("--ports requires a live dossier")
            if args.sni is not None:
                raise ValueError("--sni cannot change a saved export")
            if "/" in args.target and (args.trace or args.claimed):
                raise ValueError("Location checks require a single IP")
            sections = build_dossier(args.target, json.loads(args.report.read_text(encoding="utf-8-sig")))
        else:
            from .local_tls import service_report

            if command == "check" and (args.sni_file or args.with_subnet or "/" in args.target):
                from .local_tls import cached_batch, live_batch

                if args.offline:
                    sections = cached_batch(args.target, args.port, args.sni_file, args.with_subnet, args.sni)
                else:
                    with batch_progress(console, "TLS") as update:
                        sections = asyncio.run(live_batch(
                            args.target, args.port, args.sni_file, args.with_subnet,
                            args.sni, 1.5 if args.with_subnet or "/" in args.target else 2.0,
                            32, args.cafile, on_progress=update))
                if getattr(args, "with_geo", False) and sections.get("Matches"):
                    hosts = [row.get("Host") or args.target for row in sections["Matches"]]
                    geo_by_host = asyncio.run(_geo_for_hosts(hosts, args.offline))
                    _apply_geo(sections["Matches"], geo_by_host, args.target)
                print_diagnostics(args, console, sections, details)
                return EXIT_OK
            ports = DEFAULT_PORTS
            if command == "dossier" and args.ports is not None:
                ports = parse_ports(args.ports)
            sections = service_report(args.target, args.port, args.cafile, args.timeout, args.offline, args.sni,
                                      observe_mismatch=command == "dossier")
            if any("Error" in fields for fields in sections.values()):
                status = EXIT_ERROR
            if command == "dossier" and not args.offline:
                if args.port not in ports and len(ports) < 64:
                    ports = (*ports, args.port)
                add_ports(sections, args.target, ports, console)
        if command == "dossier":
            enrich_dossier(args, sections, claimed, console)
            if "TLS" in sections:
                sections["TLS observations"] = analyze_tls(sections)
            if not args.report and not args.offline and (args.auto_sni or args.sni_db is not None
                                     or Path("./sni_database").is_dir() or os.environ.get("REALITY_SNI_DB")):
                sections["SNI candidates"] = auto_sni_report(args, sections, console, details)
        elif command == "check" and args.auto_sni and not args.offline:
            sections["SNI candidates"] = auto_sni_report(args, sections, console, details)
        print_diagnostics(args, console, sections, details)
        return status
    except (OSError, ValueError, OverflowError) as exc:
        print(f"Reality: {exc}", file=sys.stderr)
        return EXIT_ERROR


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("calibrate", "dossier", "check", "ports", "detect", "sub", "osint"):
        return diagnostic_command(argv)
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        RealityScanner.validate_scan_settings(args.threads, args.timeout)
        if args.width is not None and not 40 <= args.width <= 400:
            raise ValueError("--width должен быть от 40 до 400.")
        if args.limit < 0:
            raise ValueError("--limit не может быть отрицательным.")
    except ValueError as exc:
        parser.error(str(exc))

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s" if args.verbose else "%(message)s",
    )

    try:
        console = build_console(args)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        return _dispatch(args, console)
    except KeyboardInterrupt:
        print(file=sys.stderr)
        _print_error(console, "прервано пользователем.")
        return EXIT_INTERRUPTED
    except Exception as exc:  # noqa: BLE001 - CLI boundary turns errors into exit codes
        _print_error(console, str(exc) or type(exc).__name__)
        if args.verbose:
            traceback.print_exc()
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
