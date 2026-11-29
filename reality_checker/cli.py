"""
Command-Line Interface for RealityChecker.
Rich ANSI output, live progress reporting, and automated ban risk auditing.
Shows detailed sent vs received SNI results and subnet verification.
"""

import argparse
import asyncio
import ipaddress
import logging
import os
import sys
import time
from contextlib import aclosing
from typing import List, Optional

from reality_checker.asn_lookup import ASNResolver
from reality_checker.config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_SNI_LIST,
    DEFAULT_TIMEOUT,
    MAX_SCAN_TARGETS,
    POPULAR_FOREIGN_SNIS,
)
from reality_checker.exporter import ReportExporter
from reality_checker.risk_engine import BanRiskEngine
from reality_checker.scanner import RealityScanner, ScanResult
from reality_checker.sni_matcher import SNIMatcher

# ANSI Colors
C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_RED = "\033[91m"
C_GREEN = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE = "\033[94m"
C_PURPLE = "\033[95m"
C_CYAN = "\033[96m"
C_WHITE = "\033[97m"
C_GRAY = "\033[90m"

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if os.name == "nt":
    os.system("")


def print_banner():
    banner = f"""{C_CYAN}{C_BOLD}
  ██████╗ ███████╗ █████╗ ██╗     ██╗████████╗██╗   ██╗ ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗███████╗██████╗ 
  ██╔══██╗██╔════╝██╔══██╗██║     ██║╚══██╔══╝╚██╗ ██╔╝██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝██╔════╝██╔══██╗
  ██████╔╝█████╗  ███████║██║     ██║   ██║    ╚████╔╝ ██║     ███████║█████╗  ██║     █████╔╝ █████╗  ██████╔╝
  ██╔══██╗██╔══╝  ██╔══██║██║     ██║   ██║     ╚██╔╝  ██║     ██╔══██║██╔══╝  ██║     ██╔═██╗ ██╔══╝  ██╔══██╗
  ██║  ██║███████╗██║  ██║███████╗██║   ██║      ██║   ╚██████╗██║  ██║███████╗╚██████╗██║  ██╗███████╗██║  ██║
  ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚══════╝╚═╝   ╚═╝      ╚═╝    ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
{C_RESET}{C_PURPLE}  ▶ Аудит подсетей на ядро Xray VLESS-Reality: отправленный SNI ➔ итоговый результат{C_RESET}
    """
    print(banner)


def format_risk_badge(level: str, score: Optional[float]) -> str:
    if score is None:
        return f"{C_GRAY}—{C_RESET}"
    if level == "CRITICAL":
        return f"{C_RED}{C_BOLD}[{score}/100 КРИТИЧЕСКИЙ]{C_RESET}"
    elif level == "HIGH":
        return f"{C_YELLOW}{C_BOLD}[{score}/100 ВЫСОКИЙ]{C_RESET}"
    elif level == "MODERATE":
        return f"{C_YELLOW}[{score}/100 СРЕДНИЙ]{C_RESET}"
    else:
        return f"{C_GREEN}[{score}/100 НИЗКИЙ]{C_RESET}"


async def run_cli_scan(args):
    # Handle SNI suggestions mode
    if args.suggest_sni:
        target = args.subnet or (args.target if hasattr(args, "target") else "")
        if not target:
            print(f"{C_RED}Ошибка: укажите целевой IP или подсеть через -s / --subnet{C_RESET}")
            return

        ip = target.split("/")[0]
        resolver = ASNResolver()
        net_info = await resolver.get_network_info(ip)
        print(f"\n{C_BOLD}Целевой IP / Сеть:{C_RESET} {target}")
        print(f"{C_BOLD}Провайдер / ASN:{C_RESET}   AS{net_info.asn or 'N/A'} - {net_info.asn_org} ({net_info.country})")
        print(f"{C_BOLD}Датацентр / VPS:{C_RESET}   {'Да (Повышенное внимание ТСПУ)' if net_info.is_hosting else 'Нет (Обычный ISP/Residential)'}")
        print(f"{C_BOLD}PTR (rDNS):{C_RESET}        {net_info.ptr or 'Отсутствует'}\n")

        print(f"{C_CYAN}{C_BOLD}РЕКОМЕНДОВАННЫЕ ИНОСТРАННЫЕ SNI ДЛЯ ЭТОГО ХОСТИНГА (Camouflage Rating):{C_RESET}")
        print("─" * 80)
        recs = SNIMatcher.suggest_snis_for_asn(net_info.asn, net_info.asn_org, net_info.country_code)
        for i, r in enumerate(recs[:6], 1):
            badge_color = C_GREEN if r.risk_level == "VERY_SAFE" else (C_CYAN if r.risk_level == "SAFE" else C_YELLOW)
            print(f" {i}. {C_BOLD}{r.domain:<28}{C_RESET} {badge_color}[Совпадение: {r.match_score}/100]{C_RESET}")
            print(f"    {C_GRAY}{r.reason}{C_RESET}")
        print("─" * 80)
        return

    # Expand target hosts
    targets = {}
    if args.subnet:
        targets.update(dict.fromkeys(RealityScanner.expand_targets(args.subnet)))
    if args.file:
        if not os.path.exists(args.file):
            print(f"{C_RED}Ошибка: файл {args.file} не найден{C_RESET}")
            return
        with open(args.file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.update(dict.fromkeys(RealityScanner.expand_targets(line)))
                    if len(targets) > MAX_SCAN_TARGETS:
                        print(f"{C_RED}Лимит целей — {MAX_SCAN_TARGETS}.{C_RESET}")
                        return

    if not targets:
        print(f"{C_RED}Ошибка: укажите цель (-s 95.217.1.0/24) или файл со списком (-f targets.txt){C_RESET}")
        print(f"{C_GRAY}Для запуска веб-интерфейса используйте флаг: --web{C_RESET}")
        return

    total = len(targets)

    tested_sni = None if args.sni == "auto" else args.sni
    target_label = args.subnet or args.file
    if args.verbose:
        print(f"{C_BOLD}Цель сканирования:{C_RESET}       {target_label} ({total} адресов)")
        print(f"{C_BOLD}Отправляемый SNI:{C_RESET}        {'[Авто без SNI + fallback]' if not tested_sni else tested_sni}")
        print(f"{C_BOLD}Параллельных потоков:{C_RESET}    {args.threads}")
        print(f"{C_BOLD}Таймаут подключения:{C_RESET}     {args.timeout} сек\n")
    else:
        print(f"{C_CYAN}[*]{C_RESET} Сканирование {C_BOLD}{target_label}{C_RESET} ({total} {'адрес' if total == 1 else 'адресов'})...")

    scanner = RealityScanner(concurrency=args.threads, timeout=args.timeout)
    results: List[ScanResult] = []

    t_start = time.time()
    active_count_live = 0
    mismatch_count_live = 0

    def progress_callback(done: int, total_count: int, res: ScanResult):
        nonlocal active_count_live, mismatch_count_live
        if res.port_443_open and res.tls_version:
            active_count_live += 1
        if res.is_from_this_subnet is False:
            mismatch_count_live += 1

        pct = (done / total_count) * 100
        bar_len = 24
        filled = int(bar_len * (done / total_count))
        bar = "█" * filled + "░" * (bar_len - filled)
        extra = f" | HTTPS: {active_count_live} | Расхождения DNS: {mismatch_count_live}" if total_count > 1 else ""
        sys.stdout.write(f"\r{C_CYAN}[{bar}] {pct:5.1f}% ({done}/{total_count}){extra}{C_RESET}   ")
        sys.stdout.flush()

    async with aclosing(scanner.scan_subnet_generator(list(targets), sni=tested_sni, on_progress=progress_callback)) as stream:
        async for result in stream:
            results.append(result)

    sys.stdout.write("\r" + " " * 78 + "\r")
    sys.stdout.flush()
    elapsed = round(time.time() - t_start, 2)

    def _classify_host(r: ScanResult):
        if not r.port_443_open:
            if r.port_80_open:
                return "~", "Только HTTP", C_GRAY, r.discovered_domain or "HTTP 80", r.subnet_match_details
            return "-", "Нет TCP (443)", C_GRAY, "-", r.subnet_match_details
        if not r.tls_version or r.tls_version in ("TIMEOUT", "CLOSED", "SSL_ERROR", "NO_CERT", "FAILED", "TCP_RST"):
            if r.subnet_match_type == "HTTP_DEVICE":
                return "i", "Устройство", C_CYAN, r.discovered_domain, r.subnet_match_details
            if r.subnet_match_type == "SNI_REQUIRED":
                return "~", "Нужен SNI", C_YELLOW, r.discovered_domain, r.subnet_match_details
            if r.subnet_match_type == "TCP_RST":
                return "-", "Сброс TLS", C_GRAY, r.discovered_domain, r.subnet_match_details
            return "-", "Таймаут TLS", C_GRAY, r.discovered_domain, r.subnet_match_details
        if r.is_from_this_subnet is False:
            return "!", "Расхождение DNS", C_YELLOW, r.discovered_domain, r.subnet_match_details
        if r.subnet_match_type in ("SUBNET_MATCH_24", "SUBNET_MATCH_16", "ASN_MATCH"):
            return "~", "Префикс / ASN", C_YELLOW, r.discovered_domain, r.subnet_match_details
        if r.subnet_match_type == "IP_CERT_MATCH":
            return "+", "IP-сертификат", C_GREEN, r.discovered_domain, r.subnet_match_details
        if r.is_cdn:
            return "+", "CDN / Edge", C_BLUE, r.discovered_domain, r.subnet_match_details
        if r.is_from_this_subnet is True:
            return "+", "Адрес есть в DNS", C_GREEN, r.discovered_domain, r.subnet_match_details
        if r.subnet_match_type == "NO_SNI_STUB":
            return "i", "Заглушка No-SNI", C_YELLOW, "Заглушка (No-SNI)", r.subnet_match_details
        if r.subnet_match_type == "NO_DOMAIN":
            if r.status == "SELF_SIGNED_CERT":
                lbl = r.discovered_domain if r.discovered_domain != "Без домена" else (r.cert_issuer or "self-signed")
                return "i", "Самоподписан", C_CYAN, lbl, r.subnet_match_details
            issuer = r.cert_issuer or "самоподписанный"
            return "i", "Панель / Хостинг", C_CYAN, issuer, r.subnet_match_details
        if r.subnet_match_type == "DNS_UNRESOLVED":
            return "?", "Не опр. (DNS)", C_YELLOW, r.discovered_domain, f"Домен '{r.discovered_domain}' не резолвится в публичном DNS."
        return "?", "Прочий TLS", C_GRAY, r.discovered_domain, r.subnet_match_details

    def _format_host_provider(r: ScanResult) -> str:
        net = r.network_info
        if not net:
            return "Провайдер неизвестен"
        asn_part = f"AS{net.asn} {net.asn_org}" if net.asn else (net.asn_org if net.asn_org != "Unknown" else "Провайдер неизвестен")
        geo_part = f", {net.country}" if net.country and net.country != "Unknown" else ""
        return f"{asn_part}{geo_part}"

    def _format_p80_short(r: ScanResult) -> str:
        if r.port_80_redirects:
            return f"{C_GREEN}301→HTTPS{C_RESET}"
        if r.port_80_open:
            return f"{C_YELLOW}Открыт{C_RESET}"
        return f"{C_RED}Закрыт{C_RESET}"

    # Summary & Verdict
    summary = ReportExporter.generate_summary(results)
    active = summary["active_https_hosts"]
    native = summary["native_subnet_sites"]
    alien = summary["alien_foreign_sites"]
    is_single = len(results) == 1

    verdict = BanRiskEngine.evaluate_subnet_verdict(results)

    if is_single:
        r = results[0]
        icon, short_type, t_color, dom_lbl, reason = _classify_host(r)
        prov = _format_host_provider(r)
        risk_badge = format_risk_badge(r.risk.ban_risk_level, r.risk.ban_risk_score) if r.risk else format_risk_badge("UNKNOWN", None)
        p80_text = "80→HTTPS" if r.port_80_redirects else ("80 открыт" if r.port_80_open else "80 закрыт")
        proto_text = f"{r.tls_version} • {p80_text}" if r.tls_version else p80_text

        print("─" * 76)
        print(f" {t_color}{icon}{C_RESET} {C_BOLD}{C_WHITE}{r.ip}{C_RESET}  {C_GRAY}•  {prov}{C_RESET}")
        if not r.port_443_open and not r.port_80_open:
            print(f"   {C_BOLD}Вердикт:{C_RESET}  {C_GRAY}TCP-соединение не установлено. Недостаточно данных.{C_RESET}")
        else:
            print(f"   {C_BOLD}Вердикт:{C_RESET}  {t_color}{short_type}{C_RESET} {C_CYAN}({dom_lbl}){C_RESET}")
            print(f"   {C_BOLD}Балл:{C_RESET}     {risk_badge}  {C_GRAY}({proto_text}){C_RESET}")
            print(f"   {C_BOLD}Причина:{C_RESET}  {reason}")
        print("─" * 76)
    else:
        active_ip_hosts = [r for r in results if r.port_443_open or r.port_80_open]
        no_cert_443 = sum(1 for r in results if r.port_443_open and not r.tls_version)
        http_only_cnt = sum(1 for r in results if not r.port_443_open and r.port_80_open)
        offline_cnt = len(results) - len(active_ip_hosts)

        v_color = C_RED if verdict.status == "DOOMED" else (C_GREEN if verdict.status == "CLEAN" else C_YELLOW)
        print("═" * 78)
        print(f" {v_color}{C_BOLD}ВЕРДИКТ: {verdict.title}{C_RESET}")
        print(f" {C_GRAY}{verdict.explanation}{C_RESET}")
        print(
            f" Проверено: {C_BOLD}{summary['total_scanned']}{C_RESET}  •  "
            f"Активных: {C_BOLD}{len(active_ip_hosts)}{C_RESET} "
            f"(TLS: {C_GREEN}{active}{C_RESET}, Без серт.: {C_YELLOW}{no_cert_443}{C_RESET}, HTTP: {http_only_cnt})  •  "
            f"Расхождений DNS: {C_RED}{C_BOLD}{alien}{C_RESET}  •  "
            f"Совпадений DNS: {C_GREEN}{native}{C_RESET}  •  "
            f"Без TCP: {offline_cnt}  •  {elapsed}с"
        )
        print("═" * 78)

        display_hosts = list(results) if args.verbose else active_ip_hosts
        if display_hosts:
            def _sort_bucket(x: ScanResult) -> int:
                if x.is_from_this_subnet is False:
                    return 0
                if x.port_443_open and x.tls_version:
                    return 1
                if x.subnet_match_type in ("HTTP_DEVICE", "SNI_REQUIRED"):
                    return 2
                if x.port_443_open:
                    return 3
                if x.port_80_open:
                    return 4
                return 5

            display_hosts.sort(
                key=lambda x: (
                    _sort_bucket(x),
                    -((x.risk.ban_risk_score or 0.0) if x.risk else 0.0),
                    int(ipaddress.ip_address(x.ip)),
                )
            )
            print(f"\n {C_BOLD}{'IP адрес':<16} {'Вердикт':<18} {'Домен / Сервис':<28} {'Балл':<13} {'80'}{C_RESET}")
            print(" " + "─" * 76)
            risk_ru_map = {"LOW": "НИЗК", "MODERATE": "СРЕД", "HIGH": "ВЫС", "CRITICAL": "КРИТ"}
            for r in display_hosts:
                icon, short_type, t_color, dom_lbl, _ = _classify_host(r)
                risk_lvl = r.risk.ban_risk_level if r.risk else "LOW"
                risk_sc = r.risk.ban_risk_score if r.risk else None
                r_col = C_RED if risk_lvl == "CRITICAL" else (C_YELLOW if risk_lvl in ("HIGH", "MODERATE") else C_GREEN)
                risk_short = f"{risk_sc:.1f}/100 {risk_ru_map.get(risk_lvl, risk_lvl[:4])}" if risk_sc is not None else "—"
                dom_trim = (dom_lbl[:26] + "..") if len(dom_lbl) > 28 else dom_lbl
                type_col = f"{icon} {short_type}"
                print(f" {C_BOLD}{r.ip:<16}{C_RESET} {t_color}{type_col:<18}{C_RESET} {C_CYAN}{dom_trim:<28}{C_RESET} {r_col}{risk_short:<13}{C_RESET} {_format_p80_short(r)}")

        if not args.verbose and display_hosts:
            print(f"\n {C_GRAY}Показаны все активные IP ({len(display_hosts)} из {len(results)}). Детали TLS/DNS/RTT или закрытые IP: -v{C_RESET}")

    # Verbose technical dump only when requested via -v
    active_hosts = [r for r in results if r.port_443_open or r.port_80_open]
    if args.verbose and active_hosts:
        print(f"\n{C_CYAN}{C_BOLD}ТЕХНИЧЕСКАЯ ДЕТАЛИЗАЦИЯ (-v):{C_RESET}")
        for r in active_hosts:
            prov = _format_host_provider(r)
            cert_items = []
            if r.cert_cn:
                cert_items.append(f"CN={r.cert_cn}")
            if r.cert_issuer:
                cert_items.append(f"Issuer={r.cert_issuer}")
            if r.all_domains:
                cert_items.append(f"SANs={', '.join(r.all_domains[:4])}")
            print(f"\n {C_BOLD}{r.ip}{C_RESET} ({prov})")
            print(f"   Sent SNI: {r.sent_sni} | TLS: {r.tls_version or 'N/A'} | ALPN: {r.alpn or 'None'} | Cipher: {r.cipher or 'N/A'}")
            print(f"   Cert:     {' | '.join(cert_items) if cert_items else 'Нет'}")
            print(f"   DNS IPs:  {', '.join(r.resolved_ips[:4]) if r.resolved_ips else 'Нет'} | PTR: {r.network_info.ptr if r.network_info else 'None'}")
            print(f"   RTT:      TLS={r.handshake_rtt_ms or 0} мс | TCP={r.tcp_rtt_ms or 0} мс")
            if r.risk and r.risk.recommendations:
                print(f"   Совет:    {r.risk.recommendations[0]}")

    # Exports
    if args.out_csv:
        ReportExporter.to_csv(results, args.out_csv)
        print(f"\n{C_GREEN}✓ Результаты сохранены в CSV:{C_RESET} {args.out_csv}")
    if args.out_json:
        ReportExporter.to_json(results, args.out_json)
        print(f"{C_GREEN}✓ Результаты сохранены в JSON:{C_RESET} {args.out_json}")
    if args.out_html:
        ReportExporter.to_html(results, args.out_html, target_name=args.subnet or args.file)
        print(f"{C_GREEN}✓ Интерактивный HTML-отчет создан:{C_RESET} {args.out_html}")


def run_db_audit():
    from reality_checker.web_server import WebDashboardServer
    print(f"{C_CYAN}[*] Запуск аудита базы данных Reality (--check-fixed)...{C_RESET}")
    print(f"{C_GRAY}    Нажмите Ctrl+C для остановки (проверенные хосты сохраняются в БД).{C_RESET}")
    server = WebDashboardServer()
    class DummyWriter:
        def write(self, *a): pass
        async def drain(self): pass

    async def _audit():
        await server._handle_db_audit_start(DummyWriter())
        try:
            while server.is_auditing:
                await asyncio.sleep(0.5)
                p = server.audit_progress
                print(
                    f"\r  Проверено: {p['checked']}/{p['total']} | Исправились: {p['fixed']} | CDN: {p['cdn']} | Оффлайн: {p['offline']} | Расхождения: {p['same_reality']} | Неопределённо: {p['inconclusive']}   ",
                    end="",
                    flush=True,
                )
            print("\n" + C_GREEN + "[+] Аудит базы данных успешно завершен!" + C_RESET)
        except asyncio.CancelledError:
            server.is_auditing = False
            if server.active_audit_task and not server.active_audit_task.done():
                server.active_audit_task.cancel()
                try:
                    await server.active_audit_task
                except asyncio.CancelledError:
                    pass
            raise

    try:
        asyncio.run(_audit())
    except KeyboardInterrupt:
        server.is_auditing = False
        p = server.audit_progress
        print(f"\n{C_YELLOW}[!] Аудит остановлен (Ctrl+C). Проверено {p['checked']}/{p['total']} — результаты сохранены в БД.{C_RESET}")


def export_vpn(db, filepath: str):
    lines = db.export_active_vpn_lines()
    with open(filepath, "w", encoding="utf-8") as f:
        for l in lines:
            f.write(l + "\n")
    print(f"{C_GREEN}[+] Экспортировано {len(lines)} актуальных наблюдений в файл: {filepath}{C_RESET}")


def interactive_menu(args, db):
    stats = db.get_detailed_stats()
    print(f"  В базе данных серверов Reality: {C_YELLOW}{stats['total_hosts']}{C_RESET} (Активных: {C_GREEN}{stats['active_hosts']}{C_RESET})\n")
    print(f"{C_CYAN}{C_BOLD}Интерактивный режим:{C_RESET}")
    print(f"  {C_BOLD}1{C_RESET}. Сканировать IP / подсеть (CIDR) или домен")
    print(f"  {C_BOLD}2{C_RESET}. Запустить Web-интерфейс в браузере (http://{args.host}:{args.port})")
    print(f"  {C_BOLD}3{C_RESET}. Аудит базы данных серверов Reality (--check-fixed)")
    print(f"  {C_BOLD}4{C_RESET}. Подобрать безопасные иностранные SNI (--suggest-sni)")
    print(f"  {C_BOLD}5{C_RESET}. Экспорт активных серверов в файл")
    print(f"  {C_BOLD}0{C_RESET}. Выход\n")

    try:
        choice = input(f"{C_BOLD}Выберите действие (1-5) или сразу введите цель (IP/подсеть): {C_RESET}").strip()
    except (KeyboardInterrupt, EOFError):
        print(f"\n{C_YELLOW}Выход.{C_RESET}")
        return

    if not choice or choice in ("0", "q", "exit", "quit"):
        print("Выход.")
        return

    if choice == "1":
        try:
            target = input(f"{C_BOLD}Введите IP или подсеть [например, 185.220.101.0/24]: {C_RESET}").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            return
        if not target:
            print(f"{C_RED}Цель не указана.{C_RESET}")
            return
        args.subnet = target
        try:
            asyncio.run(run_cli_scan(args))
        except KeyboardInterrupt:
            print(f"\n{C_YELLOW}Сканирование прервано.{C_RESET}")

    elif choice == "2":
        from reality_checker.web_server import WebDashboardServer
        server = WebDashboardServer(host=args.host, port=args.port)
        try:
            asyncio.run(server.start())
        except KeyboardInterrupt:
            print(f"\n{C_YELLOW}Веб-сервер остановлен.{C_RESET}")

    elif choice == "3":
        run_db_audit()

    elif choice == "4":
        try:
            target = input(f"{C_BOLD}Введите IP, подсеть или ASN [например, 185.220.101.1 или AS24940]: {C_RESET}").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            return
        if not target:
            print(f"{C_RED}Цель не указана.{C_RESET}")
            return
        args.suggest_sni = True
        args.subnet = target
        try:
            asyncio.run(run_cli_scan(args))
        except KeyboardInterrupt:
            print(f"\n{C_YELLOW}Операция прервана.{C_RESET}")

    elif choice == "5":
        try:
            filename = input(f"{C_BOLD}Имя файла для экспорта [active_vpns.txt]: {C_RESET}").strip() or "active_vpns.txt"
        except (KeyboardInterrupt, EOFError):
            print()
            return
        export_vpn(db, filename)

    else:
        args.subnet = choice
        print(f"\n{C_CYAN}[*] Запуск сканирования цели: {choice}{C_RESET}")
        try:
            asyncio.run(run_cli_scan(args))
        except KeyboardInterrupt:
            print(f"\n{C_YELLOW}Сканирование прервано.{C_RESET}")


def main():
    parser = argparse.ArgumentParser(
        description="RealityChecker - Проверка TLS, DNS и сертификатов в подсетях",
        formatter_class=argparse.RawDescriptionHelpFormatter,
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
    parser.add_argument("--export-vpn", type=str, help="Экспорт актуальных наблюдений в текстовый файл")
    parser.add_argument("-w", "--web", action="store_true", help="Запустить Web Dashboard")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Хост веб-сервера (по умолчанию: 127.0.0.1)")
    parser.add_argument("-p", "--port", type=int, default=8080, help="Порт веб-сервера (по умолчанию: 8080)")
    parser.add_argument("--out-csv", type=str, help="Сохранить результаты в CSV")
    parser.add_argument("--out-json", type=str, help="Сохранить результаты в JSON")
    parser.add_argument("--out-html", type=str, help="Сохранить интерактивный HTML-отчет")
    parser.add_argument("-v", "--verbose", action="store_true", help="Подробный лог")

    args = parser.parse_args()
    try:
        RealityScanner.validate_scan_settings(args.threads, args.timeout)
    except ValueError as exc:
        parser.error(str(exc))

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    else:
        logging.basicConfig(level=logging.INFO, format="%(message)s")

    print_banner()

    from reality_checker.db import RealityDatabase
    db = RealityDatabase()

    if args.export_vpn:
        export_vpn(db, args.export_vpn)
        return

    if args.check_fixed:
        run_db_audit()
        return

    if args.web:
        from reality_checker.web_server import WebDashboardServer
        server = WebDashboardServer(host=args.host, port=args.port)
        try:
            asyncio.run(server.start())
        except KeyboardInterrupt:
            print("\nВеб-сервер остановлен.")
        return

    if args.target and not args.subnet:
        args.subnet = args.target

    if args.asn and not args.subnet:
        args.subnet = f"AS{args.asn.upper().replace('AS', '')}"

    if not args.subnet and not args.file and not args.suggest_sni:
        interactive_menu(args, db)
        return

    try:
        asyncio.run(run_cli_scan(args))
    except KeyboardInterrupt:
        print(f"\n{C_YELLOW}Сканирование прервано.{C_RESET}")


if __name__ == "__main__":
    main()
