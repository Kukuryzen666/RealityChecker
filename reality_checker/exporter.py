"""
Export utilities for saving scan results in CSV, JSON, and interactive HTML reports.
Detailed sent vs received SNI tracking and subnet origin verification.
"""

import csv
import json
import os
from dataclasses import asdict
from html import escape
from typing import Dict, List
from reality_checker.risk_engine import BanRiskEngine
from reality_checker.scanner import ScanResult


class ReportExporter:
    """Exports scan results to CSV, JSON, and HTML."""

    @staticmethod
    def to_csv(results: List[ScanResult], file_path: str):
        """Save results to CSV format."""
        fieldnames = [
            "IP",
            "Sent_SNI",
            "Discovered_Domain",
            "Is_From_This_Subnet",
            "Subnet_Match_Type",
            "Subnet_Match_Details",
            "All_Domains",
            "Port_443",
            "Port_80",
            "Port_80_Redirect_URL",
            "TLS_Version",
            "ALPN",
            "Cipher",
            "Cert_CN",
            "Cert_Issuer",
            "ASN",
            "ASN_Org",
            "Country",
            "PTR",
            "Ban_Risk_Score",
            "Ban_Risk_Level",
            "Reality_Score",
            "Is_Reality_Candidate",
            "TCP_RTT_ms",
            "Handshake_RTT_ms",
            "Recommendations",
        ]

        os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
        with open(file_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in results:
                writer.writerow({
                    "IP": r.ip,
                    "Sent_SNI": r.sent_sni,
                    "Discovered_Domain": r.discovered_domain,
                    "Is_From_This_Subnet": (
                        "ДА" if r.is_from_this_subnet is True
                        else ("Расхождение DNS" if r.is_from_this_subnet is False else f"— ({r.subnet_match_type})")
                    ),
                    "Subnet_Match_Type": r.subnet_match_type,
                    "Subnet_Match_Details": r.subnet_match_details,
                    "All_Domains": ", ".join(r.all_domains[:6]),
                    "Port_443": r.port_443_open,
                    "Port_80": r.port_80_open,
                    "Port_80_Redirect_URL": r.port_80_redirect_url or "",
                    "TLS_Version": r.tls_version or "",
                    "ALPN": r.alpn or "",
                    "Cipher": r.cipher or "",
                    "Cert_CN": r.cert_cn or "",
                    "Cert_Issuer": r.cert_issuer or "",
                    "ASN": r.network_info.asn if r.network_info else "",
                    "ASN_Org": r.network_info.asn_org if r.network_info else "",
                    "Country": r.network_info.country if r.network_info else "",
                    "PTR": r.network_info.ptr if r.network_info else "",
                    "Ban_Risk_Score": r.risk.ban_risk_score if r.risk else None,
                    "Ban_Risk_Level": r.risk.ban_risk_level if r.risk else "UNKNOWN",
                    "Reality_Score": r.risk.vless_reality_probability if r.risk else None,
                    "Is_Reality_Candidate": r.risk.is_reality_candidate if r.risk else False,
                    "TCP_RTT_ms": r.tcp_rtt_ms or "",
                    "Handshake_RTT_ms": r.handshake_rtt_ms or "",
                    "Recommendations": " | ".join(r.risk.recommendations) if r.risk else "",
                })

    @staticmethod
    def to_json(results: List[ScanResult], file_path: str):
        """Save results to JSON format with summary statistics."""
        summary = ReportExporter.generate_summary(results)
        data = {
            "summary": summary,
            "results": [
                {
                    "ip": r.ip,
                    "sent": {
                        "sni": r.sent_sni,
                        "alpn": r.sent_alpn,
                        "ports": r.sent_ports,
                    },
                    "received": {
                        "discovered_domain": r.discovered_domain,
                        "all_domains": r.all_domains,
                        "resolved_ips": r.resolved_ips,
                        "tls_version": r.tls_version,
                        "alpn": r.alpn,
                        "cipher": r.cipher,
                        "cert_cn": r.cert_cn,
                        "cert_issuer": r.cert_issuer,
                        "cert_sans": r.cert_sans,
                        "http_status_443": r.http_status_443,
                        "http_server_443": r.http_server_443,
                        "http_status_80": r.http_status_80,
                        "port_80_redirects": r.port_80_redirects,
                        "port_80_redirect_url": r.port_80_redirect_url,
                    },
                    "subnet_audit": {
                        "is_from_this_subnet": r.is_from_this_subnet,
                        "match_type": r.subnet_match_type,
                        "details": r.subnet_match_details,
                    },
                    "network": {
                        "asn": r.network_info.asn if r.network_info else None,
                        "org": r.network_info.asn_org if r.network_info else "Unknown",
                        "country": r.network_info.country if r.network_info else "Unknown",
                        "ptr": r.network_info.ptr if r.network_info else None,
                    },
                    "risk": {
                        "ban_risk_score": r.risk.ban_risk_score if r.risk else None,
                        "ban_risk_level": r.risk.ban_risk_level if r.risk else "UNKNOWN",
                        "reality_score": r.risk.vless_reality_probability if r.risk else None,
                        "reality_probability": r.risk.vless_reality_probability if r.risk else None,
                        "is_candidate": r.risk.is_reality_candidate if r.risk else False,
                        "recommendations": r.risk.recommendations if r.risk else [],
                    },
                    "latency": {
                        "tcp_rtt_ms": r.tcp_rtt_ms,
                        "handshake_rtt_ms": r.handshake_rtt_ms,
                    },
                }
                for r in results
            ],
        }

        os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    @staticmethod
    def generate_summary(results: List[ScanResult]) -> dict:
        """Calculate summary statistics and subnet doom verdict."""
        verdict = BanRiskEngine.evaluate_subnet_verdict(results)
        risk_levels = dict.fromkeys(("LOW", "MODERATE", "HIGH", "CRITICAL", "UNKNOWN"), 0)
        for result in results:
            level = result.risk.ban_risk_level if result.risk else "UNKNOWN"
            risk_levels[level] += 1

        return {
            "total_scanned": verdict.scanned_host_count,
            "active_https_hosts": verdict.active_https_count,
            "silent_tcp_hosts": sum(1 for r in results if r.port_443_open and not r.tls_version),
            "native_subnet_sites": verdict.native_sni_count,
            "alien_foreign_sites": verdict.alien_sni_count,
            "reality_candidates": sum(1 for r in results if r.risk and r.risk.is_reality_candidate),
            "average_ban_risk_score": verdict.avg_ban_risk,
            "score_unit": "points_out_of_100",
            "risk_distribution": risk_levels,
            "subnet_verdict": asdict(verdict),
        }

    @staticmethod
    def to_html(results: List[ScanResult], file_path: str, target_name: str = "Subnet Scan"):
        os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
        with open(file_path, "w", encoding="utf-8") as file:
            file.write(ReportExporter.render_html(results, target_name))

    @staticmethod
    def render_html(results: List[ScanResult], target_name: str = "Subnet Scan") -> str:
        summary = ReportExporter.generate_summary(results)
        verdict = summary["subnet_verdict"]
        verdict_color = verdict["badge_color"]
        avg_risk = verdict["avg_ban_risk"]
        avg_label = f"{avg_risk} / 100" if avg_risk is not None else "—"
        target_name = escape(target_name)

        rows_html = []
        for r in results:
            risk_level = r.risk.ban_risk_level if r.risk else "UNKNOWN"
            risk_score = r.risk.ban_risk_score if r.risk else None

            level_colors = {
                "LOW": "#10b981",
                "MODERATE": "#f59e0b",
                "HIGH": "#f97316",
                "CRITICAL": "#ef4444",
            }
            color = level_colors.get(risk_level, "#6b7280")
            score_label = f"{risk_score} / 100" if risk_score is not None else "—"

            if r.is_from_this_subnet is True:
                native_badge = '<span style="background:#064e3b; color:#34d399; padding:4px 8px; border-radius:6px; font-weight:700; font-size:12px;">✓ Есть в DNS</span>'
            elif r.is_from_this_subnet is False:
                native_badge = '<span style="background:#7f1d1d; color:#fca5a5; padding:4px 8px; border-radius:6px; font-weight:700; font-size:12px;">⚠️ Расхождение DNS</span>'
            elif r.subnet_match_type == "CDN_EDGE_NODE":
                native_badge = '<span style="background:#1e3a8a; color:#93c5fd; padding:4px 8px; border-radius:6px; font-weight:700; font-size:12px;">🌐 CDN узел</span>'
            elif r.subnet_match_type == "SNI_REQUIRED":
                native_badge = '<span style="background:#422006; color:#fbbf24; padding:4px 8px; border-radius:6px; font-weight:700; font-size:12px;">🔒 Нужен SNI</span>'
            elif r.subnet_match_type == "HTTP_DEVICE":
                native_badge = '<span style="background:#1e293b; color:#38bdf8; padding:4px 8px; border-radius:6px; font-weight:700; font-size:12px;">📡 Устройство</span>'
            elif r.subnet_match_type == "HTTP_ONLY":
                native_badge = '<span style="background:#1e293b; color:#94a3b8; padding:4px 8px; border-radius:6px; font-weight:700; font-size:12px;">🌐 Только HTTP</span>'
            elif r.tls_version:
                native_badge = '<span style="background:#1e293b; color:#94a3b8; padding:4px 8px; border-radius:6px; font-weight:700; font-size:12px;">ℹ️ Сервер/Панель</span>'
            else:
                native_badge = '<span style="background:#21262d; color:#8b949e; padding:4px 8px; border-radius:6px; font-weight:700; font-size:12px;">— (Нет TLS)</span>'

            port_443_badge = '443:OK' if (r.port_443_open and r.tls_version) else (f'443:{r.subnet_match_type}' if r.port_443_open else '443:НЕТ TCP')
            port_443_color = '#34d399' if (r.port_443_open and r.tls_version) else ('#f59e0b' if r.port_443_open else '#9ca3af')
            port_443_bg = '#065f46' if (r.port_443_open and r.tls_version) else ('#21262d' if r.port_443_open else '#374151')

            domain_color = "#60a5fa" if (r.tls_version or r.subnet_match_type in ("SNI_REQUIRED", "HTTP_DEVICE", "HTTP_ONLY")) else "#8b949e"

            network = r.network_info
            asn = escape(str(network.asn or "—")) if network else "—"
            org = escape((network.asn_org or "")[:20]) if network else ""
            country = escape(network.country or "") if network else ""
            rows_html.append(f"""
            <tr class="table-row">
                <td style="font-family:monospace; font-weight:700; font-size:14px;">{escape(r.ip)}</td>
                <td>
                    <div style="font-size:11px; color:#94a3b8; margin-bottom:2px;">
                        📤 Отправлен: <span style="color:#f0f6fc; font-weight:600;">{escape(r.sent_sni)}</span>
                    </div>
                    <div style="font-weight:700; font-size:14px; color:{domain_color};">
                        📥 Наблюдалось: {escape(r.discovered_domain)}
                    </div>
                </td>
                <td>{native_badge}</td>
                <td>
                    <span style="font-weight:800; font-size:15px; color:{color};">{score_label}</span>
                    <small style="display:block; color:{color}; font-weight:600;">{risk_level}</small>
                </td>
                <td>
                    <span class="badge" style="background:{port_443_bg}; color:{port_443_color};">{escape(port_443_badge)}</span>
                    <span class="badge" style="background:{'#065f46' if r.port_80_open else '#7f1d1d'}; color:{'#34d399' if r.port_80_open else '#fca5a5'};">80:{'OK' if r.port_80_open else 'ЗАКРЫТ'}</span>
                </td>
                <td>
                    <div><strong>AS{asn}</strong> {org}</div>
                    <small style="color:#94a3b8;">{country}</small>
                </td>
                <td style="font-size:12px; color:#cbd5e1; max-width:280px;">
                    {escape(r.subnet_match_details)}
                </td>
            </tr>
            """)

        return f"""<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RealityChecker - Подробный отчет: {target_name}</title>
    <style>
        body {{ background: #0b0f19; color: #f9fafb; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; padding: 24px; margin: 0; }}
        .container {{ max-width: 1240px; margin: 0 auto; }}
        h1 {{ font-size: 22px; font-weight: 800; display: flex; align-items: center; gap: 10px; margin-bottom: 20px; }}
        .verdict-card {{ background: #111827; border: 2px solid {verdict_color}; border-radius: 12px; padding: 18px 22px; margin-bottom: 24px; }}
        .verdict-header {{ display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }}
        .verdict-title {{ font-size: 20px; font-weight: 900; color: {verdict_color}; }}
        .verdict-desc {{ margin: 0; font-size: 14px; line-height: 1.6; color: #e2e8f0; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 24px; }}
        .stat-card {{ background: #111827; border: 1px solid #1f293d; border-radius: 12px; padding: 16px; }}
        .stat-card .label {{ font-size: 11px; text-transform: uppercase; color: #94a3b8; font-weight: 700; }}
        .stat-card .val {{ font-size: 26px; font-weight: 800; margin-top: 6px; }}
        .table-wrap {{ background: #111827; border: 1px solid #1f293d; border-radius: 12px; overflow-x: auto; }}
        table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 13px; }}
        th {{ background: #162032; padding: 12px 14px; color: #94a3b8; font-size: 11px; text-transform: uppercase; font-weight: 700; border-bottom: 1px solid #1f293d; }}
        td {{ padding: 14px; border-bottom: 1px solid #1f293d; }}
        tr:hover td {{ background: rgba(255,255,255,0.02); }}
        .badge {{ padding: 3px 6px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ RealityChecker — Подробный аудит подсети: {target_name}</h1>
        
        <div class="verdict-card">
            <div class="verdict-header">
                <span style="font-size:24px;"></span>
                <span class="verdict-title">{escape(verdict["title"])}</span>
            </div>
            <p class="verdict-desc">{escape(verdict["explanation"])}</p>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="label">Всего хостов</div>
                <div class="val" style="color:#60a5fa;">{summary['total_scanned']}</div>
            </div>
            <div class="stat-card">
                <div class="label">Адрес есть в DNS</div>
                <div class="val" style="color:#34d399;">{summary['native_subnet_sites']}</div>
            </div>
            <div class="stat-card">
                <div class="label">Расхождения DNS</div>
                <div class="val" style="color:#f87171;">{summary['alien_foreign_sites']}</div>
            </div>
            <div class="stat-card">
                <div class="label">Балл эвристики по подсети</div>
                <div class="val" style="color:{verdict_color};">{avg_label}</div>
            </div>
        </div>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>IP адрес</th>
                        <th>Отправленный SNI и наблюдавшееся имя</th>
                        <th>Сопоставление с DNS</th>
                        <th>Балл эвристики</th>
                        <th>Порты</th>
                        <th>Провайдер</th>
                        <th>Результат проверки</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(rows_html)}
                </tbody>
            </table>
        </div>
    </div>
</body>
</html>
"""
