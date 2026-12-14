"""
Export utilities for saving scan results in CSV, JSON, and interactive HTML reports.
Detailed sent vs received SNI tracking and subnet origin verification.
"""

import csv
import json
import os
from dataclasses import asdict
from datetime import datetime
from html import escape
from typing import List

from reality_checker import __version__
from reality_checker.risk_engine import BanRiskEngine
from reality_checker.scanner import ScanResult
from reality_checker.ui.classify import classify_result
from reality_checker.ui.tokens import (
    PALETTE,
    RISK_LABELS,
    RISK_ROLES,
    ROLE_HEX,
    STATUS_ATTENTION,
    STATUS_LABELS,
    STATUS_MATCH,
    VERDICT_ROLES,
    css_variables,
)


def _ip_sort_key(ip: str) -> int:
    import ipaddress

    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


def _category(status_key: str) -> str:
    if status_key in STATUS_ATTENTION:
        return "attention"
    if status_key in STATUS_MATCH:
        return "match"
    return "nodata"


def _badge(label: str, role: str) -> str:
    return f'<span class="badge badge-{escape(role)}">{escape(label)}</span>'


def _score_text(score) -> str:
    return f"{score:.1f}" if score is not None else "—"


def _report_row(result: ScanResult, verdict, category: str) -> str:
    network = result.network_info
    score = result.risk.ban_risk_score if result.risk else None
    level = result.risk.ban_risk_level if result.risk else "UNKNOWN"
    level_role = RISK_ROLES.get(level, "muted")
    level_label = RISK_LABELS.get(level, "—")

    tls_label = result.tls_version or ("SSL" if result.port_443_open else "—")
    tls_role = "ok" if result.tls_version else ("warn" if result.port_443_open else "muted")
    if result.port_80_redirects:
        port80_label, port80_role = "80 → HTTPS", "ok"
    elif result.port_80_open:
        port80_label, port80_role = "80 открыт", "warn"
    else:
        port80_label, port80_role = "80 закрыт", "muted"

    asn = f"AS{network.asn}" if network and network.asn else "AS —"
    org = network.asn_org if network and network.asn_org else "Unknown"
    country = network.country if network and network.country else ""
    ptr = network.ptr if network else None

    search_blob = " ".join(
        part
        for part in (
            result.ip,
            result.discovered_domain,
            result.subnet_match_details,
            result.cert_cn,
            result.cert_issuer,
            result.sent_sni,
            result.tls_version,
            result.alpn,
            org,
            country,
            ptr,
            verdict.label,
        )
        if part
    ).lower()

    details = escape(verdict.reason or "")
    secondary = (
        f'<div class="small muted">Отправлен: <span class="mono">{escape(result.sent_sni)}</span>'
        f' → <span class="mono accent">{escape(result.discovered_domain)}</span></div>'
    )
    return f"""
<tr class="row row-{category}" data-cat="{category}" data-search="{escape(search_blob)}" data-ip="{_ip_sort_key(result.ip)}" data-domain="{escape(result.discovered_domain.lower())}" data-score="{'' if score is None else f'{score:.1f}'}" data-verdict="{escape(verdict.label.lower())}" data-asn="{escape(org.lower())}">
  <td><span class="mono strong">{escape(result.ip)}</span><span class="muted">:{escape(str(result.port))}</span></td>
  <td><div class="cell-status">{_badge(verdict.label, verdict.role)} <span class="small muted">{details}</span></div>{secondary}</td>
  <td class="nowrap">{_badge(tls_label, tls_role)}<br>{_badge(port80_label, port80_role)}</td>
  <td class="num"><span class="score score-{level_role}">{_score_text(score)}</span><br><span class="small muted">{escape(level_label)}</span></td>
  <td><span class="strong">{escape(asn)}</span> <span class="muted">{escape(org)}</span><br><span class="small muted">{escape(country)}{' · PTR ' + escape(str(ptr)) if ptr else ''}</span></td>
</tr>"""


_REPORT_CSS = """
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 0;
  background:
    radial-gradient(1100px 520px at 12% -10%, rgba(56, 189, 248, 0.10), transparent 60%),
    var(--color-bg);
  color: var(--color-text);
  font-family: var(--font-sans);
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.container { max-width: 1320px; margin: 0 auto; padding: 28px 20px 56px; }
.topbar {
  display: flex; align-items: center; justify-content: space-between;
  gap: 16px; flex-wrap: wrap; margin-bottom: 22px; padding-bottom: 16px;
  border-bottom: 1px solid var(--color-border);
}
.brand { display: flex; align-items: center; gap: 12px; }
.mark {
  width: 38px; height: 38px; border-radius: 11px; display: grid; place-items: center;
  color: var(--color-accent); font-size: 18px; font-weight: 800;
  background: linear-gradient(145deg, rgba(56, 189, 248, 0.22), rgba(56, 189, 248, 0.04));
  border: 1px solid rgba(56, 189, 248, 0.35);
}
.brand h1 { margin: 0; font-size: 18px; letter-spacing: -0.2px; }
.brand p { margin: 2px 0 0; font-size: 12px; color: var(--color-text-sub); }
.top-meta { text-align: right; font-size: 12px; color: var(--color-text-sub); }
.verdict {
  display: flex; align-items: center; justify-content: space-between; gap: 20px;
  flex-wrap: wrap; padding: 18px 20px; margin-bottom: 16px;
  background: var(--color-surface); border: 1px solid var(--color-border);
  border-left: 3px solid var(--verdict); border-radius: var(--radius-lg);
}
.kicker {
  font-size: 11px; font-weight: 700; letter-spacing: 0.8px;
  text-transform: uppercase; color: var(--color-text-sub);
}
.verdict h2 { margin: 6px 0 4px; font-size: 22px; color: var(--verdict); letter-spacing: -0.3px; }
.verdict p { margin: 0; max-width: 78ch; font-size: 13px; color: var(--color-text-sub); }
.verdict-score { text-align: right; min-width: 120px; }
.verdict-score .num { font-size: 34px; font-weight: 800; color: var(--verdict); line-height: 1.1; }
.verdict-score .hint { font-size: 11px; letter-spacing: 0.6px; text-transform: uppercase; color: var(--color-text-sub); }
.grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px; margin-bottom: 20px;
}
.card {
  background: var(--color-surface); border: 1px solid var(--color-border);
  border-radius: var(--radius-md); padding: 14px 16px;
}
.card .label {
  font-size: 11px; font-weight: 700; letter-spacing: 0.5px;
  text-transform: uppercase; color: var(--color-text-sub);
}
.card .value { margin-top: 4px; font-size: 26px; font-weight: 800; letter-spacing: -0.5px; }
.card .hint { margin-top: 2px; font-size: 11px; color: var(--color-text-sub); }
.toolbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin: 4px 0 12px; }
.search {
  flex: 1 1 300px; min-width: 210px; padding: 9px 12px;
  background: var(--color-bg); color: var(--color-text);
  border: 1px solid var(--color-border); border-radius: 10px;
  font: inherit; font-size: 13px;
}
.search::placeholder { color: var(--color-text-muted); }
.search:focus { outline: none; border-color: var(--color-accent); box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.14); }
.chips { display: flex; gap: 6px; flex-wrap: wrap; }
.chip {
  padding: 6px 12px; border-radius: 999px; cursor: pointer;
  background: var(--color-surface); color: var(--color-text-sub);
  border: 1px solid var(--color-border); font: inherit; font-size: 12px; font-weight: 700;
  transition: color 0.15s, border-color 0.15s, background 0.15s;
}
.chip:hover { color: var(--color-text); border-color: var(--color-text-muted); }
.chip.active { color: var(--color-accent); border-color: var(--color-accent); background: rgba(56, 189, 248, 0.09); }
.count { margin-left: auto; font-size: 12px; color: var(--color-text-sub); }
.table-wrap {
  background: var(--color-surface); border: 1px solid var(--color-border);
  border-radius: var(--radius-md); overflow: auto; max-height: 72vh;
}
table { width: 100%; border-collapse: separate; border-spacing: 0; font-size: 13px; }
thead th {
  position: sticky; top: 0; z-index: 2; padding: 10px 14px;
  background: var(--color-surface-2); color: var(--color-text-sub);
  border-bottom: 1px solid var(--color-border); cursor: pointer;
  font-size: 11px; font-weight: 700; letter-spacing: 0.6px;
  text-transform: uppercase; text-align: left; white-space: nowrap;
  user-select: none;
}
thead th:hover { color: var(--color-text); }
thead th::after { content: ""; color: var(--color-accent); }
thead th[aria-sort="ascending"]::after { content: " ↑"; }
thead th[aria-sort="descending"]::after { content: " ↓"; }
tbody td { padding: 11px 14px; border-bottom: 1px solid var(--color-border-soft); vertical-align: top; }
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover td { background: rgba(255, 255, 255, 0.025); }
tr.row-attention td:first-child { box-shadow: inset 3px 0 0 var(--color-bad); }
tr.row-match td:first-child { box-shadow: inset 3px 0 0 var(--color-ok); }
tr.row-nodata td:first-child { box-shadow: inset 3px 0 0 var(--color-border); }
.mono { font-family: var(--font-mono); }
.strong { font-weight: 700; }
.small { font-size: 11px; }
.muted { color: var(--color-text-sub); }
.accent { color: var(--color-accent); }
.nowrap { white-space: nowrap; }
.num { text-align: right; white-space: nowrap; }
.cell-status { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.score { font-size: 15px; font-weight: 800; }
.score-ok { color: var(--color-ok); }
.score-warn { color: var(--color-warn); }
.score-bad { color: var(--color-bad); }
.score-muted { color: var(--color-text-sub); }
.badge {
  display: inline-flex; align-items: center; gap: 5px; padding: 2px 9px;
  border-radius: 999px; border: 1px solid transparent;
  font-size: 11px; font-weight: 700; white-space: nowrap;
}
.badge-ok { color: var(--color-ok); background: rgba(52, 211, 153, 0.10); border-color: rgba(52, 211, 153, 0.30); }
.badge-warn { color: var(--color-warn); background: rgba(251, 191, 36, 0.10); border-color: rgba(251, 191, 36, 0.30); }
.badge-bad { color: var(--color-bad); background: rgba(248, 113, 113, 0.10); border-color: rgba(248, 113, 113, 0.30); }
.badge-info { color: var(--color-info); background: rgba(96, 165, 250, 0.10); border-color: rgba(96, 165, 250, 0.30); }
.badge-muted { color: var(--color-text-sub); background: rgba(159, 176, 199, 0.08); border-color: rgba(159, 176, 199, 0.22); }
.legend {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
  margin-top: 14px; font-size: 12px; color: var(--color-text-sub);
}
.legend .title { font-weight: 700; letter-spacing: 0.5px; text-transform: uppercase; font-size: 11px; }
.footer {
  display: flex; align-items: center; justify-content: space-between;
  gap: 12px; flex-wrap: wrap; margin-top: 24px; padding-top: 14px;
  border-top: 1px solid var(--color-border); color: var(--color-text-muted); font-size: 12px;
}
.empty { padding: 48px 20px; text-align: center; color: var(--color-text-sub); }
@media (max-width: 760px) {
  .top-meta { text-align: left; }
  .verdict-score { text-align: left; }
  .count { margin-left: 0; }
  thead th, tbody td { padding: 9px 10px; }
}
"""


_REPORT_JS = """
(function () {
  var table = document.getElementById('report-table');
  if (!table) return;
  var tbody = table.tBodies[0];
  var rows = Array.prototype.slice.call(tbody.rows);
  var search = document.getElementById('report-search');
  var count = document.getElementById('report-count');
  var chips = Array.prototype.slice.call(document.querySelectorAll('[data-filter]'));
  var state = { filter: 'all', query: '', sort: 'score', dir: -1 };

  function applyFilter() {
    var visible = 0;
    rows.forEach(function (row) {
      var catOk = state.filter === 'all' || row.getAttribute('data-cat') === state.filter;
      var queryOk = !state.query || (row.getAttribute('data-search') || '').indexOf(state.query) !== -1;
      var show = catOk && queryOk;
      row.hidden = !show;
      if (show) visible++;
    });
    if (count) count.textContent = 'Показано ' + visible + ' из ' + rows.length;
  }

  function sortRows(key, dir) {
    var numeric = key === 'score' || key === 'ip';
    rows.sort(function (a, b) {
      var av = a.getAttribute('data-' + key) || '';
      var bv = b.getAttribute('data-' + key) || '';
      if (numeric) {
        var an = av === '' ? -Infinity : Number(av);
        var bn = bv === '' ? -Infinity : Number(bv);
        return (an - bn) * dir;
      }
      return av.localeCompare(bv, 'ru') * dir;
    });
    rows.forEach(function (row) { tbody.appendChild(row); });
  }

  function setSortHeader(activeTh, dir) {
    Array.prototype.forEach.call(table.querySelectorAll('th[data-sort]'), function (th) {
      if (th === activeTh) th.setAttribute('aria-sort', dir > 0 ? 'ascending' : 'descending');
      else th.removeAttribute('aria-sort');
    });
  }

  Array.prototype.forEach.call(table.querySelectorAll('th[data-sort]'), function (th) {
    th.addEventListener('click', function () {
      var key = th.getAttribute('data-sort');
      state.dir = state.sort === key ? -state.dir : 1;
      state.sort = key;
      sortRows(key, state.dir);
      setSortHeader(th, state.dir);
    });
  });

  if (search) {
    search.addEventListener('input', function () {
      state.query = search.value.trim().toLowerCase();
      applyFilter();
    });
  }
  chips.forEach(function (chip) {
    chip.addEventListener('click', function () {
      state.filter = chip.getAttribute('data-filter');
      chips.forEach(function (other) { other.classList.toggle('active', other === chip); });
      applyFilter();
    });
  });

  var scoreHeader = table.querySelector('th[data-sort="score"]');
  if (scoreHeader) {
    sortRows('score', -1);
    setSortHeader(scoreHeader, -1);
  }
  applyFilter();
})();
"""


class ReportExporter:
    """Exports scan results to CSV, JSON, and interactive HTML."""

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
    def to_dict(results: List[ScanResult]) -> dict:
        """Build the machine-readable report payload used by JSON export and the CLI."""
        summary = ReportExporter.generate_summary(results)
        return {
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
                        "port_80_open": r.port_80_open,
                        "port_443_open": r.port_443_open,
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
                        "city": r.network_info.city if r.network_info else None,
                        "hosting": r.network_info.is_hosting if r.network_info else None,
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

    @staticmethod
    def to_json(results: List[ScanResult], file_path: str):
        """Save results to JSON format with summary statistics."""
        data = ReportExporter.to_dict(results)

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
            risk_levels[level] = risk_levels.get(level, 0) + 1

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
        verdict_role = VERDICT_ROLES.get(verdict["status"], "muted")
        verdict_color = ROLE_HEX.get(verdict_role, PALETTE["text-sub"])
        avg_risk = verdict["avg_ban_risk"]
        avg_label = f"{avg_risk:.0f}" if avg_risk is not None else "—"
        target_name = escape(target_name)

        counts = {"attention": 0, "match": 0, "nodata": 0}
        rows_html = []
        for result in results:
            host_verdict = classify_result(result)
            category = _category(host_verdict.key)
            counts[category] += 1
            rows_html.append(_report_row(result, host_verdict, category))

        total = summary["total_scanned"]
        tls_hosts = summary["active_https_hosts"]
        mismatch = summary["alien_foreign_sites"]
        native = summary["native_subnet_sites"]
        created = datetime.now().strftime("%Y-%m-%d %H:%M")

        legend_items = "".join(
            _badge(STATUS_LABELS[key]["label"], STATUS_LABELS[key]["role"])
            for key in (
                "mismatch",
                "native",
                "ip_cert",
                "cdn",
                "sni_required",
                "offline",
                "http_only",
                "unknown",
            )
        )

        if rows_html:
            table_html = f"""
        <div class="toolbar">
            <input id="report-search" class="search" type="search" autocomplete="off"
                   placeholder="Поиск: IP, домен, провайдер, сертификат, SNI…">
            <div class="chips">
                <button class="chip active" data-filter="all">Все ({total})</button>
                <button class="chip" data-filter="attention">Требуют внимания ({counts['attention']})</button>
                <button class="chip" data-filter="match">DNS совпал ({counts['match']})</button>
                <button class="chip" data-filter="nodata">Без данных ({counts['nodata']})</button>
            </div>
            <span id="report-count" class="count"></span>
        </div>
        <div class="table-wrap">
            <table id="report-table">
                <thead>
                    <tr>
                        <th data-sort="ip">IP : порт</th>
                        <th data-sort="domain">Домен / SNI</th>
                        <th data-sort="verdict">Сопоставление · TLS · 80</th>
                        <th data-sort="score" class="num">Балл</th>
                        <th data-sort="asn">Провайдер</th>
                    </tr>
                </thead>
                <tbody>{''.join(rows_html)}</tbody>
            </table>
        </div>
        <div class="legend">
            <span class="title">Обозначения</span>
            {legend_items}
        </div>"""
        else:
            table_html = '<div class="table-wrap"><div class="empty">Нет результатов для отображения.</div></div>'

        return f"""<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Reality — отчёт: {target_name}</title>
    <style>
{css_variables()}
{_REPORT_CSS}
    </style>
</head>
<body>
<div class="container">
    <header class="topbar">
        <div class="brand">
            <span class="mark">RC</span>
            <div>
                <h1>Reality</h1>
                <p>Отчёт по подсети · {target_name}</p>
            </div>
        </div>
        <div class="top-meta">
            <div>{escape(__version__)} · {escape(created)}</div>
            <div>Проверено адресов: {total} · TLS: {tls_hosts}</div>
        </div>
    </header>

    <section class="verdict" style="--verdict: {escape(verdict_color)};">
        <div>
            <div class="kicker">Вердикт по подсети</div>
            <h2>{escape(verdict["title"])}</h2>
            <p>{escape(verdict["explanation"])}</p>
        </div>
        <div class="verdict-score">
            <div class="num">{avg_label}</div>
            <div class="hint">балл из 100</div>
        </div>
    </section>

    <section class="grid">
        <div class="card"><div class="label">Всего адресов</div><div class="value" style="color: var(--color-accent);">{total}</div><div class="hint">в проверенной выборке</div></div>
        <div class="card"><div class="label">TLS получен</div><div class="value" style="color: var(--color-info);">{tls_hosts}</div><div class="hint">адресов с сертификатом</div></div>
        <div class="card"><div class="label">DNS совпал</div><div class="value" style="color: var(--color-ok);">{native}</div><div class="hint">адрес есть в DNS домена</div></div>
        <div class="card"><div class="label">Расхождения DNS</div><div class="value" style="color: var(--color-bad);">{mismatch}</div><div class="hint">требуют внимания</div></div>
        <div class="card"><div class="label">Средний балл</div><div class="value" style="color: {escape(verdict_color)};">{avg_label}</div><div class="hint">эвристика 0–100</div></div>
    </section>

{table_html}

    <footer class="footer">
        <span>Reality {escape(__version__)} · отчёт сформирован {escape(created)}</span>
        <span>Клик по заголовку сортирует таблицу · поиск и фильтры не меняют данные отчёта</span>
    </footer>
</div>
<script>
{_REPORT_JS}
</script>
</body>
</html>
"""
