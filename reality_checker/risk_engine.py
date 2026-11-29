"""
Ban Risk Probability Engine, Subnet Doom Verdict and VLESS-Reality Detection Heuristics.
Calculates censorship ban risk (0-100%) and determines whether a subnet is doomed or clean.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from reality_checker.config import (
    KNOWN_HOSTING_ASNS,
    SNI_OWNER_ASNS,
    SUBNET_STATUS_CLEAN,
    SUBNET_STATUS_DOOMED,
    SUBNET_STATUS_WARNING,
    WEIGHTS,
)


@dataclass
class RiskFactorDetail:
    factor_name: str
    score: float
    max_score: float
    description: str
    severity: str  # 'OK', 'WARN', 'CRITICAL'


@dataclass
class RiskEvaluation:
    ban_risk_score: float  # 0.0 to 100.0%
    ban_risk_level: str    # 'LOW', 'MODERATE', 'HIGH', 'CRITICAL'
    vless_reality_probability: float  # 0.0 to 100.0%
    is_reality_candidate: bool
    summary: str
    factors: List[RiskFactorDetail] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class SubnetVerdict:
    status: str          # 'DOOMED', 'WARNING', 'CLEAN'
    title: str           # e.g. "ПИЗДА ПОДСЕТИ (Критический риск бана)", "ПОДСЕТЬ ЧИСТАЯ"
    badge_color: str     # '#ef4444', '#f59e0b', '#10b981'
    explanation: str     # human readable explanation why the subnet is doomed or clean
    alien_sni_count: int
    native_sni_count: int
    active_https_count: int
    closed_port_80_count: int
    avg_ban_risk: float


class BanRiskEngine:
    """Calculates ban probability based on ISP/DPI heuristics (RKN TSPU, GFW)."""

    @staticmethod
    def get_sni_root_domain(sni: str) -> str:
        """Extracts the root domain from an SNI hostname."""
        parts = sni.lower().strip().split(".")
        if len(parts) >= 2:
            return f"{parts[-2]}.{parts[-1]}"
        return sni.lower().strip()

    def evaluate(
        self,
        ip: str,
        sni: str,
        port_443_open: bool,
        port_80_open: bool,
        tls_version: Optional[str],
        alpn: Optional[str],
        asn: Optional[int],
        asn_org: str,
        is_hosting: bool,
        hosting_risk_factor: float,
        ptr: Optional[str],
        ptr_vps_leak: bool,
        cert_matches_sni: bool,
        handshake_rtt_ms: Optional[float] = None,
        tcp_rtt_ms: Optional[float] = None,
        http_status: Optional[int] = None,
        port_80_redirects: bool = False,
        is_from_this_subnet: Optional[bool] = None,
    ) -> RiskEvaluation:
        """Computes risk evaluation and VLESS-Reality indicators for a given target."""

        if not port_443_open:
            return RiskEvaluation(
                ban_risk_score=0.0,
                ban_risk_level="LOW",
                vless_reality_probability=0.0,
                is_reality_candidate=False,
                summary="Порт 443 закрыт. HTTPS-сервер не обнаружен.",
                factors=[
                    RiskFactorDetail(
                        factor_name="port_443",
                        score=0.0,
                        max_score=100.0,
                        description="Порт 443 закрыт. Не является узлом VLESS-Reality.",
                        severity="OK",
                    )
                ],
                recommendations=[],
            )

        # Check if TLS handshake succeeded or timed out
        if not tls_version or tls_version in ("TIMEOUT", "CLOSED", "SSL_ERROR", "NO_CERT", "FAILED", "TCP_RST"):
            factors = [
                RiskFactorDetail(
                    factor_name="tls_handshake",
                    score=0.0,
                    max_score=100.0,
                    description="Порт 443 открыт, но TLS-сертификат не получен (таймаут или сброс рукопожатия). Чужих доменов не обнаружено.",
                    severity="OK",
                )
            ]
            return RiskEvaluation(
                ban_risk_score=0.0,
                ban_risk_level="LOW",
                vless_reality_probability=0.0,
                is_reality_candidate=False,
                summary="Порт 443 открыт, но TLS-рукопожатие не завершено. Признаков чужого SNI не обнаружено.",
                factors=factors,
                recommendations=[],
            )

        factors: List[RiskFactorDetail] = []
        recommendations: List[str] = []
        total_risk = 0.0

        # 1. ASN vs SNI & Subnet Origin (Max: 30)
        asn_mismatch_score = 0.0
        if is_from_this_subnet is True:
            factors.append(RiskFactorDetail(
                factor_name="subnet_origin",
                score=0.0,
                max_score=float(WEIGHTS["asn_sni_mismatch"]),
                description=f"Родной сайт подсети: Домен '{sni}' легитимно привязан к этой сети/провайдеру ({asn_org}).",
                severity="OK",
            ))
        elif is_from_this_subnet is False:
            # Confirmed Foreign/Alien website detected on this server
            if is_hosting:
                asn_mismatch_score = float(WEIGHTS["asn_sni_mismatch"])
                factors.append(RiskFactorDetail(
                    factor_name="subnet_origin",
                    score=asn_mismatch_score,
                    max_score=float(WEIGHTS["asn_sni_mismatch"]),
                    description=f"Чужой сайт на VPS: Домен '{sni}' НЕ принадлежит этой подсети/провайдеру {asn_org} (AS{asn or 'N/A'}). Маскировка Reality легко вычисляется ТСПУ.",
                    severity="CRITICAL",
                ))
                recommendations.append(
                    f"Замените чужое SNI '{sni}' на домен, который реально хостится в этой сети/ASN {asn} ({asn_org}), чтобы избежать бана."
                )
            elif not port_80_open or tls_version == "TLSv1.3":
                asn_mismatch_score = float(WEIGHTS["asn_sni_mismatch"]) * 0.85
                factors.append(RiskFactorDetail(
                    factor_name="subnet_origin",
                    score=asn_mismatch_score,
                    max_score=float(WEIGHTS["asn_sni_mismatch"]),
                    description=f"Чужой сайт '{sni}' не принадлежит сети провайдера {asn_org} (AS{asn or 'N/A'}).",
                    severity="CRITICAL",
                ))
            else:
                asn_mismatch_score = float(WEIGHTS["asn_sni_mismatch"]) * 0.5
                factors.append(RiskFactorDetail(
                    factor_name="subnet_origin",
                    score=asn_mismatch_score,
                    max_score=float(WEIGHTS["asn_sni_mismatch"]),
                    description=f"Несоответствие домена '{sni}' и провайдера {asn_org}.",
                    severity="WARN",
                ))
        else:
            factors.append(RiskFactorDetail(
                factor_name="subnet_origin",
                score=5.0,
                max_score=float(WEIGHTS["asn_sni_mismatch"]),
                description="Сертификат без определенного доменного имени.",
                severity="WARN",
            ))
            asn_mismatch_score = 5.0

        total_risk += asn_mismatch_score

        # 2. Port 80 Asymmetry (Max: 20)
        port_80_score = 0.0
        if not port_80_open:
            port_80_score = 8.0 if is_from_this_subnet is True else float(WEIGHTS["port_80_closed"])
            factors.append(RiskFactorDetail(
                factor_name="port_80_asymmetry",
                score=port_80_score,
                max_score=float(WEIGHTS["port_80_closed"]),
                description=(
                    "Порт 80 закрыт, но домен привязан к этому IP."
                    if is_from_this_subnet is True else
                    "Порт 80 ЗАКРЫТ при открытом 443. У настоящих сайтов порт 80 всегда открыт и делает 301 Redirect на HTTPS. Системы ТСПУ считают это верным признаком прокси."
                ),
                severity="WARN" if is_from_this_subnet is True else "CRITICAL",
            ))
            if is_from_this_subnet is not True:
                recommendations.append(
                    "Откройте порт 80 (HTTP) и настройте 301-редирект на HTTPS, чтобы сервер выглядел как легитимный веб-сайт."
                )
        elif not port_80_redirects:
            port_80_score = 2.0 if is_from_this_subnet is True else float(WEIGHTS["port_80_closed"]) * 0.3
            factors.append(RiskFactorDetail(
                factor_name="port_80_asymmetry",
                score=port_80_score,
                max_score=float(WEIGHTS["port_80_closed"]),
                description="Порт 80 открыт, но не отдает стандартный 301/302 HTTPS редирект.",
                severity="WARN",
            ))
        else:
            factors.append(RiskFactorDetail(
                factor_name="port_80_asymmetry",
                score=0.0,
                max_score=float(WEIGHTS["port_80_closed"]),
                description="Порт 80 открыт с корректным HTTP->HTTPS редиректом. Поведение настоящего веб-сайта.",
                severity="OK",
            ))
        total_risk += port_80_score

        # 3. PTR VPS Leakage (Max: 15)
        ptr_score = 0.0
        if ptr_vps_leak:
            ptr_score = 5.0 if is_from_this_subnet is True else float(WEIGHTS["ptr_vps_leak"])
            factors.append(RiskFactorDetail(
                factor_name="ptr_vps_leak",
                score=ptr_score,
                max_score=float(WEIGHTS["ptr_vps_leak"]),
                description=f"PTR запись '{ptr}' выдает виртуальный сервер хостинга (например your-server.de / vultr).",
                severity="WARN" if is_from_this_subnet is True else "CRITICAL",
            ))
            if is_from_this_subnet is not True:
                recommendations.append(
                    f"Замените в панели хостинга стандартную PTR-запись '{ptr}' на нейтральный домен."
                )
        elif not ptr:
            ptr_score = 3.0 if is_from_this_subnet is True else float(WEIGHTS["ptr_vps_leak"]) * 0.4
            factors.append(RiskFactorDetail(
                factor_name="ptr_vps_leak",
                score=ptr_score,
                max_score=float(WEIGHTS["ptr_vps_leak"]),
                description="У IP адреса отсутствует обратная PTR (rDNS) запись.",
                severity="WARN",
            ))
        else:
            factors.append(RiskFactorDetail(
                factor_name="ptr_vps_leak",
                score=0.0,
                max_score=float(WEIGHTS["ptr_vps_leak"]),
                description=f"PTR запись '{ptr}' выглядит естественно.",
                severity="OK",
            ))
        total_risk += ptr_score

        # 4. TLS 1.3 and ALPN h2 compliance (Max: 15)
        tls_score = 0.0
        if tls_version != "TLSv1.3":
            tls_score = float(WEIGHTS["tls_not_13_or_no_h2"])
            factors.append(RiskFactorDetail(
                factor_name="tls_compliance",
                score=tls_score,
                max_score=float(WEIGHTS["tls_not_13_or_no_h2"]),
                description=f"Версия TLS: '{tls_version}'. Для Reality требуется TLS 1.3! При TLS 1.2 сертификаты видны цензору в открытом виде.",
                severity="CRITICAL",
            ))
            recommendations.append(
                "Включите обязательный TLS 1.3 в Xray / fallback веб-сервере."
            )
        elif alpn != "h2":
            tls_score = 3.0 if is_from_this_subnet is True else float(WEIGHTS["tls_not_13_or_no_h2"]) * 0.5
            factors.append(RiskFactorDetail(
                factor_name="tls_compliance",
                score=tls_score,
                max_score=float(WEIGHTS["tls_not_13_or_no_h2"]),
                description=f"Согласован ALPN '{alpn or 'None'}'. Отсутствие HTTP/2 (h2) делает TLS-отпечаток подозрительным.",
                severity="WARN",
            ))
        else:
            factors.append(RiskFactorDetail(
                factor_name="tls_compliance",
                score=0.0,
                max_score=float(WEIGHTS["tls_not_13_or_no_h2"]),
                description="TLS 1.3 согласован с ALPN 'h2'. Соответствует браузерному профилю.",
                severity="OK",
            ))
        total_risk += tls_score

        # 5. Hosting Subnet Reputation (Max: 10)
        hosting_score = float(WEIGHTS["hosting_asn_reputation"]) * (hosting_risk_factor if is_hosting else 0.2)
        total_risk += hosting_score
        factors.append(RiskFactorDetail(
            factor_name="hosting_reputation",
            score=round(hosting_score, 1),
            max_score=float(WEIGHTS["hosting_asn_reputation"]),
            description=f"Индекс внимания цензуры к пулу провайдера {asn_org}: {int(hosting_risk_factor * 100)}%.",
            severity="WARN" if hosting_risk_factor > 0.7 else "OK",
        ))

        # 6. Fallback / RTT anomaly (Max: 10)
        fallback_score = 0.0
        if handshake_rtt_ms and tcp_rtt_ms and tcp_rtt_ms > 0:
            rtt_ratio = handshake_rtt_ms / tcp_rtt_ms
            if rtt_ratio > 3.5 and (handshake_rtt_ms - tcp_rtt_ms) > 100:
                fallback_score = float(WEIGHTS["fallback_anomaly"])
                factors.append(RiskFactorDetail(
                    factor_name="fallback_anomaly",
                    score=fallback_score,
                    max_score=float(WEIGHTS["fallback_anomaly"]),
                    description=f"Задержка TLS ({handshake_rtt_ms:.1f}мс) в {rtt_ratio:.1f} раз больше TCP пинга ({tcp_rtt_ms:.1f}мс). Выдает проксирование на удаленный dest.",
                    severity="WARN",
                ))

        total_risk += fallback_score
        ban_risk_score = min(max(round(total_risk, 1), 0.0), 100.0)

        if ban_risk_score <= 25.0:
            ban_risk_level = "LOW"
            summary_risk = "Низкий шанс бана (сайт из этой подсети или надежная маскировка)."
        elif ban_risk_score <= 50.0:
            ban_risk_level = "MODERATE"
            summary_risk = "Средний шанс бана (есть видимые расхождения для систем DPI)."
        elif ban_risk_score <= 75.0:
            ban_risk_level = "HIGH"
            summary_risk = "Высокий шанс бана (чужой сайт на VPS без должной маскировки)."
        else:
            ban_risk_level = "CRITICAL"
            summary_risk = "Критический шанс бана! ТСПУ заблокирует такой сервер в ближайшую волну."

        reality_prob = 0.0
        if port_443_open and tls_version == "TLSv1.3":
            reality_prob += 30.0
            if alpn == "h2":
                reality_prob += 15.0
            if is_from_this_subnet is False:
                reality_prob += 35.0 if is_hosting else 25.0
            if not port_80_open:
                reality_prob += 10.0
            if ptr_vps_leak:
                reality_prob += 10.0

        reality_prob = min(round(reality_prob, 1), 100.0)
        is_candidate = (port_443_open and tls_version == "TLSv1.3" and is_from_this_subnet is False and reality_prob >= 50.0)

        return RiskEvaluation(
            ban_risk_score=ban_risk_score,
            ban_risk_level=ban_risk_level,
            vless_reality_probability=reality_prob,
            is_reality_candidate=is_candidate,
            summary=f"{summary_risk} (Вероятность VLESS Reality: {reality_prob}%)",
            factors=factors,
            recommendations=recommendations,
        )

    @classmethod
    def evaluate_subnet_verdict(cls, results: list) -> SubnetVerdict:
        """Determines the definitive subnet verdict: is the subnet doomed ('пизда подсети') or clean."""
        # Active HTTPS with working TLS:
        active_tls = [r for r in results if getattr(r, "port_443_open", False) and getattr(r, "tls_version", None)]
        active_count = len(active_tls)
        silent_tcp_count = sum(1 for r in results if getattr(r, "port_443_open", False) and not getattr(r, "tls_version", None))

        vpn_count = sum(1 for r in results if getattr(r, "is_vpn", False))
        cdn_count = sum(1 for r in results if getattr(r, "is_cdn", False))
        alien_closed_80 = sum(1 for r in active_tls if getattr(r, "is_from_this_subnet", None) is False and not getattr(r, "port_80_open", False))
        alien_count = sum(1 for r in active_tls if getattr(r, "is_from_this_subnet", None) is False and not getattr(r, "is_cdn", False))
        native_count = sum(1 for r in active_tls if getattr(r, "is_from_this_subnet", None) is True)
        closed_80_count = sum(1 for r in results if getattr(r, "port_443_open", False) and not getattr(r, "port_80_open", False))
        candidates_count = sum(1 for r in active_tls if getattr(r, "risk", None) and getattr(r.risk, "is_reality_candidate", False))

        total_scanned = len(results)
        reality_count = max(vpn_count, alien_count)

        # Calculate base risk only over hosts that actually completed TLS
        if active_count > 0:
            base_risks = [r.risk.ban_risk_score for r in active_tls if getattr(r, "risk", None)]
            base_mean = (sum(base_risks) / len(base_risks)) if base_risks else 0.0
        else:
            base_mean = 0.0

        # Factor in Reality concentration so silent/native hosts don't mask a cluster of Reality nodes,
        # while single isolated nodes in a huge clean subnet don't look artificially doomed.
        if reality_count > 0 and active_count > 0:
            reality_scores = [
                r.risk.ban_risk_score
                for r in active_tls
                if getattr(r, "risk", None) and (getattr(r, "is_vpn", False) or getattr(r, "is_from_this_subnet", None) is False)
            ]
            reality_mean = (sum(reality_scores) / len(reality_scores)) if reality_scores else base_mean
            reality_ratio = reality_count / active_count
            share_weight = min(0.75, max(reality_ratio, min(reality_count, 25) / 40.0))
            avg_risk = round(base_mean * (1.0 - share_weight) + reality_mean * share_weight, 1)
        else:
            reality_ratio = 0.0
            avg_risk = round(base_mean, 1)

        # Subnet is DOOMED if:
        # - Small targeted check (<=5 hosts) with confirmed Reality / alien closed-80 / high risk >= 60%
        # - Large subnet check: risk >= 60%, OR >= 25 Reality nodes, OR (>= 5 Reality and >= 40% of active HTTPS)
        is_small_target = total_scanned <= 5 and active_count <= 5
        if is_small_target:
            is_doomed = (vpn_count >= 2 or alien_closed_80 > 0 or avg_risk >= 60.0)
        else:
            is_doomed = (
                avg_risk >= 60.0
                or reality_count >= 25
                or (reality_count >= 5 and reality_ratio >= 0.40)
            )

        if is_doomed:
            status = SUBNET_STATUS_DOOMED
            title = f"⛔ ПИЗДА ПОДСЕТИ (Обнаружено Reality: {reality_count} шт., риск бана {avg_risk}%)"
            badge_color = "#ef4444"
            explanation = (
                f"В подсети обнаружены IP с ЧУЖИМИ иностранными SNI ({alien_count} шт.) на серверах хостинга "
                f"и подтвержденными серверами VLESS-Reality ({vpn_count} шт.). Цензура ТСПУ РКН ведет веерные блокировки таких подсетей. "
                f"Пул находится в критической зоне риска блокировки!"
            )
        elif reality_count >= 1 or avg_risk >= 30.0 or candidates_count > 0:
            status = SUBNET_STATUS_WARNING
            title = f"⚠️ ПОДСЕТЬ ПОД УГРОЗОЙ (Reality: {reality_count} шт., шанс бана {avg_risk}%)"
            badge_color = "#f59e0b"
            explanation = (
                f"В подсети обнаружены узлы VLESS-Reality ({reality_count} шт.) наряду с легитимными сайтами ({native_count} шт.). "
                f"Есть риск точечной блокировки этих IP или повышенного внимания ТСПУ, но вся подсеть ещё не критична."
            )
        else:
            status = SUBNET_STATUS_CLEAN
            title = f"🛡️ ПОДСЕТЬ ЧИСТАЯ (Шанс бана {avg_risk}%)"
            badge_color = "#10b981"
            if cdn_count > 0:
                explanation = (
                    f"В подсети обнаружены только легитимные CDN / Edge ноды ({cdn_count} шт.) "
                    f"или собственные домены ({native_count} шт.). Узлов VLESS-Reality не выявлено. Подсеть безопасна."
                )
            elif any(getattr(r, "discovered_domain", "") in ("Без домена", "Unknown", None) for r in active_tls) and native_count == 0:
                explanation = (
                    f"На обнаруженных активных серверах используются служебные или самоподписанные сертификаты хостинга (без чужих доменов). "
                    f"Признаков маскировки под VLESS-Reality не выявлено. Узел безопасен."
                )
            elif silent_tcp_count > 0 and native_count == 0:
                sni_req_cnt = sum(1 for r in results if getattr(r, "subnet_match_type", "") == "SNI_REQUIRED")
                other_no_tls = silent_tcp_count - sni_req_cnt
                detail_parts = []
                if sni_req_cnt:
                    detail_parts.append(f"требуют точный SNI: {sni_req_cnt}")
                if other_no_tls:
                    detail_parts.append(f"таймаут/сброс TLS: {other_no_tls}")
                extra_desc = f" ({', '.join(detail_parts)})" if detail_parts else ""
                explanation = (
                    f"На проверенных хостах ({silent_tcp_count} шт.) открыт порт 443{extra_desc}, "
                    f"чужих маскировочных SNI не выявлено. Риска веерного бана подсети нет."
                )
            else:
                explanation = (
                    f"Все обнаруженные на IP-адресах сайты ({native_count} шт.) легитимно принадлежат этой же подсети или провайдеру. "
                    f"Чужих маскировочных SNI не выявлено. Риска веерной блокировки подсети нет."
                )

        return SubnetVerdict(
            status=status,
            title=title,
            badge_color=badge_color,
            explanation=explanation,
            alien_sni_count=alien_count,
            native_sni_count=native_count,
            active_https_count=active_count,
            closed_port_80_count=closed_80_count,
            avg_ban_risk=avg_risk,
        )
