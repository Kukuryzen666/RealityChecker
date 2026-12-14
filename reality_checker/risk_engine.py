"""
Ban Risk Probability Engine, Subnet Doom Verdict and VLESS-Reality Detection Heuristics.
Summarizes observed network and TLS differences on a 0-100 point scale.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from reality_checker.config import (
    KNOWN_HOSTING_ASNS,
    SNI_OWNER_ASNS,
    SUBNET_STATUS_CLEAN,
    SUBNET_STATUS_DOOMED,
    SUBNET_STATUS_INSUFFICIENT,
    SUBNET_STATUS_WARNING,
    WEIGHTS,
)
from reality_checker.ui.tokens import PALETTE


@dataclass
class RiskFactorDetail:
    factor_name: str
    score: float
    max_score: float
    description: str
    severity: str  # 'OK', 'WARN', 'CRITICAL'


@dataclass
class RiskEvaluation:
    ban_risk_score: Optional[float]
    ban_risk_level: str    # 'LOW', 'MODERATE', 'HIGH', 'CRITICAL'
    vless_reality_probability: Optional[float]
    is_reality_candidate: bool
    summary: str
    factors: List[RiskFactorDetail] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class SubnetVerdict:
    status: str
    title: str
    badge_color: str     # '#ef4444', '#f59e0b', '#10b981'
    explanation: str     # human readable explanation why the subnet is doomed or clean
    alien_sni_count: int
    native_sni_count: int
    active_https_count: int
    closed_port_80_count: int
    avg_ban_risk: Optional[float]
    classified_host_count: int
    scanned_host_count: int


class BanRiskEngine:
    """Scores protocol and hosting observations with heuristic weights."""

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

        if not port_443_open or not tls_version or tls_version in ("TIMEOUT", "CLOSED", "SSL_ERROR", "NO_CERT", "FAILED", "TCP_RST"):
            return RiskEvaluation(
                ban_risk_score=None,
                ban_risk_level="UNKNOWN",
                vless_reality_probability=None,
                is_reality_candidate=False,
                summary="Недостаточно данных для оценки TLS.",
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
                description=f"Адрес найден в DNS домена или указан в IP SAN: '{sni}'.",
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
                    description=f"Адрес на хостинге {asn_org} (AS{asn or 'N/A'}) отсутствует в полученных DNS-ответах для '{sni}'.",
                    severity="CRITICAL",
                ))
                recommendations.append(
                    f"Сверьте адреса из DNS с конфигурацией проверяемого сервиса."
                )
            elif not port_80_open or tls_version == "TLSv1.3":
                asn_mismatch_score = float(WEIGHTS["asn_sni_mismatch"]) * 0.85
                factors.append(RiskFactorDetail(
                    factor_name="subnet_origin",
                    score=asn_mismatch_score,
                    max_score=float(WEIGHTS["asn_sni_mismatch"]),
                    description=f"Проверяемый IP отсутствует в полученных DNS-ответах для '{sni}'.",
                    severity="CRITICAL",
                ))
            else:
                asn_mismatch_score = float(WEIGHTS["asn_sni_mismatch"]) * 0.5
                factors.append(RiskFactorDetail(
                    factor_name="subnet_origin",
                    score=asn_mismatch_score,
                    max_score=float(WEIGHTS["asn_sni_mismatch"]),
                    description=f"DNS-адреса домена '{sni}' отличаются от проверяемого IP.",
                    severity="WARN",
                ))
        else:
            factors.append(RiskFactorDetail(
                factor_name="subnet_origin",
                score=5.0,
                max_score=float(WEIGHTS["asn_sni_mismatch"]),
                description="Привязка домена к адресу не установлена.",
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
                    "На порту 80 не удалось получить ответ."
                    if is_from_this_subnet is True else
                    "На порту 80 не удалось получить ответ при доступном TLS."
                ),
                severity="WARN" if is_from_this_subnet is True else "CRITICAL",
            ))
            if is_from_this_subnet is not True:
                recommendations.append(
                    "Сверьте доступность HTTP с ожидаемой конфигурацией сервиса."
                )
        elif not port_80_redirects:
            port_80_score = 2.0 if is_from_this_subnet is True else float(WEIGHTS["port_80_closed"]) * 0.3
            factors.append(RiskFactorDetail(
                factor_name="port_80_asymmetry",
                score=port_80_score,
                max_score=float(WEIGHTS["port_80_closed"]),
                description="Ответ на порту 80 без перенаправления на HTTPS.",
                severity="WARN",
            ))
        else:
            factors.append(RiskFactorDetail(
                factor_name="port_80_asymmetry",
                score=0.0,
                max_score=float(WEIGHTS["port_80_closed"]),
                description="Порт 80 возвращает перенаправление на HTTPS.",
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
                    f"Сверьте PTR-запись '{ptr}' с ожидаемым именем узла."
                )
        elif not ptr:
            ptr_score = 3.0 if is_from_this_subnet is True else float(WEIGHTS["ptr_vps_leak"]) * 0.4
            factors.append(RiskFactorDetail(
                factor_name="ptr_vps_leak",
                score=ptr_score,
                max_score=float(WEIGHTS["ptr_vps_leak"]),
                description="Обратная PTR-запись не получена.",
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
                description=f"Версия TLS: '{tls_version}'. Зафиксирована версия TLS ниже 1.3.",
                severity="CRITICAL",
            ))
            recommendations.append(
                "Сверьте версию TLS с конфигурацией сервиса."
            )
        elif alpn != "h2":
            tls_score = 3.0 if is_from_this_subnet is True else float(WEIGHTS["tls_not_13_or_no_h2"]) * 0.5
            factors.append(RiskFactorDetail(
                factor_name="tls_compliance",
                score=tls_score,
                max_score=float(WEIGHTS["tls_not_13_or_no_h2"]),
                description=f"Согласован ALPN '{alpn or 'None'}'. Протокол HTTP/2 не согласован.",
                severity="WARN",
            ))
        else:
            factors.append(RiskFactorDetail(
                factor_name="tls_compliance",
                score=0.0,
                max_score=float(WEIGHTS["tls_not_13_or_no_h2"]),
                description="TLS 1.3 согласован с ALPN 'h2'.",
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
            description=f"Коэффициент для провайдера {asn_org}: {hosting_risk_factor:.2f}.",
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
                    description=f"Задержка TLS ({handshake_rtt_ms:.1f}мс) в {rtt_ratio:.1f} раз больше TCP пинга ({tcp_rtt_ms:.1f}мс). Измерения сделаны на отдельных соединениях.",
                    severity="WARN",
                ))

        total_risk += fallback_score
        ban_risk_score = min(max(round(total_risk, 1), 0.0), 100.0)

        if ban_risk_score <= 25.0:
            ban_risk_level = "LOW"
            summary_risk = "Низкий балл по наблюдаемым признакам."
        elif ban_risk_score <= 50.0:
            ban_risk_level = "MODERATE"
            summary_risk = "Средний балл по наблюдаемым признакам."
        elif ban_risk_score <= 75.0:
            ban_risk_level = "HIGH"
            summary_risk = "Высокий балл по наблюдаемым признакам."
        else:
            ban_risk_level = "CRITICAL"
            summary_risk = "Наивысший уровень по наблюдаемым признакам."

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
            summary=f"{summary_risk} (Признаки Reality: {reality_prob} баллов из 100)",
            factors=factors,
            recommendations=recommendations,
        )

    @classmethod
    def evaluate_subnet_verdict(cls, results: list) -> SubnetVerdict:
        active_tls = [r for r in results if r.port_443_open and r.tls_version]
        mismatches = [r for r in active_tls if r.is_from_this_subnet is False]
        matches = [r for r in active_tls if r.is_from_this_subnet is True]
        classified = len(mismatches) + len(matches)
        scores = [r.risk.ban_risk_score for r in active_tls if r.risk and r.risk.ban_risk_score is not None]
        mismatch_scores = [r.risk.ban_risk_score for r in mismatches if r.risk and r.risk.ban_risk_score is not None]
        mismatch_ratio = len(mismatches) / len(active_tls) if active_tls else 0
        avg_risk = sum(scores) / len(scores) if scores and classified else None
        if avg_risk is not None and mismatch_scores:
            weight = min(0.75, max(mismatch_ratio, min(len(mismatch_scores), 25) / 40))
            avg_risk = avg_risk * (1 - weight) + (sum(mismatch_scores) / len(mismatch_scores)) * weight
        if avg_risk is not None:
            avg_risk = round(avg_risk, 1)

        if avg_risk is None:
            status, title, color = SUBNET_STATUS_INSUFFICIENT, "Недостаточно данных", PALETTE["text-sub"]
        elif avg_risk >= 60 or len(mismatches) >= 25 or (len(mismatches) >= 5 and mismatch_ratio >= 0.40):
            status, title, color = SUBNET_STATUS_DOOMED, "Заметные расхождения", PALETTE["bad"]
        elif mismatches or avg_risk >= 30:
            status, title, color = SUBNET_STATUS_WARNING, "Есть расхождения", PALETTE["warn"]
        elif classified < len(active_tls) or any(
            not r.tls_version and r.tcp_443_status != "REFUSED" for r in results
        ):
            status, title, color = SUBNET_STATUS_INSUFFICIENT, "Недостаточно данных", PALETTE["text-sub"]
        else:
            status, title, color = SUBNET_STATUS_CLEAN, "Расхождений не найдено", PALETTE["ok"]

        return SubnetVerdict(
            status=status,
            title=title,
            badge_color=color,
            explanation=(
                f"TLS получен от {len(active_tls)} из {len(results)} адресов. "
                f"Сопоставлено адресов: {classified}, расхождений с DNS: {len(mismatches)}."
            ),
            alien_sni_count=len(mismatches),
            native_sni_count=len(matches),
            active_https_count=len(active_tls),
            closed_port_80_count=sum(1 for r in results if r.port_443_open and not r.port_80_open),
            avg_ban_risk=avg_risk,
            classified_host_count=classified,
            scanned_host_count=len(results),
        )
