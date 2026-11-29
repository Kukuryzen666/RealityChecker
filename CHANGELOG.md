# 📋 Changelog

All notable changes to **RealityChecker** are documented in this file.

## [v3.1.0] - 2026-11-29

### 🚀 Added
- **Полная видимость всех активных IP в подсети**: таблица CLI, Web Dashboard (`--web`) и HTML-отчёт теперь показывают все активные хосты с открытым `443` или `80` портом (без скрытия узлов без TLS под общим счётчиком).
- **Многоступенчатый fallback-подбор SNI**: при ошибке/заглушке без SNI сканер последовательно проверяет домен из HTTP-редиректа, не-VPS PTR-домен, `probe-test-sni.org` и базовый набор строгих SNI (`www.microsoft.com`, `www.cloudflare.com`, `dl.google.com`).
- **HTTP-фингерпринтинг порта `80` (`GET /`)**: сбор заголовка `Server:` (`Caddy`, `openresty`, `nginx`) и `<title>` (`RouterOS`), выделение роутеров (`HTTP_DEVICE`), строгих SNI-серверов (`SNI_REQUIRED`), сбросов TLS (`TCP_RST`), таймаутов (`NO_TLS`) и хостов с открытым только 80 портом (`HTTP_ONLY`).

### 🔧 Improved & Fixed
- **Точность разделения `TCP_RST` и `TIMEOUT`**: `ConnectionResetError` / `BrokenPipeError` при TLS-рукопожатии больше не теряются с пустым сообщением об ошибке и не считаются молчаливым таймаутом.
- **Детализация вердикта и статистики**: сводка CLI разделяет активные хосты на TLS, хосты без сертификата и HTTP-only; `evaluate_subnet_verdict` отдельно учитывает `SNI_REQUIRED` и таймауты/сбросы.

---

## [v3.0.0] - 2026-11-28

### 🚀 Added
- **Модульная архитектура (`reality_checker/`)**: код разделён на независимые модули сканирования (`scanner.py`), оценки риска (`risk_engine.py`), подбора SNI (`sni_matcher.py`), ASN-резолвинга (`asn_lookup.py`), базы данных (`db.py`), экспорта (`exporter.py`), веб-сервера (`web_server.py`) и CLI (`cli.py`).
- **Web Dashboard (`--web`)**: встроенный асинхронный веб-интерфейс с живым прогрессом сканирования, вердиктом по подсети, инспектором сертификатов/SNI, поиском по локальной SQLite-базе, запуском аудита `--check-fixed` из браузера и экспортом отчётов (HTML/CSV/JSON/TXT).
- **Интерактивный режим CLI**: при запуске `main.py` без аргументов открывается меню выбора действия (сканирование IP/CIDR/домена, запуск Web UI, аудит базы, подбор SNI, экспорт) с поддержкой прямого ввода цели.
- **Подбор безопасных SNI (`--suggest-sni`)**: рекомендации маскировочных доменов под конкретный ASN хостинга.
- **Экспорт отчётов**: выгрузка результатов в `--out-html`, `--out-csv`, `--out-json` и экспорт активных узлов (`--export-vpn`).

### 🔧 Improved & Fixed
- **Умный fallback-зонд при No-SNI заглушках**: если сервер на запрос без SNI отдаёт заглушку (`invalid2.invalid`, `No SNI provided`) или сбрасывает рукопожатие, сканер автоматически выполняет повторный запрос с доменом из HTTP-редиректа или нейтральным SNI (`probe-test-sni.org`), раскрывая реальную маскировку.
- **Точность классификации и DNS**:
  - Фильтрация зарезервированных/фиктивных доменов (`.invalid`, `.local`, `.internal` и др.) и приватных/подменных IP в DNS с резервным DoH-резолвингом (`dns.google`, `cloudflare-dns.com`).
  - Корректное определение IP-сертификатов доверенных CA (например, Let's Encrypt IP-SAN) и разделение таймаутов (`TIMEOUT`) и серверов, требующих точный SNI (`SSL_ERROR`).
  - Проверка принадлежности CDN-доменов к реальным `CDN_ASNS`, чтобы маскировка под CDN на обычном VPS не пропускалась как легитимный CDN.
  - Резервный HTTPS-резолвинг ASN/страны через `api.ip.sb` и RIPE Stat API.
- **Адекватный расчёт риска и компактный вывод**:
  - Хосты без полученного TLS-сертификата не получают ложный штраф риска (`0.0%` вместо `10.0%`), а риск подсети считается по активным TLS-серверам с учётом доли и концентрации Reality-узлов.
  - В таблице CLI показываются только хосты с сертификатами, отсортированные по угрозе (полные TLS/DNS/RTT детали и все порты — по флагу `-v`).
  - Корректная остановка `--check-fixed` по `Ctrl+C` без стектрейса и фильтрация фоновых ошибок `ProactorEventLoop` на Windows.

---

## [v2.8.0] - 2026-09-02

### 🚀 Added
- **ASN Scanning (`--asn <number>`)**: Automatically query BGP routing tables via RIPE Stat and BGPView API to discover and scan all IPv4 prefixes for an entire Autonomous System.
- **Stealth & Anti-Detection Engine**:
  - `--delay <seconds>`: Adjustable rate-limiting with random jitter between connections.
  - `--shuffle`: Randomized IP target ordering to bypass firewall sequential port-scan heuristics (IDS/IPS).
- **Multi-TLS Version Support**: Detection of both modern **TLS 1.3** (VLESS-Reality) and **TLS 1.2** (Trojan, Shadowsocks-TLS, SNI Proxies).
- **Fix & Change Audit (`--check-fixed`)**: Dedicated inspection mode to audit whether previously identified hosts have fixed their SSL/TLS certificates, gone offline, or switched camouflage SNI domains.
- **Intelligent CDN Filter**: Automatic recognition and filtering of global Anycast/CDN edge nodes (Akamai, Cloudflare, Fastly, AWS CloudFront, Google, Microsoft, Qrator).
- **Batch SQLite Database**: High-efficiency batched writes storing strictly confirmed Reality/VPN hosts with hit counters (`hits`) and status tracking.
