# 📋 Changelog

All notable changes to **Reality** are documented in this file.

## [4.0.3] - 2026-12-15

### Added
- Support arbitrary `--ports` ranges, including the full `1-65535` range, and batch targets from `--targets-file` for `check` and `detect`.
- Report self-signed and untrusted certificates, and deduplicate entries in `Observed TLS Endpoints (SAN)`.

## [4.0.0] - 2026-12-14

### Added
- **Rich terminal interface**: colored diagnostic cards, tables and progress indicators, with `--format auto|rich|plain|json` on the new diagnostic commands. The original CLI also supports `pretty` output.
- **Live `check` diagnostics**: single IP or host checks, IPv4 `/24` checks with `--with-subnet`, SNI lists from `--sni-file`, and automatic SNI discovery with `--auto-sni`.
- **Verified SNI database**: `sni_database/` contains 11,947 unique records across 71 country files; 11,847 records include ASN data, representing 727 distinct ASNs.
- **IP and CIDR dossiers**: `dossier` combines TLS data with live RDAP lookups cached for 24 hours, system traceroute, latency calibration with `calibrate`, and server-side Xray-core and sing-box configuration fragments with `--export-reality`.
- **Local port inventory**: `ports` and live local dossiers report TCP listeners from the operating system. This is a local listener inventory, not a remote reachability scan.

### Changed
- **Project renamed from RealityChecker to Reality** and package version set to `4.0.0`. Legacy imports and launchers remain available alongside `python -m reality`.

---

## [v3.4.0] - 2026-11-29

### 🎨 Unified design system (CLI · Web Dashboard · HTML-отчёт)
- **Единые токены дизайна (`ui/tokens.py`)**: одна палитра (`PALETTE`, `ROLE_HEX`), типографика, радиусы и словарь статусов (`STATUS_LABELS`) используются CLI, Web Dashboard и HTML-отчётом. Палитра генерируется в CSS через `css_variables()` и внедряется в шаблоны при отдаче, поэтому цвета больше не расходятся между поверхностями.
- **HTML-отчёт переработан**: шапка с версией и временем, карточка вердикта с баллом, KPI-карточки (всего/TLS/DNS совпал/расхождения/средний балл), **поиск**, **фильтры** («Все», «Требуют внимания», «DNS совпал», «Без данных»), **сортировка по клику на заголовок**, sticky-заголовок таблицы, цветовая маркировка строк, легенда статусов, адаптивная вёрстка. Отчёт остаётся автономным HTML без внешних зависимостей.
- **Web Dashboard приведён к тому же языку**: общая палитра и типографика, sticky-таблица, единые role-бейджи (`badge-bad/warn/ok/info/muted`), унифицированные подписи статусов, балл вердикта в баннере, версия подставляется из пакета. Удалены нерабочие контролы «Порты», «Перемешивать IP», «Задержка» — они не отправлялись на сервер; убран декор-эмодзи ради единого стиля.
- **Словарь статусов**: `classify_result()` теперь возвращает стабильный `key` (`mismatch`, `native`, `ip_cert`, `cdn`, `sni_required`, `offline`, …), общий для CLI-таблицы, фильтров отчёта и бейджей Web UI. Цвета вердиктов подсети (`risk_engine`) берутся из общей палитры.
- **Тесты**: проверки токенов, классификации, дизайна отчёта (поиск/фильтры/сортировка/экранирование) и внедрения токенов в Web Dashboard.

---

## [v3.3.0] - 2026-11-29

### 🎛️ New CLI design
- **Слой представления `reality_checker/ui/`**: `Console` (ширина, цвета, Unicode, `NO_COLOR`, plain-режим), семантические токены и чистые рендереры (`header`, `progress`, `verdict_card`, `table`, `host_details`, `menu`). Экраны теперь тестируются как строки при фиксированной ширине.
- **Адаптивный вывод**: ширина определяется терминалом (или `--width`), на узких экранах первыми уходят колонки «Балл» и «TLS / 80», длинные значения обрезаются многоточием; рамки и таблицы не «плывут» на 60/80/100 колонках.
- **Новый экран результата**: компактный заголовок с контекстом (цель, число адресов, потоки, таймаут), карточка вердикта с покрытием TLS/DNS и списком «Внимание», сортированная таблица, футер с путями отчётов и следующей командой.
- **Прогресс**: одна строка в TTY (спиннер, проценты, скорость, ETA, TLS, расхождения) и milestones каждые 10% в пайпе; `--quiet` отключает прогресс.
- **Подробности `-v`**: выровненные блоки «ключ → значение» (SNI, TLS, сертификат, DNS, порты, разбивка балла, рекомендация) вместо стены строк.
- **Режимы вывода**: `--format auto|pretty|plain|json`, `--no-color`, `--no-banner`, `--width`, `--limit`, `--quiet`, `--version`; `NO_COLOR` учитывается. В plain/пайпе ANSI-коды не выводятся.
- **Машинный вывод `--format json`** использует общий с экспортом сериализатор (`ReportExporter.to_dict`), без баннера и прогресса.
- **Интерактивное меню**: рамка, цикл с возвратом в меню после действия и понятные подсказки.
- **Коды возврата**: `0` — успех, `1` — операционная ошибка, `2` — ошибка аргументов, `130` — Ctrl+C; верхнеуровневая обработка исключений вместо стектрейса.
- **`--suggest-sni` теперь понимает ASN** (`--asn 24940`) и сразу предлагает native-домены хостера; `--sni` валидируется до сканирования.
- **Тесты**: добавлен `tests/test_ui.py` (рендеры, Console, ProgressReporter, классификация, флаги, коды возврата); всего 66 тестов.

---

## [v3.2.0] - 2026-11-29

### 🔒 Security & Hardening
- **Защита Web Dashboard API (`web_server.py`)**: добавлена строгая проверка заголовков `Host`, `Origin` и `Sec-Fetch-Site` против cross-origin / DNS rebinding запросов, ограничения размера заголовков (`16 КБ`) и тела запроса (`64 КБ`), запрет дублирующихся заголовков и `Transfer-Encoding`.
- **HTML-экранирование отчётов (`exporter.py`)**: значения из сканирования экранируются через `html.escape` в `ReportExporter.render_html` / `to_html`.
- **Только HTTPS для внешних GeoIP/ASN запросов (`asn_lookup.py`)**: убран незашифрованный `http://ip-api.com`, используются `ipwhois.app`, `api.ip.sb` и `stat.ripe.net`.

### 🚀 Added & Improved
- **Лимиты и пагинация (`config.py`, `scanner.py`, `web_server.py`, `templates/index.html`)**: заданы пределы целей (`MAX_SCAN_TARGETS = 65536`) и параллельности (`MAX_CONCURRENCY = 256`), валидация настроек (`validate_scan_settings`), ограниченная отмена воркеров при `/api/stop` и пагинация выдачи `/api/scan/status` через `offset` / `limit`.
- **Уточнение TLS / DNS / риск-модели (`scanner.py`, `risk_engine.py`, `db.py`, `cli.py`)**:
  - Проверка wildcard-имён сертификата ровно на один поддоменный уровень (`certificate_matches_name`).
  - Балльная оценка `0–100` (`points_out_of_100` / `None` при отсутствии TLS-данных) и статус подсети `INSUFFICIENT_DATA` («Недостаточно данных») при неполном покрытии.
  - Разделение статусов `REALITY_CANDIDATE` и `REALITY_ACTIVE` в БД и сохранение прежнего статуса записи (`INCONCLUSIVE`) при неразрешённом DNS в аудите `--check-fixed`.
- **Тесты**: расширено покрытие юнит- и Web API тестов в `tests/test_all.py` и `tests/test_web_api.py` (37 тестов).

---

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
