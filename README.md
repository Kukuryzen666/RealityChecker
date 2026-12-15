# 🛡️ Reality

## Single-service TLS diagnostics

Run `python -m reality` from the project directory. Both original launchers and the
`reality_checker` package remain available.

Install the Python dependencies with:

```sh
pip install -r requirements.txt
```

### Cached certificate reports

```sh
python -m reality check 192.0.2.7 --offline --ports 443,8443-8445 --known-sni --format json
python -m reality check 192.0.2.7 --offline --ports common --sni-file names.txt
```

For `check`, either `--ports` or `--known-sni` selects a cache-only report and
requires `--offline`. Port expressions accept up to 64 entries after range
expansion, before deduplication. Use bare DNS names in multi-port files.
The host itself is included. Known profiles include 30 built-in names and
up to 20 direct domains ranked by reliability when a fresh cached RDAP
registration country is available for the target IP.

Open ports reflect saved TLS sessions only. Missing records tell nothing
about current reachability. Total probes counts readable valid cache records.
Matches reflect verification at capture time. Observed includes available
certificate metadata even for failed checks. An error alone cannot reveal
a certificate. SHA-256 fingerprints are counted once per port. Legacy
observations without fingerprints are shown separately in the count
Without fingerprint and excluded from the unique count.

The main diagnostic commands are:

```sh
python -m reality dossier 1.1.1.1 --auto-sni --export-reality
python -m reality check 1.1.1.1 --with-subnet
python -m reality ports
python -m reality calibrate
```

```sh
python -m reality check localhost --port 8443 --cafile local-ca.pem
python -m reality dossier localhost --port 8443
python -m reality dossier localhost --port 8443 --offline
```

Replace localhost with a DNS name, IPv4 address or bare IPv6 address.
By default a DNS name supplies SNI and the certificate identity. A bare IP
requires a matching IP SAN. For a single virtual host, pass `--sni NAME` to
verify that DNS identity while connecting to the supplied address. Repeat
the same name with `--offline`. Key exchange is shown when the runtime exposes it.
The default port is 443. Omit `--cafile` to use system trust. Each live run
replaces the last result for that host, port and TLS identity under `~/.reality/`,
including failures. Offline mode reads that result with its original timestamp
and trust source. TCP connect and TLS handshake times are elapsed durations.
The check reports the negotiated protocol and does not send an HTTP request.

### Local TCP listeners

`python -m reality ports` reads the current machine's TCP listener table on
Windows and Linux. It checks all interfaces for 22, 80, 443, 8080 and 8443.
Pass `--ports 80,443` to select up to 64 ports. Live local dossiers include
the same inventory. Listening status does not establish remote reachability,
response time or application protocol. Offline and remote dossiers omit it.

### TLS observations

`python -m reality detect HOST [--port PORT] [--sni NAME] [--format json]`
checks TLS 1.3 with certificate and hostname verification. Use `--cafile`
for a private CA or `--offline` to read the last check for that host, port
and identity without network requests. Both commands share the cache.
Single-host dossiers reuse their own TLS observation.

```sh
python -m reality detect localhost 127.0.0.1 --format rich
python -m reality check --targets-file targets.txt --format json
```

Both commands accept positional hosts followed by entries from a UTF-8 file
(one host per line, blank lines and text after `#` ignored). Batches check
each host in order and return 1 if any check fails or lacks a cached record.
JSON batches contain `Batch` and `Results`. Use a single positional target
for CIDR, subnet, SNI discovery or export options.

The report separates the requested identity from certificate names and shows
the difference between handshake and TCP connect times. `Cert Domain` lists
DNS entries from the certificate SAN. `Classification` can show self-signed
TLS even when an explicit trust anchor allows verification. The timing flag
`elevated_tls_overhead` requires a positive TCP time, a handshake longer
than 2.2 times that duration and a difference above 20 ms. A timing warning
cannot establish the presence of a proxy, identify VLESS or reveal a destination.

### Saved reports

For one IP or a connected TLS host, `dossier` queries rdap.org and runs the
system traceroute by default, including when a single-IP report is supplied.
Valid RDAP responses are cached per IP under `~/.reality/` for 24 hours.
Use `--offline` to prevent network access. CIDR reports remain file-only.

Use `--rdap registration.json` to import a network
registration covering the target. Registration country, address blocks and
reported origin ASNs are separate from physical location and routing observations.
An unreadable RDAP or trace file leaves its result unavailable.

Use `--trace-file` (alias `--trace`) for saved UTF-8 traceroute output.
Each file replaces only its corresponding lookup.

```sh
python -m reality calibrate 52.52 13.405 2.5
python -m reality calibrate
python -m reality dossier 192.0.2.1 report.json --offline --claimed 48.86 2.35 --trace-file trace.txt
python -m reality dossier 192.0.2.0/24 report.json --format json
```

Calibration replaces `~/.reality/calibration.json` with the measurement origin
(latitude and longitude in degrees) and local baseline RTT in milliseconds.
Use measurements from that origin. The report compares the destination's
minimum numeric RTT with twice the great-circle distance divided by 200 km/ms.
It shows the baseline difference separately. When the destination has no timed
reply, the report shows the minimum RTT of the last responding transit hop
and labels the trace `(last hop)`. This measurement is excluded from location
checks. Without any timed hops the trace remains unavailable. Offline reports
without a trace use the exported TCP RTT.

On Linux, `traceroute` uses one probe per hop, a 0.5-second wait and a limit
of 16 hops. Root uses ICMP Echo (`-I`). The process timeout remains 15 seconds.
An unusually low RTT warrants checking the coordinates and measurement source.
Timing cannot identify a physical site or prove tunneling.

CIDR reports use the last record per IP within the prefix. Missing observations
do not establish that a host or port was down. Current exports lack verified
key exchange, certificate chain, RIR and BGP data. Reports leave those fields
unavailable unless supplied.

**Reality** проверяет доступность TCP, параметры TLS и соответствие наблюдаемого домена DNS-адресам. CLI и веб-интерфейс показывают результаты, сохраняют кандидатов в SQLite и экспортируют отчёты.

Требуется Python 3.10 или новее. Установите `cryptography` для разбора сертификатов и сопоставления имени с SNI при повторной проверке.

---

## ⚡ Быстрый старт

### 0. Установка зависимостей
```bash
pip install -r requirements.txt
```

### 1. Интерактивный режим или Web Dashboard
```bash
# Интерактивное меню
python3 main.py

# Запуск локального Web Dashboard
python3 main.py --web
# или с указанием адреса и порта:
python3 main.py --web --host 127.0.0.1 --port 8080
```
Интерфейс доступен по адресу: `http://127.0.0.1:8080`.

### 2. Сканирование подсети, домена или ASN через CLI
```bash
# Сканирование одного IP, домена или подсети CIDR
python3 main.py 95.217.1.0/24

# Сканирование IPv4-префиксов ASN в пределах лимита
python3 main.py --asn 24940

# Принудительная проверка с конкретным SNI (например, gateway.icloud.com)
python3 main.py -s 95.217.1.0/24 --sni gateway.icloud.com

# Подробный технический вывод (TLS, SANs, DNS, PTR, RTT, HTTP 80, закрытые IP)
python3 main.py 95.217.1.0/24 -v

# Подбор безопасных SNI под конкретного хостера / ASN
python3 main.py -s 95.217.1.1 --suggest-sni

# Повторная проверка сохранённых наблюдений
python3 main.py --check-fixed

# Экспорт актуальных наблюдений из базы
python3 main.py --export-vpn active_vpns.txt

# Проверка списка целей из файла с сохранением отчётов
python3 main.py -f targets.txt --out-html reports/audit.html --out-csv reports/audit.csv --out-json reports/audit.json
```

---

## Как читать результаты

- Проверка показывает отправленный SNI, имена в сертификате, версию TLS, ALPN, DNS-адреса и результаты TCP/HTTP.
- Точное совпадение означает, что проверяемый IP есть в полученных DNS-ответах. Совпадение префикса или ASN показывается отдельно.
- Расхождение DNS с TLS 1.3 может попасть в базу как кандидат. Подтверждение Reality требует авторизованной проверки сервиса.
- Баллы от 0 до 100 суммируют эвристические признаки. Покрытие показывает, от скольких адресов получен TLS и сколько адресов удалось сопоставить с DNS. При отсутствии данных балл отображается как прочерк, а в JSON как `null`.
- При неопределённом результате повторной проверки прежний статус записи сохраняется. Экспорт `--export-vpn` содержит актуальные наблюдения, включая записи прежних версий.

Лимит одной проверки составляет 65 536 адресов или пар «адрес и порт». Параллельность задаётся от 1 до 256. Веб-API отдаёт результаты порциями через параметры `offset` и `limit`.

---

## 🎨 Единый дизайн

CLI, Web Dashboard и статичный HTML-отчёт используют один визуальный язык из [`reality_checker/ui/tokens.py`](reality_checker/ui/tokens.py): общую палитру, типографику и словарь статусов (`Расхождение DNS`, `Адрес есть в DNS`, `IP-сертификат`, `CDN / Edge`, `Нужен SNI`, `Не определено`, …). Палитра генерируется в CSS-переменные и внедряется в шаблоны, поэтому цвета и подписи не расходятся между экранами.

HTML-отчёт (`--out-html`) автономен и предназначен для просмотра: карточка вердикта и KPI, поиск по IP/домену/провайдеру/сертификату, фильтры «Требуют внимания / DNS совпал / Без данных», сортировка по клику на заголовок и sticky-шапка таблицы.

---

## Управление в терминале

Запустите `python main.py` без цели. Стрелки ↑ и ↓ выбирают действие, Enter или → открывает его, Esc возвращает назад. Tab открывает прямой ввод IP, домена, CIDR или ASN. Номера пунктов по-прежнему можно выбирать с клавиатуры.

В интерактивном терминале результаты сканирования, подбор SNI и журнал аудита открываются списком, в том числе при запуске с целевым адресом. В карточке ↑ и ↓ прокручивают детали, ← и → переключают записи, Esc возвращает к списку. Page Up, Page Down, Home и End ускоряют перемещение. Текущую проверку можно прервать через Ctrl+C.

В главном меню можно запустить проверку адреса или списка из файла и настроить потоки, таймаут и SNI для следующих проверок в текущем сеансе.

## Сохранение и сводка базы

В результатах проверки выберите «Сохранить результаты в БД» или «Выйти без сохранения». После сохранения можно продолжить просмотр. Home возвращает к действиям, а Esc предлагает сохранить результаты перед выходом. Пункт «Сохранить отчёт в CSV, JSON или HTML» предлагает формат и путь, затем возвращает к списку. Сохраняется последняя проверка каждого IP и порта. Кандидаты также попадают в базу для повторного аудита.

- `--save-db` сохраняет результаты всей проверки сразу. `--no-save-db` запускает её без записи.
- В обычном неинтерактивном режиме без этих флагов автоматически сохраняются кандидаты.
- «Сводка базы по подсетям и ASN» открывается из меню или через `python main.py --db-summary`. Выберите подсеть, затем адрес. Группы рассчитаны по IPv4 /24 и IPv6 /48 и разбиты по ASN. Старые записи без сведений об ASN остаются видны как «Неизвестен». В сводке можно найти подсеть, IP или ASN. Действие «Обновить ASN подсети» уточняет ASN сохранённых адресов этой подсети, а «Заполнить неизвестные ASN в базе» обрабатывает пропуски во всей базе. Обновление использует существующие HTTPS-справочники по IP. Ctrl+C останавливает обновление, уже полученные данные сохраняются.
- Для разбора сводки в скрипте используйте `--db-summary --format json`. Экспорт `--export-vpn` содержит актуальных кандидатов.

## 🎛️ Режимы вывода

CLI подстраивается под то, куда направлен вывод:

- `--format auto` (по умолчанию) — в терминале красивый отчёт с рамками и живым прогрессом, при перенаправлении в файл или пайп — plain-вывод без ANSI-кодов.
- `--format pretty` — принудительно «красивый» отчёт (рамки, Unicode) даже в пайпе.
- `--format plain` — без цветов и анимации, ASCII-символы, milestones каждые 10%: удобно для логов и grep.
- `--format json` — один JSON-документ в stdout (`summary` + `results`), без баннера и прогресса: удобно для скриптов.
- `--no-color` — отключить цвета (также учитывается переменная окружения `NO_COLOR`).
- `--width N` — ширина вывода в колонках (40–400); в терминале определяется автоматически.
- `--limit N` — сколько строк таблицы показать (0 — все); остальные адреса остаются в отчётах.
- `--no-banner` — не печатать строку-заголовок; `--quiet` — без прогресса и подсказок.

Ширина вывода адаптивная: на узком терминале первыми уходят колонки «Балл» и «TLS / 80», длинные домены сокращаются с многоточием. Код возврата: `0` — успех, `1` — ошибка (нет целей, недоступен файл, сбой экспорта), `2` — неверные аргументы, `130` — прерывание с клавиатуры.

---

## 🛠️ Опции командной строки (CLI)

```text
Параметры:
  target                IP-адрес или подсеть CIDR (позиционный аргумент)
  -s, --subnet SUBNET   IP-адрес, подсеть CIDR или домен
  --asn ASN             Номер автономной системы (например: 24940)
  -f, --file FILE       Файл со списком IP / подсетей (по одной на строку)
  --sni SNI             Отправляемый SNI в ClientHello (по умолчанию: auto - автоопределение без SNI)
  -t, --threads THREADS Количество потоков (по умолчанию: 64)
  --timeout TIMEOUT     Таймаут сетевых подключений в секундах (по умолчанию: 3.5)
  --suggest-sni         Определить ASN и подобрать безопасные иностранные SNI
  --check-fixed         Аудит базы: проверить кто исправился или выключился
  --export-vpn FILE     Экспорт актуальных наблюдений из локальной БД
  -w, --web             Запустить Web Dashboard
  --host HOST           Хост веб-сервера (по умолчанию: 127.0.0.1)
  -p, --port PORT       Порт веб-сервера (по умолчанию: 8080)
  --out-csv OUT_CSV     Сохранить результаты в CSV
  --out-json OUT_JSON   Сохранить результаты в JSON
  --out-html OUT_HTML   Сохранить интерактивный HTML-отчёт
  -v, --verbose         Подробный лог и детали по каждому хосту

  --format {auto,pretty,plain,json}
                        Режим вывода: auto — красивый в TTY и plain в пайпе
  --no-color            Отключить ANSI-цвета (учитывается NO_COLOR)
  --no-banner           Не печатать заголовок экрана
  --width WIDTH         Ширина вывода в колонках (40–400)
  --limit LIMIT         Сколько строк таблицы показать (0 — все)
  --quiet               Без прогресса и подсказок
  --version             Показать версию и выйти
```

---

## 🧪 Запуск тестов

```bash
python3 -m unittest discover -s tests
```
