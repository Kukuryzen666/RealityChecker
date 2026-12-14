# VLESS-Reality SNI Harvester & Audit Scanner

Автоматический пайплайн для массового сбора зарубежных доменов/поддоменов, строгой технической проверки совместимости с протоколом **VLESS-XTLS-Vision-Reality** и экспорта структурированной базы SNI с метаданными GeoIP/ASN и классификацией `direct` vs `cdn`.

## Требования

- **Python 3.10+** (только стандартная библиотека)
- **Go 1.24+** (для сборки высокопроизводительного нативного сканера `scanner.go`, без внешних Go-зависимостей)

## Быстрый запуск одной командой

Из корня репозитория:

```bash
python sni_database/scanner_tool/run.py
```

Команда последовательно выполняет:
1. **Сбор и дедупликацию (`harvester.py`)** из рейтингов Tranco, Cisco Umbrella, Chrome CrUX, Cloudflare Radar, Majestic Million, списков HSTS Preload (Chromium + Mozilla), community-списков Reality SNI (GitHub / v2fly) и 7 обязательных категорий с ключевыми поддоменами (`www.`, `cdn.`, `dl.`, `update.`, `api.`, `static.`, `assets.`, `auth.`, `cloud.`, `store.`, `edge.`), исключая `.ru`, `.by`, `.cn`, `.ir` и локальные зоны.
2. **Асинхронный TLS-аудит (`scanner.go`)** по порту `443`:
   - Обязательный **TLS 1.3 (`0x0304`)**
   - Обязательный обмен ключами **X25519 (`0x001d`)**
   - Обязательный **ALPN `h2`**
   - Валидная цепочка X.509, срок действия и совпадение домена в **SAN**
   - Проверка стабильности (HTTP/2 `HEAD /` + повторный контрольный handshake `2/2`)
   - Измерение `tcp_rtt_ms` и `rtt_ms`, проверка **OCSP Stapling**, IPv4/IPv6, **CNAME** и **HTTP/3 (QUIC)** (через `Alt-Svc` и UDP QUIC-зонд).
3. **Обогащение и экспорт (`enricher.py`)**:
   - Локальный бинарный поиск по базам `iptoasn.com` (IPv4 + IPv6) и `dbip-country-ipv4.csv` для определения **ASN, провайдера и страны размещения IP**.
   - Классификация **`direct` vs `cdn`** по трём сигналам: ASN, цепочка CNAME и HTTP-заголовки (`CF-Ray`, `X-Amz-Cf-Id`, `X-Served-By`, `AkamaiGHost`, `X-Azure-Ref` и др.).
   - Генерация артефактов в `sni_database/`:
     - `sni_verified_full.json`
     - `sni_direct_gold.txt`
     - `by_country/<CC>.json` и `by_country/<CC>.txt`
     - `REPORT.md`

## Полезные флаги

```bash
# Полное обновление кеша исходных баз и повторный прогон
python sni_database/scanner_tool/run.py --refresh-sources

# Изменить лимит кандидатов и ограничение скорости SYN
python sni_database/scanner_tool/run.py --limit 60000 --concurrency 48 --syn-rate 35 --timeout 3s

# Повторная пересборка отчётов и классификации без повторного сетевого сканирования
python sni_database/scanner_tool/run.py --skip-harvest --skip-scan

# Проверить собственный файл доменов
python sni_database/scanner_tool/run.py --input-file my_domains.txt
```

## Прямой запуск нативного Go-сканера

```bash
go -C sni_database/scanner_tool build -o sni_audit.exe scanner.go
sni_database/scanner_tool/sni_audit.exe -input my_domains.txt -output verified.jsonl -concurrency 48 -syn-rate 35
```
