"""
Built-in async Web Dashboard and REST API for Reality.
Simple, clean UI with Subnet Doom Verdict and automated SNI discovery per IP.
"""

import asyncio
import ipaddress
import json
import logging
import os
import urllib.parse
from contextlib import aclosing
from dataclasses import asdict
from http import HTTPStatus
from typing import Dict, List, Optional

from reality_checker.asn_lookup import ASNResolver
from reality_checker.config import DEFAULT_SNI_LIST, POPULAR_FOREIGN_SNIS
from reality_checker.db import RealityDatabase, observation_record
from reality_checker.risk_engine import BanRiskEngine
from reality_checker.scanner import RealityScanner, ScanResult, clean_and_validate_domain
from reality_checker.sni_matcher import SNIMatcher

logger = logging.getLogger("reality.web")


class WebDashboardServer:
    """Clean, simple Web UI with instant subnet doom verdict."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8080):
        self.host = host
        self.port = port
        self.asn_resolver = ASNResolver()
        self.risk_engine = BanRiskEngine()
        self.db = RealityDatabase()
        self.active_scan_task: Optional[asyncio.Task] = None
        self.active_audit_task: Optional[asyncio.Task] = None

        # Scan State
        self.is_scanning = False
        self.scan_start_lock = asyncio.Lock()
        self.scan_id = 0
        self.scan_error = None
        self.scan_stopping = False
        self.scan_target = ""
        self.total_hosts = 0
        self.scanned_hosts = 0
        self.results: List[ScanResult] = []

        # Audit State (--check-fixed in browser)
        self.is_auditing = False
        self.audit_stopping = False
        self.audit_progress = {
            "total": 0,
            "checked": 0,
            "fixed": 0,
            "cdn": 0,
            "offline": 0,
            "inconclusive": 0,
            "same_reality": 0,
            "changed_sni": 0,
            "current_host": ""
        }
        self.audit_events = []

    async def start(self):
        """Start listening for incoming HTTP requests."""
        server = await asyncio.start_server(self.handle_request, self.host, self.port)
        logger.info(f"Reality Web Dashboard running at http://{self.host}:{self.port}/")
        print(f"\n========================================================")
        print(f"🚀 Reality Web UI запущена: http://{self.host}:{self.port}/")
        print(f"   Простой интерфейс с вердиктом по подсети и выявлением SNI")
        print(f"========================================================\n")
        async with server:
            await server.serve_forever()

    async def _read_request(self, reader: asyncio.StreamReader):
        first_line = await reader.readline()
        if not first_line:
            return None
        method, path, version = first_line.decode("ascii").split()
        if not path.startswith("/") or path.startswith("//") or version not in ("HTTP/1.0", "HTTP/1.1"):
            raise ValueError("Неверная строка HTTP-запроса.")
        header_size = len(first_line)
        headers = {}
        while True:
            line = await reader.readline()
            header_size += len(line)
            if header_size > 16_384:
                return method, path, headers, -431
            if line == b"\r\n":
                break
            name, value = line.decode("iso-8859-1").split(":", 1)
            name = name.lower()
            if name in headers and name in {"host", "origin", "content-length", "transfer-encoding"}:
                raise ValueError("Повторяющийся HTTP-заголовок.")
            headers[name] = value.strip()

        size = int(headers.get("content-length", "0"))
        if size < 0 or "transfer-encoding" in headers:
            raise ValueError("Неверный размер тела запроса.")
        return method, path, headers, -413 if size > 65_536 else size

    def _allows_host(self, authority: str, writer: asyncio.StreamWriter) -> bool:
        if not authority or any(c in authority for c in "/@?# \\"):
            return False
        try:
            parsed = urllib.parse.urlsplit(f"//{authority}")
            address, port = writer.get_extra_info("sockname")[:2]
            actual = ipaddress.ip_address(address)
            names = {address.lower()}
            if self.host not in ("", "0.0.0.0", "::"):
                names.add(self.host.lower())
            if actual.is_loopback:
                names.update(("localhost", "127.0.0.1", "::1"))
            return parsed.hostname in names and (parsed.port or 80) == port
        except ValueError:
            return False

    async def handle_request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            request = await asyncio.wait_for(self._read_request(reader), timeout=5)
            if request is None:
                return
            method, full_path, headers, content_length = request
            if content_length < 0:
                await self._serve_json(writer, {"error": "Превышен размер HTTP-запроса."}, status=-content_length)
                return
            host = headers.get("host", "")
            if not self._allows_host(host, writer):
                await self._serve_json(writer, {"error": "Недопустимый заголовок Host."}, status=403)
                return
            origin = headers.get("origin")
            if ((origin is not None and origin.lower() != f"http://{host.lower()}")
                    or headers.get("sec-fetch-site") == "cross-site"):
                await self._serve_json(writer, {"error": "Недопустимый источник запроса."}, status=403)
                return
            body = await asyncio.wait_for(reader.readexactly(content_length), timeout=5) if content_length else b""

            parsed_url = urllib.parse.urlparse(full_path)
            path = parsed_url.path
            query_params = urllib.parse.parse_qs(parsed_url.query)

            if method == "GET" and path == "/":
                await self._serve_index(writer)
            elif method == "GET" and path == "/api/snis":
                await self._serve_json(writer, {"presets": POPULAR_FOREIGN_SNIS, "default": DEFAULT_SNI_LIST})
            elif method == "GET" and path == "/api/suggest-sni":
                await self._handle_suggest_sni(writer, query_params)
            elif method == "POST" and path == "/api/scan":
                await self._handle_start_scan(writer, body)
            elif method == "POST" and path == "/api/stop":
                await self._handle_stop_scan(writer)
            elif method == "GET" and path == "/api/scan/status":
                await self._serve_scan_status(writer, query_params)
            elif method == "GET" and path == "/api/export/json":
                await self._handle_export_json(writer)
            elif method == "GET" and path == "/api/export/csv":
                await self._handle_export_csv(writer)
            elif method == "GET" and path == "/api/export/html":
                await self._handle_export_html(writer)
            elif method == "GET" and path == "/api/export/txt":
                await self._handle_export_txt(writer)
            elif method == "GET" and path == "/api/db/stats":
                await self._handle_db_stats(writer)
            elif method == "GET" and path == "/api/db/servers":
                await self._handle_db_servers(writer, query_params)
            elif method == "POST" and path == "/api/db/audit":
                await self._handle_db_audit_start(writer)
            elif method == "POST" and path == "/api/db/audit/stop":
                await self._handle_db_audit_stop(writer)
            elif method == "GET" and path == "/api/db/audit/status":
                await self._handle_db_audit_status(writer)
            elif method == "POST" and path == "/api/db/purge":
                await self._handle_db_purge(writer)
            else:
                await self._serve_json(writer, {"error": "Маршрут не найден."}, status=404)

        except asyncio.TimeoutError:
            await self._serve_json(writer, {"error": "Время ожидания запроса истекло."}, status=408)
        except (ValueError, asyncio.IncompleteReadError):
            await self._serve_json(writer, {"error": "Некорректный запрос."}, status=400)
        except (ConnectionError, OSError):
            pass
        except Exception:
            logger.exception("Ошибка обработки запроса")
            await self._serve_json(writer, {"error": "Внутренняя ошибка."}, status=500)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _serve_json(self, writer: asyncio.StreamWriter, data: dict, status: int = 200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        resp = (
            f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\n"
            f"Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(resp)
        await writer.drain()

    async def _handle_suggest_sni(self, writer: asyncio.StreamWriter, query_params: dict):
        target = query_params.get("target", [""])[0].strip()
        if not target:
            await self._serve_json(writer, {"error": "Target IP or subnet required"}, status=400)
            return

        ip = target.split("/")[0]
        net_info = await self.asn_resolver.get_network_info(ip)
        recommendations = SNIMatcher.suggest_snis_for_asn(net_info.asn, net_info.asn_org, net_info.country_code)

        data = {
            "target": target,
            "asn": net_info.asn,
            "asn_org": net_info.asn_org,
            "country": net_info.country,
            "is_hosting": net_info.is_hosting,
            "recommendations": [asdict(r) for r in recommendations],
        }
        await self._serve_json(writer, data)

    async def _handle_start_scan(self, writer: asyncio.StreamWriter, body: bytes):
        if self.is_scanning or self.scan_start_lock.locked():
            await self._serve_json(writer, {"error": "Сканирование уже выполняется."}, status=409)
            return

        try:
            request = json.loads(body)
            if not isinstance(request, dict):
                raise ValueError("Ожидается JSON-объект.")
            target = request.get("target", "")
            concurrency = request.get("concurrency", 64)
            timeout = request.get("timeout", 3.5)
            sni = request.get("sni") or None
            if sni == "auto":
                sni = None
            if sni is not None and (not isinstance(sni, str) or clean_and_validate_domain(sni) != sni.lower().rstrip(".")):
                raise ValueError("Укажите корректное доменное имя для SNI.")
            if not isinstance(target, str) or not 1 <= len(target.strip()) <= 253:
                raise ValueError("Укажите IP, CIDR, домен или ASN.")
            target = target.strip()
            RealityScanner.validate_scan_settings(concurrency, timeout)
        except (UnicodeError, ValueError) as exc:
            await self._serve_json(writer, {"error": str(exc)}, status=400)
            return

        async with self.scan_start_lock:
            targets = await asyncio.to_thread(RealityScanner.expand_targets, target)
            if not targets:
                await self._serve_json(writer, {"error": "Цель неверна или превышен лимит адресов."}, status=400)
                return
            scanner = RealityScanner(
                concurrency=concurrency, timeout=timeout, asn_resolver=self.asn_resolver,
                risk_engine=self.risk_engine, db=self.db,
            )
            self.scan_id += 1
            self.scan_error = None
            self.scan_stopping = False
            self.scan_target = target
            self.total_hosts = len(targets)
            self.scanned_hosts = 0
            self.results = []
            self.is_scanning = True
            self.active_scan_task = asyncio.create_task(self._run_scan(scanner, targets, sni))
        await self._serve_json(writer, {"status": "started", "scan_id": self.scan_id, "total_targets": len(targets)})

    async def _run_scan(self, scanner: RealityScanner, targets: List[str], sni: Optional[str]):
        try:
            async with aclosing(scanner.scan_subnet_generator(targets, sni=sni)) as stream:
                async for result in stream:
                    self.results.append(result)
                    self.scanned_hosts += 1
        except asyncio.CancelledError:
            raise
        except Exception:
            self.scan_error = "Сканирование прервано из-за ошибки. Доступны частичные результаты."
            logger.exception("Ошибка сканирования")
        finally:
            self.is_scanning = False

    async def _handle_stop_scan(self, writer: asyncio.StreamWriter):
        task = self.active_scan_task
        if task and not task.done():
            if not self.scan_stopping:
                self.scan_stopping = True
                task.cancel()
            await asyncio.gather(asyncio.shield(task), return_exceptions=True)
            if self.active_scan_task is task:
                self.is_scanning = False
            await self._serve_json(writer, {"status": "stopped"})
        else:
            await self._serve_json(writer, {"status": "not_running"})

    async def _serve_scan_status(self, writer: asyncio.StreamWriter, query_params: dict):
        offset = int(query_params.get("offset", [0])[0])
        limit = int(query_params.get("limit", [250])[0])
        if offset < 0 or not 1 <= limit <= 500:
            await self._serve_json(writer, {"error": "Некорректный диапазон результатов."}, status=400)
            return
        verdict = self.risk_engine.evaluate_subnet_verdict(self.results)
        offset = min(offset, len(self.results))

        serialized_results = []
        for r in self.results[offset:offset + limit]:
            factors_serialized = [
                {
                    "name": f.factor_name,
                    "score": f.score,
                    "max": f.max_score,
                    "description": f.description,
                    "severity": f.severity,
                }
                for f in (r.risk.factors if r.risk else [])
            ]

            serialized_results.append({
                "ip": r.ip,
                "port": r.port,
                "tcp_443_status": r.tcp_443_status,
                "sent_sni": r.sent_sni,
                "discovered_domain": r.discovered_domain,
                "all_domains": r.all_domains,
                "resolved_ips": r.resolved_ips,
                "is_from_this_subnet": r.is_from_this_subnet,
                "is_cdn": r.is_cdn,
                "subnet_match_type": r.subnet_match_type,
                "subnet_match_details": r.subnet_match_details,
                "port_443_open": r.port_443_open,
                "port_80_open": r.port_80_open,
                "http_status_80": r.http_status_80,
                "http_server_80": r.http_server_80,
                "http_title_80": r.http_title_80,
                "port_80_redirects": r.port_80_redirects,
                "port_80_redirect_url": r.port_80_redirect_url,
                "tls_version": r.tls_version,
                "alpn": r.alpn,
                "cipher": r.cipher,
                "cert_cn": r.cert_cn,
                "cert_issuer": r.cert_issuer,
                "cert_sans": r.cert_sans,
                "tcp_rtt_ms": r.tcp_rtt_ms,
                "handshake_rtt_ms": r.handshake_rtt_ms,
                "asn": r.network_info.asn if r.network_info else None,
                "asn_org": r.network_info.asn_org if r.network_info else "",
                "country": r.network_info.country if r.network_info else "",
                "ptr": r.network_info.ptr if r.network_info else None,
                "ban_risk_score": r.risk.ban_risk_score if r.risk else None,
                "ban_risk_level": r.risk.ban_risk_level if r.risk else "UNKNOWN",
                "reality_score": r.risk.vless_reality_probability if r.risk else None,
                "reality_probability": r.risk.vless_reality_probability if r.risk else None,
                "is_candidate": r.risk.is_reality_candidate if r.risk else False,
                "recommendations": r.risk.recommendations if r.risk else [],
                "factors": factors_serialized,
            })

        data = {
            "is_scanning": self.is_scanning,
            "target": self.scan_target,
            "scan_id": self.scan_id,
            "error": self.scan_error,
            "total_hosts": self.total_hosts,
            "scanned_hosts": self.scanned_hosts,
            "active_https_hosts": verdict.active_https_count,
            "native_subnet_sites": verdict.native_sni_count,
            "alien_foreign_sites": verdict.alien_sni_count,
            "cdn_hosts": sum(r.is_cdn for r in self.results),
            "avg_ban_risk": verdict.avg_ban_risk,
            "score_unit": "points_out_of_100",
            "next_offset": offset + len(serialized_results),
            "has_more": offset + len(serialized_results) < len(self.results),
            "subnet_verdict": asdict(verdict),
            "results": serialized_results,
        }
        await self._serve_json(writer, data)

    async def _handle_export_json(self, writer: asyncio.StreamWriter):
        from reality_checker.exporter import ReportExporter
        summary = ReportExporter.generate_summary(self.results)
        payload = json.dumps({"summary": summary, "results": [asdict(r) for r in self.results]}, ensure_ascii=False, indent=2).encode("utf-8")
        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Disposition: attachment; filename=\"reality_scan.json\"\r\n"
            f"Content-Length: {len(payload)}\r\n\r\n"
        ).encode("ascii") + payload
        writer.write(resp)
        await writer.drain()

    async def _handle_export_csv(self, writer: asyncio.StreamWriter):
        import io
        import csv
        output = io.StringIO()
        fieldnames = ["IP", "Discovered_SNI", "Is_From_This_Subnet", "Subnet_Match_Details", "Port_443", "Port_80", "TLS_Version", "ALPN", "ASN", "ASN_Org", "Country", "Ban_Risk_Score", "Ban_Risk_Level", "Reality_Score"]
        csv_writer = csv.DictWriter(output, fieldnames=fieldnames)
        csv_writer.writeheader()
        for r in self.results:
            csv_writer.writerow({
                "IP": r.ip,
                "Discovered_SNI": r.discovered_domain,
                "Is_From_This_Subnet": "Адрес есть в DNS" if r.is_from_this_subnet is True else ("Расхождение DNS" if r.is_from_this_subnet is False else "Не определено"),
                "Subnet_Match_Details": r.subnet_match_details,
                "Port_443": r.port_443_open,
                "Port_80": r.port_80_open,
                "TLS_Version": r.tls_version or "",
                "ALPN": r.alpn or "",
                "ASN": r.network_info.asn if r.network_info else "",
                "ASN_Org": r.network_info.asn_org if r.network_info else "",
                "Country": r.network_info.country if r.network_info else "",
                "Ban_Risk_Score": r.risk.ban_risk_score if r.risk else None,
                "Ban_Risk_Level": r.risk.ban_risk_level if r.risk else "UNKNOWN",
                "Reality_Score": r.risk.vless_reality_probability if r.risk else None,
            })
        body = output.getvalue().encode("utf-8")
        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: text/csv; charset=utf-8\r\n"
            f"Content-Disposition: attachment; filename=\"reality_scan.csv\"\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        writer.write(resp)
        await writer.drain()

    async def _handle_export_html(self, writer: asyncio.StreamWriter):
        from reality_checker.exporter import ReportExporter
        body = ReportExporter.render_html(self.results, self.scan_target or "Аудит подсети").encode("utf-8")

        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Disposition: attachment; filename=\"reality_scan_report.html\"\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        writer.write(resp)
        await writer.drain()

    async def _handle_export_txt(self, writer: asyncio.StreamWriter):
        lines = self.db.export_active_vpn_lines()
        body = ("\n".join(lines) + "\n").encode("utf-8")
        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Disposition: attachment; filename=\"active_reality_vpns.txt\"\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        writer.write(resp)
        await writer.drain()

    async def _handle_db_stats(self, writer: asyncio.StreamWriter):
        stats = self.db.get_detailed_stats()
        await self._serve_json(writer, stats)

    async def _handle_db_servers(self, writer: asyncio.StreamWriter, query_params: dict):
        try:
            page = min(1_000_000, max(1, int(query_params.get("page", [1])[0])))
        except Exception:
            page = 1
        try:
            limit = min(100, max(1, int(query_params.get("limit", [50])[0])))
        except Exception:
            limit = 50
        search = query_params.get("search", [""])[0]
        status = query_params.get("status", ["ALL"])[0]
        data = self.db.query_servers(page=page, page_size=limit, search=search, status_filter=status)
        await self._serve_json(writer, data)

    async def _handle_db_purge(self, writer: asyncio.StreamWriter):
        deleted = self.db.purge_inactive()
        await self._serve_json(writer, {"status": "purged", "deleted": deleted})

    async def _handle_db_audit_start(self, writer: asyncio.StreamWriter):
        if self.is_auditing:
            await self._serve_json(writer, {"status": "already_running"}, status=409)
            return

        rows = self.db.get_all_for_audit()
        if not rows:
            await self._serve_json(writer, {"status": "empty_db", "total": 0})
            return

        self.is_auditing = True
        self.audit_stopping = False
        self.audit_progress = {
            "total": len(rows),
            "checked": 0,
            "fixed": 0,
            "cdn": 0,
            "offline": 0,
            "inconclusive": 0,
            "same_reality": 0,
            "changed_sni": 0,
            "current_host": ""
        }
        self.audit_events = []

        async def run_audit():
            try:
                scanner = RealityScanner(concurrency=30, timeout=2.5, db=self.db)
                from reality_checker.scanner import install_proactor_noise_filter
                install_proactor_noise_filter()
                sem = asyncio.Semaphore(25)

                async def audit_worker(r):
                    if not self.is_auditing:
                        return
                    ip, port, old_dom = r["ip"], r["port"], r["domain"]
                    async with sem:
                        if not self.is_auditing:
                            return
                        self.audit_progress["current_host"] = f"{ip}:{port}"
                        res = await scanner.scan_single_ip(ip, sni=clean_and_validate_domain(old_dom), https_port=port)
                        self.audit_progress["checked"] += 1

                        hits = 0
                        if res.tcp_443_status == "REFUSED":
                            key, status = "offline", "OFFLINE"
                            description = "TCP-соединение отклонено."
                        elif res.cert_matches_sni and res.subnet_match_type == "DIRECT_MATCH":
                            key, status = ("cdn", "CDN_NODE") if res.is_cdn else ("fixed", "FIXED_LEGIT")
                            description = "Проверяемый адрес появился в DNS домена."
                        elif res.cert_matches_sni and res.risk and res.risk.is_reality_candidate:
                            key, status = "same_reality", "REALITY_CANDIDATE"
                            description = "Расхождение с DNS наблюдается повторно."
                            hits = 1
                        else:
                            key, status = "inconclusive", "INCONCLUSIVE"
                            description = "Недостаточно данных. Предыдущий статус сохранён."

                        self.db.update_host_audit_status(
                            ip, port, old_dom, status, is_active=status == "REALITY_CANDIDATE", hits_inc=hits,
                            observation=observation_record(res),
                        )
                        self.audit_progress[key] += 1
                        self.audit_events.append({"ip": ip, "port": port, "type": status, "desc": description})

                        if len(self.audit_events) > 60:
                            self.audit_events = self.audit_events[-60:]

                for chunk_start in range(0, len(rows), 200):
                    if not self.is_auditing:
                        break
                    chunk_rows = rows[chunk_start:chunk_start + 200]
                    chunk_tasks = [asyncio.create_task(audit_worker(r)) for r in chunk_rows]
                    try:
                        await asyncio.gather(*chunk_tasks)
                    except BaseException:
                        for t in chunk_tasks:
                            if not t.done():
                                t.cancel()
                        await asyncio.gather(*chunk_tasks, return_exceptions=True)
                        raise
            except asyncio.CancelledError:
                pass
            except Exception as e:
                logger.error(f"Audit error: {e}", exc_info=True)
            finally:
                self.is_auditing = False

        self.active_audit_task = asyncio.create_task(run_audit())
        await self._serve_json(writer, {"status": "audit_started", "total": len(rows)})

    async def _handle_db_audit_stop(self, writer: asyncio.StreamWriter):
        task = self.active_audit_task
        if task and not task.done():
            if not self.audit_stopping:
                self.audit_stopping = True
                task.cancel()
            await asyncio.gather(asyncio.shield(task), return_exceptions=True)
            if self.active_audit_task is task:
                self.is_auditing = False
        await self._serve_json(writer, {"status": "audit_stopped"})

    async def _handle_db_audit_status(self, writer: asyncio.StreamWriter):
        await self._serve_json(writer, {
            "is_auditing": self.is_auditing,
            "progress": self.audit_progress,
            "recent_events": self.audit_events[-10:],
        })

    async def _serve_index(self, writer: asyncio.StreamWriter):
        """Serve the Web Dashboard styled with the shared design tokens."""
        from reality_checker import __version__
        from reality_checker.ui.tokens import css_variables

        template_path = os.path.join(os.path.dirname(__file__), "templates", "index.html")
        if os.path.exists(template_path):
            with open(template_path, "rb") as f:
                body = f.read()
        else:
            body = b"<!DOCTYPE html><html><body><h1>Reality</h1></body></html>"
        body = body.replace(b"/*__DESIGN_TOKENS__*/", css_variables().encode("utf-8"))
        body = body.replace(b"{{VERSION}}", __version__.encode("utf-8"))

        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(resp)
        await writer.drain()

