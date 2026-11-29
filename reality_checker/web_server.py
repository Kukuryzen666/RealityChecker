"""
Built-in async Web Dashboard and REST API for RealityChecker.
Simple, clean UI with Subnet Doom Verdict and automated SNI discovery per IP.
"""

import asyncio
import json
import logging
import os
import urllib.parse
from dataclasses import asdict
from typing import Dict, List, Optional

from reality_checker.asn_lookup import ASNResolver
from reality_checker.config import DEFAULT_SNI_LIST, POPULAR_FOREIGN_SNIS
from reality_checker.db import RealityDatabase
from reality_checker.risk_engine import BanRiskEngine, SubnetVerdict
from reality_checker.scanner import RealityScanner, ScanResult
from reality_checker.sni_matcher import SNIMatcher

logger = logging.getLogger("reality_checker.web")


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
        self.scan_target = ""
        self.total_hosts = 0
        self.scanned_hosts = 0
        self.results: List[ScanResult] = []

        # Audit State (--check-fixed in browser)
        self.is_auditing = False
        self.audit_progress = {
            "total": 0,
            "checked": 0,
            "fixed": 0,
            "cdn": 0,
            "offline": 0,
            "same_reality": 0,
            "changed_sni": 0,
            "current_host": ""
        }
        self.audit_events = []

    async def start(self):
        """Start listening for incoming HTTP requests."""
        server = await asyncio.start_server(self.handle_request, self.host, self.port)
        logger.info(f"RealityChecker Web Dashboard running at http://{self.host}:{self.port}/")
        print(f"\n========================================================")
        print(f"🚀 RealityChecker Web UI запущена: http://{self.host}:{self.port}/")
        print(f"   Простой интерфейс с вердиктом по подсети и выявлением SNI")
        print(f"========================================================\n")
        async with server:
            await server.serve_forever()

    async def handle_request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Parse HTTP request and route to handler."""
        try:
            request_line = await reader.readline()
            if not request_line:
                writer.close()
                return

            req_str = request_line.decode("utf-8", errors="ignore").strip()
            parts = req_str.split(" ")
            if len(parts) < 2:
                writer.close()
                return

            method, full_path = parts[0], parts[1]

            # Read headers
            headers = {}
            content_length = 0
            while True:
                line = await reader.readline()
                if not line or line == b"\r\n":
                    break
                header_line = line.decode("utf-8", errors="ignore").strip()
                if ":" in header_line:
                    k, v = header_line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
                    if k.strip().lower() == "content-length":
                        content_length = int(v.strip())

            # Read body
            body = b""
            if content_length > 0:
                body = await reader.readexactly(content_length)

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
                await self._serve_scan_status(writer)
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
                await self._serve_404(writer)

        except Exception as e:
            logger.error(f"Error handling request: {e}", exc_info=True)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _serve_json(self, writer: asyncio.StreamWriter, data: dict, status: int = 200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        resp = (
            f"HTTP/1.1 {status} OK\r\n"
            f"Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Access-Control-Allow-Origin: *\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(resp)
        await writer.drain()

    async def _serve_404(self, writer: asyncio.StreamWriter):
        body = b'{"error": "Not Found"}'
        resp = (
            b"HTTP/1.1 404 Not Found\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 22\r\n"
            b"Connection: close\r\n\r\n" + body
        )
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
        if self.is_scanning:
            await self._serve_json(writer, {"error": "Сканирование уже выполняется"}, status=409)
            return

        try:
            req_data = json.loads(body.decode("utf-8"))
        except Exception:
            await self._serve_json(writer, {"error": "Некорректный JSON"}, status=400)
            return

        target = req_data.get("target", "").strip()
        concurrency = int(req_data.get("concurrency", 64))
        timeout = float(req_data.get("timeout", 3.5))

        targets = RealityScanner.expand_targets(target)
        if not targets:
            await self._serve_json(writer, {"error": f"Неверно указана цель: {target}"}, status=400)
            return

        self.is_scanning = True
        self.scan_target = target
        self.total_hosts = len(targets)
        self.scanned_hosts = 0
        self.results = []

        scanner = RealityScanner(
            concurrency=concurrency,
            timeout=timeout,
            asn_resolver=self.asn_resolver,
            risk_engine=self.risk_engine,
        )

        async def run_scan_worker():
            try:
                # Automatically probe each IP without imposing any preset SNI
                async for res in scanner.scan_subnet_generator(targets, sni=None):
                    self.results.append(res)
                    self.scanned_hosts += 1
            except asyncio.CancelledError:
                logger.info("Scan task cancelled")
            finally:
                self.is_scanning = False

        self.active_scan_task = asyncio.create_task(run_scan_worker())
        await self._serve_json(writer, {"status": "started", "total_targets": len(targets)})

    async def _handle_stop_scan(self, writer: asyncio.StreamWriter):
        if self.active_scan_task and not self.active_scan_task.done():
            self.active_scan_task.cancel()
            self.is_scanning = False
            await self._serve_json(writer, {"status": "stopped"})
        else:
            await self._serve_json(writer, {"status": "not_running"})

    async def _serve_scan_status(self, writer: asyncio.StreamWriter):
        active_tls = sum(1 for r in self.results if r.port_443_open and r.tls_version)
        silent_tcp = sum(1 for r in self.results if r.port_443_open and not r.tls_version)
        native_count = sum(1 for r in self.results if r.is_from_this_subnet is True and r.port_443_open)
        alien_count = sum(1 for r in self.results if r.is_from_this_subnet is False and r.port_443_open)
        # Subnet Verdict: Is the subnet doomed or clean?
        verdict = BanRiskEngine.evaluate_subnet_verdict(self.results)
        avg_risk = verdict.avg_ban_risk

        serialized_results = []
        for r in self.results:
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
                "sent_sni": r.sent_sni,
                "discovered_domain": r.discovered_domain,
                "all_domains": r.all_domains,
                "resolved_ips": r.resolved_ips,
                "is_from_this_subnet": r.is_from_this_subnet,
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
                "ban_risk_score": r.risk.ban_risk_score if r.risk else 0.0,
                "ban_risk_level": r.risk.ban_risk_level if r.risk else "LOW",
                "reality_probability": r.risk.vless_reality_probability if r.risk else 0.0,
                "is_candidate": r.risk.is_reality_candidate if r.risk else False,
                "recommendations": r.risk.recommendations if r.risk else [],
                "factors": factors_serialized,
            })

        data = {
            "is_scanning": self.is_scanning,
            "target": self.scan_target,
            "total_hosts": self.total_hosts,
            "scanned_hosts": self.scanned_hosts,
            "active_https_hosts": active_tls,
            "native_subnet_sites": native_count,
            "alien_foreign_sites": alien_count,
            "avg_ban_risk": avg_risk,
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
        fieldnames = ["IP", "Discovered_SNI", "Is_From_This_Subnet", "Subnet_Match_Details", "Port_443", "Port_80", "TLS_Version", "ALPN", "ASN", "ASN_Org", "Country", "Ban_Risk_Score", "Ban_Risk_Level", "Reality_Probability"]
        csv_writer = csv.DictWriter(output, fieldnames=fieldnames)
        csv_writer.writeheader()
        for r in self.results:
            csv_writer.writerow({
                "IP": r.ip,
                "Discovered_SNI": r.discovered_domain,
                "Is_From_This_Subnet": "ДА (Родной)" if r.is_from_this_subnet is True else ("НЕТ (Чужой сайт)" if r.is_from_this_subnet is False else "— (Нет TLS)"),
                "Subnet_Match_Details": r.subnet_match_details,
                "Port_443": r.port_443_open,
                "Port_80": r.port_80_open,
                "TLS_Version": r.tls_version or "",
                "ALPN": r.alpn or "",
                "ASN": r.network_info.asn if r.network_info else "",
                "ASN_Org": r.network_info.asn_org if r.network_info else "",
                "Country": r.network_info.country if r.network_info else "",
                "Ban_Risk_Score": f"{r.risk.ban_risk_score}%" if r.risk else "0%",
                "Ban_Risk_Level": r.risk.ban_risk_level if r.risk else "LOW",
                "Reality_Probability": f"{r.risk.vless_reality_probability}%" if r.risk else "0%",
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
        temp_file = "temp_web_report.html"
        try:
            ReportExporter.to_html(self.results, temp_file, target_name=self.scan_target or "Subnet Scan")
            with open(temp_file, "rb") as f:
                body = f.read()
            try:
                os.remove(temp_file)
            except Exception:
                pass
        except Exception as e:
            body = f"<html><body><h1>Export Error</h1><p>{e}</p></body></html>".encode("utf-8")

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
            page = int(query_params.get("page", [1])[0])
        except Exception:
            page = 1
        try:
            limit = int(query_params.get("limit", [50])[0])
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
        self.audit_progress = {
            "total": len(rows),
            "checked": 0,
            "fixed": 0,
            "cdn": 0,
            "offline": 0,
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
                        res = await scanner.scan_single_ip(ip, sni=None, https_port=port)
                        self.audit_progress["checked"] += 1

                        if not res.port_443_open or not res.tls_version:
                            self.audit_progress["offline"] += 1
                            self.db.update_host_audit_status(ip, port, old_dom, "OFFLINE", is_active=False)
                            self.audit_events.append({"ip": ip, "port": port, "type": "OFFLINE", "desc": "Порт закрыт / оффлайн"})
                        elif res.is_cdn:
                            self.audit_progress["cdn"] += 1
                            self.db.update_host_audit_status(ip, port, old_dom, "CDN_NODE", is_active=False)
                            self.audit_events.append({"ip": ip, "port": port, "type": "CDN", "desc": f"Легитимный CDN ({res.discovered_domain})"})
                        elif res.is_from_this_subnet or not res.is_vpn:
                            self.audit_progress["fixed"] += 1
                            self.db.update_host_audit_status(ip, port, old_dom, "FIXED_LEGIT", is_active=False)
                            self.audit_events.append({"ip": ip, "port": port, "type": "FIXED", "desc": f"Исправился ({res.discovered_domain})"})
                        elif res.discovered_domain == old_dom:
                            self.audit_progress["same_reality"] += 1
                            self.db.update_host_audit_status(ip, port, old_dom, "REALITY_ACTIVE", is_active=True, hits_inc=1)
                            self.audit_events.append({"ip": ip, "port": port, "type": "REALITY", "desc": f"Всё ещё Reality ({old_dom})"})
                        else:
                            self.audit_progress["changed_sni"] += 1
                            self.db.update_host_audit_status(ip, port, old_dom, "CHANGED_SNI", is_active=True)
                            self.audit_events.append({"ip": ip, "port": port, "type": "CHANGED", "desc": f"Сменил SNI на {res.discovered_domain}"})

                        if len(self.audit_events) > 60:
                            self.audit_events = self.audit_events[-60:]

                for chunk_start in range(0, len(rows), 200):
                    if not self.is_auditing:
                        break
                    chunk_rows = rows[chunk_start:chunk_start + 200]
                    chunk_tasks = [asyncio.create_task(audit_worker(r)) for r in chunk_rows]
                    try:
                        await asyncio.gather(*chunk_tasks, return_exceptions=True)
                    except asyncio.CancelledError:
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
        self.is_auditing = False
        if self.active_audit_task and not self.active_audit_task.done():
            self.active_audit_task.cancel()
        await self._serve_json(writer, {"status": "audit_stopped"})

    async def _handle_db_audit_status(self, writer: asyncio.StreamWriter):
        await self._serve_json(writer, {
            "is_auditing": self.is_auditing,
            "progress": self.audit_progress,
            "recent_events": self.audit_events[-10:],
        })

    async def _serve_index(self, writer: asyncio.StreamWriter):
        """Serve clean, simple Web Dashboard showing Subnet Doom Verdict and discovered SNIs per IP."""
        template_path = os.path.join(os.path.dirname(__file__), "templates", "index.html")
        if os.path.exists(template_path):
            with open(template_path, "rb") as f:
                body = f.read()
        else:
            body = b"<!DOCTYPE html><html><body><h1>RealityChecker</h1></body></html>"

        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        writer.write(resp)
        await writer.drain()

