"""
SQLite Database manager for Reality.
Stores observations, search and repeat-check results.
Compatible with v1 reality_vpn_servers.db.
"""

import asyncio
from contextlib import closing
from datetime import datetime
import os
import sqlite3
import ssl
from typing import Dict, Iterable, List, Optional, Tuple

from reality_checker.asn_lookup import ASNResolver

DB_PATH_DEFAULT = "reality_vpn_servers.db"


def observation_record(result):
    network = result.network_info
    return {
        "ip": result.ip,
        "port": result.port,
        "subnet": ASNResolver.get_subnet_24(result.ip),
        "asn": network.asn if network else None,
        "asn_org": network.asn_org if network and network.asn else None,
        "tls_version": result.tls_version,
        "domain": result.discovered_domain,
        "status": result.subnet_match_type,
        "details": result.subnet_match_details,
    }


def scan_record(result):
    observation = observation_record(result)
    checks = []
    if result.risk and result.risk.is_reality_candidate:
        checks.append({
            "domain": result.discovered_domain,
            "check": {"is_candidate": True, "real_ips": result.resolved_ips, "confidence": result.confidence},
        })
    return {
        "ip": result.ip, "port": result.port, "tls_version": result.tls_version,
        "checks": checks, "observation": observation,
    }


class RealityDatabase:
    """Manages SQLite storage and querying for detected Reality VPN nodes."""

    def __init__(self, db_path: str = DB_PATH_DEFAULT):
        self.db_path = db_path
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS vpn_servers (
                ip TEXT,
                port INTEGER,
                domain TEXT,
                tls_version TEXT,
                confidence TEXT,
                real_dns_ips TEXT,
                is_active INTEGER DEFAULT 1,
                hits INTEGER DEFAULT 1,
                last_status TEXT DEFAULT 'REALITY_ACTIVE',
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_checked TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                fixed_at TIMESTAMP,
                PRIMARY KEY (ip, port, domain)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS scan_hosts (
                ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                subnet TEXT NOT NULL,
                asn INTEGER,
                asn_org TEXT,
                domain TEXT,
                tls_version TEXT,
                status TEXT,
                details TEXT,
                observed_at TIMESTAMP NOT NULL,
                PRIMARY KEY (ip, port)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS ip_asn_metadata (
                ip TEXT PRIMARY KEY,
                asn INTEGER NOT NULL,
                asn_org TEXT,
                refreshed_at TIMESTAMP NOT NULL
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_vpn_ip ON vpn_servers(ip);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_vpn_active ON vpn_servers(is_active);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_vpn_domain ON vpn_servers(domain);")

        for col, ctype in [("last_status", "TEXT DEFAULT 'REALITY_ACTIVE'"), ("fixed_at", "TIMESTAMP")]:
            try:
                cur.execute(f"ALTER TABLE vpn_servers ADD COLUMN {col} {ctype}")
            except sqlite3.OperationalError:
                pass

        conn.commit()
        conn.close()

    def get_stats(self) -> Tuple[int, int]:
        """Returns (total_servers, active_servers)."""
        conn = self._get_connection()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(DISTINCT ip || ':' || port) FROM vpn_servers")
        row = cur.fetchone()
        total = row[0] if row else 0

        cur.execute("SELECT COUNT(DISTINCT ip || ':' || port) FROM vpn_servers WHERE is_active = 1")
        row = cur.fetchone()
        active = row[0] if row else 0

        conn.close()
        return total, active

    def save_vpn_batch(self, records: Iterable[dict]):
        """Persist new observations and retain compatibility with legacy records."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with closing(self._get_connection()) as conn, conn:
            for item in records:
                if "observation" in item:
                    self._write_observation(conn, item["observation"], now)
                for observation in item.get("checks", []):
                    check = observation.get("check", {})
                    if not (check.get("is_candidate") or check.get("is_vpn")):
                        continue
                    status = "REALITY_CANDIDATE" if check.get("is_candidate") else "REALITY_ACTIVE"
                    addresses = check.get("real_ips", [])
                    conn.execute("""
                        INSERT INTO vpn_servers
                        (ip, port, domain, tls_version, confidence, real_dns_ips, is_active, hits,
                         last_status, first_seen, last_seen, last_checked)
                        VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?)
                        ON CONFLICT(ip, port, domain) DO UPDATE SET
                            tls_version = excluded.tls_version, confidence = excluded.confidence,
                            real_dns_ips = excluded.real_dns_ips, is_active = 1, hits = vpn_servers.hits + 1,
                            last_status = excluded.last_status, last_seen = excluded.last_seen,
                            last_checked = excluded.last_checked, fixed_at = NULL
                    """, (
                        item["ip"], item["port"], observation["domain"], item["tls_version"],
                        check.get("confidence", "LOW"),
                        ",".join(addresses) if isinstance(addresses, list) else str(addresses),
                        status, now, now, now,
                    ))

    @staticmethod
    def _write_observation(conn, observation, now):
        conn.execute("""
            INSERT INTO scan_hosts (ip, port, subnet, asn, asn_org, domain, tls_version, status, details, observed_at)
            VALUES (:ip, :port, :subnet, :asn, :asn_org, :domain, :tls_version, :status, :details, :observed_at)
            ON CONFLICT(ip, port) DO UPDATE SET
                subnet = excluded.subnet,
                asn = COALESCE(excluded.asn, scan_hosts.asn),
                asn_org = CASE WHEN excluded.asn IS NULL THEN scan_hosts.asn_org ELSE excluded.asn_org END,
                domain = excluded.domain, tls_version = excluded.tls_version,
                status = excluded.status, details = excluded.details, observed_at = excluded.observed_at
        """, {**observation, "observed_at": now})

    def save_scan(self, results):
        self.save_vpn_batch(map(scan_record, results))

    def save_ip_asns(self, addresses):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with closing(self._get_connection()) as conn, conn:
            conn.executemany("""
                INSERT INTO ip_asn_metadata (ip, asn, asn_org, refreshed_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    asn = excluded.asn, asn_org = excluded.asn_org, refreshed_at = excluded.refreshed_at
            """, ((ip, asn, org, now) for ip, asn, org in addresses))

    def network_summary(self):
        with closing(self._get_connection()) as conn:
            rows = conn.execute("""
                WITH observations AS (
                    SELECT ip, port, subnet, asn, asn_org, domain, tls_version, status, details, observed_at
                    FROM scan_hosts
                    UNION ALL
                    SELECT v.ip, v.port, s.subnet, s.asn, s.asn_org, v.domain, v.tls_version, v.last_status, NULL, v.last_seen
                    FROM vpn_servers v
                    LEFT JOIN scan_hosts s ON s.ip = v.ip AND s.port = v.port
                    WHERE s.ip IS NULL OR v.domain IS NOT s.domain
                )
                SELECT o.ip, o.port, o.subnet, COALESCE(a.asn, o.asn) AS asn,
                    CASE WHEN a.asn IS NOT NULL THEN a.asn_org ELSE o.asn_org END AS asn_org,
                    o.domain, o.tls_version, o.status, o.details, o.observed_at, a.refreshed_at AS asn_refreshed_at
                FROM observations o
                LEFT JOIN ip_asn_metadata a ON a.ip = o.ip
                ORDER BY o.ip, o.port, o.domain
            """)
            groups = {}
            for row in rows:
                subnet = row["subnet"] or ASNResolver.get_subnet_24(row["ip"])
                key = (subnet, row["asn"])
                group = groups.setdefault(key, {
                    "subnet": subnet, "asn": row["asn"], "asn_org": row["asn_org"], "hosts": [],
                })
                if not group["asn_org"] and row["asn_org"]:
                    group["asn_org"] = row["asn_org"]
                group["hosts"].append(dict(row))
        for group in groups.values():
            group["address_count"] = len({host["ip"] for host in group["hosts"]})
        return sorted(groups.values(), key=lambda group: (-group["address_count"], group["subnet"], group["asn"] or 0))

    def query_servers(
        self,
        page: int = 1,
        page_size: int = 50,
        search: str = "",
        status_filter: str = "ALL"
    ) -> Dict:
        """Paginated search for saved Reality VPN servers."""
        conn = self._get_connection()
        cur = conn.cursor()

        query_conditions = []
        params = []

        if status_filter == "ACTIVE":
            query_conditions.append("is_active = 1")
        elif status_filter == "OFFLINE":
            query_conditions.append("is_active = 0 AND (last_status = 'OFFLINE' OR last_status IS NULL)")
        elif status_filter == "FIXED":
            query_conditions.append("last_status = 'FIXED_LEGIT'")
        elif status_filter == "CDN":
            query_conditions.append("last_status = 'CDN_NODE'")

        if search:
            s_wild = f"%{search.strip().lower()}%"
            query_conditions.append("(LOWER(ip) LIKE ? OR LOWER(domain) LIKE ? OR LOWER(real_dns_ips) LIKE ?)")
            params.extend([s_wild, s_wild, s_wild])

        where_clause = ""
        if query_conditions:
            where_clause = "WHERE " + " AND ".join(query_conditions)

        # Count total
        count_sql = f"SELECT COUNT(*) FROM vpn_servers {where_clause}"
        cur.execute(count_sql, params)
        total_items = cur.fetchone()[0]

        # Fetch records
        offset = max(0, (page - 1) * page_size)
        data_sql = f"""
            SELECT ip, port, domain, tls_version, confidence, real_dns_ips, is_active, hits, last_status, first_seen, last_seen, last_checked, fixed_at
            FROM vpn_servers
            {where_clause}
            ORDER BY hits DESC, last_seen DESC
            LIMIT ? OFFSET ?
        """
        cur.execute(data_sql, params + [page_size, offset])
        rows = [dict(r) for r in cur.fetchall()]

        conn.close()
        return {
            "total": total_items,
            "total_matching": total_items,
            "page": page,
            "page_size": page_size,
            "pages": (total_items + page_size - 1) // page_size if total_items > 0 else 1,
            "total_pages": (total_items + page_size - 1) // page_size if total_items > 0 else 1,
            "servers": rows,
        }

    def get_detailed_stats(self) -> Dict:
        """Returns comprehensive breakdown of the Reality database."""
        conn = self._get_connection()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM vpn_servers")
        total_rows = cur.fetchone()[0]

        cur.execute("SELECT COUNT(DISTINCT ip || ':' || port) FROM vpn_servers")
        total_hosts = cur.fetchone()[0]

        cur.execute("SELECT COUNT(DISTINCT ip || ':' || port) FROM vpn_servers WHERE is_active = 1")
        active_hosts = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM vpn_servers WHERE is_active = 0 AND (last_status = 'OFFLINE' OR last_status IS NULL)")
        offline_count = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM vpn_servers WHERE last_status = 'FIXED_LEGIT'")
        fixed_count = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM vpn_servers WHERE last_status = 'CDN_NODE'")
        cdn_count = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM vpn_servers WHERE last_status = 'CHANGED_SNI'")
        changed_sni = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM (SELECT ip FROM scan_hosts UNION SELECT ip FROM vpn_servers)")
        saved_addresses = cur.fetchone()[0]

        conn.close()
        return {
            "total_rows": total_rows,
            "saved_addresses": saved_addresses,
            "total_hosts": total_hosts,
            "active_hosts": active_hosts,
            "offline_hosts": offline_count,
            "fixed_hosts": fixed_count,
            "cdn_hosts": cdn_count,
            "changed_sni_hosts": changed_sni,
        }

    def get_all_for_audit(self) -> List[sqlite3.Row]:
        """Fetch distinct hosts for running the check-fixed audit."""
        conn = self._get_connection()
        cur = conn.cursor()
        cur.execute("SELECT DISTINCT ip, port, domain, tls_version, hits, first_seen FROM vpn_servers")
        rows = cur.fetchall()
        conn.close()
        return rows

    def export_active_vpn_lines(self) -> List[str]:
        """Export active Reality servers formatted for firewalls and text files."""
        conn = self._get_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT ip, port, domain, tls_version, confidence, hits, last_status, real_dns_ips, last_seen 
            FROM vpn_servers 
            WHERE is_active = 1
            ORDER BY hits DESC
        """)
        rows = cur.fetchall()
        conn.close()
        lines = []
        for r in rows:
            lines.append(f"{r['ip']}:{r['port']}\t{r['domain']}\t{r['tls_version']}\t[Hits:{r['hits']}]\t[{r['last_status']}]\t(DNS: {r['real_dns_ips']})\tSeen: {r['last_seen']}")
        return lines

    def update_host_audit_status(
        self,
        ip: str,
        port: int,
        domain: str,
        status: str,
        is_active: bool,
        hits_inc: int = 0,
        observation: Optional[dict] = None,
    ):
        """Update host status following check-fixed audit verification."""
        conn = self._get_connection()
        cur = conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if status == "INCONCLUSIVE":
            cur.execute("""
                UPDATE vpn_servers SET last_checked = ? WHERE ip = ? AND port = ? AND domain = ?
            """, (now_str, ip, port, domain))
        elif status == "OFFLINE":
            cur.execute("""
                UPDATE vpn_servers 
                SET is_active = 0, last_status = 'OFFLINE', last_checked = ?
                WHERE ip = ? AND port = ? AND domain = ?
            """, (now_str, ip, port, domain))
        elif status == "CDN_NODE":
            cur.execute("""
                UPDATE vpn_servers 
                SET is_active = 0, last_status = 'CDN_NODE', last_checked = ?, fixed_at = ?
                WHERE ip = ? AND port = ? AND domain = ?
            """, (now_str, now_str, ip, port, domain))
        elif status == "FIXED_LEGIT":
            cur.execute("""
                UPDATE vpn_servers 
                SET is_active = 0, last_status = 'FIXED_LEGIT', last_checked = ?, fixed_at = ?
                WHERE ip = ? AND port = ? AND domain = ?
            """, (now_str, now_str, ip, port, domain))
        elif status in ("REALITY_ACTIVE", "REALITY_CANDIDATE"):
            cur.execute("""
                UPDATE vpn_servers 
                SET is_active = 1, hits = hits + ?, last_status = ?, last_seen = ?, last_checked = ?
                WHERE ip = ? AND port = ? AND domain = ?
            """, (hits_inc, status, now_str, now_str, ip, port, domain))
        elif status == "CHANGED_SNI":
            cur.execute("""
                UPDATE vpn_servers 
                SET is_active = 1, last_status = 'CHANGED_SNI', last_seen = ?, last_checked = ?
                WHERE ip = ? AND port = ? AND domain = ?
            """, (now_str, now_str, ip, port, domain))

        if observation and observation["asn"] is not None:
            updated = cur.execute("""
                UPDATE scan_hosts SET asn = ?, asn_org = ? WHERE ip = ? AND port = ?
            """, (observation["asn"], observation["asn_org"], ip, port))
            if not updated.rowcount:
                self._write_observation(conn, observation, now_str)
        conn.commit()
        conn.close()

    def purge_inactive(self) -> int:
        """Deletes inactive servers from the database."""
        conn = self._get_connection()
        cur = conn.cursor()
        cur.execute("DELETE FROM vpn_servers WHERE is_active = 0")
        deleted = cur.rowcount
        conn.commit()
        conn.close()
        return deleted

