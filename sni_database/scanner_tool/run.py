"""Single-command CLI runner for harvesting, auditing, enriching, and exporting the VLESS-Reality SNI database."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from enricher import enrich_and_export
from harvester import harvest_all


def ensure_scanner_binary(tool_dir: Path, rebuild: bool = False) -> Path:
    exe_name = "sni_audit.exe" if os.name == "nt" else "sni_audit"
    bin_path = tool_dir / exe_name
    src_path = tool_dir / "scanner.go"

    needs_build = rebuild or not bin_path.exists()
    if not needs_build and src_path.exists():
        needs_build = src_path.stat().st_mtime > bin_path.stat().st_mtime

    if needs_build:
        print(f"[run] Building Go scanner -> {bin_path} ...")
        res = subprocess.run(
            ["go", "build", "-o", str(bin_path), "scanner.go"],
            cwd=str(tool_dir),
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"go build failed with exit code {res.returncode}")
    return bin_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Harvest, TLS-audit, and export a verified VLESS-Reality SNI database."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=_THIS_DIR.parent,
        help="Output directory for sni_verified_full.json, sni_direct_gold.txt, by_country/",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=_THIS_DIR / "cache",
        help="Cache directory for downloaded domain rankings and GeoIP/ASN TSVs",
    )
    parser.add_argument("--limit", type=int, default=48_000, help="Max candidate domains to harvest and scan")
    parser.add_argument("--concurrency", type=int, default=48, help="Concurrent Go scanner workers")
    parser.add_argument("--syn-rate", type=int, default=35, help="Max TCP SYN rate per second (0 = unlimited)")
    parser.add_argument("--timeout", default="3000ms", help="TCP+TLS handshake timeout (Go duration)")
    parser.add_argument("--dns-timeout", default="2000ms", help="DNS lookup timeout (Go duration)")
    parser.add_argument("--http-timeout", default="2200ms", help="HTTP/2 request timeout (Go duration)")
    parser.add_argument("--quic-timeout", default="220ms", help="UDP QUIC probe timeout (Go duration)")
    parser.add_argument("--refresh-sources", action="store_true", help="Re-download all domain & GeoIP sources")
    parser.add_argument("--skip-harvest", action="store_true", help="Reuse existing cache/candidates.jsonl")
    parser.add_argument("--skip-scan", action="store_true", help="Reuse existing cache/verified.jsonl")
    parser.add_argument("--double-check", action="store_true", help="Run 2nd TLS stability probe on every passing domain")
    parser.add_argument("--rebuild", action="store_true", help="Force rebuild of Go scanner binary")
    parser.add_argument(
        "--input-file",
        type=Path,
        default=None,
        help="Optional custom domain list (.txt or .jsonl) instead of full harvest",
    )
    args = parser.parse_args()

    args.cache_dir.mkdir(parents=True, exist_ok=True)
    candidates_path = args.cache_dir / "candidates.jsonl"
    verified_path = args.cache_dir / "verified.jsonl"

    total_harvested: int | None = None

    if args.input_file is not None:
        candidates_path = args.input_file
        with candidates_path.open("r", encoding="utf-8", errors="replace") as f:
            total_harvested = sum(1 for ln in f if ln.strip() and not ln.lstrip().startswith("#"))
    elif not args.skip_harvest or not candidates_path.exists():
        print("[run] Stage 1: Harvesting foreign & infrastructure SNI candidates...")
        candidates, source_counts = harvest_all(
            cache_dir=args.cache_dir,
            refresh=args.refresh_sources,
            target_limit=args.limit,
        )
        with candidates_path.open("w", encoding="utf-8") as f:
            for item in candidates:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")
        total_harvested = len(candidates)
        print(f"[run] Harvested {total_harvested} unique candidates -> {candidates_path}")
        print(f"[run] Sources: {json.dumps(source_counts, ensure_ascii=False)}")
    else:
        with candidates_path.open("r", encoding="utf-8", errors="replace") as f:
            total_harvested = sum(1 for ln in f if ln.strip())
        print(f"[run] Reusing cached candidates ({total_harvested}): {candidates_path}")

    if not args.skip_scan or not verified_path.exists():
        print("[run] Stage 2: Running Reality TLS 1.3 + X25519 + ALPN h2 + HTTP/2 + QUIC audit...")
        bin_path = ensure_scanner_binary(_THIS_DIR, rebuild=args.rebuild)
        cmd = [
            str(bin_path),
            "-input", str(candidates_path),
            "-output", str(verified_path),
            "-concurrency", str(args.concurrency),
            "-syn-rate", str(args.syn_rate),
            "-timeout", str(args.timeout),
            "-dns-timeout", str(args.dns_timeout),
            "-http-timeout", str(args.http_timeout),
            "-quic-timeout", str(args.quic_timeout),
            f"-double-check={'true' if args.double_check else 'false'}",
        ]
        res = subprocess.run(cmd, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"scanner failed with exit code {res.returncode}")
    else:
        print(f"[run] Reusing cached scan output: {verified_path}")

    stability_files = [
        p for p in (
            args.cache_dir / "gold_recheck.jsonl",
            args.cache_dir / "gold_rem_out.jsonl",
        )
        if p.exists()
    ]
    print("[run] Stage 3: Enriching GeoIP/ASN, classifying Direct vs CDN, and exporting artifacts...")
    summary = enrich_and_export(
        verified_jsonl=verified_path,
        out_dir=args.out_dir,
        cache_dir=args.cache_dir,
        refresh_geo=args.refresh_sources,
        total_harvested=total_harvested,
        stability_files=stability_files or None,
    )

    print("\n=== SNI Database Summary ===")
    print(f"Total Harvested : {summary.get('total_harvested')}")
    print(f"Total Verified  : {summary.get('total_verified')}")
    print(f"Direct (Gold)   : {summary.get('direct_count')} ({summary.get('direct_gold_count')} in sni_direct_gold.txt)")
    print(f"Shared CDN      : {summary.get('cdn_count')}")
    print(f"OCSP Stapling   : {summary.get('ocsp_stapling_count')}")
    print(f"HTTP/3 (QUIC)   : {summary.get('http3_quic_count')}")
    print(f"Countries       : {summary.get('countries_total')}")
    print("\nTop-10 Countries:")
    for item in summary.get("top_10_countries", []):
        print(f"  {item['country_code']}: {item['count']}")
    print("\nTop-10 ASNs:")
    for item in summary.get("top_10_asns", []):
        print(f"  AS{item['asn']} ({item['org']}): {item['count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
