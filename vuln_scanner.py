#!/usr/bin/env python3
"""
vuln_scanner.py — Professional-grade Python vulnerability scanner.

Combines port scanning (Nmap / raw sockets) with NVD CVE lookups,
a risk scoring engine, and multi-format report generation.

Usage examples:
    python vuln_scanner.py --target 192.168.1.10
    python vuln_scanner.py --target myhost.local --ports 1-65535 --format all
    python vuln_scanner.py --target 10.0.0.5 --no-nmap --severity-filter HIGH
    python vuln_scanner.py --target 192.168.1.10 --compare reports/prev.json

Requirements:
    pip install requests python-nmap
    brew install nmap   (macOS)  |  sudo apt install nmap  (Linux)

WARNING: Only scan systems you own or have explicit written permission to test.
"""

import argparse
import json
import logging
import sys
from datetime import datetime
from pathlib import Path

import config
from scanner import CVELookup, PortScanner, ReportGenerator, RiskEngine


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

def setup_logging(verbose: bool = False) -> None:
    """Configure root logger with timestamps."""
    level = logging.DEBUG if verbose else logging.INFO
    fmt   = "%(asctime)s  %(levelname)-7s  %(message)s"
    datefmt = "%H:%M:%S"
    logging.basicConfig(level=level, format=fmt, datefmt=datefmt,
                        handlers=[logging.StreamHandler(sys.stdout)])


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def validate_target(target: str) -> str:
    """Validate / normalise target — raise SystemExit on bad input."""
    import socket
    target = target.strip()
    if not target:
        sys.exit("[-] Error: --target cannot be empty.")
    try:
        socket.gethostbyname(target)
    except socket.gaierror:
        sys.exit(f"[-] Error: Cannot resolve host '{target}'. Check the address and network.")
    return target


def validate_port_range(port_range: str) -> str:
    """Validate port range string like '1-1024'."""
    parts = port_range.split("-")
    if len(parts) != 2:
        sys.exit(f"[-] Error: Invalid port range '{port_range}'. Use format: start-end (e.g. 1-1024).")
    try:
        start, end = int(parts[0]), int(parts[1])
    except ValueError:
        sys.exit(f"[-] Error: Port range must contain integers, got '{port_range}'.")
    if not (1 <= start <= 65535 and 1 <= end <= 65535):
        sys.exit("[-] Error: Port numbers must be in range 1-65535.")
    if start > end:
        sys.exit(f"[-] Error: Start port {start} is greater than end port {end}.")
    return port_range


# ---------------------------------------------------------------------------
# Core scan orchestration
# ---------------------------------------------------------------------------

def run_scan(args: argparse.Namespace) -> "ScanResult":  # noqa: F821
    """Execute the full scan pipeline and return a ScanResult."""
    logger = logging.getLogger(__name__)
    scan_date = datetime.now().isoformat(timespec="seconds")

    # 1 ─ Port scanning
    logger.info("Phase 1/3 — Port scanning (%s)", args.target)
    port_scanner = PortScanner(use_nmap=not args.no_nmap)
    open_ports = port_scanner.scan(args.target, args.ports)

    if not open_ports:
        logger.warning("No open ports found on %s. Exiting.", args.target)
        from scanner.risk_engine import ScanResult
        return ScanResult(
            target=args.target,
            scan_date=scan_date,
            open_ports=[],
            findings=[],
        )

    # 2 ─ CVE lookup
    logger.info("Phase 2/3 — CVE lookup for %d service(s)", len(open_ports))
    api_key = args.api_key or config.NVD_API_KEY
    cve_lookup = CVELookup(api_key=api_key)

    all_findings = []
    seen_services: set[str] = set()

    for port_info in open_ports:
        service_kw = port_info.get("service", "")
        if not service_kw or service_kw in seen_services:
            continue
        seen_services.add(service_kw)

        logger.info("  Looking up CVEs for: %s (port %s)", service_kw, port_info["port"])
        cves = cve_lookup.search(
            service_kw,
            severity=args.severity_filter,
            max_results=config.NVD_MAX_RESULTS,
        )

        for cve in cves:
            cve.service = service_kw
            cve.port    = port_info["port"]
            all_findings.append(cve)

        logger.info("    → %d CVE(s) found", len(cves))

    # 3 ─ Risk assessment
    logger.info("Phase 3/3 — Risk assessment")
    risk_engine = RiskEngine(top_n=10)
    result = risk_engine.evaluate(args.target, scan_date, open_ports, all_findings)

    return result


# ---------------------------------------------------------------------------
# Compare / diff mode
# ---------------------------------------------------------------------------

def run_compare(new_result, compare_path: str) -> None:
    """Load a previous JSON report and diff against the current results."""
    logger = logging.getLogger(__name__)
    path = Path(compare_path)

    if not path.exists():
        logger.error("Compare file not found: %s", compare_path)
        return

    try:
        old_data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        logger.error("Cannot read compare file: %s", exc)
        return

    # Reconstruct a minimal ScanResult from the old JSON
    from scanner.cve_lookup import CVEResult
    from scanner.risk_engine import RiskEngine, ScanResult

    old_findings = [
        CVEResult(
            cve_id=f["cve_id"],
            description=f.get("description", ""),
            base_score=f.get("base_score"),
            severity=f.get("severity"),
            published=f.get("published", ""),
            service=f.get("service", ""),
            port=f.get("port", 0),
        )
        for f in old_data.get("findings", [])
    ]
    old_result = ScanResult(
        target=old_data.get("target", "unknown"),
        scan_date=old_data.get("scan_date", ""),
        findings=old_findings,
    )

    diff = RiskEngine.diff(old_result, new_result)
    RiskEngine.print_diff(diff)


# ---------------------------------------------------------------------------
# CLI argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln_scanner",
        description="Python vulnerability scanner — port scan + NVD CVE lookup",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python vuln_scanner.py --target 192.168.1.10
  python vuln_scanner.py --target host.local --ports 22-443 --format csv,html
  python vuln_scanner.py --target 10.0.0.5 --no-nmap --severity-filter HIGH
  python vuln_scanner.py --target 192.168.1.10 --compare reports/prev.json

Scan only systems you own or have written permission to test.
""",
    )

    parser.add_argument(
        "--target", "-t",
        help="Target IP address or hostname (required)",
    )
    parser.add_argument(
        "--ports", "-p",
        default=config.DEFAULT_PORT_RANGE,
        metavar="RANGE",
        help=f"Port range to scan (default: {config.DEFAULT_PORT_RANGE})",
    )
    parser.add_argument(
        "--no-nmap",
        action="store_true",
        help="Use raw socket scanner instead of Nmap",
    )
    parser.add_argument(
        "--severity-filter", "-s",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        metavar="LEVEL",
        help="Only return CVEs at or above this severity (LOW/MEDIUM/HIGH/CRITICAL)",
    )
    parser.add_argument(
        "--api-key", "-k",
        metavar="KEY",
        help="NVD API key — raises rate limit from 5 to 50 req/30 s",
    )
    parser.add_argument(
        "--output-dir", "-o",
        default=config.DEFAULT_OUTPUT_DIR,
        metavar="DIR",
        help=f"Directory for saved reports (default: {config.DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--format", "-f",
        default="csv,html",
        metavar="FMT",
        help=(
            "Comma-separated list of output formats: csv, html, json, all "
            "(default: csv,html)"
        ),
    )
    parser.add_argument(
        "--compare",
        metavar="PREV_JSON",
        help="Path to a previous JSON report — show diff of new vs. resolved CVEs",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable debug-level logging",
    )

    return parser


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    setup_logging(args.verbose)
    logger = logging.getLogger(__name__)

    # ── Interactive target prompt if not provided ──────────────────────
    if not args.target:
        try:
            args.target = input("Enter target IP or hostname: ").strip()
        except (EOFError, KeyboardInterrupt):
            sys.exit("\n[-] Aborted.")

    # ── Validate inputs ────────────────────────────────────────────────
    args.target = validate_target(args.target)
    args.ports  = validate_port_range(args.ports)

    # ── Resolve output formats ─────────────────────────────────────────
    fmt_input = args.format.lower()
    if fmt_input == "all":
        formats = ["csv", "html", "json"]
    else:
        formats = [f.strip() for f in fmt_input.split(",")]
        unknown = set(formats) - {"csv", "html", "json"}
        if unknown:
            sys.exit(f"[-] Unknown format(s): {', '.join(unknown)}. Use csv, html, json, or all.")

    # ── Banner ─────────────────────────────────────────────────────────
    print("\n" + "=" * 60)
    print("  VULNERABILITY SCANNER")
    print(f"  Target  : {args.target}")
    print(f"  Ports   : {args.ports}")
    print(f"  Scanner : {'Socket (no Nmap)' if args.no_nmap else 'Nmap (-sV -T4)'}")
    print(f"  Filter  : {args.severity_filter or 'None (all severities)'}")
    print(f"  Formats : {', '.join(formats).upper()}")
    print("=" * 60 + "\n")

    # ── Run scan ───────────────────────────────────────────────────────
    try:
        result = run_scan(args)
    except KeyboardInterrupt:
        sys.exit("\n[-] Scan interrupted by user.")

    # ── Risk summary + top 10 ─────────────────────────────────────────
    risk_engine = RiskEngine(top_n=10)
    risk_engine.print_summary(result)
    risk_engine.print_top10(result)

    # ── Generate reports ───────────────────────────────────────────────
    if result.findings or result.open_ports:
        gen = ReportGenerator(output_dir=args.output_dir)
        saved = gen.save_all(result, formats=formats)
        logger.info("Reports: %s", saved)
    else:
        logger.info("No findings — skipping report generation.")

    # ── Comparison diff ────────────────────────────────────────────────
    if args.compare:
        logger.info("Running comparison against: %s", args.compare)
        run_compare(result, args.compare)

    print("\n[✓] Scan complete.\n")


if __name__ == "__main__":
    main()
