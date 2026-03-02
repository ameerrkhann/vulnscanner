"""
scanner — Vulnerability scanner package.

Modules:
    port_scanner      — TCP port scanning (Nmap + raw socket fallback)
    cve_lookup        — NVD API v2 CVE queries
    risk_engine       — Risk scoring, ranking, and diff
    report_generator  — CSV / HTML / JSON report generation
"""

from scanner.cve_lookup import CVELookup, CVEResult
from scanner.port_scanner import PortScanner
from scanner.report_generator import ReportGenerator
from scanner.risk_engine import RiskEngine, ScanResult

__all__ = [
    "PortScanner",
    "CVELookup",
    "CVEResult",
    "RiskEngine",
    "ScanResult",
    "ReportGenerator",
]
