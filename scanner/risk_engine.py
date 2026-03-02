"""
scanner/risk_engine.py — Risk scoring engine.

Takes raw CVE findings and calculates:
    - An overall numeric risk score for the target
    - A risk category: LOW / MEDIUM / HIGH / CRITICAL
    - A sorted, deduplicated list of findings (worst first)
    - A top-N summary for terminal display
    - A diff between two scan result sets (new vs. resolved findings)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scanner.cve_lookup import CVEResult

logger = logging.getLogger(__name__)

# Score weights per severity level
SEVERITY_WEIGHTS: dict[str | None, float] = {
    "CRITICAL": 10.0,
    "HIGH":     7.0,
    "MEDIUM":   4.0,
    "LOW":      1.0,
    None:       0.5,
}

# Overall risk thresholds (cumulative weighted score)
RISK_THRESHOLDS = [
    (40.0,  "CRITICAL"),
    (20.0,  "HIGH"),
    (8.0,   "MEDIUM"),
    (0.0,   "LOW"),
]


@dataclass
class ScanResult:
    """Aggregated result of a full vulnerability scan."""

    target:         str
    scan_date:      str                        # ISO-8601 datetime string
    open_ports:     list[dict] = field(default_factory=list)
    findings:       list["CVEResult"] = field(default_factory=list)
    risk_score:     float = 0.0
    risk_category:  str = "LOW"
    top_findings:   list["CVEResult"] = field(default_factory=list)

    # convenience counters
    @property
    def total_open_ports(self) -> int:
        return len(self.open_ports)

    @property
    def total_cves(self) -> int:
        return len(self.findings)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        for f in self.findings:
            key = f.severity if f.severity in counts else "UNKNOWN"
            counts[key] += 1
        return counts


class RiskEngine:
    """Calculate overall risk for a target based on its CVE findings.

    Usage:
        engine  = RiskEngine()
        result  = engine.evaluate(target, scan_date, open_ports, all_cves)
        print(result.risk_category)   # e.g. "HIGH"
        engine.print_top10(result)
    """

    def __init__(self, top_n: int = 10):
        self.top_n = top_n

    def evaluate(
        self,
        target: str,
        scan_date: str,
        open_ports: list[dict],
        findings: list["CVEResult"],
    ) -> ScanResult:
        """Build a ScanResult with risk scoring and sorted findings.

        Args:
            target:     Hostname / IP that was scanned.
            scan_date:  ISO-8601 string of when the scan ran.
            open_ports: Raw port dicts from PortScanner.
            findings:   All CVEResult objects collected across all ports.

        Returns:
            A populated ScanResult.
        """
        # Deduplicate by CVE ID (keep highest score per ID)
        seen: dict[str, "CVEResult"] = {}
        for f in findings:
            if f.cve_id not in seen or (f.base_score or 0) > (seen[f.cve_id].base_score or 0):
                seen[f.cve_id] = f
        deduped = list(seen.values())

        # Sort: severity weight DESC, then base score DESC
        deduped.sort(
            key=lambda c: (SEVERITY_WEIGHTS.get(c.severity, 0), c.base_score or 0),
            reverse=True,
        )

        # Cumulative risk score
        risk_score = self._calculate_score(deduped)
        risk_category = self._categorise(risk_score)

        result = ScanResult(
            target=target,
            scan_date=scan_date,
            open_ports=open_ports,
            findings=deduped,
            risk_score=round(risk_score, 2),
            risk_category=risk_category,
            top_findings=deduped[: self.top_n],
        )

        logger.info(
            "Risk assessment complete — score=%.1f category=%s findings=%d",
            risk_score, risk_category, len(deduped),
        )
        return result

    # ------------------------------------------------------------------
    # Terminal output
    # ------------------------------------------------------------------

    def print_top10(self, result: ScanResult) -> None:
        """Print the top-N most critical findings to the terminal."""
        n = min(self.top_n, len(result.findings))
        if n == 0:
            print("\n[*] No CVE findings to display.")
            return

        header = f"  TOP {n} CRITICAL FINDINGS — {result.target}  "
        print("\n" + "=" * (len(header) + 4))
        print(f"  {header}")
        print("=" * (len(header) + 4))

        for i, cve in enumerate(result.top_findings, 1):
            score_str = f"{cve.base_score:.1f}" if cve.base_score is not None else "N/A"
            sev_str   = cve.severity or "UNKNOWN"
            port_str  = f"port {cve.port}" if cve.port else ""
            svc_str   = f"[{cve.service}]" if cve.service else ""
            desc_short = cve.description[:100] + "..." if len(cve.description) > 100 else cve.description

            print(
                f"  {i:>2}. {cve.cve_id:<18}  {sev_str:<8}  {score_str:<5}  "
                f"{port_str:<10}  {svc_str}"
            )
            print(f"      {desc_short}")
        print()

    def print_summary(self, result: ScanResult) -> None:
        """Print a one-line risk summary."""
        counts = result.severity_counts
        print(
            f"\n[RISK]  {result.risk_category}  (score: {result.risk_score})  |  "
            f"Ports: {result.total_open_ports}  |  "
            f"CVEs: {result.total_cves}  "
            f"(C:{counts['CRITICAL']} H:{counts['HIGH']} "
            f"M:{counts['MEDIUM']} L:{counts['LOW']})"
        )

    # ------------------------------------------------------------------
    # Diff / comparison
    # ------------------------------------------------------------------

    @staticmethod
    def diff(
        old: ScanResult, new: ScanResult
    ) -> dict[str, list["CVEResult"]]:
        """Compare two ScanResults and return new and resolved CVEs.

        Args:
            old: Previous scan result.
            new: Current scan result.

        Returns:
            Dict with keys:
                "new"      — CVEs in new but not in old
                "resolved" — CVEs in old but not in new
                "common"   — CVEs in both scans
        """
        old_ids = {f.cve_id for f in old.findings}
        new_ids = {f.cve_id for f in new.findings}

        old_map = {f.cve_id: f for f in old.findings}
        new_map = {f.cve_id: f for f in new.findings}

        return {
            "new":      [new_map[i] for i in new_ids - old_ids],
            "resolved": [old_map[i] for i in old_ids - new_ids],
            "common":   [new_map[i] for i in new_ids & old_ids],
        }

    @staticmethod
    def print_diff(diff_result: dict[str, list["CVEResult"]]) -> None:
        """Pretty-print a diff result to the terminal."""
        new      = diff_result["new"]
        resolved = diff_result["resolved"]
        common   = diff_result["common"]

        print("\n" + "=" * 55)
        print("  SCAN COMPARISON (delta since last scan)")
        print("=" * 55)
        print(f"  New vulnerabilities   : {len(new)}")
        print(f"  Resolved since last   : {len(resolved)}")
        print(f"  Persisting            : {len(common)}")

        if new:
            print("\n  [+] NEW:")
            for c in sorted(new, key=lambda x: x.base_score or 0, reverse=True):
                print(f"      {c.cve_id}  {c.severity or 'N/A'}  ({c.base_score})")

        if resolved:
            print("\n  [-] RESOLVED:")
            for c in sorted(resolved, key=lambda x: x.base_score or 0, reverse=True):
                print(f"      {c.cve_id}  {c.severity or 'N/A'}  ({c.base_score})")
        print()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _calculate_score(findings: list["CVEResult"]) -> float:
        """Sum weighted severity contributions.

        Higher-severity findings contribute more than lower ones,
        with diminishing returns after 10 findings of the same severity.
        """
        score = 0.0
        severity_count: dict[str | None, int] = {}

        for f in findings:
            w = SEVERITY_WEIGHTS.get(f.severity, 0.5)
            count = severity_count.get(f.severity, 0)
            # Diminishing returns after the 10th finding of a severity
            multiplier = max(0.1, 1.0 - count * 0.08) if count < 10 else 0.1
            score += w * multiplier
            severity_count[f.severity] = count + 1

        return score

    @staticmethod
    def _categorise(score: float) -> str:
        for threshold, category in RISK_THRESHOLDS:
            if score >= threshold:
                return category
        return "LOW"
