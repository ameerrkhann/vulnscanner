"""
scanner/report_generator.py — Report generation in CSV, HTML, and JSON.

Provides:
    ReportGenerator — generates all report formats from a ScanResult
"""

from __future__ import annotations

import csv
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scanner.risk_engine import ScanResult

logger = logging.getLogger(__name__)

# Severity → hex colour used in HTML report
SEVERITY_COLORS: dict[str | None, str] = {
    "CRITICAL": "#d32f2f",
    "HIGH":     "#f57c00",
    "MEDIUM":   "#f9a825",
    "LOW":      "#388e3c",
    None:       "#757575",
}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", None]


class ReportGenerator:
    """Generate CSV, HTML, and JSON reports from a ScanResult.

    Usage:
        gen = ReportGenerator(output_dir="reports")
        gen.save_all(result)                 # saves CSV + HTML + JSON
        gen.save_csv(result)
        gen.save_html(result)
        gen.save_json(result)
    """

    def __init__(self, output_dir: str = "reports", max_desc_len: int = 200):
        self.output_dir  = Path(output_dir)
        self.max_desc    = max_desc_len
        self.output_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Public: save all formats at once
    # ------------------------------------------------------------------

    def save_all(
        self,
        result: "ScanResult",
        formats: list[str] | None = None,
        base_name: str | None = None,
    ) -> dict[str, str]:
        """Save reports in the requested formats.

        Args:
            result:   ScanResult to report on.
            formats:  List of format strings: 'csv', 'html', 'json'.
                      Defaults to all three.
            base_name: Stem for all filenames. Auto-generated if None.

        Returns:
            Dict mapping format name → file path string.
        """
        if formats is None:
            formats = ["csv", "html", "json"]

        if base_name is None:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_target = result.target.replace(".", "_").replace(":", "_")
            base_name = f"vuln_report_{safe_target}_{ts}"

        saved: dict[str, str] = {}
        if "csv"  in formats:
            saved["csv"]  = self.save_csv(result,  f"{base_name}.csv")
        if "html" in formats:
            saved["html"] = self.save_html(result, f"{base_name}.html")
        if "json" in formats:
            saved["json"] = self.save_json(result, f"{base_name}.json")
        return saved

    # ------------------------------------------------------------------
    # CSV
    # ------------------------------------------------------------------

    def save_csv(self, result: "ScanResult", filename: str | None = None) -> str:
        """Write findings to a CSV file."""
        if filename is None:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"vuln_report_{ts}.csv"

        path = self.output_dir / filename
        fieldnames = [
            "host", "port", "service", "cve_id",
            "severity", "score", "published", "description",
        ]

        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for finding in result.findings:
                desc = finding.description
                if len(desc) > self.max_desc:
                    desc = desc[:self.max_desc] + "..."
                writer.writerow({
                    "host":        result.target,
                    "port":        finding.port,
                    "service":     finding.service,
                    "cve_id":      finding.cve_id,
                    "severity":    finding.severity or "UNKNOWN",
                    "score":       finding.base_score or "",
                    "published":   finding.published,
                    "description": desc,
                })

        logger.info("[+] CSV  report saved: %s", path)
        print(f"[+] CSV  report saved: {path}")
        return str(path)

    # ------------------------------------------------------------------
    # JSON
    # ------------------------------------------------------------------

    def save_json(self, result: "ScanResult", filename: str | None = None) -> str:
        """Write full scan results to a JSON file."""
        if filename is None:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"vuln_report_{ts}.json"

        path = self.output_dir / filename
        data = {
            "target":         result.target,
            "scan_date":      result.scan_date,
            "risk_score":     result.risk_score,
            "risk_category":  result.risk_category,
            "total_ports":    result.total_open_ports,
            "total_cves":     result.total_cves,
            "severity_counts": result.severity_counts,
            "open_ports": [
                {k: v for k, v in p.items() if k != "banner"}
                for p in result.open_ports
            ],
            "findings": [
                {
                    "cve_id":      f.cve_id,
                    "service":     f.service,
                    "port":        f.port,
                    "severity":    f.severity,
                    "base_score":  f.base_score,
                    "published":   f.published,
                    "description": f.description,
                    "references":  f.references,
                }
                for f in result.findings
            ],
        }

        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        logger.info("[+] JSON report saved: %s", path)
        print(f"[+] JSON report saved: {path}")
        return str(path)

    # ------------------------------------------------------------------
    # HTML
    # ------------------------------------------------------------------

    def save_html(self, result: "ScanResult", filename: str | None = None) -> str:
        """Write a styled HTML vulnerability report."""
        if filename is None:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"vuln_report_{ts}.html"

        path = self.output_dir / filename
        html = self._build_html(result)
        path.write_text(html, encoding="utf-8")
        logger.info("[+] HTML report saved: %s", path)
        print(f"[+] HTML report saved: {path}")
        return str(path)

    # ------------------------------------------------------------------
    # HTML builder (private)
    # ------------------------------------------------------------------

    def _build_html(self, result: "ScanResult") -> str:
        counts = result.severity_counts
        risk_color = SEVERITY_COLORS.get(result.risk_category, "#757575")

        # --- Summary cards ---
        summary_cards = f"""
        <div class="cards">
          <div class="card"><div class="card-val">{result.target}</div>
            <div class="card-lbl">Target</div></div>
          <div class="card"><div class="card-val">{result.scan_date[:10]}</div>
            <div class="card-lbl">Scan Date</div></div>
          <div class="card"><div class="card-val">{result.total_open_ports}</div>
            <div class="card-lbl">Open Ports</div></div>
          <div class="card"><div class="card-val">{result.total_cves}</div>
            <div class="card-lbl">Total CVEs</div></div>
          <div class="card risk-card" style="border-color:{risk_color}">
            <div class="card-val" style="color:{risk_color}">{result.risk_category}</div>
            <div class="card-lbl">Overall Risk</div></div>
        </div>
        """

        # --- Severity breakdown bar ---
        total = result.total_cves or 1
        severity_bar = ""
        for sev, color in [
            ("CRITICAL", "#d32f2f"), ("HIGH", "#f57c00"),
            ("MEDIUM",   "#f9a825"), ("LOW",  "#388e3c"),
        ]:
            n = counts.get(sev, 0)
            if n:
                pct = n / total * 100
                severity_bar += (
                    f'<div class="bar-seg" style="width:{pct:.1f}%;background:{color}" '
                    f'title="{sev}: {n}"></div>'
                )

        # --- Findings table rows ---
        rows = ""
        for f in result.findings:
            color = SEVERITY_COLORS.get(f.severity, "#757575")
            desc  = f.description
            if len(desc) > self.max_desc:
                desc = desc[:self.max_desc] + "..."
            score_str = f"{f.base_score:.1f}" if f.base_score is not None else "N/A"
            rows += f"""
            <tr>
              <td>{f.port or "—"}</td>
              <td>{f.service or "—"}</td>
              <td>
                <a href="https://nvd.nist.gov/vuln/detail/{f.cve_id}"
                   target="_blank" rel="noopener">{f.cve_id}</a>
              </td>
              <td>
                <span class="badge" style="background:{color}">
                  {f.severity or "N/A"}
                </span>
              </td>
              <td class="score">{score_str}</td>
              <td>{f.published[:10] if f.published else "—"}</td>
              <td class="desc">{desc}</td>
            </tr>"""

        # --- Open ports mini-table ---
        port_rows = ""
        for p in sorted(result.open_ports, key=lambda x: x["port"]):
            svc  = p.get("service", "")
            prod = p.get("product", "")
            ver  = p.get("version", "")
            port_rows += f"<tr><td>{p['port']}</td><td>{svc}</td><td>{prod} {ver}</td></tr>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vulnerability Report — {result.target}</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; }}
    body   {{ font-family: 'Segoe UI', system-ui, sans-serif;
              margin: 0; background: #f0f2f5; color: #212121; }}
    header {{ background: #1a237e; color: #fff;
              padding: 1.5rem 2rem; }}
    header h1  {{ margin: 0; font-size: 1.6rem; }}
    header sub {{ opacity: .75; font-size: .85rem; }}
    main   {{ max-width: 1300px; margin: 2rem auto; padding: 0 1.5rem; }}
    h2     {{ color: #1a237e; border-left: 4px solid #1a237e;
              padding-left: .6rem; margin-top: 2rem; }}
    /* Cards */
    .cards {{ display: flex; flex-wrap: wrap; gap: 1rem; margin: 1rem 0 2rem; }}
    .card  {{ background: #fff; border-radius: 8px; padding: 1rem 1.4rem;
              min-width: 130px; box-shadow: 0 1px 4px rgba(0,0,0,.12);
              border-top: 3px solid #1a237e; }}
    .risk-card {{ border-top-width: 4px; }}
    .card-val  {{ font-size: 1.4rem; font-weight: 700; }}
    .card-lbl  {{ font-size: .78rem; color: #666; margin-top: .2rem; }}
    /* Severity bar */
    .bar       {{ display: flex; height: 18px; border-radius: 4px;
                  overflow: hidden; margin-bottom: 1.5rem; }}
    .bar-seg   {{ transition: width .3s; }}
    /* Tables */
    table  {{ width: 100%; border-collapse: collapse;
              background: #fff; border-radius: 8px; overflow: hidden;
              box-shadow: 0 1px 4px rgba(0,0,0,.10); margin-bottom: 2rem; }}
    th     {{ background: #1a237e; color: #fff; padding: 10px 12px;
              text-align: left; font-size: .85rem; }}
    td     {{ padding: 8px 12px; border-bottom: 1px solid #e8eaf6;
              vertical-align: top; font-size: .86rem; }}
    tr:hover td {{ background: #e8eaf6; }}
    td.score   {{ font-weight: 700; text-align: center; }}
    td.desc    {{ max-width: 400px; word-break: break-word; color: #444; }}
    /* Badge */
    .badge {{ display: inline-block; padding: 2px 9px; border-radius: 4px;
              color: #fff; font-size: .75rem; font-weight: 700; }}
    a      {{ color: #1565c0; text-decoration: none; }}
    a:hover{{ text-decoration: underline; }}
    footer {{ text-align: center; color: #999; font-size: .8rem;
              padding: 2rem 0; }}
  </style>
</head>
<body>
  <header>
    <h1>Vulnerability Scan Report</h1>
    <sub>Generated {result.scan_date} &nbsp;|&nbsp; Target: {result.target}</sub>
  </header>
  <main>
    <h2>Executive Summary</h2>
    {summary_cards}

    <h2>Severity Distribution</h2>
    <div class="bar">{severity_bar}</div>
    <p style="font-size:.82rem;color:#555">
      &#9632; CRITICAL: {counts['CRITICAL']} &nbsp;
      &#9632; HIGH: {counts['HIGH']} &nbsp;
      &#9632; MEDIUM: {counts['MEDIUM']} &nbsp;
      &#9632; LOW: {counts['LOW']}
    </p>

    <h2>Open Ports ({result.total_open_ports})</h2>
    <table>
      <tr><th>Port</th><th>Service</th><th>Product / Version</th></tr>
      {port_rows or '<tr><td colspan="3">No open ports found</td></tr>'}
    </table>

    <h2>Vulnerability Findings ({result.total_cves})</h2>
    <table>
      <tr>
        <th>Port</th><th>Service</th><th>CVE ID</th>
        <th>Severity</th><th>Score</th><th>Published</th><th>Description</th>
      </tr>
      {rows or '<tr><td colspan="7">No CVE findings</td></tr>'}
    </table>
  </main>
  <footer>
    Generated by vuln_scanner.py &nbsp;|&nbsp;
    Risk score: {result.risk_score} &nbsp;|&nbsp;
    Scan only systems you own or have written authorisation to test.
  </footer>
</body>
</html>"""
