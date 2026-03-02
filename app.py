"""
app.py — Streamlit web dashboard for the vulnerability scanner.
Features a live terminal-style output feed during scanning.

Run with:
    streamlit run app.py
"""

from __future__ import annotations

import html as _html
import json
import logging
import queue
import socket
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).parent))

import config
from scanner import CVELookup, PortScanner, ReportGenerator, RiskEngine
from scanner.risk_engine import ScanResult

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="Vulnerability Scanner",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# CSS — includes .terminal styling
# ---------------------------------------------------------------------------

st.markdown("""
<style>
[data-testid="stMetricLabel"] { font-weight: 600 !important; }

.sidebar-section {
    font-size: .72rem; text-transform: uppercase;
    letter-spacing: .08em; color: #888; margin-top: 1rem;
}

/* ── Live terminal ─────────────────────────────────────────────── */
.terminal-wrap {
    background: #0d1117;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 14px 16px;
    font-family: 'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace;
    font-size: 0.80rem;
    line-height: 1.65;
    max-height: 520px;
    overflow-y: auto;
    white-space: pre-wrap;
    word-break: break-all;
}
/* colour classes used inside .terminal-wrap */
.t-blue   { color: #79c0ff; font-weight: 700; }
.t-green  { color: #3fb950; }
.t-red    { color: #f85149; }
.t-orange { color: #ffa657; }
.t-yellow { color: #e3b341; }
.t-dim    { color: #8b949e; }
.t-white  { color: #e6edf3; }

.terminal-header {
    font-size: .78rem; font-weight: 600; color: #8b949e;
    letter-spacing: .06em; text-transform: uppercase;
    margin-bottom: .4rem;
}
</style>
""", unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------

_DEFAULTS: dict = {
    "result":         None,
    "report_files":   {},
    "terminal_lines": [],
    "scan_duration":  0.0,
    "scan_history":   [],   # list of {result, duration, report_files, terminal_lines}
    "run_demo":       False,
}
for _k, _v in _DEFAULTS.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v

# ---------------------------------------------------------------------------
# Live terminal renderer
# ---------------------------------------------------------------------------

_COLOR_RULES: list[tuple[str, str]] = [
    # (substring-to-match, CSS-class)
    ("===",      "t-blue"),
    ("VULNERABILITY SCAN", "t-blue"),
    ("Phase",    "t-blue"),
    ("[✓]",      "t-green"),
    ("[+]",      "t-green"),
    ("OPEN",     "t-green"),
    ("CVE-",     "t-orange"),
    ("CRITICAL", "t-red"),
    ("HIGH",     "t-yellow"),
    ("[✗]",      "t-red"),
    ("Error",    "t-red"),
    ("failed",   "t-red"),
    ("[!]",      "t-red"),
    ("[~]",      "t-dim"),
    ("[*]",      "t-white"),
    ("-]",       "t-dim"),
]


def _colorise(line: str) -> str:
    """Wrap a log line in the appropriate colour span."""
    esc = _html.escape(line)
    for token, css in _COLOR_RULES:
        if token in line:
            return f'<span class="{css}">{esc}</span>'
    return f'<span class="t-dim">{esc}</span>'


def _render_terminal(lines: list[str], show_cursor: bool = False) -> str:
    """Build the terminal HTML block from accumulated log lines."""
    body = "<br>".join(_colorise(l) for l in lines)
    cursor = '<span class="t-green">▋</span>' if show_cursor else ""
    return f"""
<div class="terminal-wrap" id="live-term">
{body}{cursor}
</div>
<script>
(function() {{
    var el = document.getElementById('live-term');
    if (el) el.scrollTop = el.scrollHeight;
}})();
</script>
"""


# ---------------------------------------------------------------------------
# Results HTML builders
# ---------------------------------------------------------------------------

# Row colours: (background, left-border-accent)
_ROW_COLORS: dict[str, tuple[str, str]] = {
    "CRITICAL": ("#fff0f0", "#d32f2f"),
    "HIGH":     ("#fff8f0", "#f57c00"),
    "MEDIUM":   ("#fffde7", "#f9a825"),
    "LOW":      ("#f1f8f1", "#388e3c"),
    "UNKNOWN":  ("#fafafa", "#9e9e9e"),
}

# Badge colours per severity
_BADGE_COLORS: dict[str, str] = {
    "CRITICAL": "#d32f2f",
    "HIGH":     "#f57c00",
    "MEDIUM":   "#f9a825",
    "LOW":      "#388e3c",
    "UNKNOWN":  "#757575",
}

# Card gradients per risk level
_CARD_GRADIENTS: dict[str, str] = {
    "CRITICAL": "linear-gradient(135deg,#c62828,#b71c1c)",
    "HIGH":     "linear-gradient(135deg,#e65100,#bf360c)",
    "MEDIUM":   "linear-gradient(135deg,#f57f17,#e65100)",
    "LOW":      "linear-gradient(135deg,#2e7d32,#1b5e20)",
}

# ---------------------------------------------------------------------------
# Demo scan data — synthetic target with realistic CVE fixtures
# ---------------------------------------------------------------------------

_DEMO_TARGET = "demo.example.local"

_DEMO_OPEN_PORTS = [
    {"port": 22,   "proto": "tcp", "service": "openssh",      "product": "OpenSSH",      "version": "8.9p1 Ubuntu 3ubuntu0.6"},
    {"port": 80,   "proto": "tcp", "service": "apache httpd", "product": "Apache httpd", "version": "2.4.52"},
    {"port": 443,  "proto": "tcp", "service": "apache httpd", "product": "Apache httpd", "version": "2.4.52 (SSL/TLS)"},
    {"port": 3306, "proto": "tcp", "service": "mysql",        "product": "MySQL",        "version": "8.0.31"},
]

# (cve_id, description, base_score, severity, published, service, port)
_DEMO_FINDINGS_RAW = [
    ("CVE-2023-38408", "Remote code execution via OpenSSH ssh-agent forwarded socket — attackers can inject malicious shared libraries into the agent process.", 9.8, "CRITICAL", "2023-07-19", "openssh", 22),
    ("CVE-2023-28531", "OpenSSH ssh-add allows adding smartcard keys to a remote agent without per-use confirmation, enabling session hijacking.", 9.8, "CRITICAL", "2023-03-20", "openssh", 22),
    ("CVE-2022-31813", "Apache mod_proxy does not strip X-Forwarded-For headers, letting attackers bypass IP-based access controls on back-end services.", 9.8, "CRITICAL", "2022-06-09", "apache httpd", 80),
    ("CVE-2022-1292",  "c_rehash (OpenSSL/MySQL packaging) passes unsanitised certificate Subject data to shell commands, enabling OS command injection.", 9.8, "CRITICAL", "2022-05-03", "mysql", 3306),
    ("CVE-2023-0464",  "Excessive resource usage during X.509 GeneralName tag processing in OpenSSL can cause denial of service under a crafted certificate chain.", 7.5, "HIGH", "2023-03-22", "openssh", 22),
    ("CVE-2022-22720", "Apache HTTP Server fails to close inbound connections on errors, discarding the request body and enabling HTTP request smuggling.", 7.5, "HIGH", "2022-03-14", "apache httpd", 80),
    ("CVE-2023-21980", "MySQL Server Replication component allows low-privileged remote attackers to compromise confidentiality via multiple protocols.", 7.1, "HIGH", "2023-04-18", "mysql", 3306),
    ("CVE-2023-51385", "OpenSSH ProxyCommand/ProxyJump expands shell metacharacters in hostnames, enabling OS command injection through config files.", 6.5, "MEDIUM", "2023-12-18", "openssh", 22),
    ("CVE-2022-24761", "Waitress WSGI server normalises whitespace inconsistently, exposing a timing side-channel that can confirm valid credentials.", 5.3, "MEDIUM", "2022-03-17", "apache httpd", 443),
    ("CVE-2023-21912", "MySQL Server packet-parsing bug lets unauthenticated remote attackers trigger a hang or crash via a malformed protocol message.", 5.9, "MEDIUM", "2023-04-18", "mysql", 3306),
]


def _fmt_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.0f}s"
    m, s = divmod(int(seconds), 60)
    return f"{m}m {s:02d}s"


def _build_summary_cards(result: ScanResult, duration: float) -> str:
    """Four gradient cards: risk level, open ports, CVEs found, scan duration."""
    risk      = result.risk_category
    risk_grad = _CARD_GRADIENTS.get(risk, "linear-gradient(135deg,#455a64,#263238)")

    def card(value: str, label: str, gradient: str, big: bool = False) -> str:
        val_size = "2.2rem" if big else "1.8rem"
        return (
            f'<div style="background:{gradient};color:#fff;border-radius:10px;'
            f'padding:1.3rem 1.6rem;flex:1;min-width:140px;'
            f'box-shadow:0 3px 10px rgba(0,0,0,.18)">'
            f'<div style="font-size:{val_size};font-weight:800;'
            f'letter-spacing:-.02em;line-height:1.1">{value}</div>'
            f'<div style="font-size:.78rem;opacity:.82;margin-top:.35rem;'
            f'font-weight:500;text-transform:uppercase;letter-spacing:.06em">'
            f'{label}</div>'
            f'</div>'
        )

    cards_html = "".join([
        card(risk,                          "Overall Risk",    risk_grad,                                  big=True),
        card(str(result.total_open_ports),  "Open Ports",      "linear-gradient(135deg,#1565c0,#0d47a1)"),
        card(str(result.total_cves),        "CVEs Found",      "linear-gradient(135deg,#6a1b9a,#4a148c)"),
        card(_fmt_duration(duration),       "Scan Duration",   "linear-gradient(135deg,#00695c,#004d40)"),
    ])

    return (
        f'<div style="display:flex;gap:.9rem;flex-wrap:wrap;margin:1rem 0 1.6rem">'
        f'{cards_html}'
        f'</div>'
    )


def _build_findings_table(findings: list, max_desc: int = 180) -> str:
    """Color-coded HTML findings table with clickable CVE links."""
    if not findings:
        return '<p style="color:#666;font-style:italic">No CVE findings for this target.</p>'

    rows_html = ""
    for f in findings:
        sev          = f.severity or "UNKNOWN"
        row_bg, border = _ROW_COLORS.get(sev, _ROW_COLORS["UNKNOWN"])
        badge_color  = _BADGE_COLORS.get(sev, "#757575")
        score_str    = f"{f.base_score:.1f}" if f.base_score is not None else "—"
        desc         = f.description
        if len(desc) > max_desc:
            desc = desc[:max_desc] + "…"
        nvd_url = f"https://nvd.nist.gov/vuln/detail/{f.cve_id}"

        rows_html += (
            f'<tr style="background:{row_bg};border-left:4px solid {border}">'
            f'<td style="padding:8px 10px;white-space:nowrap">{f.port or "—"}</td>'
            f'<td style="padding:8px 10px;white-space:nowrap;max-width:160px;'
            f'overflow:hidden;text-overflow:ellipsis" title="{_html.escape(f.service or "")}">'
            f'{_html.escape(f.service or "—")}</td>'
            f'<td style="padding:8px 10px;white-space:nowrap">'
            f'<a href="{nvd_url}" target="_blank" rel="noopener" '
            f'style="color:#1565c0;font-family:monospace;font-weight:600;'
            f'text-decoration:none;font-size:.82rem">{f.cve_id}</a></td>'
            f'<td style="padding:8px 10px">'
            f'<span style="background:{badge_color};color:#fff;padding:2px 9px;'
            f'border-radius:4px;font-size:.73rem;font-weight:700;white-space:nowrap">'
            f'{sev}</span></td>'
            f'<td style="padding:8px 10px;text-align:center;font-weight:700;'
            f'font-size:.88rem">{score_str}</td>'
            f'<td style="padding:8px 10px;white-space:nowrap;color:#555;font-size:.82rem">'
            f'{(f.published or "")[:10]}</td>'
            f'<td style="padding:8px 10px;font-size:.80rem;color:#333;'
            f'max-width:380px">{_html.escape(desc)}</td>'
            f'</tr>'
        )

    th = (
        'style="padding:10px 12px;text-align:left;color:#fff;'
        'font-size:.78rem;font-weight:600;white-space:nowrap;'
        'letter-spacing:.04em;text-transform:uppercase"'
    )
    return (
        f'<div style="overflow-x:auto;border-radius:8px;'
        f'box-shadow:0 1px 6px rgba(0,0,0,.12);margin-top:.5rem">'
        f'<table style="width:100%;border-collapse:collapse;background:#fff">'
        f'<thead><tr style="background:#1a237e">'
        f'<th {th}>Port</th>'
        f'<th {th}>Service</th>'
        f'<th {th}>CVE ID</th>'
        f'<th {th}>Severity</th>'
        f'<th {th} style="text-align:center">Score</th>'
        f'<th {th}>Published</th>'
        f'<th {th}>Description</th>'
        f'</tr></thead>'
        f'<tbody>{rows_html}</tbody>'
        f'</table></div>'
    )


# ---------------------------------------------------------------------------
# Queue-based log handler (used inside the scan worker thread)
# ---------------------------------------------------------------------------

class _QueueLogHandler(logging.Handler):
    def __init__(self, q: queue.Queue):
        super().__init__()
        self.q = q

    def emit(self, record: logging.LogRecord) -> None:
        self.q.put(self.format(record))


# ---------------------------------------------------------------------------
# Scan worker — runs entirely in a background thread
# ---------------------------------------------------------------------------

def _scan_worker(
    target:          str,
    port_range:      str,
    use_nmap:        bool,
    severity_filter: str | None,
    api_key:         str | None,
    formats:         list[str],
    output_dir:      str,
    result_box:      dict,
    log_q:           queue.Queue,
) -> None:
    """Background thread: runs the full scan pipeline, pushes every log line
    to *log_q*.  Puts ``None`` as a sentinel when finished."""

    fmt = logging.Formatter("%(asctime)s  %(message)s", datefmt="%H:%M:%S")
    handler = _QueueLogHandler(log_q)
    handler.setFormatter(fmt)
    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(logging.INFO)

    def emit(line: str) -> None:
        """Emit a line directly (bypasses the log level/format machinery)."""
        log_q.put(line)

    try:
        _t0       = time.monotonic()
        scan_date = datetime.now().isoformat(timespec="seconds")

        emit("=" * 52)
        emit(f"  VULNERABILITY SCAN: {target}")
        emit(f"  Started: {scan_date}")
        emit("=" * 52)

        # ── Phase 1: port scan ──────────────────────────────────────────
        emit(f"\n[*] Phase 1/3 — Port scanning")
        emit(f"[*] Target: {target}  range: {port_range}  "
             f"scanner: {'Nmap -sV' if use_nmap else 'Socket'}")

        ps = PortScanner(use_nmap=use_nmap)
        open_ports = ps.scan(target, port_range)

        if not open_ports:
            emit("[!] No open ports found. Exiting.")
            result_box["result"] = ScanResult(target=target, scan_date=scan_date)
            result_box["saved"]  = {}
            return

        emit(f"[*] Port scan complete — {len(open_ports)} open port(s) found")

        # ── Phase 2: CVE lookup ─────────────────────────────────────────
        emit(f"\n[*] Phase 2/3 — CVE lookup")
        effective_key = api_key or config.NVD_API_KEY or None
        delay_note = "50 req/30 s" if effective_key else "5 req/30 s (no API key)"
        emit(f"[*] NVD rate limit: {delay_note}")

        cve_lookup  = CVELookup(api_key=effective_key)
        all_findings: list = []
        seen_services: set[str] = set()

        for port_info in open_ports:
            svc = port_info.get("service", "")
            if not svc or svc in seen_services:
                continue
            seen_services.add(svc)

            emit(f"\n[*] Querying NVD: \"{svc}\"  (port {port_info['port']})")
            cves = cve_lookup.search(
                svc,
                severity=severity_filter,
                max_results=config.NVD_MAX_RESULTS,
            )

            if not cves:
                emit(f"[-] No CVEs found for {svc}")
            else:
                for c in cves:
                    c.service = svc
                    c.port    = port_info["port"]
                    all_findings.append(c)
                    score = f"{c.base_score:.1f}" if c.base_score is not None else "N/A"
                    emit(f"[+] {c.cve_id:<20}  {(c.severity or 'N/A'):<8}  score: {score}")

        # ── Phase 3: risk assessment ────────────────────────────────────
        emit(f"\n[*] Phase 3/3 — Risk assessment")
        engine = RiskEngine(top_n=10)
        result = engine.evaluate(target, scan_date, open_ports, all_findings)

        sc = result.severity_counts
        emit(f"[*] Risk category : {result.risk_category}  (score: {result.risk_score})")
        emit(f"[*] CVE breakdown  : "
             f"CRITICAL={sc['CRITICAL']}  HIGH={sc['HIGH']}  "
             f"MEDIUM={sc['MEDIUM']}  LOW={sc['LOW']}")

        # ── Top-10 summary in terminal ──────────────────────────────────
        if result.top_findings:
            emit(f"\n[*] Top {min(10, len(result.top_findings))} findings (sorted by severity):")
            for i, f in enumerate(result.top_findings, 1):
                score = f"{f.base_score:.1f}" if f.base_score is not None else "N/A"
                emit(
                    f"    {i:>2}. {f.cve_id:<20}  "
                    f"{(f.severity or 'N/A'):<8}  {score:<5}  "
                    f"port {f.port}  [{f.service}]"
                )

        # ── Reports ─────────────────────────────────────────────────────
        saved: dict[str, str] = {}
        if formats:
            emit(f"\n[*] Generating reports: {', '.join(f.upper() for f in formats)}")
            gen = ReportGenerator(output_dir=output_dir)
            saved = gen.save_all(result, formats=[f.lower() for f in formats])
            for fmt_name, fpath in saved.items():
                emit(f"[+] {fmt_name.upper()} → {Path(fpath).name}")

        _duration = time.monotonic() - _t0
        emit(f"\n[✓] Scan complete. Duration: {_fmt_duration(_duration)}")
        result_box["result"]   = result
        result_box["saved"]    = saved
        result_box["duration"] = _duration

    except Exception as exc:
        emit(f"\n[✗] Scan error: {exc}")
        result_box["error"] = str(exc)
        logging.exception("Unhandled scan error")

    finally:
        root.removeHandler(handler)
        log_q.put(None)  # sentinel — tells the polling loop we're done


# ---------------------------------------------------------------------------
# Demo worker — replays canned data with realistic timing
# ---------------------------------------------------------------------------

def _demo_worker(result_box: dict, log_q: queue.Queue) -> None:
    """Streams a pre-scripted scan replay so the full UI can be explored
    without a real target.  Puts None as sentinel when done."""
    from scanner.cve_lookup import CVEResult
    from scanner.risk_engine import RiskEngine

    def emit(line: str, delay: float = 0.0) -> None:
        if delay:
            time.sleep(delay)
        log_q.put(line)

    try:
        _t0       = time.monotonic()
        scan_date = datetime.now().isoformat(timespec="seconds")

        emit("=" * 52)
        emit(f"  VULNERABILITY SCAN: {_DEMO_TARGET}  ★ DEMO")
        emit(f"  Started : {scan_date}")
        emit("  Note    : simulated data — no real host was contacted")
        emit("=" * 52)

        # ── Phase 1: port scan ──────────────────────────────────────────
        emit("\n[*] Phase 1/3 — Port scanning")
        emit(f"[*] Target: {_DEMO_TARGET}  range: 1-1024  scanner: Nmap -sV", 0.3)
        emit("[~] Scanning ...  12% (port 123 / 1024)", 0.7)
        emit("[~] Scanning ...  25% (port 256 / 1024)", 0.5)
        emit("[+] 22/tcp   OPEN  openssh (OpenSSH 8.9p1)",              0.2)
        emit("[~] Scanning ...  37% (port 379 / 1024)",                  0.4)
        emit("[~] Scanning ...  50% (port 512 / 1024)",                  0.4)
        emit("[+] 80/tcp   OPEN  apache httpd (Apache httpd 2.4.52)",   0.15)
        emit("[~] Scanning ...  62% (port 635 / 1024)",                  0.35)
        emit("[+] 443/tcp  OPEN  apache httpd (Apache httpd 2.4.52)",   0.1)
        emit("[~] Scanning ...  75% (port 768 / 1024)",                  0.35)
        emit("[~] Scanning ...  87% (port 891 / 1024)",                  0.3)
        emit("[+] 3306/tcp OPEN  mysql (MySQL 8.0.31)",                  0.2)
        emit("[~] Scanning ... 100% (port 1024 / 1024)",                 0.3)
        emit("[*] Port scan complete — 4 open port(s) found",            0.2)

        # ── Phase 2: CVE lookup ─────────────────────────────────────────
        emit("\n[*] Phase 2/3 — CVE lookup",                             0.3)
        emit("[*] NVD rate limit: 5 req/30 s  (demo — no real API calls)")

        _fmap = {row[0]: row for row in _DEMO_FINDINGS_RAW}
        _groups = [
            ("openssh",      22,   ["CVE-2023-38408", "CVE-2023-28531",
                                    "CVE-2023-51385", "CVE-2023-0464"]),
            ("apache httpd", 80,   ["CVE-2022-31813", "CVE-2022-22720",
                                    "CVE-2022-24761"]),
            ("mysql",        3306, ["CVE-2022-1292",  "CVE-2023-21980",
                                    "CVE-2023-21912"]),
        ]
        for svc, port, cve_ids in _groups:
            emit(f'\n[*] Querying NVD: "{svc}"  (port {port})', 0.35)
            time.sleep(0.65)
            for cid in cve_ids:
                row = _fmap[cid]
                emit(f"[+] {cid:<22}  {row[3]:<8}  score: {row[2]}", 0.09)

        # ── Phase 3: risk assessment ────────────────────────────────────
        emit("\n[*] Phase 3/3 — Risk assessment", 0.35)
        time.sleep(0.3)

        findings = [
            CVEResult(
                cve_id=r[0], description=r[1], base_score=r[2],
                severity=r[3], published=r[4], service=r[5], port=r[6],
            )
            for r in _DEMO_FINDINGS_RAW
        ]
        engine = RiskEngine(top_n=10)
        result = engine.evaluate(
            _DEMO_TARGET, scan_date, _DEMO_OPEN_PORTS, findings
        )

        sc = result.severity_counts
        emit(f"[*] Risk category : {result.risk_category}  (score: {result.risk_score})")
        emit(f"[*] CVE breakdown  : "
             f"CRITICAL={sc['CRITICAL']}  HIGH={sc['HIGH']}  "
             f"MEDIUM={sc['MEDIUM']}  LOW={sc['LOW']}")

        if result.top_findings:
            emit(f"\n[*] Top {min(10, len(result.top_findings))} findings (sorted by severity):")
            for i, f in enumerate(result.top_findings, 1):
                score_s = f"{f.base_score:.1f}" if f.base_score is not None else "N/A"
                emit(
                    f"    {i:>2}. {f.cve_id:<22}  "
                    f"{(f.severity or 'N/A'):<8}  {score_s:<5}  "
                    f"port {f.port}  [{f.service}]",
                    0.06,
                )

        _duration = time.monotonic() - _t0
        emit(f"\n[✓] Demo scan complete. Duration: {_fmt_duration(_duration)}")

        result_box["result"]   = result
        result_box["saved"]    = {}
        result_box["duration"] = _duration

    except Exception as exc:
        emit(f"\n[✗] Demo error: {exc}")
        result_box["error"] = str(exc)

    finally:
        log_q.put(None)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _validate(target: str, port_range: str) -> list[str]:
    errors: list[str] = []
    if not target.strip():
        errors.append("Target is required.")
        return errors
    try:
        socket.gethostbyname(target.strip())
    except socket.gaierror:
        errors.append(f"Cannot resolve host '{target}'.")
    parts = port_range.split("-")
    if len(parts) != 2:
        errors.append("Port range must be start-end (e.g. 1-1024).")
    else:
        try:
            s, e = int(parts[0]), int(parts[1])
            if not (1 <= s <= 65535 and 1 <= e <= 65535):
                errors.append("Ports must be 1–65535.")
            elif s > e:
                errors.append(f"Start port {s} must be ≤ end port {e}.")
        except ValueError:
            errors.append("Port range must contain integers.")
    return errors


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    st.title("🔍 Vuln Scanner")
    st.caption("Port scan + NVD CVE lookup")
    st.divider()

    st.markdown('<p class="sidebar-section">Target</p>', unsafe_allow_html=True)
    target = st.text_input("Hostname / IP", placeholder="e.g. 192.168.1.10")

    st.markdown('<p class="sidebar-section">Scan Settings</p>', unsafe_allow_html=True)
    port_range = st.text_input("Port range", value=config.DEFAULT_PORT_RANGE)
    use_nmap   = st.toggle("Use Nmap (service detection)", value=True)

    st.markdown('<p class="sidebar-section">CVE Lookup</p>', unsafe_allow_html=True)
    severity_filter = st.selectbox(
        "Severity filter",
        options=["All", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        index=0,
    )
    api_key = st.text_input(
        "NVD API key (optional)", type="password",
        value=config.NVD_API_KEY or "",
    )

    st.markdown('<p class="sidebar-section">Reports</p>', unsafe_allow_html=True)
    report_formats = st.multiselect(
        "Save formats",
        options=["CSV", "HTML", "JSON"],
        default=["CSV", "HTML"],
    )
    output_dir = st.text_input("Output directory", value=config.DEFAULT_OUTPUT_DIR)

    st.divider()
    scan_btn = st.button("▶  Start Scan", type="primary", use_container_width=True)

    st.markdown('<p class="sidebar-section">Compare</p>', unsafe_allow_html=True)
    compare_file = st.file_uploader(
        "Upload previous JSON report", type=["json"],
    )

    # ── Scan history ─────────────────────────────────────────────────────
    _history = st.session_state.scan_history
    if _history:
        st.divider()
        st.markdown('<p class="sidebar-section">Recent Scans</p>',
                    unsafe_allow_html=True)

        _risk_colors_sidebar = {
            "CRITICAL": "#d32f2f", "HIGH": "#f57c00",
            "MEDIUM":   "#f9a825", "LOW":  "#388e3c",
        }

        for _i, _entry in enumerate(_history):
            _r   = _entry["result"]
            _clr = _risk_colors_sidebar.get(_r.risk_category, "#757575")
            _ds  = _r.scan_date[:10]        # YYYY-MM-DD
            _ts  = _r.scan_date[11:16]      # HH:MM
            _dur = _fmt_duration(_entry["duration"])
            _is_active = (
                st.session_state.result is not None
                and st.session_state.result.scan_date == _r.scan_date
                and st.session_state.result.target    == _r.target
            )
            _border = "2px solid #1a237e" if _is_active else "1px solid #e0e0e0"

            with st.container():
                st.markdown(
                    f'<div style="border:{_border};border-radius:8px;'
                    f'padding:8px 10px;margin-bottom:6px;background:'
                    f'{"#e8eaf6" if _is_active else "transparent"}">'
                    f'<div style="display:flex;align-items:center;gap:6px;'
                    f'margin-bottom:3px">'
                    f'<span style="background:{_clr};color:#fff;padding:1px 7px;'
                    f'border-radius:3px;font-size:.70rem;font-weight:700;'
                    f'letter-spacing:.03em;flex-shrink:0">{_r.risk_category}</span>'
                    f'<span style="font-weight:600;font-size:.86rem;'
                    f'overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'
                    f'{_html.escape(_r.target)}</span></div>'
                    f'<div style="font-size:.74rem;color:#888">'
                    f'{_ds} {_ts}&nbsp;·&nbsp;{_r.total_cves} CVEs'
                    f'&nbsp;·&nbsp;{_dur}</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )
                if not _is_active:
                    if st.button("Load", key=f"hist_{_i}",
                                 use_container_width=True):
                        st.session_state.result        = _entry["result"]
                        st.session_state.scan_duration = _entry["duration"]
                        st.session_state.report_files  = _entry["report_files"]
                        st.session_state.terminal_lines = _entry["terminal_lines"]
                        st.rerun()

# ---------------------------------------------------------------------------
# Scan execution — live terminal feed
# ---------------------------------------------------------------------------

# Check whether demo mode was requested on the previous interaction
_demo_requested = st.session_state.get("run_demo", False)
if _demo_requested:
    st.session_state.run_demo = False

if scan_btn or _demo_requested:
    if scan_btn:
        errors = _validate(target, port_range)
        if errors:
            for e in errors:
                st.error(e)
            st.stop()

    # Reset state for new scan
    st.session_state.result         = None
    st.session_state.report_files   = {}
    st.session_state.terminal_lines = []

    log_q      = queue.Queue()
    result_box: dict = {}

    if _demo_requested:
        worker = threading.Thread(
            target=_demo_worker,
            args=(result_box, log_q),
            daemon=True,
        )
    else:
        effective_severity = None if severity_filter == "All" else severity_filter
        worker = threading.Thread(
            target=_scan_worker,
            args=(
                target.strip(), port_range.strip(), use_nmap,
                effective_severity, api_key.strip() or None,
                report_formats,
                output_dir.strip() or config.DEFAULT_OUTPUT_DIR,
                result_box, log_q,
            ),
            daemon=True,
        )

    # ── Terminal panel ──────────────────────────────────────────────────
    st.markdown('<p class="terminal-header">⚡ Live Output</p>', unsafe_allow_html=True)
    term_placeholder = st.empty()
    lines: list[str] = []

    worker.start()

    # ── Polling loop — blocks until worker puts sentinel None ───────────
    while True:
        try:
            line = log_q.get(timeout=0.15)
        except queue.Empty:
            # Worker still running — refresh display so cursor blinks
            term_placeholder.markdown(
                _render_terminal(lines, show_cursor=True),
                unsafe_allow_html=True,
            )
            continue

        if line is None:
            break  # sentinel — worker finished

        lines.append(line)
        st.session_state.terminal_lines = lines[:]
        term_placeholder.markdown(
            _render_terminal(lines, show_cursor=True),
            unsafe_allow_html=True,
        )

    # Scan done — render final terminal without cursor
    term_placeholder.markdown(
        _render_terminal(lines, show_cursor=False),
        unsafe_allow_html=True,
    )

    if "result" in result_box:
        st.session_state.result        = result_box["result"]
        st.session_state.report_files  = result_box.get("saved", {})
        st.session_state.scan_duration = result_box.get("duration", 0.0)

        # Prepend to history, cap at 5 entries
        new_entry = {
            "result":         result_box["result"],
            "duration":       result_box.get("duration", 0.0),
            "report_files":   result_box.get("saved", {}),
            "terminal_lines": lines[:],
        }
        st.session_state.scan_history = (
            [new_entry] + st.session_state.scan_history
        )[:5]

    elif "error" in result_box:
        st.error(f"Scan failed: {result_box['error']}")

    # Rerun so the sidebar picks up the updated scan history immediately
    st.rerun()

# ---------------------------------------------------------------------------
# Results dashboard
# ---------------------------------------------------------------------------

result: ScanResult | None = st.session_state.result

if result is None and not scan_btn and not _demo_requested:
    # ── Hero ──────────────────────────────────────────────────────────────
    st.markdown(
        '<div style="text-align:center;padding:2.5rem 0 1.8rem">'
        '<div style="font-size:3rem;font-weight:900;letter-spacing:-.03em;line-height:1.15;margin-bottom:.8rem;background:linear-gradient(135deg,#60a5fa 0%,#818cf8 50%,#a78bfa 100%);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text">Vulnerability Scanner</div>'
        '<div style="font-size:1.1rem;color:#94a3b8;max-width:500px;margin:0 auto .9rem;line-height:1.6;font-weight:400">Professional-grade network reconnaissance &amp; CVE analysis platform</div>'
        '<div style="display:inline-block;background:rgba(96,165,250,.12);border:1px solid rgba(96,165,250,.3);border-radius:20px;padding:.38rem 1.15rem;font-size:.86rem;color:#93c5fd">Configure target in the sidebar &nbsp;→&nbsp; click <strong style="color:#bfdbfe">▶ Start Scan</strong></div>'
        '</div>',
        unsafe_allow_html=True,
    )

    # ── Feature cards (4 columns) ──────────────────────────────────────
    _cards = [
        ("🔌", "Port Scanner",     "#3b82f6",
         "Discovers open TCP ports and running services via Nmap or raw socket fallback."),
        ("🛡️", "CVE Lookup",      "#a855f7",
         "Queries NVD API v2 for known vulnerabilities with CVSS v3 scoring per service."),
        ("⚡", "Risk Engine",      "#ef4444",
         "Scores and ranks findings into CRITICAL / HIGH / MEDIUM / LOW weighted tiers."),
        ("📄", "Report Generator", "#22c55e",
         "Exports results as CSV, HTML, and JSON for documentation and compliance."),
    ]
    for col, (icon, title, color, desc) in zip(st.columns(4), _cards):
        with col:
            st.markdown(
                f'<div style="background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.07);border-radius:12px;padding:1.4rem 1.2rem;border-top:3px solid {color};height:100%">'
                f'<div style="font-size:1.9rem;margin-bottom:.65rem">{icon}</div>'
                f'<div style="font-weight:700;color:#e2e8f0;font-size:.96rem;margin-bottom:.42rem">{title}</div>'
                f'<div style="font-size:.83rem;color:#94a3b8;line-height:1.6">{desc}</div>'
                f'</div>',
                unsafe_allow_html=True,
            )

    # ── Demo button ────────────────────────────────────────────────────
    st.markdown("<div style='margin-top:1.5rem'></div>", unsafe_allow_html=True)
    _, _demo_col, _ = st.columns([1.5, 2, 1.5])
    with _demo_col:
        if st.button(
            "⚡  Try Demo Scan",
            type="primary",
            use_container_width=True,
            help="Simulate a full scan against a fake target — see the live terminal, results dashboard, and scan history without a real host.",
        ):
            st.session_state.run_demo = True
            st.rerun()
        st.markdown(
            '<p style="text-align:center;color:#64748b;font-size:.78rem;margin-top:.4rem">'
            'No real host required &nbsp;·&nbsp; ~15 s &nbsp;·&nbsp; simulated results'
            '</p>',
            unsafe_allow_html=True,
        )

    st.markdown("<div style='margin-top:1rem'></div>", unsafe_allow_html=True)

    # ── Legal warning ──────────────────────────────────────────────────
    st.markdown(
        '<div style="background:rgba(245,158,11,.08);border:1px solid rgba(245,158,11,.22);border-left:4px solid #f59e0b;border-radius:8px;padding:1rem 1.25rem;display:flex;gap:.85rem;align-items:flex-start;margin-top:1.2rem">'
        '<div style="font-size:1.25rem;flex-shrink:0;line-height:1.3">⚠️</div>'
        '<div>'
        '<div style="font-weight:700;color:#fbbf24;font-size:.82rem;letter-spacing:.07em;text-transform:uppercase;margin-bottom:.3rem">Authorized Use Only</div>'
        '<div style="font-size:.85rem;color:#d97706;line-height:1.6">Only scan systems you own or have <strong style="color:#fbbf24">explicit written permission</strong> to test. Unauthorized scanning may violate the Computer Fraud and Abuse Act (CFAA) and equivalent legislation in your jurisdiction.</div>'
        '</div></div>',
        unsafe_allow_html=True,
    )
    st.stop()

if result is None:
    st.stop()

# ── Summary cards ────────────────────────────────────────────────────────────
counts   = result.severity_counts
duration = st.session_state.scan_duration

st.markdown(f"## Scan Results — `{result.target}`")
st.caption(f"Scan date: {result.scan_date}  ·  Risk score: {result.risk_score}")

st.markdown(
    _build_summary_cards(result, duration),
    unsafe_allow_html=True,
)
st.divider()

# ── Tabs ──────────────────────────────────────────────────────────────────────
tab_findings, tab_ports, tab_top10, tab_compare, tab_logs = st.tabs([
    "🛡 Findings", "🔌 Open Ports", "🏆 Top 10", "📊 Compare", "📋 Scan Log",
])

# ── Findings — color-coded HTML table ────────────────────────────────────────
with tab_findings:
    sev_opts = ["All"] + [
        s for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        if counts.get(s, 0) > 0
    ]
    chosen = st.radio("Filter by severity", sev_opts, horizontal=True,
                      label_visibility="collapsed")
    shown = (result.findings if chosen == "All"
             else [f for f in result.findings if f.severity == chosen])

    st.caption(f"Showing {len(shown)} of {result.total_cves} finding(s)"
               + (" — sorted by CVSS score" if shown else ""))

    st.markdown(_build_findings_table(shown), unsafe_allow_html=True)

# ── Open Ports ───────────────────────────────────────────────────────────────
with tab_ports:
    if not result.open_ports:
        st.info("No open ports found.")
    else:
        st.dataframe(
            [
                {
                    "Port":     p["port"],
                    "Protocol": p.get("proto", "tcp"),
                    "Service":  p.get("service", ""),
                    "Product":  p.get("product", ""),
                    "Version":  p.get("version", ""),
                }
                for p in sorted(result.open_ports, key=lambda x: x["port"])
            ],
            use_container_width=True,
            hide_index=True,
        )

# ── Top 10 ───────────────────────────────────────────────────────────────────
with tab_top10:
    top = result.top_findings
    if not top:
        st.info("No findings to display.")
    else:
        st.markdown(f"### Top {len(top)} Most Critical Findings")
        for i, f in enumerate(top, 1):
            sev   = f.severity or "UNKNOWN"
            color = _BADGE_COLORS.get(sev, "#757575")
            score = f"{f.base_score:.1f}" if f.base_score is not None else "N/A"
            with st.container(border=True):
                c1, c2 = st.columns([1, 9])
                c1.markdown(
                    f"<div style='font-size:1.7rem;font-weight:800;"
                    f"color:{color};text-align:center;padding-top:4px'>{i}</div>",
                    unsafe_allow_html=True,
                )
                with c2:
                    st.markdown(
                        f"**{f.cve_id}** &nbsp;"
                        f"<span style='background:{color};color:#fff;"
                        f"padding:2px 8px;border-radius:4px;"
                        f"font-size:.76rem;font-weight:700'>{sev}</span>"
                        f"&nbsp; Score **{score}** &nbsp;|&nbsp; "
                        f"Port **{f.port or '—'}** &nbsp;|&nbsp; "
                        f"`{f.service or '—'}`",
                        unsafe_allow_html=True,
                    )
                    st.caption(
                        f.description[:200] + "…"
                        if len(f.description) > 200 else f.description
                    )

# ── Compare ───────────────────────────────────────────────────────────────────
with tab_compare:
    if compare_file is None:
        st.info("Upload a previous JSON report in the sidebar to diff CVEs.")
    else:
        try:
            old_data = json.load(compare_file)
            from scanner.cve_lookup import CVEResult
            from scanner.risk_engine import RiskEngine, ScanResult as _SR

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
            old_res = _SR(
                target=old_data.get("target", "?"),
                scan_date=old_data.get("scan_date", ""),
                findings=old_findings,
            )
            diff = RiskEngine.diff(old_res, result)

            ca, cb, cc = st.columns(3)
            ca.metric("🆕 New",        len(diff["new"]),
                      delta=f"+{len(diff['new'])}")
            cb.metric("✅ Resolved",   len(diff["resolved"]),
                      delta=f"-{len(diff['resolved'])}", delta_color="inverse")
            cc.metric("🔁 Persisting", len(diff["common"]))

            if diff["new"]:
                st.markdown("#### 🆕 New")
                st.dataframe(
                    [{"CVE ID": c.cve_id, "Severity": c.severity,
                      "Score": c.base_score, "Service": c.service}
                     for c in sorted(diff["new"],
                                     key=lambda x: x.base_score or 0, reverse=True)],
                    use_container_width=True, hide_index=True,
                )
            if diff["resolved"]:
                st.markdown("#### ✅ Resolved")
                st.dataframe(
                    [{"CVE ID": c.cve_id, "Severity": c.severity,
                      "Score": c.base_score, "Service": c.service}
                     for c in sorted(diff["resolved"],
                                     key=lambda x: x.base_score or 0, reverse=True)],
                    use_container_width=True, hide_index=True,
                )
        except Exception as exc:
            st.error(f"Failed to parse comparison file: {exc}")

# ── Scan Log ──────────────────────────────────────────────────────────────────
with tab_logs:
    logs = st.session_state.terminal_lines
    if logs:
        st.markdown(
            _render_terminal(logs, show_cursor=False),
            unsafe_allow_html=True,
        )
    else:
        st.info("No log output yet. Run a scan to see logs here.")

st.divider()

# ── Download buttons ───────────────────────────────────────────────────────────
saved = st.session_state.report_files
if saved:
    st.markdown("### 📥 Download Reports")
    cols = st.columns(len(saved))
    for col, (fmt, fpath) in zip(cols, saved.items()):
        p = Path(fpath)
        if p.exists():
            mime = {"csv": "text/csv", "html": "text/html",
                    "json": "application/json"}.get(fmt, "application/octet-stream")
            col.download_button(
                label=f"⬇ {fmt.upper()}",
                data=p.read_bytes(),
                file_name=p.name,
                mime=mime,
                use_container_width=True,
            )
