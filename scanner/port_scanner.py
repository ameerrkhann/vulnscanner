"""
scanner/port_scanner.py — Port scanning with Nmap and raw sockets.

Provides:
    PortScanner   — main class with .scan() method
    grab_banner() — banner-grabbing helper
"""

import logging
import socket
from datetime import datetime

logger = logging.getLogger(__name__)

# Well-known port → service keyword map used as a last-resort fallback
PORT_SERVICE_MAP: dict[int, str] = {
    21:    "vsftpd",
    22:    "openssh",
    25:    "postfix",
    53:    "bind",
    80:    "apache",
    110:   "dovecot",
    143:   "dovecot",
    443:   "apache",
    445:   "samba",
    3306:  "mysql",
    3389:  "xrdp",
    5432:  "postgresql",
    6379:  "redis",
    8080:  "apache tomcat",
    8443:  "apache tomcat",
    27017: "mongodb",
}


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str | None:
    """Attempt to grab the service banner from an open port.

    Sends an HTTP HEAD request for common web ports; otherwise just
    reads the initial bytes the service sends.

    Returns:
        Banner string, or None on failure / no data.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        if port in (80, 443, 8080, 8443):
            s.send(b"HEAD / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
        raw = s.recv(1024)
        s.close()
        return raw.decode("utf-8", errors="ignore").strip() or None
    except Exception:
        return None


class PortScanner:
    """Scan a target host for open TCP ports and identify running services.

    Usage:
        scanner = PortScanner(use_nmap=True)
        open_ports = scanner.scan("192.168.1.10", "1-1024")

    Each entry in the returned list is a dict with at minimum:
        port     (int)
        state    ("open")
        service  (str) — best available service keyword for CVE search
        product  (str) — Nmap product name, if available
        version  (str) — Nmap version string, if available
        banner   (str) — raw banner text, if grabbed
    """

    def __init__(self, use_nmap: bool = True, timeout: float = 1.0):
        self.use_nmap = use_nmap
        self.timeout = timeout

    def scan(self, target: str, port_range: str = "1-1024") -> list[dict]:
        """Perform the scan.

        Args:
            target:     Hostname or IP address.
            port_range: String like "1-1024" or "22,80,443".

        Returns:
            List of open-port dicts.
        """
        logger.info("Starting port scan on %s (range: %s)", target, port_range)

        if self.use_nmap:
            results = self._scan_nmap(target, port_range)
        else:
            start, end = self._parse_range(port_range)
            results = self._scan_socket(target, start, end)

        # Attach a normalised 'service' keyword to every port for CVE lookup
        for info in results:
            info["service"] = self._identify_service(info)

        logger.info("Scan complete — %d open port(s) found", len(results))
        return results

    # ------------------------------------------------------------------
    # Internal: Nmap scanner
    # ------------------------------------------------------------------

    def _scan_nmap(self, target: str, port_range: str) -> list[dict]:
        try:
            import nmap  # type: ignore
        except ImportError:
            logger.warning("python-nmap not installed. Falling back to socket scanner.")
            start, end = self._parse_range(port_range)
            return self._scan_socket(target, start, end)

        nm = nmap.PortScanner()
        logger.info("Running Nmap scan (args: -sV -T4) ...")

        try:
            nm.scan(target, port_range, arguments="-sV -T4")
        except Exception as exc:
            logger.error("Nmap scan failed: %s — falling back to socket scanner", exc)
            start, end = self._parse_range(port_range)
            return self._scan_socket(target, start, end)

        open_ports: list[dict] = []
        for host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                for port in sorted(nm[host][proto].keys()):
                    info = nm[host][proto][port]
                    if info["state"] != "open":
                        continue
                    entry = {
                        "host":    host,
                        "port":    port,
                        "state":   "open",
                        "proto":   proto,
                        "service": info.get("name", "unknown"),
                        "product": info.get("product", ""),
                        "version": info.get("version", ""),
                        "banner":  "",
                    }
                    open_ports.append(entry)
                    logger.info(
                        "  OPEN  %s/%s  %s  %s  %s",
                        port, proto,
                        entry["service"], entry["product"], entry["version"],
                    )

        return open_ports

    # ------------------------------------------------------------------
    # Internal: raw-socket scanner
    # ------------------------------------------------------------------

    def _scan_socket(self, target: str, start: int, end: int) -> list[dict]:
        try:
            target_ip = socket.gethostbyname(target)
        except socket.gaierror:
            logger.error("Cannot resolve hostname: %s", target)
            return []

        total = end - start + 1
        milestone = max(100, total // 8)   # emit a progress line ~8 times across the range
        logger.info("[*] Socket scan %s  ports %d-%d  (%d total)", target_ip, start, end, total)

        open_ports: list[dict] = []
        for port in range(start, end + 1):
            # Periodic progress pulse so the terminal isn't silent
            offset = port - start
            if offset > 0 and offset % milestone == 0:
                pct = offset / total * 100
                logger.info("[~] Scanning ... %d%% (port %d / %d)", int(pct), port, end)

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            if sock.connect_ex((target_ip, port)) == 0:
                banner = grab_banner(target_ip, port, timeout=2.0)
                svc_hint = (banner or "").split("\n")[0][:60] if banner else ""
                entry = {
                    "host":    target_ip,
                    "port":    port,
                    "state":   "open",
                    "proto":   "tcp",
                    "service": "",
                    "product": "",
                    "version": "",
                    "banner":  banner or "No banner",
                }
                open_ports.append(entry)
                logger.info("[+] %d/tcp  OPEN  %s", port, svc_hint)
            sock.close()

        logger.info("[*] Socket scan complete — %d open port(s) found", len(open_ports))
        return open_ports

    # ------------------------------------------------------------------
    # Internal: helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_range(port_range: str) -> tuple[int, int]:
        """Parse '22-1024' into (22, 1024)."""
        parts = port_range.split("-")
        if len(parts) == 2:
            return int(parts[0]), int(parts[1])
        # single port
        p = int(parts[0])
        return p, p

    @staticmethod
    def _identify_service(port_info: dict) -> str:
        """Return the best search keyword for CVE lookup.

        Priority:
            1. Nmap product + version string
            2. Known keyword found in banner
            3. Static port-to-service map
        """
        # Nmap gave us a product name
        product = port_info.get("product", "").strip()
        if product:
            version = port_info.get("version", "").strip()
            return f"{product} {version}".strip()

        # Banner inspection
        banner = port_info.get("banner", "")
        if banner and banner != "No banner":
            known = [
                "Apache", "nginx", "OpenSSH", "MySQL", "vsftpd",
                "Redis", "PostgreSQL", "MongoDB", "Samba", "ProFTPD",
                "Postfix", "OpenSSL", "IIS",
            ]
            for kw in known:
                if kw.lower() in banner.lower():
                    return kw

        # Port-to-service fallback
        return PORT_SERVICE_MAP.get(port_info["port"], f"port-{port_info['port']}")
