"""
scanner/cve_lookup.py — CVE lookups via the NVD API v2.

Provides:
    CVELookup     — main class with .search() and .lookup_cve() methods
    CVEResult     — typed dataclass for a single CVE finding
"""

import logging
import time
from dataclasses import dataclass, field

import requests

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# CVSS severity → numeric weight for sorting
SEVERITY_WEIGHT: dict[str | None, int] = {
    "CRITICAL": 4,
    "HIGH":     3,
    "MEDIUM":   2,
    "LOW":      1,
    None:       0,
}


@dataclass
class CVEResult:
    """A single CVE finding extracted from the NVD API response."""

    cve_id:      str
    description: str
    base_score:  float | None
    severity:    str | None        # CRITICAL / HIGH / MEDIUM / LOW / None
    published:   str               # ISO-8601 date string
    service:     str = ""          # which service this was matched to
    port:        int = 0           # port the service was found on
    references:  list[str] = field(default_factory=list)

    @property
    def severity_weight(self) -> int:
        return SEVERITY_WEIGHT.get(self.severity, 0)


class CVELookup:
    """Query the NVD API v2 for CVEs related to discovered services.

    Rate limits:
        Without API key : 5  requests / 30 s  → sleep 6 s between calls
        With    API key : 50 requests / 30 s  → sleep 1 s between calls

    Usage:
        lookup = CVELookup(api_key="abc123")
        cves = lookup.search("Apache httpd 2.4.52", max_results=10)
    """

    def __init__(self, api_key: str | None = None, delay: float | None = None):
        """
        Args:
            api_key: NVD API key (optional). Increases rate limit significantly.
            delay:   Override the inter-request sleep in seconds.
        """
        self.api_key = api_key
        self.delay = delay if delay is not None else (1.0 if api_key else 6.0)
        self._last_request_time: float = 0.0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def search(
        self,
        keyword: str,
        severity: str | None = None,
        max_results: int = 10,
    ) -> list[CVEResult]:
        """Search CVEs by keyword with optional severity filter.

        Args:
            keyword:     Service name / version string (e.g. "OpenSSH 8.9p1").
            severity:    Optional filter: LOW | MEDIUM | HIGH | CRITICAL.
            max_results: Max results to return (NVD hard cap is 2000).

        Returns:
            List of CVEResult objects, sorted by CVSS score descending.
        """
        params: dict = {
            "keywordSearch":  keyword,
            "resultsPerPage": max_results,
            "startIndex":     0,
        }
        if severity:
            params["cvssV3Severity"] = severity.upper()

        data = self._get(params)
        if data is None:
            return []

        results = self._parse_response(data)
        results.sort(key=lambda c: (c.base_score or 0), reverse=True)
        logger.debug("  %d CVE(s) returned for '%s'", len(results), keyword)
        return results

    def lookup_cve(self, cve_id: str) -> CVEResult | None:
        """Fetch a single CVE by ID (e.g. 'CVE-2021-44228').

        Returns:
            CVEResult or None if not found / request failed.
        """
        data = self._get({"cveId": cve_id})
        if data is None:
            return None
        results = self._parse_response(data)
        return results[0] if results else None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _get(self, params: dict) -> dict | None:
        """Perform a rate-limited GET against the NVD API.

        Sleeps the required delay since the last request, then fetches.
        Handles HTTP 403 (rate limit exceeded) with a 35-second backoff.

        Returns:
            Parsed JSON dict, or None on failure.
        """
        elapsed = time.monotonic() - self._last_request_time
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)

        headers: dict[str, str] = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        attempt = 0
        while attempt < 3:
            try:
                self._last_request_time = time.monotonic()
                response = requests.get(
                    NVD_API_URL, params=params, headers=headers, timeout=30
                )

                if response.status_code == 403:
                    logger.warning(
                        "NVD rate limit hit (403). Backing off 35 s ..."
                    )
                    time.sleep(35)
                    attempt += 1
                    continue

                response.raise_for_status()
                return response.json()

            except requests.exceptions.Timeout:
                logger.warning("NVD request timed out (attempt %d/3)", attempt + 1)
            except requests.exceptions.ConnectionError as exc:
                logger.warning("Network error: %s (attempt %d/3)", exc, attempt + 1)
            except requests.exceptions.HTTPError as exc:
                logger.error("HTTP error from NVD: %s", exc)
                return None

            attempt += 1
            time.sleep(2 ** attempt)

        logger.error("NVD request failed after 3 attempts for params: %s", params)
        return None

    @staticmethod
    def _parse_response(data: dict) -> list[CVEResult]:
        """Extract CVEResult objects from a raw NVD API response dict."""
        results: list[CVEResult] = []

        for item in data.get("vulnerabilities", []):
            cve = item["cve"]

            # CVE ID
            cve_id = cve.get("id", "")

            # English description
            description = ""
            for desc in cve.get("descriptions", []):
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break

            # CVSS score: v3.1 → v3.0 → v2 fallback
            base_score: float | None = None
            severity: str | None = None
            metrics = cve.get("metrics", {})

            for key in ("cvssMetricV31", "cvssMetricV30"):
                if key in metrics and metrics[key]:
                    cvss = metrics[key][0]["cvssData"]
                    base_score = cvss.get("baseScore")
                    severity   = cvss.get("baseSeverity")
                    break
            else:
                if "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
                    cvss      = metrics["cvssMetricV2"][0]["cvssData"]
                    base_score = cvss.get("baseScore")
                    severity   = metrics["cvssMetricV2"][0].get("baseSeverity")

            # External references
            refs = [
                r.get("url", "")
                for r in cve.get("references", [])
                if r.get("url")
            ]

            results.append(
                CVEResult(
                    cve_id=cve_id,
                    description=description,
                    base_score=base_score,
                    severity=severity,
                    published=cve.get("published", ""),
                    references=refs[:5],  # keep top 5
                )
            )

        return results
