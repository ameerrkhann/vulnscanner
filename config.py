"""
config.py — Default settings for the vulnerability scanner.

Set your NVD API key here to increase the rate limit from
5 requests/30 s (unauthenticated) to 50 requests/30 s.

Register for a free key at:
    https://nvd.nist.gov/developers/request-an-api-key
"""

# ---------------------------------------------------------------------------
# NVD API
# ---------------------------------------------------------------------------

# Set to your key string, e.g. "abc1234-..."  or leave as None for anonymous.
NVD_API_KEY = None

# Seconds to sleep between NVD requests (auto-adjusted based on key presence)
NVD_DELAY_WITH_KEY    = 1    # ~50 req / 30 s
NVD_DELAY_WITHOUT_KEY = 6    # ~5  req / 30 s

NVD_MAX_RESULTS = 10          # CVEs to fetch per service keyword

# ---------------------------------------------------------------------------
# Scanning defaults
# ---------------------------------------------------------------------------

DEFAULT_PORT_RANGE  = "1-1024"
DEFAULT_OUTPUT_DIR  = "reports"
DEFAULT_SCAN_TIMEOUT = 2       # seconds per socket connection attempt

# ---------------------------------------------------------------------------
# Nmap
# ---------------------------------------------------------------------------

NMAP_ARGUMENTS = "-sV -T4"     # version detection, aggressive timing

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

REPORT_MAX_DESC_LEN = 200      # truncate CVE descriptions in HTML/CSV
