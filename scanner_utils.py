"""
Scanner Utilities v7.4 — Shared helpers for all scanner modules.

Functions:
- score_finding(): Unified severity scoring for any finding type
- smart_param_filter(): Filter and prioritize URL parameters across scanners
- encode_payload(): Multi-encoding payload helper (URL, HTML, base64, hex)
- response_diff(): Compare two HTTP responses to isolate injected content
- extract_secrets(): Universal secret extraction from any text
- normalize_url(): Canonical URL normalization for dedup

Used by: sqli_scanner, xss_scanner, ssrf_scanner, ssti_scanner, lfi_scanner,
         dir_fuzzer, crlf_scanner, xxe_scanner, redirect_scanner
"""

import re
import hashlib
import base64
import difflib
from typing import Dict, List, Optional, Tuple, Set
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, quote, unquote
from loguru import logger


# ──────────────────────────────────────────────────────────────────
# Severity Scoring
# ──────────────────────────────────────────────────────────────────

# Base severity weights by vulnerability class
_VULN_BASE_SCORES = {
    "sqli": 9.0,
    "xss": 7.0,
    "ssrf": 8.5,
    "ssti": 9.5,
    "lfi": 8.0,
    "rfi": 9.0,
    "rce": 10.0,
    "xxe": 8.5,
    "crlf": 5.0,
    "redirect": 4.0,
    "dir_fuzz": 5.0,
    "cors": 6.0,
    "jwt": 7.5,
    "graphql": 6.0,
    "nosql": 8.0,
    "smuggling": 8.0,
    "prototype_pollution": 7.0,
    "deserialization": 9.0,
}


def score_finding(
    vuln_type: str,
    confidence: float = 0.5,
    rce_confirmed: bool = False,
    data_extracted: bool = False,
    waf_bypassed: bool = False,
    authenticated: bool = False,
) -> Tuple[float, str]:
    """Compute unified severity score and label.

    Args:
        vuln_type: Vulnerability class (sqli, xss, ssrf, etc.)
        confidence: Detection confidence 0.0-1.0
        rce_confirmed: Whether RCE was confirmed
        data_extracted: Whether sensitive data was actually extracted
        waf_bypassed: Whether a WAF was bypassed
        authenticated: Whether auth was required

    Returns:
        (score: 0.0-10.0, severity_label: critical/high/medium/low/info)
    """
    base = _VULN_BASE_SCORES.get(vuln_type.lower(), 5.0)

    # Modifiers
    score = base * confidence

    if rce_confirmed:
        score = min(10.0, score + 2.0)
    if data_extracted:
        score = min(10.0, score + 1.0)
    if waf_bypassed:
        score = min(10.0, score + 0.5)
    if authenticated:
        score = max(0.0, score - 1.0)  # Lower impact if auth required

    # Label mapping
    if score >= 9.0:
        label = "critical"
    elif score >= 7.0:
        label = "high"
    elif score >= 4.0:
        label = "medium"
    elif score >= 2.0:
        label = "low"
    else:
        label = "info"

    return round(score, 1), label


# ──────────────────────────────────────────────────────────────────
# Parameter Filtering
# ──────────────────────────────────────────────────────────────────

# Parameters that are almost never injectable
_NOISE_PARAMS = {
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
    'fbclid', 'gclid', 'gclsrc', 'dclid', 'msclkid', 'twclid',
    '_ga', '_gid', '__cf_bm', 'cf_chl_jschl_tk',
    'timestamp', 'ts', 'nonce', 'token', 'csrf', 'csrftoken',
    '_', 'cache', 'nocache', 'v', 'ver', 'version',
}

# High-value parameters by scanner type
_SCANNER_PARAM_PRIORITY = {
    "sqli": {'id', 'user_id', 'uid', 'pid', 'cat', 'catid', 'item', 'product',
             'order', 'sort', 'column', 'table', 'select', 'where', 'from'},
    "xss": {'q', 'query', 'search', 'name', 'title', 'msg', 'message', 'text',
             'comment', 'body', 'content', 'value', 'input', 'preview', 'callback'},
    "ssrf": {'url', 'link', 'callback', 'webhook', 'dest', 'destination', 'target',
             'redirect', 'uri', 'img', 'image', 'src', 'source', 'fetch', 'proxy'},
    "lfi": {'file', 'path', 'page', 'include', 'template', 'doc', 'document',
            'folder', 'root', 'dir', 'load', 'read', 'download', 'filename'},
    "ssti": {'name', 'title', 'template', 'tpl', 'content', 'body', 'text',
             'msg', 'message', 'render', 'view', 'display', 'preview', 'email'},
}


def smart_param_filter(
    params: List[str],
    scanner_type: str = "",
    max_params: int = 10,
) -> List[str]:
    """Filter and prioritize URL params for a specific scanner type.

    Removes tracking/noise params, prioritizes scanner-relevant params,
    and caps output.

    Args:
        params: Raw param names from URL
        scanner_type: Scanner type for priority boost (sqli, xss, ssrf, etc.)
        max_params: Maximum params to return

    Returns:
        Sorted list of most promising param names
    """
    # Filter noise
    filtered = [p for p in params if p.lower() not in _NOISE_PARAMS]

    # Get priority set for this scanner
    priority_set = _SCANNER_PARAM_PRIORITY.get(scanner_type.lower(), set())

    def score(p: str) -> int:
        pl = p.lower()
        if pl in priority_set:
            return 0  # Highest priority
        # Generic high-value indicators
        if any(kw in pl for kw in ('id', 'name', 'url', 'path', 'file', 'query', 'search')):
            return 1
        return 2

    filtered.sort(key=score)
    return filtered[:max_params]


# ──────────────────────────────────────────────────────────────────
# Payload Encoding
# ──────────────────────────────────────────────────────────────────

def encode_payload(payload: str, encoding: str = "url") -> str:
    """Encode a payload using the specified method.

    Args:
        payload: Raw payload string
        encoding: One of: url, double_url, html, base64, hex, unicode, mixed

    Returns:
        Encoded payload string
    """
    if encoding == "url":
        return quote(payload, safe='')
    elif encoding == "double_url":
        return quote(quote(payload, safe=''), safe='')
    elif encoding == "html":
        return ''.join(f'&#{ord(c)};' for c in payload)
    elif encoding == "base64":
        return base64.b64encode(payload.encode()).decode()
    elif encoding == "hex":
        return ''.join(f'\\x{ord(c):02x}' for c in payload)
    elif encoding == "unicode":
        return ''.join(f'\\u{ord(c):04x}' for c in payload)
    elif encoding == "mixed":
        # Mix different encodings for evasion
        result = []
        encodings = ["url", "html", "hex"]
        for i, c in enumerate(payload):
            enc = encodings[i % len(encodings)]
            if c.isalpha():
                if enc == "url":
                    result.append(f'%{ord(c):02x}')
                elif enc == "html":
                    result.append(f'&#{ord(c)};')
                elif enc == "hex":
                    result.append(f'\\x{ord(c):02x}')
            else:
                result.append(c)
        return ''.join(result)
    else:
        return payload


# ──────────────────────────────────────────────────────────────────
# Response Diffing
# ──────────────────────────────────────────────────────────────────

def response_diff(
    baseline_body: str,
    injected_body: str,
    context_lines: int = 3,
) -> List[str]:
    """Compare baseline and injected response to isolate injected content.

    Args:
        baseline_body: Response body from benign request
        injected_body: Response body after payload injection
        context_lines: Number of context lines around diffs

    Returns:
        List of diff hunks showing what changed
    """
    baseline_lines = baseline_body.splitlines(keepends=True)
    injected_lines = injected_body.splitlines(keepends=True)

    differ = difflib.unified_diff(
        baseline_lines, injected_lines,
        fromfile='baseline', tofile='injected',
        n=context_lines,
    )

    hunks = []
    current_hunk = []
    for line in differ:
        if line.startswith('@@'):
            if current_hunk:
                hunks.append(''.join(current_hunk))
            current_hunk = [line]
        else:
            current_hunk.append(line)

    if current_hunk:
        hunks.append(''.join(current_hunk))

    return hunks


# ──────────────────────────────────────────────────────────────────
# Secret Extraction
# ──────────────────────────────────────────────────────────────────

_UNIVERSAL_SECRET_PATTERNS = [
    # Credentials
    (re.compile(r'(?:password|passwd|pwd|secret)\s*[=:]\s*["\']?([^\s"\']{4,})', re.I), "credential"),
    (re.compile(r'(?:api_?key|apikey|api_?secret)\s*[=:]\s*["\']?([^\s"\']{8,})', re.I), "api_key"),
    (re.compile(r'(?:auth_?token|access_?token|bearer)\s*[=:]\s*["\']?([^\s"\']{10,})', re.I), "auth_token"),

    # Cloud provider keys
    (re.compile(r'(AKIA[0-9A-Z]{16})'), "aws_access_key"),
    (re.compile(r'(?:aws_secret|secret_access_key)\s*[=:]\s*["\']?([0-9a-zA-Z/+=]{40})', re.I), "aws_secret_key"),
    (re.compile(r'(AIza[0-9A-Za-z\-_]{35})'), "google_api_key"),
    (re.compile(r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com'), "google_oauth"),

    # Payment keys
    (re.compile(r'(sk_live_[0-9a-zA-Z]{24,})'), "stripe_secret"),
    (re.compile(r'(pk_live_[0-9a-zA-Z]{24,})'), "stripe_public"),
    (re.compile(r'(sq0atp-[0-9A-Za-z\-_]{22,})'), "square_token"),

    # SCM tokens
    (re.compile(r'(ghp_[0-9a-zA-Z]{36})'), "github_pat"),
    (re.compile(r'(gho_[0-9a-zA-Z]{36})'), "github_oauth"),
    (re.compile(r'(glpat-[0-9a-zA-Z\-_]{20,})'), "gitlab_pat"),

    # Database URIs
    (re.compile(r'((?:mysql|postgres|postgresql|mongodb|redis|amqp)://[^\s"\'<>]{10,})'), "db_uri"),

    # JWTs
    (re.compile(r'(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})'), "jwt"),

    # Private keys
    (re.compile(r'-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----'), "private_key"),

    # Slack / Discord
    (re.compile(r'(xox[bpoas]-[0-9a-zA-Z]{10,})'), "slack_token"),
    (re.compile(r'(https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+)'), "discord_webhook"),
]


def extract_secrets(text: str) -> List[Dict[str, str]]:
    """Extract secrets/credentials from any text.

    Args:
        text: Text to scan (page content, config file, env variables, etc.)

    Returns:
        List of dicts with keys: type, value, context
    """
    secrets = []
    seen = set()

    for pattern, secret_type in _UNIVERSAL_SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(1) if match.lastindex else match.group(0)
            if value in seen:
                continue
            seen.add(value)

            # Get 30 chars of context before and after
            start = max(0, match.start() - 30)
            end = min(len(text), match.end() + 30)
            context = text[start:end].replace('\n', ' ').strip()

            secrets.append({
                "type": secret_type,
                "value": value,
                "context": context,
            })

    return secrets


# ──────────────────────────────────────────────────────────────────
# URL Normalization
# ──────────────────────────────────────────────────────────────────

def normalize_url(url: str) -> str:
    """Normalize URL for deduplication.

    Strips tracking params, normalizes scheme/host case, sorts query params.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return url

    # Lowercase scheme and host
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()

    # Remove default ports (anchored to end to avoid mangling :8080, :4430, etc.)
    import re as _re_nu
    if scheme == 'http':
        netloc = _re_nu.sub(r':80$', '', netloc)
    if scheme == 'https':
        netloc = _re_nu.sub(r':443$', '', netloc)

    # Strip trailing slash from path (unless root)
    path = parsed.path.rstrip('/') or '/'

    # Parse, filter, and sort query params
    params = parse_qs(parsed.query, keep_blank_values=True)
    filtered = {k: v for k, v in params.items() if k.lower() not in _NOISE_PARAMS}
    sorted_query = urlencode(sorted(filtered.items()), doseq=True)

    return urlunparse((scheme, netloc, path, '', sorted_query, ''))


def url_fingerprint(url: str) -> str:
    """Generate a dedup fingerprint for a URL (path + param names, ignoring values)."""
    parsed = urlparse(url)
    params = sorted(parse_qs(parsed.query, keep_blank_values=True).keys())
    key = f"{parsed.netloc}{parsed.path}?{'&'.join(params)}"
    return hashlib.md5(key.encode()).hexdigest()
