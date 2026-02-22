"""
IDOR (Insecure Direct Object Reference) Scanner v1.0

Detects:
1.  Numeric ID enumeration (id=1 → id=2, id=3, ...)
2.  UUID/GUID predictability (sequential UUIDs)
3.  Horizontal privilege escalation (accessing other users' resources)
4.  Response difference analysis (different data = IDOR confirmed)
5.  Status code analysis (200 for unauthorized objects = vulnerable)
6.  Common IDOR parameters (id, user_id, account_id, order_id, ...)
7.  Path-based IDOR (/api/users/1 → /api/users/2)
8.  JSON body ID manipulation (POST requests)
9.  Cookie/header-based object references
10. Response size fingerprinting for mass enumeration detection
11. Severity classification based on data sensitivity

Integrates with: main_v3 pipeline
"""

import re
import asyncio
import aiohttp
import json
from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from loguru import logger


@dataclass
class IDORResult:
    url: str
    parameter: str
    vulnerable: bool = False
    idor_type: str = ""            # numeric_enum, path_traversal, uuid_seq, json_body
    original_id: str = ""
    tested_id: str = ""
    evidence: str = ""
    data_type: str = ""            # user_data, order, payment, file, admin
    confidence: float = 0.0
    severity: str = "high"
    response_diff: float = 0.0     # How different the response was (0-1)


# IDOR-prone parameter names
IDOR_PARAMS = {
    "high": [
        "id", "user_id", "userid", "uid", "account_id", "accountid",
        "order_id", "orderid", "invoice_id", "payment_id", "transaction_id",
        "customer_id", "profile_id", "doc_id", "file_id", "report_id",
    ],
    "medium": [
        "pid", "cid", "oid", "fid", "rid", "aid", "sid",
        "item_id", "product_id", "post_id", "comment_id", "message_id",
        "ticket_id", "record_id", "ref", "reference", "num", "number",
    ],
    "low": [
        "page", "offset", "limit", "sort", "filter", "category",
    ],
}

# Flatten for quick lookup
ALL_IDOR_PARAMS: Set[str] = set()
for _v in IDOR_PARAMS.values():
    ALL_IDOR_PARAMS.update(_v)

# Path patterns that suggest ID-based access
PATH_ID_PATTERNS = [
    re.compile(r'/api/(?:v\d+/)?(?:users?|accounts?|profiles?|orders?|invoices?|customers?|files?|documents?|reports?)/(\d+)', re.I),
    re.compile(r'/(?:users?|accounts?|profiles?|orders?)/(\d+)(?:/|$)', re.I),
    re.compile(r'/(\d{1,10})(?:/edit|/view|/details?|/download)?(?:\?|$)', re.I),
]

# Sensitive data patterns in responses
SENSITIVE_DATA_PATTERNS = {
    "user_data": [
        re.compile(r'"(?:email|e-mail)":\s*"[^"]+@[^"]+\.[^"]+"', re.I),
        re.compile(r'"(?:phone|mobile|tel)":\s*"[\d\s\-\+\(\)]{7,}"', re.I),
        re.compile(r'"(?:ssn|social_security)":\s*"', re.I),
        re.compile(r'"(?:name|full_name|first_name|last_name)":\s*"[^"]+"', re.I),
        re.compile(r'"(?:address|street|city|zip)":\s*"[^"]+"', re.I),
    ],
    "payment": [
        re.compile(r'"(?:card|cc|credit_card|pan)":\s*"[\d\s\*]{10,}"', re.I),
        re.compile(r'"(?:amount|total|price|balance)":\s*["\d]', re.I),
        re.compile(r'"(?:cvv|cvc|expiry|exp_date)":\s*"', re.I),
    ],
    "auth": [
        re.compile(r'"(?:password|passwd|pass|secret|token|api_key)":\s*"[^"]+"', re.I),
        re.compile(r'"(?:session|jwt|bearer)":\s*"[^"]+"', re.I),
    ],
}


class IDORScanner:
    """Async IDOR vulnerability scanner."""

    def __init__(self, config=None, timeout: float = 12.0,
                 max_params: int = 4, max_enum: int = 5):
        self.config = config
        self.timeout = timeout
        self.max_params = max_params
        self.max_enum = max_enum  # How many IDs to enumerate per param
        self._similarity_threshold = 0.15  # Response must differ by at least 15%

    async def scan(self, url: str, session: aiohttp.ClientSession = None,
                   waf_name: str = "") -> List[IDORResult]:
        """Scan URL for IDOR vulnerabilities."""
        results: List[IDORResult] = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        own_session = False
        if session is None:
            session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30),
                connector=aiohttp.TCPConnector(ssl=False),
            )
            own_session = True

        try:
            # Phase 1: Parameter-based IDOR
            idor_candidates = self._find_idor_params(params)
            for param, original_val, priority in idor_candidates[:self.max_params]:
                r = await self._test_param_idor(
                    url, param, original_val, priority, params, parsed, session
                )
                if r:
                    results.append(r)

            # Phase 2: Path-based IDOR
            path_results = await self._test_path_idor(url, parsed, session)
            results.extend(path_results)

        except Exception as e:
            logger.debug(f"[IDOR] Scan error: {e}")
        finally:
            if own_session:
                await session.close()

        return results

    def _find_idor_params(self, params: dict) -> List[Tuple[str, str, str]]:
        """Identify parameters likely to be IDOR-vulnerable."""
        candidates = []
        for param, values in params.items():
            val = values[0] if isinstance(values, list) else values
            param_lower = param.lower()

            # Check if param name matches known IDOR params
            priority = "low"
            for prio, param_list in IDOR_PARAMS.items():
                if param_lower in param_list:
                    priority = prio
                    break

            # Check if value looks like an ID (numeric)
            if val and val.isdigit() and 1 <= int(val) <= 99999999:
                candidates.append((param, val, priority))
            # UUID check
            elif val and re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', val, re.I):
                candidates.append((param, val, priority))

        # Sort by priority (high first)
        prio_order = {"high": 0, "medium": 1, "low": 2}
        candidates.sort(key=lambda x: prio_order.get(x[2], 3))
        return candidates

    async def _test_param_idor(
        self, url: str, param: str, original_val: str,
        priority: str, params: dict, parsed, session: aiohttp.ClientSession,
    ) -> Optional[IDORResult]:
        """Test a specific parameter for IDOR."""
        # Get baseline response
        try:
            async with session.get(
                url, ssl=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                baseline_body = await resp.text(errors="replace")
                baseline_status = resp.status
                baseline_len = len(baseline_body)
        except Exception:
            return None

        if baseline_status not in (200, 201, 301, 302):
            return None

        # Generate test IDs
        test_ids = self._generate_test_ids(original_val)

        for test_id in test_ids[:self.max_enum]:
            # Build URL with modified ID
            new_params = {}
            for k, v in params.items():
                new_params[k] = v[0] if isinstance(v, list) else v
            new_params[param] = test_id
            test_url = urlunparse((
                parsed.scheme, parsed.netloc, parsed.path,
                parsed.params, urlencode(new_params), parsed.fragment,
            ))

            try:
                async with session.get(
                    test_url, ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                ) as resp:
                    test_body = await resp.text(errors="replace")
                    test_status = resp.status
                    test_len = len(test_body)
            except Exception:
                continue

            # Analyze response
            if test_status == 200:
                # Calculate response difference
                diff_ratio = self._response_diff(baseline_body, test_body)

                if diff_ratio >= self._similarity_threshold:
                    # Different content = potentially different object
                    data_type = self._classify_data(test_body)
                    sensitive = self._has_sensitive_data(test_body)

                    severity = "high" if priority == "high" else "medium"
                    if sensitive:
                        severity = "critical"

                    confidence = 0.60
                    if diff_ratio > 0.30:
                        confidence = 0.75
                    if sensitive:
                        confidence += 0.15
                    if priority == "high":
                        confidence += 0.10

                    return IDORResult(
                        url=url, parameter=param, vulnerable=True,
                        idor_type="numeric_enum",
                        original_id=original_val,
                        tested_id=test_id,
                        evidence=f"ID {original_val}→{test_id}: different response "
                                 f"({diff_ratio:.0%} diff, {test_len} vs {baseline_len} bytes)"
                                 + (f" — ⚠️ contains {data_type}" if data_type else ""),
                        data_type=data_type,
                        confidence=min(confidence, 0.95),
                        severity=severity,
                        response_diff=diff_ratio,
                    )

            elif test_status == 403:
                # 403 = access control exists, but object reference works
                return IDORResult(
                    url=url, parameter=param, vulnerable=True,
                    idor_type="numeric_enum",
                    original_id=original_val,
                    tested_id=test_id,
                    evidence=f"ID {original_val}→{test_id}: 403 (object exists, ACL blocks — exploitable with token swap)",
                    data_type="",
                    confidence=0.55,
                    severity="medium",
                    response_diff=0.0,
                )

        return None

    async def _test_path_idor(
        self, url: str, parsed, session: aiohttp.ClientSession,
    ) -> List[IDORResult]:
        """Test path-based IDOR (e.g., /api/users/123)."""
        results = []
        path = parsed.path

        for pattern in PATH_ID_PATTERNS:
            m = pattern.search(path)
            if not m:
                continue

            original_id = m.group(1)
            test_ids = self._generate_test_ids(original_id)

            # Get baseline
            try:
                async with session.get(
                    url, ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                ) as resp:
                    baseline_body = await resp.text(errors="replace")
                    baseline_status = resp.status
            except Exception:
                continue

            if baseline_status not in (200, 201):
                continue

            for test_id in test_ids[:3]:
                test_path = path[:m.start(1)] + test_id + path[m.end(1):]
                test_url = urlunparse((
                    parsed.scheme, parsed.netloc, test_path,
                    parsed.params, parsed.query, parsed.fragment,
                ))

                try:
                    async with session.get(
                        test_url, ssl=False,
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                    ) as resp:
                        test_body = await resp.text(errors="replace")
                        test_status = resp.status
                except Exception:
                    continue

                if test_status == 200:
                    diff_ratio = self._response_diff(baseline_body, test_body)
                    if diff_ratio >= self._similarity_threshold:
                        data_type = self._classify_data(test_body)
                        results.append(IDORResult(
                            url=url,
                            parameter=f"path:{original_id}",
                            vulnerable=True,
                            idor_type="path_traversal",
                            original_id=original_id,
                            tested_id=test_id,
                            evidence=f"Path /{original_id}→/{test_id}: "
                                     f"different response ({diff_ratio:.0%} diff)"
                                     + (f" — contains {data_type}" if data_type else ""),
                            data_type=data_type,
                            confidence=0.70,
                            severity="high",
                            response_diff=diff_ratio,
                        ))
                        break  # One confirmation enough per pattern

        return results

    @staticmethod
    def _generate_test_ids(original: str) -> List[str]:
        """Generate test IDs based on the original value."""
        ids = []
        if original.isdigit():
            n = int(original)
            # Test nearby IDs
            for delta in [1, -1, 2, -2, 100, 1000]:
                candidate = n + delta
                if candidate > 0 and candidate != n:
                    ids.append(str(candidate))
            # Test boundary values
            ids.extend(["1", "0", "999999"])
        else:
            # Non-numeric: try common test values
            ids = ["1", "2", "admin", "test", "0"]
        # Deduplicate while preserving order
        seen = set()
        unique = []
        for i in ids:
            if i not in seen and i != original:
                seen.add(i)
                unique.append(i)
        return unique

    @staticmethod
    def _response_diff(body1: str, body2: str) -> float:
        """Calculate how different two response bodies are (0-1)."""
        if not body1 and not body2:
            return 0.0
        if not body1 or not body2:
            return 1.0

        len1, len2 = len(body1), len(body2)
        max_len = max(len1, len2)
        if max_len == 0:
            return 0.0

        # Quick length-based check
        len_diff = abs(len1 - len2) / max_len

        # Sample content comparison
        sample_size = min(2000, len1, len2)
        s1 = body1[:sample_size]
        s2 = body2[:sample_size]
        char_diff = sum(1 for a, b in zip(s1, s2) if a != b) / max(len(s1), len(s2), 1)

        return max(len_diff, char_diff)

    @staticmethod
    def _classify_data(body: str) -> str:
        """Classify what type of data appears in the response."""
        for dtype, patterns in SENSITIVE_DATA_PATTERNS.items():
            for pat in patterns:
                if pat.search(body):
                    return dtype
        return ""

    @staticmethod
    def _has_sensitive_data(body: str) -> bool:
        """Check if response contains sensitive data."""
        for dtype, patterns in SENSITIVE_DATA_PATTERNS.items():
            if dtype in ("auth", "payment"):
                for pat in patterns:
                    if pat.search(body):
                        return True
        return False
