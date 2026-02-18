"""
CORS Misconfiguration Scanner v2.0

Detects:
1. Arbitrary origin reflection (Access-Control-Allow-Origin mirrors attacker domain)
2. Null origin allowed
3. Wildcard with credentials
4. Pre-flight misconfiguration
5. Subdomain trust abuse
6. Regex bypass (e.g. evil-target.com, targetevil.com)
7. Backtick origin bypass
8. Cache poisoning via Vary: Origin
9. Exposed sensitive headers
10. POST-based CORS with JSON content type

Integrates with: main_v3 pipeline
"""

import re
import asyncio
import aiohttp
from typing import Dict, List, Optional
from dataclasses import dataclass
from urllib.parse import urlparse
from loguru import logger


@dataclass
class CORSResult:
    url: str
    vulnerable: bool = False
    cors_type: str = ""           # origin_reflect, null_origin, wildcard_creds, subdomain_trust, regex_bypass, cache_poison, exposed_headers
    evidence: str = ""
    payload_origin: str = ""
    acao_header: str = ""         # Access-Control-Allow-Origin value
    acac_header: str = ""         # Access-Control-Allow-Credentials value
    confidence: float = 0.0
    severity: str = "high"


# Sensitive headers that shouldn't be exposed
_SENSITIVE_HEADERS = frozenset({
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-session-id", "x-forwarded-for",
})


class CORSScanner:
    """CORS misconfiguration detection engine v2.0."""

    def __init__(self, config=None):
        self.timeout = 10
        self._semaphore = asyncio.Semaphore(8)
        self._max_body_read = 30_000

    async def scan(
        self, url: str, session: aiohttp.ClientSession, waf_name: Optional[str] = None,
    ) -> List[CORSResult]:
        """
        Test URL for CORS misconfigurations.

        Sends requests with various Origin headers and analyzes
        Access-Control-Allow-Origin / Allow-Credentials responses.
        """
        results: List[CORSResult] = []
        parsed = urlparse(url)
        target_domain = parsed.netloc.split(':')[0]  # strip port

        # Generate test origins
        test_origins = self._generate_test_origins(target_domain, parsed.scheme)

        for origin, test_type in test_origins:
            async with self._semaphore:
                try:
                    headers = {"Origin": origin}
                    async with session.get(
                        url, headers=headers, ssl=False,
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                        allow_redirects=False,   # FIX: redirects can strip CORS headers
                    ) as resp:
                        acao = resp.headers.get("Access-Control-Allow-Origin", "")
                        acac = resp.headers.get("Access-Control-Allow-Credentials", "")

                        result = self._analyze_cors(
                            url, origin, test_type, acao, acac, target_domain,
                        )
                        if result:
                            results.append(result)

                        # Check cache poisoning (missing Vary: Origin)
                        if acao and acao != "*":
                            vary = resp.headers.get("Vary", "")
                            if "origin" not in vary.lower():
                                results.append(CORSResult(
                                    url=url, vulnerable=True,
                                    cors_type="cache_poison",
                                    evidence=f"ACAO={acao} but Vary header missing 'Origin' — cache poisoning possible",
                                    payload_origin=origin,
                                    acao_header=acao, acac_header=acac,
                                    confidence=0.70, severity="medium",
                                ))

                        # Check exposed sensitive headers
                        aceh = resp.headers.get("Access-Control-Expose-Headers", "")
                        if aceh:
                            exposed = {h.strip().lower() for h in aceh.split(",")}
                            leaked = exposed & _SENSITIVE_HEADERS
                            if leaked:
                                results.append(CORSResult(
                                    url=url, vulnerable=True,
                                    cors_type="exposed_headers",
                                    evidence=f"Sensitive headers exposed via CORS: {', '.join(leaked)}",
                                    payload_origin=origin,
                                    acao_header=acao, acac_header=acac,
                                    confidence=0.80, severity="medium",
                                ))

                except Exception as e:
                    logger.debug(f"[CORS] Error testing {origin}: {e}")

        # Test preflight
        preflight = await self._test_preflight(url, session, target_domain)
        if preflight:
            results.append(preflight)

        # Test POST-based CORS with JSON content type
        post_cors = await self._test_post_cors(url, session, target_domain)
        if post_cors:
            results.append(post_cors)

        # Test Private Network Access (CORS-RFC1918 / PNA)
        pna_result = await self._test_private_network_access(url, session)
        if pna_result:
            results.append(pna_result)

        if results:
            logger.info(f"[CORS] Found {len(results)} CORS issues on {url[:60]}")

        return results

    def _generate_test_origins(self, domain: str, scheme: str) -> List[tuple]:
        """Generate origins to test CORS behavior."""
        base = domain.split(':')[0]
        parts = base.split('.')

        origins = [
            # Arbitrary origin
            (f"{scheme}://evil.com", "origin_reflect"),
            (f"{scheme}://attacker.com", "origin_reflect"),

            # Null origin (sandboxed iframes, data: URIs)
            ("null", "null_origin"),

            # Regex bypass variants
            (f"{scheme}://evil-{base}", "regex_bypass"),
            (f"{scheme}://{base}.evil.com", "regex_bypass"),
            (f"{scheme}://{base}evil.com", "regex_bypass"),       # suffix confusion
            (f"{scheme}://evil{base}", "regex_bypass"),           # prefix confusion
        ]

        # Root domain extraction for deeper bypass tests
        if len(parts) >= 2:
            root = '.'.join(parts[-2:])
            origins.extend([
                (f"{scheme}://evil.{root}", "subdomain_trust"),
                (f"{scheme}://test.{root}", "subdomain_trust"),
                (f"{scheme}://xss.{root}", "subdomain_trust"),
            ])

        # Backtick origin (bypasses some regex validators)
        origins.append((f"{scheme}://evil.com`{base}", "backtick_bypass"))

        # Underscore origin (some validators fail on underscores)
        origins.append((f"{scheme}://evil_{base}", "underscore_bypass"))

        # Special characters in origin
        origins.append((f"{scheme}://{base}%60.evil.com", "encoded_backtick"))

        # HTTP when target is HTTPS (protocol downgrade)
        if scheme == "https":
            origins.append((f"http://{base}", "protocol_downgrade"))

        # Non-HTTP scheme origins (file://, chrome-extension://, etc.)
        origins.extend([
            ("file://", "file_origin"),
            ("chrome-extension://aabbccddeeff0011223344", "chrome_ext_origin"),
            ("moz-extension://aabbccddeeff0011223344", "moz_ext_origin"),
            ("ms-browser-extension://aabbccddeeff0011", "ms_ext_origin"),
        ])

        return origins

    def _analyze_cors(
        self, url: str, origin: str, test_type: str,
        acao: str, acac: str, target_domain: str,
    ) -> Optional[CORSResult]:
        """Analyze CORS response headers."""

        if not acao:
            return None

        creds = acac.lower() == "true"

        # ── Arbitrary origin reflection ──────────────────
        if acao == origin and origin not in ("null",):
            # FIX: Proper domain comparison instead of substring check
            origin_domain = self._extract_domain(origin)
            if origin_domain and not self._is_same_site(origin_domain, target_domain):
                return CORSResult(
                    url=url, vulnerable=True,
                    cors_type="origin_reflect",
                    evidence="Server reflects arbitrary Origin in ACAO",
                    payload_origin=origin,
                    acao_header=acao, acac_header=acac,
                    confidence=0.95 if creds else 0.80,
                    severity="critical" if creds else "high",
                )

        # ── Null origin ──────────────────────────────────
        if acao == "null" and origin == "null":
            return CORSResult(
                url=url, vulnerable=True,
                cors_type="null_origin",
                evidence="Server allows null origin",
                payload_origin="null",
                acao_header=acao, acac_header=acac,
                confidence=0.90 if creds else 0.70,
                severity="high" if creds else "medium",
            )

        # ── Wildcard with credentials ────────────────────
        if acao == "*" and creds:
            return CORSResult(
                url=url, vulnerable=True,
                cors_type="wildcard_creds",
                evidence="Wildcard ACAO with credentials allowed",
                payload_origin=origin,
                acao_header=acao, acac_header=acac,
                confidence=0.95, severity="critical",
            )

        # ── Regex bypass — origin accepted but shouldn't be ──
        if test_type == "regex_bypass" and acao == origin:
            return CORSResult(
                url=url, vulnerable=True,
                cors_type="regex_bypass",
                evidence=f"Loose regex allows bypass origin: {origin}",
                payload_origin=origin,
                acao_header=acao, acac_header=acac,
                confidence=0.85, severity="high",
            )

        # ── Subdomain trust ──────────────────────────────
        if test_type == "subdomain_trust" and acao == origin:
            return CORSResult(
                url=url, vulnerable=True,
                cors_type="subdomain_trust",
                evidence=f"Trusts arbitrary subdomain: {origin}",
                payload_origin=origin,
                acao_header=acao, acac_header=acac,
                confidence=0.80, severity="medium",
            )

        # ── Backtick / underscore / encoded bypass ───────
        if test_type in ("backtick_bypass", "underscore_bypass", "encoded_backtick"):
            if acao == origin:
                return CORSResult(
                    url=url, vulnerable=True,
                    cors_type=test_type,
                    evidence=f"Special-char bypass accepted: {origin}",
                    payload_origin=origin,
                    acao_header=acao, acac_header=acac,
                    confidence=0.85, severity="high",
                )

        # ── Protocol downgrade ───────────────────────────
        if test_type == "protocol_downgrade" and acao == origin:
            return CORSResult(
                url=url, vulnerable=True,
                cors_type="protocol_downgrade",
                evidence=f"HTTP origin accepted on HTTPS target: {origin}",
                payload_origin=origin,
                acao_header=acao, acac_header=acac,
                confidence=0.75, severity="medium",
            )
        # ── Non-HTTP scheme origin (file://, chrome-extension://, etc.) ──
        if test_type in ("file_origin", "chrome_ext_origin", "moz_ext_origin", "ms_ext_origin"):
            if acao == origin:
                return CORSResult(
                    url=url, vulnerable=True,
                    cors_type=test_type,
                    evidence=f"Non-HTTP scheme origin accepted: {origin}",
                    payload_origin=origin,
                    acao_header=acao, acac_header=acac,
                    confidence=0.85, severity="high" if creds else "medium",
                )
        return None

    async def _test_preflight(
        self, url: str, session: aiohttp.ClientSession, target_domain: str,
    ) -> Optional[CORSResult]:
        """Test OPTIONS preflight for misconfig."""
        async with self._semaphore:
            try:
                headers = {
                    "Origin": "https://evil.com",
                    "Access-Control-Request-Method": "PUT",
                    "Access-Control-Request-Headers": "X-Custom-Header, Authorization",
                }
                async with session.options(
                    url, headers=headers, ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                ) as resp:
                    acao = resp.headers.get("Access-Control-Allow-Origin", "")
                    acam = resp.headers.get("Access-Control-Allow-Methods", "")
                    acah = resp.headers.get("Access-Control-Allow-Headers", "")

                    if acao == "https://evil.com" and ("PUT" in acam or "DELETE" in acam):
                        return CORSResult(
                            url=url, vulnerable=True,
                            cors_type="preflight_misconfig",
                            evidence=f"Preflight allows dangerous methods from evil origin. Methods: {acam}",
                            payload_origin="https://evil.com",
                            acao_header=acao,
                            confidence=0.90, severity="high",
                        )

                    # Check if Authorization header is allowed from arbitrary origin
                    if acao == "https://evil.com" and acah:
                        allowed = {h.strip().lower() for h in acah.split(",")}
                        if "authorization" in allowed:
                            return CORSResult(
                                url=url, vulnerable=True,
                                cors_type="preflight_auth_leak",
                                evidence=f"Preflight allows Authorization header from evil origin",
                                payload_origin="https://evil.com",
                                acao_header=acao,
                                confidence=0.90, severity="critical",
                            )

            except Exception as e:
                logger.debug(f"[CORS] Preflight error: {e}")
        return None

    async def _test_post_cors(
        self, url: str, session: aiohttp.ClientSession, target_domain: str,
    ) -> Optional[CORSResult]:
        """Test POST with JSON content-type to check CORS on mutation endpoints."""
        async with self._semaphore:
            try:
                headers = {
                    "Origin": "https://evil.com",
                    "Content-Type": "application/json",
                }
                async with session.post(
                    url, data='{"test":1}', headers=headers, ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    allow_redirects=False,
                ) as resp:
                    acao = resp.headers.get("Access-Control-Allow-Origin", "")
                    acac = resp.headers.get("Access-Control-Allow-Credentials", "")
                    creds = acac.lower() == "true"

                    if acao == "https://evil.com":
                        return CORSResult(
                            url=url, vulnerable=True,
                            cors_type="post_json_cors",
                            evidence=f"POST with JSON body allows evil origin (ACAO={acao}, ACAC={acac})",
                            payload_origin="https://evil.com",
                            acao_header=acao, acac_header=acac,
                            confidence=0.90 if creds else 0.75,
                            severity="critical" if creds else "high",
                        )
            except Exception as e:
                logger.debug(f"[CORS] POST test error: {e}")
        return None

    # ── Helpers ───────────────────────────────────────────────

    @staticmethod
    def _extract_domain(origin: str) -> str:
        """Extract domain from origin URL."""
        try:
            parsed = urlparse(origin)
            return parsed.netloc.split(':')[0] if parsed.netloc else ""
        except Exception:
            return ""

    @staticmethod
    def _is_same_site(domain_a: str, domain_b: str) -> bool:
        """Check if two domains share the same registrable domain (eTLD+1).
        
        Simple suffix check: domain_a must either equal domain_b
        or end with .<domain_b>.  This avoids the old substring bug
        where evil-api.example.com.attacker.com would match.
        """
        a = domain_a.lower().rstrip('.')
        b = domain_b.lower().rstrip('.')
        return a == b or a.endswith(f".{b}")

    # ── Private Network Access (CORS-RFC1918) ───────────────

    async def _test_private_network_access(
        self, url: str, session: aiohttp.ClientSession,
    ) -> Optional[CORSResult]:
        """Test if the server permits Private Network Access (PNA / CORS-RFC1918).

        Sends a preflight with Access-Control-Request-Private-Network: true
        to see if internal/local network resources can be accessed cross-origin.
        """
        async with self._semaphore:
            try:
                headers = {
                    "Origin": "https://evil.com",
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Private-Network": "true",
                }
                async with session.options(
                    url, headers=headers, ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                ) as resp:
                    acao = resp.headers.get("Access-Control-Allow-Origin", "")
                    acapn = resp.headers.get("Access-Control-Allow-Private-Network", "")

                    if acapn.lower() == "true" and acao:
                        return CORSResult(
                            url=url, vulnerable=True,
                            cors_type="private_network_access",
                            evidence=f"Private Network Access allowed from {acao} (PNA/CORS-RFC1918)",
                            payload_origin="https://evil.com",
                            acao_header=acao, acac_header=acapn,
                            confidence=0.95, severity="critical",
                        )
            except Exception as e:
                logger.debug(f"[CORS] PNA test error: {e}")
        return None

