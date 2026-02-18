"""
HTTP Request Smuggling Scanner v1.0

Safe, timing-based detection of HTTP request smuggling vulnerabilities.

Techniques:
1. CL.TE — Front-end uses Content-Length, back-end uses Transfer-Encoding
2. TE.CL — Front-end uses Transfer-Encoding, back-end uses Content-Length
3. TE.TE — Transfer-Encoding obfuscation confuses one hop
4. H2 Smuggling — HTTP/2 → HTTP/1.1 downgrade desync (H2.CL / H2.TE)
5. CL.CL — Duplicate Content-Length with different values

Detection is strictly timing-based: no data exfiltration, no poisoning of
other users' requests. Payloads are minimal and self-contained.

Uses raw asyncio sockets (asyncio.open_connection) for precise header
control — aiohttp normalizes headers and strips duplicates.

Integrates with: main_v3 pipeline
"""

import asyncio
import ssl
import time
import re
import base64
import aiohttp
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from urllib.parse import urlparse
from loguru import logger


# ──────────────────────────────────────────────────────────────────
# Data classes
# ──────────────────────────────────────────────────────────────────

@dataclass
class SmugglingResult:
    """Result of HTTP request smuggling testing."""
    url: str
    technique: str = ""          # cl_te, te_cl, te_te, h2_smuggling, cl_cl
    evidence: str = ""
    confidence: float = 0.0      # 0.0 – 1.0
    server_info: str = ""        # Detected server / reverse proxy
    desync_confirmed: bool = False  # v2.0: Differential response confirmed desync
    severity: str = ""           # v2.0: critical / high / medium / low


# ──────────────────────────────────────────────────────────────────
# Server / proxy fingerprint signatures
# ──────────────────────────────────────────────────────────────────

SERVER_SIGNATURES: Dict[str, List[str]] = {
    "cloudflare": ["cloudflare", "cf-ray", "cf-cache-status"],
    "aws_alb": ["awselb", "x-amzn-requestid", "x-amz-apigw-id"],
    "aws_cloudfront": ["cloudfront", "x-amz-cf-id", "x-amz-cf-pop"],
    "nginx": ["nginx"],
    "haproxy": ["haproxy"],
    "akamai": ["akamai", "x-akamai-transformed", "akamaighost"],
    "varnish": ["varnish", "x-varnish"],
    "apache": ["apache"],
    "iis": ["microsoft-iis"],
    "envoy": ["envoy", "x-envoy-upstream-service-time"],
    "traefik": ["traefik"],
    "caddy": ["caddy"],
    "fastly": ["fastly", "x-served-by", "x-fastly-request-id"],
    "gcp_lb": ["via: 1.1 google", "x-cloud-trace-context"],
    "azure_fd": ["x-azure-ref", "afd"],
    "litespeed": ["litespeed"],
    "squid": ["squid", "x-squid-error"],
}

# Known vulnerable combinations (front → back)
KNOWN_VULN_COMBOS: Dict[Tuple[str, str], List[str]] = {
    ("cloudflare", "nginx"): ["cl_te", "te_te"],
    ("aws_alb", "nginx"): ["cl_te", "te_cl"],
    ("aws_alb", "apache"): ["cl_te"],
    ("haproxy", "apache"): ["cl_te", "te_cl"],
    ("akamai", "apache"): ["te_te"],
    ("aws_cloudfront", "nginx"): ["te_te"],
    ("varnish", "apache"): ["cl_te"],
    ("nginx", "apache"): ["cl_te", "te_cl"],
    ("envoy", "nginx"): ["te_te"],
    ("fastly", "nginx"): ["cl_te"],
}

# TE obfuscation variants for TE.TE detection
TE_OBFUSCATIONS = [
    "Transfer-Encoding: xchunked",
    "Transfer-Encoding : chunked",
    "Transfer-Encoding: chunked\r\nTransfer-encoding: x",
    "Transfer-Encoding:\tchunked",
    "Transfer-Encoding\r\n : chunked",
    " Transfer-Encoding: chunked",
    "X: x\r\nTransfer-Encoding: chunked",
    "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity",
    "Transfer-Encoding: chunked\r\nTransfer-Encoding: cow",
    "Transfer-encoding: chunked",
    "TRANSFER-ENCODING: chunked",
    "Transfer-Encoding:chunked",
]

# Timing thresholds (seconds)
BASELINE_SAMPLES = 3
TIMING_MULTIPLIER = 3.0          # Response must be >= baseline * this
MIN_TIMING_DIFF = 2.0            # Minimum absolute seconds of difference
SMUGGLE_DELAY_HEADER = 10        # Seconds to wait on the "poisoned" request


class RequestSmugglingScanner:
    """
    HTTP Request Smuggling detection engine.

    Uses timing-based differential analysis over raw sockets to detect
    CL.TE, TE.CL, TE.TE, H2.CL/H2.TE, and CL.CL desync vectors.

    No destructive payloads — only self-contained timing probes.
    """

    def __init__(self, timeout: int = 15, proxy: Optional[str] = None):
        self.timeout = timeout
        self.proxy = proxy
        self._ssl_ctx = self._build_ssl_context()

    # ──────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────

    async def scan(
        self, url: str, session: aiohttp.ClientSession,
        waf_name: str = None,
    ) -> List[SmugglingResult]:
        """
        Run all smuggling detection techniques against *url*.

        Uses *session* only for initial server fingerprinting; the actual
        smuggling probes go over raw asyncio sockets so we have full
        control over malformed headers.
        """
        self._waf_name = waf_name  # v7.8: WAF-aware TE obfuscation
        results: List[SmugglingResult] = []
        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        use_tls = parsed.scheme == "https"
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        if not host:
            logger.warning(f"[Smuggling] Invalid URL, skipping: {url}")
            return results

        # 1. Fingerprint the server / reverse proxy stack
        server_info = await self._fingerprint_server(url, session)
        logger.info(
            f"[Smuggling] {url} — server fingerprint: {server_info or 'unknown'}"
        )

        # 2. Establish timing baseline
        baseline = await self._measure_baseline(host, port, use_tls, path)
        if baseline is None:
            logger.warning(
                f"[Smuggling] Could not establish baseline for {url}, skipping"
            )
            return results
        logger.debug(f"[Smuggling] Baseline RTT for {url}: {baseline:.3f}s")

        # 3. Run each detection technique concurrently
        detectors = [
            self._detect_cl_te(host, port, use_tls, path, baseline),
            self._detect_te_cl(host, port, use_tls, path, baseline),
            self._detect_te_te(host, port, use_tls, path, baseline),
            self._detect_cl_cl(host, port, use_tls, path, baseline),
            self._detect_h2_smuggling(host, port, path, session),
            self._detect_request_line_injection(host, port, use_tls, path, baseline),
            self._detect_websocket_smuggling(host, port, use_tls, path, baseline),
            self._detect_header_newline_injection(host, port, use_tls, path, baseline),
        ]

        raw_results = await asyncio.gather(*detectors, return_exceptions=True)

        for item in raw_results:
            if isinstance(item, Exception):
                logger.debug(f"[Smuggling] Detector raised: {item}")
                continue
            if isinstance(item, list):
                for r in item:
                    r.url = url
                    r.server_info = server_info
                    results.append(r)
            elif isinstance(item, SmugglingResult):
                item.url = url
                item.server_info = server_info
                results.append(item)

        if results:
            logger.success(
                f"[Smuggling] {url} — {len(results)} potential issue(s) found"
            )

            # ── v2.0: Differential response confirmation ──────────
            # For high-confidence timing anomalies, send a 2-request
            # desync probe to confirm the vulnerability.
            confirmed_any = False
            for r in results:
                if r.confidence >= 0.50 and r.technique in ("cl_te", "te_cl", "te_te"):
                    try:
                        desync_ok = await self._confirm_desync_differential(
                            host, port, use_tls, path, r.technique,
                        )
                        if desync_ok:
                            r.desync_confirmed = True
                            r.confidence = min(1.0, r.confidence + 0.15)
                            confirmed_any = True
                            logger.success(
                                f"[Smuggling] CONFIRMED desync: {r.technique} @ {url}"
                            )
                    except Exception as exc:
                        logger.debug(f"[Smuggling] Desync confirmation error: {exc}")

            # Assign severity
            for r in results:
                if not r.severity:
                    if r.desync_confirmed:
                        r.severity = "critical"
                    elif r.confidence >= 0.70:
                        r.severity = "high"
                    elif r.confidence >= 0.45:
                        r.severity = "medium"
                    else:
                        r.severity = "low"
        else:
            logger.info(f"[Smuggling] {url} — no smuggling vectors detected")

        return results

    # ──────────────────────────────────────────────────────────
    # Raw socket helpers
    # ──────────────────────────────────────────────────────────

    @staticmethod
    def _build_ssl_context() -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    async def _raw_connect(
        self, host: str, port: int, use_tls: bool,
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Open a raw TCP (optionally TLS) connection."""
        kwargs: Dict = {}
        if use_tls:
            kwargs["ssl"] = self._ssl_ctx
            kwargs["server_hostname"] = host
        return await asyncio.wait_for(
            asyncio.open_connection(host, port, **kwargs),
            timeout=self.timeout,
        )

    async def _send_raw(
        self,
        host: str,
        port: int,
        use_tls: bool,
        raw_request: bytes,
        read_timeout: Optional[float] = None,
    ) -> Tuple[float, bytes]:
        """
        Send *raw_request* over a fresh TCP connection.

        Returns (elapsed_seconds, response_bytes).
        On timeout the returned response may be partial/empty; elapsed
        time still reflects how long we waited.
        """
        t_read = read_timeout or self.timeout
        reader = writer = None
        start = time.monotonic()
        try:
            reader, writer = await self._raw_connect(host, port, use_tls)
            writer.write(raw_request)
            await writer.drain()

            # Read the response (or wait until timeout)
            try:
                data = await asyncio.wait_for(
                    reader.read(8192), timeout=t_read,
                )
            except asyncio.TimeoutError:
                data = b""
            elapsed = time.monotonic() - start
            return elapsed, data
        except Exception:
            elapsed = time.monotonic() - start
            return elapsed, b""
        finally:
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    pass

    def _build_normal_request(self, host: str, path: str) -> bytes:
        """Build a vanilla HTTP/1.1 GET request."""
        return (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()

    # ──────────────────────────────────────────────────────────
    # Timing baseline
    # ──────────────────────────────────────────────────────────

    async def _measure_baseline(
        self, host: str, port: int, use_tls: bool, path: str,
    ) -> Optional[float]:
        """
        Measure normal round-trip time (average of BASELINE_SAMPLES).
        Returns None if the server is unreachable.
        """
        times: List[float] = []
        req = self._build_normal_request(host, path)

        for _ in range(BASELINE_SAMPLES):
            try:
                elapsed, data = await self._send_raw(
                    host, port, use_tls, req, read_timeout=self.timeout,
                )
                if data:
                    times.append(elapsed)
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass

        if not times:
            return None
        return sum(times) / len(times)

    def _is_timing_anomaly(self, elapsed: float, baseline: float) -> bool:
        """Return True if *elapsed* is suspiciously larger than *baseline*."""
        return (
            elapsed >= baseline * TIMING_MULTIPLIER
            and elapsed - baseline >= MIN_TIMING_DIFF
        )

    # ──────────────────────────────────────────────────────────
    # Server fingerprinting
    # ──────────────────────────────────────────────────────────

    async def _fingerprint_server(
        self, url: str, session: aiohttp.ClientSession,
    ) -> str:
        """
        Return a human-readable string describing the detected
        server / reverse-proxy stack (e.g. "cloudflare / nginx").
        """
        try:
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                allow_redirects=False,
                ssl=False,
            ) as resp:
                headers = {
                    k.lower(): v.lower() for k, v in resp.headers.items()
                }
                header_blob = " ".join(
                    f"{k}={v}" for k, v in headers.items()
                )
                detected: List[str] = []
                for name, signatures in SERVER_SIGNATURES.items():
                    for sig in signatures:
                        if sig in header_blob:
                            detected.append(name)
                            break
                # Also check "server" header specifically
                server_hdr = headers.get("server", "")
                if server_hdr and not detected:
                    detected.append(server_hdr)

                return " / ".join(dict.fromkeys(detected)) if detected else "unknown"
        except Exception as exc:
            logger.debug(f"[Smuggling] Fingerprint error: {exc}")
            return "unknown"

    # ──────────────────────────────────────────────────────────
    # CL.TE detection
    # ──────────────────────────────────────────────────────────

    async def _detect_cl_te(
        self,
        host: str,
        port: int,
        use_tls: bool,
        path: str,
        baseline: float,
    ) -> List[SmugglingResult]:
        """
        CL.TE: Front-end trusts Content-Length, back-end trusts
        Transfer-Encoding: chunked.

        Safe probe: we send a request where CL covers the full body
        (including the chunked framing) but the TE-aware back-end
        sees a zero-length chunk followed by what *looks* like the
        start of a second, incomplete request. If the back-end waits
        for the rest of that second request, the response will be
        delayed — detectable by timing.

        The "partial second request" is a truncated GET that will
        never arrive, causing a timeout on vulnerable back-ends.
        """
        results: List[SmugglingResult] = []
        logger.debug(f"[Smuggling] Testing CL.TE on {host}:{port}")

        # Build the smuggle body:
        #   0\r\n                 <- end of chunked stream
        #   \r\n                  <- separates from "next request"
        #   GET /404 HTTP/1.1\r\n <- start of a bogus second request (incomplete)
        #   X-Ignore: x           <- absorb any trailing bytes
        smuggle_body = (
            "0\r\n"
            "\r\n"
            "GET /404 HTTP/1.1\r\n"
            "X-Ignore: x"
        )
        body_bytes = smuggle_body.encode()

        raw = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode() + body_bytes

        try:
            elapsed, data = await self._send_raw(
                host, port, use_tls, raw,
                read_timeout=max(self.timeout, SMUGGLE_DELAY_HEADER),
            )
        except Exception as exc:
            logger.debug(f"[Smuggling] CL.TE socket error: {exc}")
            return results

        if self._is_timing_anomaly(elapsed, baseline):
            results.append(SmugglingResult(
                url="",
                technique="cl_te",
                evidence=(
                    f"Timing anomaly: response took {elapsed:.2f}s "
                    f"(baseline {baseline:.2f}s). Server may process "
                    f"CL first while back-end reads TE:chunked, causing "
                    f"desync on the trailing partial request."
                ),
                confidence=min(0.9, 0.5 + (elapsed - baseline) / 20),
            ))

        # Secondary: check if the response contains a 400 / mangled status
        # which can indicate the back-end tried to parse the smuggled portion.
        if data:
            decoded = data.decode("latin-1", errors="replace")
            if re.search(r"HTTP/1\.[01]\s+400", decoded):
                results.append(SmugglingResult(
                    url="",
                    technique="cl_te",
                    evidence=(
                        "Server returned HTTP 400 for CL.TE probe — "
                        "back-end may have attempted to parse the smuggled "
                        "partial request as a malformed message."
                    ),
                    confidence=0.45,
                ))

        return results

    # ──────────────────────────────────────────────────────────
    # TE.CL detection
    # ──────────────────────────────────────────────────────────

    async def _detect_te_cl(
        self,
        host: str,
        port: int,
        use_tls: bool,
        path: str,
        baseline: float,
    ) -> List[SmugglingResult]:
        """
        TE.CL: Front-end trusts Transfer-Encoding, back-end trusts
        Content-Length.

        Safe probe: send a chunked request where the actual chunked data
        is short but CL claims more bytes. If the back-end uses CL it
        will wait for the remaining bytes -> timing delay.
        """
        results: List[SmugglingResult] = []
        logger.debug(f"[Smuggling] Testing TE.CL on {host}:{port}")

        # Chunked body: one tiny chunk, then terminate
        chunk_data = "G"
        chunked_body = (
            f"1\r\n"
            f"{chunk_data}\r\n"
            f"0\r\n"
            f"\r\n"
        )
        chunked_bytes = chunked_body.encode()

        # CL is intentionally *larger* than chunked_bytes so a CL-trusting
        # back-end will hang waiting for more data.
        inflated_cl = len(chunked_bytes) + 64

        raw = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {inflated_cl}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode() + chunked_bytes

        try:
            elapsed, data = await self._send_raw(
                host, port, use_tls, raw,
                read_timeout=max(self.timeout, SMUGGLE_DELAY_HEADER),
            )
        except Exception as exc:
            logger.debug(f"[Smuggling] TE.CL socket error: {exc}")
            return results

        if self._is_timing_anomaly(elapsed, baseline):
            results.append(SmugglingResult(
                url="",
                technique="te_cl",
                evidence=(
                    f"Timing anomaly: response took {elapsed:.2f}s "
                    f"(baseline {baseline:.2f}s). Front-end may process "
                    f"TE:chunked while back-end reads CL ({inflated_cl}), "
                    f"waiting for data that never arrives."
                ),
                confidence=min(0.9, 0.5 + (elapsed - baseline) / 20),
            ))

        if data:
            decoded = data.decode("latin-1", errors="replace")
            if re.search(r"HTTP/1\.[01]\s+400", decoded):
                results.append(SmugglingResult(
                    url="",
                    technique="te_cl",
                    evidence=(
                        "Server returned HTTP 400 for TE.CL probe — "
                        "possible desync: front-end finished on TE but "
                        "back-end expected more bytes via CL."
                    ),
                    confidence=0.4,
                ))

        return results

    # ──────────────────────────────────────────────────────────
    # TE.TE detection (Transfer-Encoding obfuscation)
    # ──────────────────────────────────────────────────────────

    async def _detect_te_te(
        self,
        host: str,
        port: int,
        use_tls: bool,
        path: str,
        baseline: float,
    ) -> List[SmugglingResult]:
        """
        TE.TE: Both hops use Transfer-Encoding but one can be confused
        by an obfuscated header variant (e.g. trailing space, tab,
        mixed case, duplicate TE with conflicting values).

        We iterate through TE_OBFUSCATIONS; if any cause a timing
        anomaly compared to baseline, we report a finding.
        """
        results: List[SmugglingResult] = []
        logger.debug(f"[Smuggling] Testing TE.TE on {host}:{port}")

        for obfuscation in TE_OBFUSCATIONS:
            # Build body that is valid chunked *if* TE is honoured,
            # but if the obfuscated TE is ignored the server may
            # interpret the body under CL and hang/error.
            smuggle_body = (
                "0\r\n"
                "\r\n"
                "GET /te-te-probe HTTP/1.1\r\n"
                "X-Ignore: x"
            )
            body_bytes = smuggle_body.encode()

            raw_headers = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)\r\n"
                f"Content-Type: application/x-www-form-urlencoded\r\n"
                f"Content-Length: {len(body_bytes)}\r\n"
                f"{obfuscation}\r\n"
                f"Connection: keep-alive\r\n"
                f"\r\n"
            )
            raw = raw_headers.encode("latin-1") + body_bytes

            try:
                elapsed, data = await self._send_raw(
                    host, port, use_tls, raw,
                    read_timeout=max(self.timeout, SMUGGLE_DELAY_HEADER),
                )
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                continue

            if self._is_timing_anomaly(elapsed, baseline):
                # Sanitise the obfuscation string for logging
                safe_obf = obfuscation.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
                results.append(SmugglingResult(
                    url="",
                    technique="te_te",
                    evidence=(
                        f"Timing anomaly ({elapsed:.2f}s vs baseline "
                        f"{baseline:.2f}s) with obfuscated TE header: "
                        f"'{safe_obf}'. One hop may ignore the malformed "
                        f"TE and fall back to CL, causing desync."
                    ),
                    confidence=min(0.85, 0.45 + (elapsed - baseline) / 20),
                ))
                # One confirmed vector is enough — avoid noise
                break

            # Also flag 400s with obfuscated TE
            if data:
                decoded = data.decode("latin-1", errors="replace")
                if re.search(r"HTTP/1\.[01]\s+400", decoded):
                    safe_obf = obfuscation.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
                    results.append(SmugglingResult(
                        url="",
                        technique="te_te",
                        evidence=(
                            f"HTTP 400 returned for obfuscated TE header: "
                            f"'{safe_obf}'. The server may be processing "
                            f"the TE variants differently across hops."
                        ),
                        confidence=0.35,
                    ))
                    break

        return results

    # ──────────────────────────────────────────────────────────
    # CL.CL detection (duplicate Content-Length)
    # ──────────────────────────────────────────────────────────

    async def _detect_cl_cl(
        self,
        host: str,
        port: int,
        use_tls: bool,
        path: str,
        baseline: float,
    ) -> List[SmugglingResult]:
        """
        CL.CL: Send duplicate Content-Length headers with conflicting
        values. If the front-end and back-end pick different CLs,
        desync is possible.

        Most modern servers reject duplicate CL, so a 200 with the
        wrong body length or a timing anomaly is notable.
        """
        results: List[SmugglingResult] = []
        logger.debug(f"[Smuggling] Testing CL.CL on {host}:{port}")

        body = b"x"
        short_cl = 1
        long_cl = 128  # Back-end will hang waiting for 128 bytes

        raw = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {short_cl}\r\n"
            f"Content-Length: {long_cl}\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode() + body

        try:
            elapsed, data = await self._send_raw(
                host, port, use_tls, raw,
                read_timeout=max(self.timeout, SMUGGLE_DELAY_HEADER),
            )
        except Exception as exc:
            logger.debug(f"[Smuggling] CL.CL socket error: {exc}")
            return results

        if self._is_timing_anomaly(elapsed, baseline):
            results.append(SmugglingResult(
                url="",
                technique="cl_cl",
                evidence=(
                    f"Timing anomaly ({elapsed:.2f}s vs baseline "
                    f"{baseline:.2f}s) with duplicate Content-Length headers "
                    f"({short_cl} and {long_cl}). One hop may use the "
                    f"larger CL and wait for more data."
                ),
                confidence=min(0.8, 0.4 + (elapsed - baseline) / 20),
            ))

        if data:
            decoded = data.decode("latin-1", errors="replace")
            # A 200 OK when both CLs are present (instead of 400) is unusual
            if re.search(r"HTTP/1\.[01]\s+200", decoded):
                results.append(SmugglingResult(
                    url="",
                    technique="cl_cl",
                    evidence=(
                        "Server returned HTTP 200 with duplicate "
                        "Content-Length headers — RFC 7230 S3.3.2 requires "
                        "rejecting such messages. This may allow CL.CL desync."
                    ),
                    confidence=0.55,
                ))

        return results

    # ──────────────────────────────────────────────────────────
    # H2 Smuggling detection
    # ──────────────────────────────────────────────────────────

    async def _detect_h2_smuggling(
        self,
        host: str,
        port: int,
        path: str,
        session: aiohttp.ClientSession,
    ) -> List[SmugglingResult]:
        """
        H2 Smuggling: detect HTTP/2 support and assess risk of H2.CL
        and H2.TE downgrade desync.

        Since aiohttp does not speak HTTP/2, we:
        1. Probe for HTTP/2 via ALPN negotiation (TLS).
        2. Check for the h2 Upgrade header in cleartext.
        3. If HTTP/2 is available, assess known vectors based on
           server fingerprint.

        This is a heuristic / informational check — actual H2 smuggling
        confirmation requires a proper HTTP/2 client.
        """
        results: List[SmugglingResult] = []
        logger.debug(f"[Smuggling] Testing H2 smuggling on {host}:{port}")

        h2_supported = False

        # -- TLS ALPN probe --
        try:
            alpn_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            alpn_ctx.check_hostname = False
            alpn_ctx.verify_mode = ssl.CERT_NONE
            alpn_ctx.set_alpn_protocols(["h2", "http/1.1"])

            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host, port, ssl=alpn_ctx, server_hostname=host,
                ),
                timeout=self.timeout,
            )
            ssl_obj = writer.transport.get_extra_info("ssl_object")
            selected = ssl_obj.selected_alpn_protocol() if ssl_obj else None
            writer.close()
            await writer.wait_closed()

            if selected == "h2":
                h2_supported = True
                logger.debug(f"[Smuggling] {host} supports HTTP/2 (ALPN: h2)")
        except Exception as exc:
            logger.debug(f"[Smuggling] ALPN probe error: {exc}")

        # -- Cleartext Upgrade probe (h2c) --
        if not h2_supported:
            try:
                upgrade_req = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"Connection: Upgrade, HTTP2-Settings\r\n"
                    f"Upgrade: h2c\r\n"
                    f"HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n"
                    f"\r\n"
                ).encode()
                _, data = await self._send_raw(
                    host, port, False, upgrade_req, read_timeout=self.timeout,
                )
                if data:
                    decoded = data.decode("latin-1", errors="replace")
                    if "101" in decoded and "upgrade" in decoded.lower():
                        h2_supported = True
                        logger.debug(
                            f"[Smuggling] {host} supports h2c cleartext upgrade"
                        )
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass

        if not h2_supported:
            return results

        # -- Assess H2 smuggling vectors --

        # H2.CL: HTTP/2 front-end forwards to HTTP/1.1 back-end.
        # If the front-end does not strip/validate CL after translating
        # from HTTP/2 framing, a crafted CL can desync.
        results.append(SmugglingResult(
            url="",
            technique="h2_smuggling",
            evidence=(
                "HTTP/2 is supported. H2.CL desync is possible if the "
                "front-end translates HTTP/2 frames to HTTP/1.1 and "
                "blindly forwards a Content-Length header that conflicts "
                "with the actual body length."
            ),
            confidence=0.35,
        ))

        # H2.TE: Front-end forwards a TE:chunked header that HTTP/2
        # does not natively use, confusing the back-end.
        results.append(SmugglingResult(
            url="",
            technique="h2_smuggling",
            evidence=(
                "HTTP/2 is supported. H2.TE desync is possible if the "
                "front-end injects or passes through a Transfer-Encoding "
                "header during HTTP/2 to HTTP/1.1 translation."
            ),
            confidence=0.30,
        ))

        # H2 CONNECT smuggling: CONNECT method over HTTP/2 creating
        # a tunnel that can smuggle arbitrary traffic.
        results.append(SmugglingResult(
            url="",
            technique="h2_smuggling",
            evidence=(
                "HTTP/2 is supported. HTTP/2 CONNECT tunnelling may "
                "allow request smuggling if the proxy permits CONNECT "
                "to arbitrary origins and does not validate tunnelled "
                "requests."
            ),
            confidence=0.20,
        ))

        return results

    # ──────────────────────────────────────────────────────────
    # Utility: response helpers
    # ──────────────────────────────────────────────────────────

    # ──────────────────────────────────────────────────────────
    # Request-line injection
    # ──────────────────────────────────────────────────────────

    async def _detect_request_line_injection(
        self,
        host: str,
        port: int,
        use_tls: bool,
        path: str,
        baseline: float,
    ) -> List[SmugglingResult]:
        """
        Request-line injection: inject spaces / CRLF into the request
        line itself.  Some proxies split on the first space, others on
        the last.  If front-end and back-end disagree on where the
        request-line ends, the back-end may interpret the remainder as
        a second request or extra headers.

        Probes:
        1. Space-in-URL: GET /path HTTP/1.1/../admin HTTP/1.1
        2. Absolute-URI confusion: GET http://host/path HTTP/1.1
           vs. relative path routing
        3. HTTP version downgrade: HTTP/0.9 omits headers entirely
        """
        results: List[SmugglingResult] = []
        logger.debug(f"[Smuggling] Testing request-line injection on {host}:{port}")

        probes = [
            # Space-in-path: if back-end treats space as end-of-URI it sees
            # "HTTP/1.1" as the path's next token
            (
                "space_in_path",
                f"GET {path} HTTP/1.1/../admin HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Connection: close\r\n"
                f"\r\n",
            ),
            # Absolute-URI: some proxies forward absolute URI but back-end
            # expects relative path -> different routing
            (
                "absolute_uri",
                f"GET http://{host}{path} HTTP/1.1\r\n"
                f"Host: evil.com\r\n"
                f"Connection: close\r\n"
                f"\r\n",
            ),
            # Version downgrade: HTTP/0.9 has no headers; if proxy
            # forwards this, back-end may read following bytes as body
            (
                "http09_downgrade",
                f"GET {path}\r\n",
            ),
            # Tab-separated method: some parsers accept \t as delimiter
            (
                "tab_method",
                f"GET\t{path}\tHTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Connection: close\r\n"
                f"\r\n",
            ),
        ]

        for probe_name, raw_str in probes:
            try:
                elapsed, data = await self._send_raw(
                    host, port, use_tls, raw_str.encode("latin-1"),
                    read_timeout=max(self.timeout, SMUGGLE_DELAY_HEADER),
                )
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                continue

            if not data:
                continue

            decoded = data.decode("latin-1", errors="replace")
            status = self._parse_status_code(data)

            # A 200 for absolute-URI with wrong Host is notable
            if probe_name == "absolute_uri" and status == 200:
                results.append(SmugglingResult(
                    url="",
                    technique="request_line_injection",
                    evidence=(
                        "Server returned 200 for absolute-URI request with "
                        "conflicting Host header (evil.com). Proxy may route "
                        "on Host while back-end uses absolute URI, enabling "
                        "cache poisoning or routing desync."
                    ),
                    confidence=0.55,
                ))

            # Tab-separated request accepted
            if probe_name == "tab_method" and status and 200 <= status < 500:
                results.append(SmugglingResult(
                    url="",
                    technique="request_line_injection",
                    evidence=(
                        f"Server accepted tab-delimited request line "
                        f"(status {status}). Non-standard delimiter "
                        f"handling may allow request-line desync."
                    ),
                    confidence=0.40,
                ))

            # Timing anomaly on any probe
            if self._is_timing_anomaly(elapsed, baseline):
                results.append(SmugglingResult(
                    url="",
                    technique="request_line_injection",
                    evidence=(
                        f"Timing anomaly ({elapsed:.2f}s vs baseline "
                        f"{baseline:.2f}s) with request-line injection "
                        f"probe '{probe_name}'."
                    ),
                    confidence=min(0.75, 0.4 + (elapsed - baseline) / 20),
                ))
                break

        return results

    # ──────────────────────────────────────────────────────────
    # WebSocket smuggling
    # ──────────────────────────────────────────────────────────

    async def _detect_websocket_smuggling(
        self,
        host: str,
        port: int,
        use_tls: bool,
        path: str,
        baseline: float,
    ) -> List[SmugglingResult]:
        """
        WebSocket smuggling: if a reverse proxy sees a 101 Upgrade
        response, it may stop inspecting the tunnel.  An attacker can
        trigger a fake 101 from a co-operative back-end (or via header
        injection) and then smuggle arbitrary HTTP traffic through the
        now-opaque tunnel.

        We probe for:
        1. WebSocket upgrade acceptance (101) — the proxy tunnels
        2. Non-101 response to Upgrade: websocket — proxy may still
           treat connection as upgraded (parser differential)
        3. h2c upgrade as tunnel vector
        """
        results: List[SmugglingResult] = []
        logger.debug(f"[Smuggling] Testing WebSocket smuggling on {host}:{port}")

        # Standard WebSocket upgrade
        import hashlib
        ws_key = base64.b64encode(b"smuggle-probe-key!").decode()
        ws_upgrade = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        )

        try:
            elapsed, data = await self._send_raw(
                host, port, use_tls, ws_upgrade.encode(),
                read_timeout=self.timeout,
            )
        except Exception as _exc:
            logger.debug(f"Suppressed Exception: {_exc}")
            return results

        if data:
            status = self._parse_status_code(data)

            if status == 101:
                results.append(SmugglingResult(
                    url="",
                    technique="websocket_smuggling",
                    evidence=(
                        "Server returned 101 Switching Protocols for "
                        "WebSocket upgrade. If a reverse proxy tunnels "
                        "the connection post-upgrade, arbitrary HTTP "
                        "requests can be smuggled through the tunnel."
                    ),
                    confidence=0.50,
                ))
            elif status and 200 <= status < 400:
                # Proxy might THINK it's upgraded even though back-end
                # didn't return 101 — Varnish / HAProxy differential
                results.append(SmugglingResult(
                    url="",
                    technique="websocket_smuggling",
                    evidence=(
                        f"Server returned {status} (not 101) for WebSocket "
                        f"upgrade request. Some proxies may still treat the "
                        f"connection as upgraded, enabling tunnel smuggling."
                    ),
                    confidence=0.30,
                ))

        # h2c upgrade tunnel probe — if proxy forwards h2c upgrade and
        # opens a tunnel, HTTP/1.1 requests can be smuggled inside
        h2c_upgrade = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: h2c\r\n"
            f"Connection: Upgrade, HTTP2-Settings\r\n"
            f"HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n"
            f"\r\n"
        )

        try:
            elapsed2, data2 = await self._send_raw(
                host, port, use_tls, h2c_upgrade.encode(),
                read_timeout=self.timeout,
            )
        except Exception as _exc:
            logger.debug(f"Suppressed Exception: {_exc}")
            return results

        if data2:
            status2 = self._parse_status_code(data2)
            if status2 == 101:
                results.append(SmugglingResult(
                    url="",
                    technique="websocket_smuggling",
                    evidence=(
                        "Server returned 101 for h2c upgrade. If the "
                        "reverse proxy forwards the upgrade and tunnels "
                        "the connection, arbitrary HTTP/1.1 requests can "
                        "be smuggled through the h2c tunnel."
                    ),
                    confidence=0.55,
                ))

        return results

    # ──────────────────────────────────────────────────────────
    # Header newline injection
    # ──────────────────────────────────────────────────────────

    async def _detect_header_newline_injection(
        self,
        host: str,
        port: int,
        use_tls: bool,
        path: str,
        baseline: float,
    ) -> List[SmugglingResult]:
        """
        Header-based newline injection: inject \r\n sequences inside
        header VALUES to terminate headers early and inject a second
        request.  Differs from CRLF scanner (which checks for header
        injection in the response); here we test whether the front-end
        / back-end *parse* injected newlines differently, leading to
        request splitting.
        """
        results: List[SmugglingResult] = []
        logger.debug(f"[Smuggling] Testing header-newline injection on {host}:{port}")

        # Inject a fake second request inside the X-Custom header value
        second_request = (
            "GET /header-inject-probe HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Connection: close\r\n"
            "\r\n"
        )

        probes = [
            # Bare \r\n in header value
            (
                "crlf_in_header_value",
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"X-Custom: test\r\n{second_request}",
            ),
            # Line folding (obs-fold): space after \r\n
            # RFC 7230 deprecated but some servers still accept
            (
                "obs_fold",
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"X-Custom: test\r\n CONTINUED_VALUE\r\n"
                f"Connection: close\r\n"
                f"\r\n",
            ),
            # Only \n (no \r) — some parsers treat bare LF as line ending
            (
                "bare_lf",
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"X-Custom: test\nInjected: true\r\n"
                f"Connection: close\r\n"
                f"\r\n",
            ),
        ]

        for probe_name, raw_str in probes:
            try:
                elapsed, data = await self._send_raw(
                    host, port, use_tls, raw_str.encode("latin-1"),
                    read_timeout=max(self.timeout, SMUGGLE_DELAY_HEADER),
                )
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                continue

            if not data:
                continue

            decoded = data.decode("latin-1", errors="replace")
            status = self._parse_status_code(data)

            # If we get two HTTP response status lines, the second
            # request was parsed — smuggling confirmed
            status_lines = re.findall(r"HTTP/1\.[01]\s+\d{3}", decoded)
            if len(status_lines) >= 2:
                results.append(SmugglingResult(
                    url="",
                    technique="header_newline_injection",
                    evidence=(
                        f"Got {len(status_lines)} HTTP response status lines "
                        f"from probe '{probe_name}'. The injected newline "
                        f"split the request, and the back-end processed the "
                        f"smuggled second request."
                    ),
                    confidence=0.90,
                ))
                return results  # High-confidence — done

            # obs-fold accepted means server handles deprecated line folding
            if probe_name == "obs_fold" and status and 200 <= status < 400:
                results.append(SmugglingResult(
                    url="",
                    technique="header_newline_injection",
                    evidence=(
                        f"Server accepted obs-fold (line folding) in header "
                        f"value (status {status}). If front-end and back-end "
                        f"handle obs-fold differently, header-based desync "
                        f"is possible."
                    ),
                    confidence=0.35,
                ))

            # Timing anomaly
            if self._is_timing_anomaly(elapsed, baseline):
                results.append(SmugglingResult(
                    url="",
                    technique="header_newline_injection",
                    evidence=(
                        f"Timing anomaly ({elapsed:.2f}s vs baseline "
                        f"{baseline:.2f}s) with header newline injection "
                        f"probe '{probe_name}'."
                    ),
                    confidence=min(0.70, 0.4 + (elapsed - baseline) / 20),
                ))
                break

        return results

    # ──────────────────────────────────────────────────────────
    # Utility: response helpers
    # ──────────────────────────────────────────────────────────

    @staticmethod
    def _parse_status_code(data: bytes) -> Optional[int]:
        """Extract the HTTP status code from raw response bytes."""
        try:
            first_line = data.split(b"\r\n", 1)[0].decode("latin-1")
            match = re.match(r"HTTP/1\.[01]\s+(\d{3})", first_line)
            return int(match.group(1)) if match else None
        except Exception:
            return None

    @staticmethod
    def _extract_header(data: bytes, header_name: str) -> Optional[str]:
        """Extract a single header value from raw response bytes."""
        try:
            decoded = data.decode("latin-1", errors="replace")
            pattern = re.compile(
                rf"^{re.escape(header_name)}\s*:\s*(.+)$",
                re.IGNORECASE | re.MULTILINE,
            )
            m = pattern.search(decoded)
            return m.group(1).strip() if m else None
        except Exception:
            return None

    # ──────────────────────────────────────────────────────────
    # v2.0: Differential response confirmation (2-request desync)
    # ──────────────────────────────────────────────────────────

    async def _confirm_desync_differential(
        self,
        host: str,
        port: int,
        use_tls: bool,
        path: str,
        technique: str,
    ) -> bool:
        """Confirm a smuggling vulnerability via 2-request differential.

        Strategy:
        1. Send a "smuggle" request that — if desync occurs — prepends
           a response-altering fragment to the *next* request in the
           pipeline.
        2. Immediately follow with a normal GET on the **same** TCP
           connection (keep-alive).
        3. If the second response is different from baseline (wrong
           status, different body hash), desync is confirmed.

        This is strictly self-contained: the injected fragment only
        affects our own pipelined request, never another user's.
        """
        # Use a unique probe path that should 404 normally
        probe_path = f"/{uuid.uuid4().hex[:8]}-desync-probe"

        if technique == "cl_te":
            return await self._desync_diff_cl_te(host, port, use_tls, path, probe_path)
        elif technique == "te_cl":
            return await self._desync_diff_te_cl(host, port, use_tls, path, probe_path)
        elif technique == "te_te":
            # Use the first TE obfuscation that previously triggered
            return await self._desync_diff_te_te(host, port, use_tls, path, probe_path)

        return False

    async def _desync_diff_cl_te(
        self, host: str, port: int, use_tls: bool,
        path: str, probe_path: str,
    ) -> bool:
        """CL.TE differential: smuggle a prefix that redirects next request.

        We smuggle: GET /<probe> HTTP/1.1\\r\\n...
        Then immediately send a normal GET to / on the same connection.
        If the back-end concatenates our smuggled prefix with the second
        request, the second response will be for /<probe> (404) instead
        of / (200 or normal).
        """
        # Smuggle body: end chunked stream, then inject a partial request for probe_path
        smuggle_body = (
            "0\r\n"
            "\r\n"
            f"GET {probe_path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"X-Padding: "
        )
        body_bytes = smuggle_body.encode()

        # First request: POST with CL + TE
        req1 = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode() + body_bytes

        # Second request: normal GET (pipelined on same connection)
        req2 = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()

        try:
            reader, writer = await self._raw_connect(host, port, use_tls)
            # Send both requests back-to-back
            writer.write(req1 + req2)
            await writer.drain()

            # Read all responses
            data = b""
            try:
                while True:
                    chunk = await asyncio.wait_for(reader.read(8192), timeout=self.timeout)
                    if not chunk:
                        break
                    data += chunk
            except asyncio.TimeoutError:
                pass

            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

            if not data:
                return False

            decoded = data.decode("latin-1", errors="replace")
            # Look for two HTTP responses
            responses = re.findall(r'HTTP/1\.[01]\s+(\d{3})', decoded)

            if len(responses) >= 2:
                status1 = int(responses[0])
                status2 = int(responses[1])

                # If second response is 404 (our probe path) while we
                # requested /, desync happened
                if status2 == 404 and status1 != 404:
                    logger.success(
                        f"[Smuggling][Diff] CL.TE desync confirmed: "
                        f"smuggled probe returned 404 on pipelined request"
                    )
                    return True

                # Or if second response has a completely unexpected status
                if abs(status2 - status1) > 100:
                    logger.info(
                        f"[Smuggling][Diff] CL.TE status differential: "
                        f"{status1} vs {status2}"
                    )
                    return True

        except Exception as exc:
            logger.debug(f"[Smuggling][Diff] CL.TE error: {exc}")

        return False

    async def _desync_diff_te_cl(
        self, host: str, port: int, use_tls: bool,
        path: str, probe_path: str,
    ) -> bool:
        """TE.CL differential: smuggle via chunked body that CL-trusting
        back-end interprets as the start of next request."""

        # Chunked body: one chunk containing our smuggled request prefix,
        # but CL is set to cover only part of it
        smuggled = (
            f"GET {probe_path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )
        smuggled_bytes = smuggled.encode()
        chunk_hex = hex(len(smuggled_bytes))[2:]

        chunked_body = (
            f"{chunk_hex}\r\n"
            f"{smuggled}"
            f"0\r\n"
            f"\r\n"
        )
        chunked_bytes = chunked_body.encode()

        # CL covers only up to the first chunk line (so back-end thinks
        # request body ends early, and the rest is a new request)
        short_cl = len(f"{chunk_hex}\r\n".encode())

        req1 = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {short_cl}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: keep-alive\r\n"
            f"\r\n"
        ).encode() + chunked_bytes

        try:
            reader, writer = await self._raw_connect(host, port, use_tls)
            writer.write(req1)
            await writer.drain()

            data = b""
            try:
                while True:
                    chunk = await asyncio.wait_for(reader.read(8192), timeout=self.timeout)
                    if not chunk:
                        break
                    data += chunk
            except asyncio.TimeoutError:
                pass

            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

            if not data:
                return False

            decoded = data.decode("latin-1", errors="replace")
            responses = re.findall(r'HTTP/1\.[01]\s+(\d{3})', decoded)

            if len(responses) >= 2:
                status2 = int(responses[1])
                if status2 == 404:
                    logger.success(
                        f"[Smuggling][Diff] TE.CL desync confirmed: "
                        f"smuggled probe returned 404"
                    )
                    return True

        except Exception as exc:
            logger.debug(f"[Smuggling][Diff] TE.CL error: {exc}")

        return False

    async def _desync_diff_te_te(
        self, host: str, port: int, use_tls: bool,
        path: str, probe_path: str,
    ) -> bool:
        """TE.TE differential: try each obfuscation for desync."""
        # Try the first 3 obfuscations only to avoid excess requests
        for obfuscation in TE_OBFUSCATIONS[:3]:
            smuggle_body = (
                "0\r\n"
                "\r\n"
                f"GET {probe_path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"X-Padding: "
            )
            body_bytes = smuggle_body.encode()

            req1_headers = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: Mozilla/5.0 (compatible; SecurityScanner/1.0)\r\n"
                f"Content-Type: application/x-www-form-urlencoded\r\n"
                f"Content-Length: {len(body_bytes)}\r\n"
                f"{obfuscation}\r\n"
                f"Connection: keep-alive\r\n"
                f"\r\n"
            )
            req1 = req1_headers.encode("latin-1") + body_bytes

            req2 = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            ).encode()

            try:
                reader, writer = await self._raw_connect(host, port, use_tls)
                writer.write(req1 + req2)
                await writer.drain()

                data = b""
                try:
                    while True:
                        chunk = await asyncio.wait_for(reader.read(8192), timeout=self.timeout)
                        if not chunk:
                            break
                        data += chunk
                except asyncio.TimeoutError:
                    pass

                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

                if not data:
                    continue

                decoded = data.decode("latin-1", errors="replace")
                responses = re.findall(r'HTTP/1\.[01]\s+(\d{3})', decoded)

                if len(responses) >= 2:
                    status1 = int(responses[0])
                    status2 = int(responses[1])
                    if status2 == 404 and status1 != 404:
                        logger.success(
                            f"[Smuggling][Diff] TE.TE desync confirmed with "
                            f"obfuscated TE header"
                        )
                        return True

            except Exception as exc:
                logger.debug(f"[Smuggling][Diff] TE.TE error: {exc}")

        return False