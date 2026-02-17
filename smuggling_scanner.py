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
    ) -> List[SmugglingResult]:
        """
        Run all smuggling detection techniques against *url*.

        Uses *session* only for initial server fingerprinting; the actual
        smuggling probes go over raw asyncio sockets so we have full
        control over malformed headers.
        """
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
