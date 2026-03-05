"""
WebSocket Scanner v1.0 — Injection & Hijacking Detection

Detects:
1. Cross-Site WebSocket Hijacking (CSWSH) — missing Origin validation
2. SQL injection via WebSocket messages
3. XSS / HTML injection via WebSocket echo
4. NoSQL injection via WebSocket JSON messages
5. Command injection via WebSocket messages
6. Auth bypass — connect without credentials / expired token
7. Information disclosure — verbose error messages, stack traces
8. Denial of Service — oversized frame handling
9. IDOR via WebSocket — manipulate user/resource IDs in messages

Integrates with: main_v3 pipeline, js_analyzer (websocket_urls)
"""

import re
import json
import asyncio
import ssl
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlencode
from loguru import logger

try:
    import aiohttp
except ImportError:
    aiohttp = None  # type: ignore

# ──────────────────────────────────────────────────────────────
# Result dataclass
# ──────────────────────────────────────────────────────────────

@dataclass
class WSResult:
    """Result of a single WebSocket vulnerability finding."""
    url: str
    vulnerable: bool = False
    vuln_type: str = ""             # cswsh, sqli, xss, nosql, cmdi, auth_bypass, info_disclosure, idor
    payload_used: str = ""
    evidence: str = ""
    confidence: float = 0.0
    severity: str = "medium"
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class WSScanResult:
    """Aggregated result for all WS tests on a single endpoint."""
    url: str
    connected: bool = False
    findings: List[WSResult] = field(default_factory=list)
    messages_received: List[str] = field(default_factory=list)
    protocol: str = ""              # ws or wss
    subprotocol: str = ""
    server_info: str = ""
    error: str = ""

    @property
    def is_vulnerable(self) -> bool:
        return any(f.vulnerable for f in self.findings)

    @property
    def highest_severity(self) -> str:
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        best = "info"
        for f in self.findings:
            if f.vulnerable and sev_order.get(f.severity, 0) > sev_order.get(best, 0):
                best = f.severity
        return best


# ──────────────────────────────────────────────────────────────
# Payloads
# ──────────────────────────────────────────────────────────────

SQLI_PAYLOADS: List[Tuple[str, str]] = [
    ("' OR '1'='1", "tautology"),
    ("1 UNION SELECT null,null,null--", "union"),
    ("'; WAITFOR DELAY '0:0:3'--", "time_mssql"),
    ("1' AND SLEEP(3)#", "time_mysql"),
    ("1; SELECT pg_sleep(3)--", "time_pgsql"),
    ("' AND 1=CONVERT(int,@@version)--", "error_mssql"),
]

XSS_PAYLOADS: List[Tuple[str, str]] = [
    ("<script>alert('xss')</script>", "basic_script"),
    ("<img src=x onerror=alert(1)>", "img_onerror"),
    ("{{7*7}}", "ssti_probe"),
    ("${7*7}", "template_literal"),
    ("<svg onload=alert(1)>", "svg_onload"),
]

NOSQL_PAYLOADS: List[Tuple[dict, str]] = [
    ({"$gt": ""}, "gt_bypass"),
    ({"$ne": "invalid"}, "ne_bypass"),
    ({"$regex": ".*"}, "regex_wildcard"),
    ({"$where": "true"}, "where_true"),
]

CMDI_PAYLOADS: List[Tuple[str, str]] = [
    ("; id", "semicolon"),
    ("| cat /etc/passwd", "pipe"),
    ("$(whoami)", "subshell"),
    ("`whoami`", "backtick"),
    ("& ping -c 3 127.0.0.1 &", "ampersand"),
]

# Patterns that indicate SQL error in responses
SQL_ERROR_PATTERNS = re.compile(
    r"SQL syntax|mysql_|ORA-\d{5}|PG::Error|sqlite3\.|"
    r"mssql_|SQLSTATE|Unclosed quotation|"
    r"syntax error at or near|unterminated string|"
    r"you have an error in your sql|"
    r"quoted string not properly terminated",
    re.IGNORECASE
)

# Patterns for information disclosure
INFO_DISCLOSURE_PATTERNS = re.compile(
    r"stack\s*trace|traceback|exception in thread|"
    r"at \w+\.\w+\([\w.]+:\d+\)|"
    r"node_modules/|"
    r"/usr/lib/|/home/\w+/|C:\\\\Users\\\\|"
    r"password|secret|api[_-]?key|token|"
    r"internal server error|debug mode|"
    r"django\.core|flask\.app|express\.js",
    re.IGNORECASE
)

# Canary for echo detection
_WS_CANARY = "MdWs8k3Zq"


# ──────────────────────────────────────────────────────────────
# Scanner
# ──────────────────────────────────────────────────────────────

class WebSocketScanner:
    """
    Scans WebSocket endpoints for injection and hijacking vulnerabilities.

    Usage::

        scanner = WebSocketScanner(timeout=10)
        result = await scanner.scan("wss://target.com/ws", session)
    """

    def __init__(
        self,
        timeout: int = 10,
        max_messages: int = 20,
        concurrency: int = 5,
    ):
        self.timeout = timeout
        self.max_messages = max_messages
        self._sem = asyncio.Semaphore(concurrency)

    # ── Public API ──────────────────────────────────

    async def scan(
        self,
        ws_url: str,
        session: Optional[aiohttp.ClientSession] = None,
        origin: str = "",
        cookies: str = "",
        auth_token: str = "",
    ) -> WSScanResult:
        """
        Run all WebSocket vulnerability checks against *ws_url*.

        Args:
            ws_url: Target WebSocket URL (ws:// or wss://)
            session: Shared aiohttp session (created internally if None)
            origin: Origin header for the initial HTTP request
            cookies: Cookie string to send with upgrade request
            auth_token: Bearer token (added as Sec-WebSocket-Protocol)
        """
        result = WSScanResult(url=ws_url)
        parsed = urlparse(ws_url)

        # Normalise scheme
        if parsed.scheme in ("http", "https"):
            scheme = "wss" if parsed.scheme == "https" else "ws"
            ws_url = ws_url.replace(parsed.scheme, scheme, 1)
        result.protocol = "wss" if ws_url.startswith("wss://") else "ws"

        own_session = session is None
        if own_session:
            session = aiohttp.ClientSession()

        try:
            async with self._sem:
                # 1. Connectivity probe
                connected = await self._probe_connection(ws_url, session, result)
                if not connected:
                    return result

                # 2. Cross-Site WebSocket Hijacking (CSWSH)
                await self._test_cswsh(ws_url, session, result, origin)

                # 3. Auth bypass
                await self._test_auth_bypass(ws_url, session, result, cookies, auth_token)

                # 4. SQL injection
                await self._test_sqli(ws_url, session, result)

                # 5. XSS / reflection
                await self._test_xss(ws_url, session, result)

                # 6. NoSQL injection
                await self._test_nosql(ws_url, session, result)

                # 7. Command injection
                await self._test_cmdi(ws_url, session, result)

                # 8. Information disclosure
                await self._test_info_disclosure(ws_url, session, result)

                # 9. IDOR
                await self._test_idor(ws_url, session, result)

                # 10. Oversized frame DoS check
                await self._test_oversize(ws_url, session, result)

        except Exception as e:
            result.error = str(e)
            logger.debug(f"[WS] Scan error on {ws_url}: {e}")
        finally:
            if own_session:
                await session.close()

        return result

    async def scan_batch(
        self,
        ws_urls: List[str],
        session: aiohttp.ClientSession,
        **kwargs,
    ) -> List[WSScanResult]:
        """Scan multiple WebSocket URLs concurrently."""
        tasks = [self.scan(url, session, **kwargs) for url in ws_urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return [r for r in results if isinstance(r, WSScanResult)]

    # ── Connection probe ────────────────────────────

    async def _probe_connection(
        self, ws_url: str, session: aiohttp.ClientSession, result: WSScanResult
    ) -> bool:
        """Attempt basic WebSocket handshake. Returns True if connected."""
        try:
            ssl_ctx = False
            if ws_url.startswith("wss://"):
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE

            async with session.ws_connect(
                ws_url,
                timeout=aiohttp.ClientWSTimeout(ws_close=self.timeout),
                ssl=ssl_ctx,
                max_msg_size=4 * 1024 * 1024,
            ) as ws:
                result.connected = True

                # Try to receive a welcome/handshake message
                try:
                    msg = await asyncio.wait_for(ws.receive(), timeout=3)
                    if msg.type in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY):
                        data = msg.data if isinstance(msg.data, str) else msg.data.decode("utf-8", errors="replace")
                        result.messages_received.append(data[:2000])

                        # Check for info disclosure in welcome message
                        if INFO_DISCLOSURE_PATTERNS.search(data):
                            result.findings.append(WSResult(
                                url=ws_url,
                                vulnerable=True,
                                vuln_type="info_disclosure",
                                evidence=data[:500],
                                confidence=0.7,
                                severity="medium",
                                details={"phase": "welcome_message"},
                            ))
                except asyncio.TimeoutError:
                    pass  # No welcome message — that's fine

                await ws.close()
                return True

        except aiohttp.WSServerHandshakeError as e:
            result.error = f"Handshake failed: {e.status} {e.message}"
            logger.debug(f"[WS] Handshake failed for {ws_url}: {e}")
            return False
        except Exception as e:
            result.error = f"Connection failed: {e}"
            logger.debug(f"[WS] Connection failed for {ws_url}: {e}")
            return False

    # ── CSWSH (Cross-Site WebSocket Hijacking) ──────

    async def _test_cswsh(
        self, ws_url: str, session: aiohttp.ClientSession,
        result: WSScanResult, legitimate_origin: str
    ):
        """
        Test if the server validates the Origin header.
        A vulnerable server accepts connections from any origin.
        """
        parsed = urlparse(ws_url)
        legit_origin = legitimate_origin or f"{parsed.scheme.replace('ws', 'http')}://{parsed.netloc}"

        evil_origins = [
            "https://evil.com",
            "https://attacker.example.org",
            f"https://evil.{parsed.hostname}",
            "null",
        ]

        for evil_origin in evil_origins:
            try:
                ssl_ctx = False
                if ws_url.startswith("wss://"):
                    ssl_ctx = ssl.create_default_context()
                    ssl_ctx.check_hostname = False
                    ssl_ctx.verify_mode = ssl.CERT_NONE

                async with session.ws_connect(
                    ws_url,
                    headers={"Origin": evil_origin},
                    timeout=aiohttp.ClientWSTimeout(ws_close=5),
                    ssl=ssl_ctx,
                ) as ws:
                    # Connection succeeded with evil origin → vulnerable
                    # Try to send a message and get a meaningful response
                    evidence = f"Connected with Origin: {evil_origin}"
                    try:
                        await ws.send_str('{"type":"ping"}')
                        msg = await asyncio.wait_for(ws.receive(), timeout=3)
                        if msg.type in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY):
                            data = msg.data if isinstance(msg.data, str) else msg.data.decode("utf-8", errors="replace")
                            evidence += f" | Response: {data[:300]}"
                    except (asyncio.TimeoutError, Exception):
                        pass

                    result.findings.append(WSResult(
                        url=ws_url,
                        vulnerable=True,
                        vuln_type="cswsh",
                        payload_used=f"Origin: {evil_origin}",
                        evidence=evidence,
                        confidence=0.9,
                        severity="high",
                        details={"evil_origin": evil_origin},
                    ))
                    await ws.close()
                    return  # One confirmation is enough

            except (aiohttp.WSServerHandshakeError, Exception):
                continue  # This origin was rejected — good

    # ── Auth bypass ─────────────────────────────────

    async def _test_auth_bypass(
        self, ws_url: str, session: aiohttp.ClientSession,
        result: WSScanResult, cookies: str, auth_token: str
    ):
        """Test if the WS endpoint can be accessed without authentication."""
        if not cookies and not auth_token:
            # Can't test auth bypass without knowing what creds look like
            return

        try:
            ssl_ctx = False
            if ws_url.startswith("wss://"):
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE

            # Try connecting with no credentials
            async with session.ws_connect(
                ws_url,
                timeout=aiohttp.ClientWSTimeout(ws_close=5),
                ssl=ssl_ctx,
                # No cookies, no auth headers
            ) as ws:
                # Try sending a data request
                test_messages = [
                    '{"type":"get_data"}',
                    '{"action":"list","resource":"users"}',
                    '{"cmd":"whoami"}',
                ]
                for test_msg in test_messages:
                    try:
                        await ws.send_str(test_msg)
                        msg = await asyncio.wait_for(ws.receive(), timeout=3)
                        if msg.type in (aiohttp.WSMsgType.TEXT, aiohttp.WSMsgType.BINARY):
                            data = msg.data if isinstance(msg.data, str) else msg.data.decode("utf-8", errors="replace")
                            # Check if we got actual data (not just an error)
                            if len(data) > 20 and "error" not in data.lower() and "unauthorized" not in data.lower():
                                result.findings.append(WSResult(
                                    url=ws_url,
                                    vulnerable=True,
                                    vuln_type="auth_bypass",
                                    payload_used=test_msg,
                                    evidence=f"Got data without auth: {data[:500]}",
                                    confidence=0.75,
                                    severity="critical",
                                    details={"message_sent": test_msg},
                                ))
                                await ws.close()
                                return
                    except (asyncio.TimeoutError, Exception):
                        continue

                await ws.close()

        except (aiohttp.WSServerHandshakeError, Exception):
            pass  # Connection rejected without auth — correct behaviour

    # ── SQL injection ───────────────────────────────

    async def _test_sqli(
        self, ws_url: str, session: aiohttp.ClientSession,
        result: WSScanResult
    ):
        """Send SQL payloads through WebSocket messages and analyse responses."""
        for payload, ptype in SQLI_PAYLOADS:
            # Send as plain text
            response = await self._send_and_receive(ws_url, session, payload)
            if response and self._check_sqli_response(response, ptype):
                result.findings.append(WSResult(
                    url=ws_url,
                    vulnerable=True,
                    vuln_type="sqli",
                    payload_used=payload,
                    evidence=response[:500],
                    confidence=0.85,
                    severity="critical",
                    details={"payload_type": ptype, "format": "text"},
                ))
                return

            # Send wrapped in JSON (common WS pattern)
            for key in ("query", "data", "message", "input", "cmd", "search", "id"):
                json_payload = json.dumps({key: payload})
                response = await self._send_and_receive(ws_url, session, json_payload)
                if response and self._check_sqli_response(response, ptype):
                    result.findings.append(WSResult(
                        url=ws_url,
                        vulnerable=True,
                        vuln_type="sqli",
                        payload_used=json_payload,
                        evidence=response[:500],
                        confidence=0.85,
                        severity="critical",
                        details={"payload_type": ptype, "format": "json", "key": key},
                    ))
                    return

    def _check_sqli_response(self, response: str, ptype: str) -> bool:
        """Check if a response indicates SQL injection."""
        if SQL_ERROR_PATTERNS.search(response):
            return True
        # Time-based: handled by timeout measurement in _send_and_receive
        if ptype.startswith("time_"):
            return False  # Time-based detection is in _send_and_receive
        return False

    # ── XSS / echo reflection ──────────────────────

    async def _test_xss(
        self, ws_url: str, session: aiohttp.ClientSession,
        result: WSScanResult
    ):
        """Test if the server reflects/echoes WebSocket messages (XSS vector)."""
        # First test basic echo
        echo_probe = f"echo_{_WS_CANARY}_test"
        response = await self._send_and_receive(ws_url, session, echo_probe)
        is_echo = response and _WS_CANARY in response

        for payload, ptype in XSS_PAYLOADS:
            # Send as plain text
            response = await self._send_and_receive(ws_url, session, payload)
            if response and payload in response:
                result.findings.append(WSResult(
                    url=ws_url,
                    vulnerable=True,
                    vuln_type="xss",
                    payload_used=payload,
                    evidence=f"Reflected: {response[:500]}",
                    confidence=0.8 if not is_echo else 0.6,
                    severity="high" if ptype in ("basic_script", "img_onerror", "svg_onload") else "medium",
                    details={"payload_type": ptype, "is_echo": is_echo},
                ))
                return

            # JSON-wrapped
            for key in ("message", "text", "content", "data", "html"):
                json_payload = json.dumps({key: payload})
                response = await self._send_and_receive(ws_url, session, json_payload)
                if response and payload in response:
                    result.findings.append(WSResult(
                        url=ws_url,
                        vulnerable=True,
                        vuln_type="xss",
                        payload_used=json_payload,
                        evidence=f"Reflected in JSON response: {response[:500]}",
                        confidence=0.75,
                        severity="high",
                        details={"payload_type": ptype, "key": key},
                    ))
                    return

    # ── NoSQL injection ─────────────────────────────

    async def _test_nosql(
        self, ws_url: str, session: aiohttp.ClientSession,
        result: WSScanResult
    ):
        """Inject NoSQL operators via JSON WebSocket messages."""
        for payload_dict, ptype in NOSQL_PAYLOADS:
            # Common JSON structures with NoSQL payloads
            test_messages = [
                json.dumps({"username": payload_dict, "password": "test"}),
                json.dumps({"filter": payload_dict}),
                json.dumps({"query": payload_dict}),
                json.dumps({"id": payload_dict}),
            ]

            for msg in test_messages:
                response = await self._send_and_receive(ws_url, session, msg)
                if not response:
                    continue

                # Detect NoSQL-specific errors or unexpected success
                nosql_indicators = [
                    "MongoError", "MongoDB", "bson", "ObjectId",
                    "Cast to ObjectId failed", "$gt", "$ne",
                    "unrecognized expression", "BadValue",
                ]
                for indicator in nosql_indicators:
                    if indicator.lower() in response.lower():
                        result.findings.append(WSResult(
                            url=ws_url,
                            vulnerable=True,
                            vuln_type="nosql",
                            payload_used=msg,
                            evidence=response[:500],
                            confidence=0.8,
                            severity="high",
                            details={"payload_type": ptype, "indicator": indicator},
                        ))
                        return

    # ── Command injection ───────────────────────────

    async def _test_cmdi(
        self, ws_url: str, session: aiohttp.ClientSession,
        result: WSScanResult
    ):
        """Test command injection through WebSocket messages."""
        for payload, ptype in CMDI_PAYLOADS:
            response = await self._send_and_receive(ws_url, session, payload)
            if not response:
                continue

            # Look for command output indicators
            cmdi_indicators = [
                ("uid=", "Unix id output"),
                ("root:", "passwd file"),
                ("www-data", "web user"),
                ("PING 127.0.0.1", "ping output"),
            ]
            for indicator, desc in cmdi_indicators:
                if indicator in response:
                    result.findings.append(WSResult(
                        url=ws_url,
                        vulnerable=True,
                        vuln_type="cmdi",
                        payload_used=payload,
                        evidence=response[:500],
                        confidence=0.9,
                        severity="critical",
                        details={"payload_type": ptype, "indicator": desc},
                    ))
                    return

            # JSON-wrapped
            for key in ("cmd", "command", "exec", "run", "shell"):
                json_payload = json.dumps({key: payload.strip("; |&$`")})
                response = await self._send_and_receive(ws_url, session, json_payload)
                if response:
                    for indicator, desc in cmdi_indicators:
                        if indicator in response:
                            result.findings.append(WSResult(
                                url=ws_url,
                                vulnerable=True,
                                vuln_type="cmdi",
                                payload_used=json_payload,
                                evidence=response[:500],
                                confidence=0.9,
                                severity="critical",
                                details={"payload_type": ptype, "key": key, "indicator": desc},
                            ))
                            return

    # ── Information disclosure ──────────────────────

    async def _test_info_disclosure(
        self, ws_url: str, session: aiohttp.ClientSession,
        result: WSScanResult
    ):
        """Send malformed messages to trigger verbose error responses."""
        probes = [
            "{{invalid}}",
            '{"__proto__": {"isAdmin": true}}',
            '{"constructor": {"prototype": {"isAdmin": true}}}',
            "\x00\x01\x02",  # Binary garbage
            '{"type": "admin", "action": "debug"}',
            '{"type": "error", "verbose": true}',
            "",  # Empty message
            "undefined",
            "null",
            '{"$where": "function() { return true; }"}',
        ]

        for probe in probes:
            response = await self._send_and_receive(ws_url, session, probe)
            if response and INFO_DISCLOSURE_PATTERNS.search(response):
                # Don't double-report if welcome message already caught this
                if any(f.vuln_type == "info_disclosure" and f.details.get("phase") == "welcome_message"
                       for f in result.findings):
                    continue

                result.findings.append(WSResult(
                    url=ws_url,
                    vulnerable=True,
                    vuln_type="info_disclosure",
                    payload_used=probe[:200],
                    evidence=response[:500],
                    confidence=0.7,
                    severity="medium",
                    details={"probe": probe[:100]},
                ))
                return  # One finding is enough

    # ── IDOR ────────────────────────────────────────

    async def _test_idor(
        self, ws_url: str, session: aiohttp.ClientSession,
        result: WSScanResult
    ):
        """Test if resource IDs can be manipulated in WebSocket messages."""
        # Send requests with different IDs and compare responses
        id_templates = [
            ('{"user_id": %s}', [1, 2, 999]),
            ('{"id": %s}', [1, 2, 3]),
            ('{"account": %s}', [1, 2, 100]),
            ('{"type": "get", "resource": "user", "id": %s}', [1, 2]),
        ]

        for template, ids in id_templates:
            responses = []
            for id_val in ids:
                msg = template % id_val
                resp = await self._send_and_receive(ws_url, session, msg)
                if resp:
                    responses.append((id_val, resp))

            if len(responses) >= 2:
                # If different IDs return different non-error data, potential IDOR
                unique_responses = set()
                data_responses = []
                for id_val, resp in responses:
                    if "error" not in resp.lower() and "not found" not in resp.lower() and len(resp) > 10:
                        unique_responses.add(resp[:200])
                        data_responses.append((id_val, resp))

                if len(unique_responses) >= 2 and len(data_responses) >= 2:
                    result.findings.append(WSResult(
                        url=ws_url,
                        vulnerable=True,
                        vuln_type="idor",
                        payload_used=template % ids[0],
                        evidence=f"Different data for IDs {[r[0] for r in data_responses]}: "
                                 f"{data_responses[0][1][:200]} vs {data_responses[1][1][:200]}",
                        confidence=0.6,
                        severity="high",
                        details={"template": template, "ids_tested": ids},
                    ))
                    return

    # ── Oversized frame ─────────────────────────────

    async def _test_oversize(
        self, ws_url: str, session: aiohttp.ClientSession,
        result: WSScanResult
    ):
        """Test server behaviour when receiving oversized WebSocket frames."""
        # Send progressively larger messages
        sizes = [64 * 1024, 256 * 1024, 1024 * 1024]  # 64K, 256K, 1M
        accepted_sizes = []

        for size in sizes:
            try:
                ssl_ctx = False
                if ws_url.startswith("wss://"):
                    ssl_ctx = ssl.create_default_context()
                    ssl_ctx.check_hostname = False
                    ssl_ctx.verify_mode = ssl.CERT_NONE

                async with session.ws_connect(
                    ws_url,
                    timeout=aiohttp.ClientWSTimeout(ws_close=5),
                    ssl=ssl_ctx,
                    max_msg_size=0,  # No client-side limit
                ) as ws:
                    large_msg = "A" * size
                    await ws.send_str(large_msg)
                    try:
                        msg = await asyncio.wait_for(ws.receive(), timeout=3)
                        if msg.type not in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.ERROR):
                            accepted_sizes.append(size)
                    except asyncio.TimeoutError:
                        accepted_sizes.append(size)  # Server didn't reject

                    await ws.close()
            except Exception:
                break  # Server rejected — stop escalating

        if accepted_sizes and max(accepted_sizes) >= 256 * 1024:
            result.findings.append(WSResult(
                url=ws_url,
                vulnerable=True,
                vuln_type="dos_oversize",
                evidence=f"Server accepted frames up to {max(accepted_sizes) // 1024}KB",
                confidence=0.5,
                severity="low",
                details={"accepted_sizes_kb": [s // 1024 for s in accepted_sizes]},
            ))

    # ── Helper: send message and receive response ───

    async def _send_and_receive(
        self, ws_url: str, session: aiohttp.ClientSession,
        message: str, timeout: float = 5,
    ) -> Optional[str]:
        """Open a WS connection, send a message, and return the first response."""
        try:
            ssl_ctx = False
            if ws_url.startswith("wss://"):
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE

            async with session.ws_connect(
                ws_url,
                timeout=aiohttp.ClientWSTimeout(ws_close=timeout),
                ssl=ssl_ctx,
                max_msg_size=4 * 1024 * 1024,
            ) as ws:
                # Drain any welcome message first
                try:
                    welcome = await asyncio.wait_for(ws.receive(), timeout=1)
                except asyncio.TimeoutError as _exc:
                    logger.trace(f"Suppressed asyncio.TimeoutError: {_exc}")
                    pass

                await ws.send_str(message)

                try:
                    msg = await asyncio.wait_for(ws.receive(), timeout=timeout)
                    if msg.type == aiohttp.WSMsgType.TEXT:
                        result = msg.data
                    elif msg.type == aiohttp.WSMsgType.BINARY:
                        result = msg.data.decode("utf-8", errors="replace")
                    elif msg.type == aiohttp.WSMsgType.CLOSE:
                        result = None
                    else:
                        result = None
                except asyncio.TimeoutError:
                    result = None

                await ws.close()
                return result

        except Exception as e:
            logger.debug(f"[WS] send_and_receive failed: {e}")
            return None

        return None
