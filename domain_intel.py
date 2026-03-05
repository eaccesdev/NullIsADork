"""
Domain Intelligence Profiler

Builds comprehensive domain profiles including:
- DNS resolution (A, AAAA, MX, TXT, NS)
- HTTP header analysis & technology fingerprinting
- CMS, CDN, and WAF detection
- SSL certificate analysis
- Risk scoring based on security posture

Integrates with existing port_scanner and waf_detector modules.
"""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import aiohttp
from loguru import logger

# ---------------------------------------------------------------------------
# Optional integration with sibling modules
# ---------------------------------------------------------------------------
try:
    from port_scanner import PortScanner, PortScanResult
    _HAS_PORT_SCANNER = True
except Exception:
    _HAS_PORT_SCANNER = False

try:
    from waf_detector import WAFDetector, ProtectionInfo
    _HAS_WAF_DETECTOR = True
except Exception:
    _HAS_WAF_DETECTOR = False


# ═══════════════════════════════════════════════════════════════════════════
#   DATA CLASS
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class DomainProfile:
    """Comprehensive intelligence profile for a single domain."""

    domain: str
    ip_addresses: List[str] = field(default_factory=list)
    hosting_provider: str = ""
    cdn_provider: str = ""          # cloudflare, akamai, fastly, cloudfront ...
    cms: str = ""                   # wordpress, joomla, drupal, magento, shopify ...
    server: str = ""                # raw Server header value
    technologies: List[str] = field(default_factory=list)
    has_waf: bool = False
    waf_name: str = ""
    ssl_info: Dict[str, Any] = field(default_factory=dict)  # issuer, expiry, grade
    open_ports: List[int] = field(default_factory=list)
    risk_score: float = 0.0         # 0-1, higher = more likely vulnerable
    scan_history: List[Dict[str, Any]] = field(default_factory=list)
    asn_info: Dict[str, str] = field(default_factory=dict)   # asn, name, prefix, country
    whois_info: Dict[str, str] = field(default_factory=dict)  # registrar, created, expires, org

    # -- Helpers -------------------------------------------------------------
    @property
    def summary(self) -> str:
        parts = [
            f"Domain : {self.domain}",
            f"IPs    : {', '.join(self.ip_addresses) or 'n/a'}",
            f"Server : {self.server or 'n/a'}",
            f"CMS    : {self.cms or 'n/a'}",
            f"CDN    : {self.cdn_provider or 'none'}",
            f"WAF    : {self.waf_name if self.has_waf else 'none'}",
            f"Tech   : {', '.join(self.technologies) or 'n/a'}",
            f"ASN    : {self.asn_info.get('asn', 'n/a')} ({self.asn_info.get('name', '')})",
            f"WHOIS  : {self.whois_info.get('registrar', 'n/a')} (created: {self.whois_info.get('created', '?')})",
            f"Risk   : {self.risk_score:.2f}",
        ]
        return "\n".join(parts)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "ip_addresses": self.ip_addresses,
            "hosting_provider": self.hosting_provider,
            "cdn_provider": self.cdn_provider,
            "cms": self.cms,
            "server": self.server,
            "technologies": self.technologies,
            "has_waf": self.has_waf,
            "waf_name": self.waf_name,
            "ssl_info": self.ssl_info,
            "open_ports": self.open_ports,
            "risk_score": self.risk_score,
            "scan_history": self.scan_history,
        }


# ═══════════════════════════════════════════════════════════════════════════
#   TECHNOLOGY DETECTION PATTERNS
# ═══════════════════════════════════════════════════════════════════════════

# CMS detection: (name, body_patterns, header_signals)
_CMS_PATTERNS: List[Tuple[str, List[re.Pattern], Dict[str, re.Pattern]]] = [
    (
        "wordpress",
        [
            re.compile(r"/wp-content/", re.I),
            re.compile(r"/wp-includes/", re.I),
            re.compile(r"/wp-json/", re.I),
            re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([\d.]*)', re.I),
            re.compile(r"wp-emoji-release\.min\.js", re.I),
        ],
        {},
    ),
    (
        "joomla",
        [
            re.compile(r"/administrator/", re.I),
            re.compile(r"/components/com_", re.I),
            re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Joomla', re.I),
            re.compile(r"/media/jui/", re.I),
        ],
        {"x-content-encoded-by": re.compile(r"joomla", re.I)},
    ),
    (
        "drupal",
        [
            re.compile(r"/sites/default/files", re.I),
            re.compile(r"drupal\.js", re.I),
            re.compile(r"Drupal\.settings", re.I),
            re.compile(r'<meta[^>]+name=["\']Generator["\'][^>]+content=["\']Drupal', re.I),
        ],
        {"x-generator": re.compile(r"drupal", re.I)},
    ),
    (
        "magento",
        [
            re.compile(r"/skin/frontend/", re.I),
            re.compile(r"Mage\.Cookies", re.I),
            re.compile(r"/pub/static/", re.I),
            re.compile(r"MAGENTOVAR", re.I),
            re.compile(r"/static/version", re.I),
        ],
        {"x-magento-vary": re.compile(r".+")},
    ),
    (
        "shopify",
        [
            re.compile(r"cdn\.shopify\.com", re.I),
            re.compile(r"myshopify\.com", re.I),
            re.compile(r"Shopify\.theme", re.I),
        ],
        {"x-shopid": re.compile(r".+"), "x-shardid": re.compile(r".+")},
    ),
]

# General technology patterns: (name, body_patterns, header_keys)
_TECH_PATTERNS: List[Tuple[str, List[re.Pattern], Dict[str, re.Pattern]]] = [
    (
        "Laravel",
        [re.compile(r"laravel_session", re.I), re.compile(r"/vendor/laravel", re.I)],
        {"set-cookie": re.compile(r"laravel_session", re.I)},
    ),
    (
        "React",
        [
            re.compile(r'id=["\']react-root["\']', re.I),
            re.compile(r"data-reactroot", re.I),
            re.compile(r"__NEXT_DATA__", re.I),
            re.compile(r"_next/static", re.I),
        ],
        {},
    ),
    (
        "Angular",
        [
            re.compile(r"ng-version=", re.I),
            re.compile(r'ng-app[="\' ]', re.I),
            re.compile(r"angular\.min\.js", re.I),
            re.compile(r"angular\.js", re.I),
        ],
        {},
    ),
    (
        "Vue.js",
        [
            re.compile(r"data-v-[a-f0-9]", re.I),
            re.compile(r"__vue__", re.I),
            re.compile(r"vue\.min\.js", re.I),
            re.compile(r"vue\.js", re.I),
        ],
        {},
    ),
    (
        "jQuery",
        [
            re.compile(r"jquery[.\-/](\d+[\d.]*)", re.I),
            re.compile(r"jquery\.min\.js", re.I),
        ],
        {},
    ),
    (
        "Bootstrap",
        [
            re.compile(r"bootstrap[.\-/](\d+[\d.]*)", re.I),
            re.compile(r"bootstrap\.min\.css", re.I),
            re.compile(r"bootstrap\.min\.js", re.I),
        ],
        {},
    ),
    (
        "PHP",
        [],
        {"x-powered-by": re.compile(r"PHP", re.I)},
    ),
    (
        "ASP.NET",
        [],
        {"x-powered-by": re.compile(r"ASP\.NET", re.I), "x-aspnet-version": re.compile(r".+")},
    ),
    (
        "Express",
        [],
        {"x-powered-by": re.compile(r"Express", re.I)},
    ),
    (
        "Nginx",
        [],
        {"server": re.compile(r"nginx", re.I)},
    ),
    (
        "Apache",
        [],
        {"server": re.compile(r"apache", re.I)},
    ),
    (
        "IIS",
        [],
        {"server": re.compile(r"Microsoft-IIS", re.I)},
    ),
    (
        "Tailwind CSS",
        [re.compile(r"tailwindcss", re.I), re.compile(r"tailwind\.min\.css", re.I)],
        {},
    ),
]

# CDN patterns: (name, header_checks: {header: pattern}, cname_patterns)
_CDN_PATTERNS: List[Tuple[str, Dict[str, re.Pattern], List[re.Pattern]]] = [
    (
        "Cloudflare",
        {
            "cf-ray": re.compile(r".+"),
            "server": re.compile(r"^cloudflare$", re.I),
            "cf-cache-status": re.compile(r".+"),
        },
        [re.compile(r"\.cloudflare\.net$", re.I)],
    ),
    (
        "Akamai",
        {
            "x-akamai-transformed": re.compile(r".+"),
            "server": re.compile(r"AkamaiGHost", re.I),
            "x-akamai-request-id": re.compile(r".+"),
        },
        [re.compile(r"\.akamai(edge)?\.net$", re.I)],
    ),
    (
        "Fastly",
        {
            "x-served-by": re.compile(r"cache-", re.I),
            "x-fastly-request-id": re.compile(r".+"),
            "via": re.compile(r"varnish", re.I),
        },
        [re.compile(r"\.fastly\.net$", re.I)],
    ),
    (
        "CloudFront",
        {
            "x-amz-cf-id": re.compile(r".+"),
            "x-amz-cf-pop": re.compile(r".+"),
            "server": re.compile(r"CloudFront", re.I),
        },
        [re.compile(r"\.cloudfront\.net$", re.I)],
    ),
    (
        "Incapsula",
        {
            "x-cdn": re.compile(r"Imperva|Incapsula", re.I),
            "x-iinfo": re.compile(r".+"),
        },
        [re.compile(r"\.incapdns\.net$", re.I)],
    ),
    (
        "Sucuri",
        {
            "x-sucuri-id": re.compile(r".+"),
            "server": re.compile(r"Sucuri", re.I),
        },
        [re.compile(r"\.sucuri\.net$", re.I)],
    ),
    (
        "StackPath",
        {
            "x-sp-": re.compile(r".+"),
            "server": re.compile(r"StackPath", re.I),
        },
        [],
    ),
]

# Security headers we expect a well-configured site to have
_SECURITY_HEADERS = [
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "strict-transport-security",
    "referrer-policy",
    "permissions-policy",
    "x-xss-protection",
]

# Hosting provider ASN / reverse-DNS hints
_HOSTING_HINTS: List[Tuple[str, re.Pattern]] = [
    ("AWS", re.compile(r"\.amazonaws\.com$|ec2|aws", re.I)),
    ("Google Cloud", re.compile(r"\.googleusercontent\.com$|\.google\.com$|bc\.googleusercontent", re.I)),
    ("Azure", re.compile(r"\.azure\.com$|\.microsoft\.com$|azurewebsites", re.I)),
    ("DigitalOcean", re.compile(r"digitalocean", re.I)),
    ("OVH", re.compile(r"\.ovh\.", re.I)),
    ("Hetzner", re.compile(r"hetzner", re.I)),
    ("Linode", re.compile(r"linode", re.I)),
    ("Vultr", re.compile(r"vultr", re.I)),
    ("GoDaddy", re.compile(r"godaddy|secureserver", re.I)),
    ("Cloudflare", re.compile(r"cloudflare", re.I)),
    ("Shopify", re.compile(r"shopify", re.I)),
    ("WP Engine", re.compile(r"wpengine", re.I)),
    ("Netlify", re.compile(r"netlify", re.I)),
    ("Vercel", re.compile(r"vercel", re.I)),
]

# Sensitive ports that increase risk score
_SENSITIVE_PORTS = {21, 22, 23, 25, 110, 143, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017}


# ═══════════════════════════════════════════════════════════════════════════
#   MAIN CLASS
# ═══════════════════════════════════════════════════════════════════════════

class DomainIntel:
    """Builds domain intelligence profiles for security assessment."""

    def __init__(self, db: Any = None, config: Any = None) -> None:
        self.db = db
        self.config = config
        self._waf_detector: Optional[WAFDetector] = WAFDetector() if _HAS_WAF_DETECTOR else None
        self._port_scanner: Optional[PortScanner] = PortScanner() if _HAS_PORT_SCANNER else None

    # ------------------------------------------------------------------
    #  Public API
    # ------------------------------------------------------------------

    async def profile_domain(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> DomainProfile:
        """Build a comprehensive intelligence profile for *domain*."""

        domain = domain.strip().lower().removeprefix("http://").removeprefix("https://").split("/")[0]
        logger.info(f"[DomainIntel] Profiling {domain} ...")

        profile = DomainProfile(domain=domain)

        # 1 -- DNS resolution ------------------------------------------------
        await self._resolve_dns(domain, profile)

        # 2 -- HTTP probe (headers + body) -----------------------------------
        headers_dict: Dict[str, str] = {}
        html_body: str = ""
        try:
            url = f"https://{domain}"
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=15),
                allow_redirects=True,
                ssl=False,
            ) as resp:
                headers_dict = {k.lower(): v for k, v in resp.headers.items()}
                html_body = await resp.text(errors="replace")
                profile.server = headers_dict.get("server", "")
        except Exception:
            # Fall back to HTTP
            try:
                url = f"http://{domain}"
                async with session.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=15),
                    allow_redirects=True,
                ) as resp:
                    headers_dict = {k.lower(): v for k, v in resp.headers.items()}
                    html_body = await resp.text(errors="replace")
                    profile.server = headers_dict.get("server", "")
            except Exception as exc:
                logger.warning(f"[DomainIntel] HTTP probe failed for {domain}: {exc}")

        # 3 -- Technology fingerprinting -------------------------------------
        profile.technologies = self._detect_technologies(html_body, headers_dict)

        # 4 -- CMS detection -------------------------------------------------
        profile.cms = self._detect_cms(html_body, headers_dict)

        # 5 -- CDN detection -------------------------------------------------
        profile.cdn_provider = await self._detect_cdn(headers_dict, domain)

        # 6 -- WAF detection (delegate to waf_detector if available) ---------
        if self._waf_detector is not None:
            try:
                prot: ProtectionInfo = await self._waf_detector.detect(
                    f"https://{domain}", session=session,
                )
                if prot.waf:
                    profile.has_waf = True
                    profile.waf_name = prot.waf
            except Exception as exc:
                logger.debug(f"[DomainIntel] WAF detector error: {exc}")
        else:
            # Lightweight WAF heuristic from headers
            waf = self._detect_waf_from_headers(headers_dict)
            if waf:
                profile.has_waf = True
                profile.waf_name = waf

        # 7 -- SSL certificate analysis --------------------------------------
        profile.ssl_info = await self._analyze_ssl(domain)

        # 8 -- Port scan (if module available) -------------------------------
        if self._port_scanner is not None:
            try:
                scan_result: PortScanResult = await self._port_scanner.scan(domain)
                profile.open_ports = [p.port for p in scan_result.open_ports]
            except Exception as exc:
                logger.debug(f"[DomainIntel] Port scan error: {exc}")

        # 9 -- Hosting provider guess ----------------------------------------
        profile.hosting_provider = await self._guess_hosting(profile)

        # 9b -- ASN / BGP lookup ---------------------------------------------
        if profile.ip_addresses:
            profile.asn_info = await self._lookup_asn(profile.ip_addresses[0])

        # 9c -- WHOIS data ---------------------------------------------------
        profile.whois_info = await self._lookup_whois(domain)

        # 10 -- Risk score ---------------------------------------------------
        sec_analysis = self._analyze_security_headers(headers_dict)
        profile.risk_score = await self.compute_risk_score(profile, sec_analysis=sec_analysis)

        # 11 -- Record scan --------------------------------------------------
        profile.scan_history.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "risk_score": profile.risk_score,
            "technologies": list(profile.technologies),
            "cms": profile.cms,
        })

        logger.success(f"[DomainIntel] {domain} profiled - risk={profile.risk_score:.2f}")
        return profile

    # ------------------------------------------------------------------
    #  Risk Scoring
    # ------------------------------------------------------------------

    async def compute_risk_score(
        self,
        profile: DomainProfile,
        *,
        sec_analysis: Optional[Dict[str, Any]] = None,
    ) -> float:
        """
        Compute a 0-1 risk score.  Higher = more likely vulnerable.

        Factors:
        - Missing security headers (CSP, X-Frame-Options ...)  -> +0.1 each (max 0.7)
        - Old / vulnerable CMS version                         -> +0.2
        - Information disclosure (Server version, X-Powered-By) -> +0.1
        - No WAF present                                       -> +0.1
        - Self-signed / expired SSL                             -> +0.15
        - Open sensitive ports                                  -> +0.1
        """
        score = 0.0

        # -- Missing security headers ---------------------------------------
        if sec_analysis is not None:
            missing = sec_analysis.get("missing", [])
            score += min(len(missing) * 0.1, 0.7)

        # -- Information disclosure ------------------------------------------
        if profile.server and re.search(r"\d", profile.server):
            score += 0.1  # version number in Server header

        # -- CMS-related risk ------------------------------------------------
        if profile.cms:
            cms_lower = profile.cms.lower()
            for tech in profile.technologies:
                tl = tech.lower()
                if cms_lower in tl and re.search(r"\d", tl):
                    ver_match = re.search(r"(\d+)\.(\d+)", tl)
                    if ver_match:
                        major = int(ver_match.group(1))
                        if cms_lower == "wordpress" and major < 6:
                            score += 0.2
                            break
                        elif cms_lower == "joomla" and major < 4:
                            score += 0.2
                            break
                        elif cms_lower == "drupal" and major < 9:
                            score += 0.2
                            break
                        else:
                            score += 0.1
                            break

        # -- No WAF ----------------------------------------------------------
        if not profile.has_waf:
            score += 0.1

        # -- SSL issues ------------------------------------------------------
        ssl_i = profile.ssl_info
        if ssl_i:
            if ssl_i.get("self_signed"):
                score += 0.15
            if ssl_i.get("expired"):
                score += 0.15
            if ssl_i.get("grade") == "F":
                score += 0.1
        else:
            score += 0.15  # no SSL at all

        # -- Open sensitive ports --------------------------------------------
        if profile.open_ports:
            sensitive_open = [p for p in profile.open_ports if p in _SENSITIVE_PORTS]
            if sensitive_open:
                score += 0.1

        return round(min(score, 1.0), 3)

    # ------------------------------------------------------------------
    #  CMS Detection
    # ------------------------------------------------------------------

    def _detect_cms(self, html: str, headers: Dict[str, str]) -> str:
        """Return the detected CMS name (lowercase) or empty string."""
        for name, body_pats, hdr_sigs in _CMS_PATTERNS:
            # Check body patterns
            for pat in body_pats:
                if pat.search(html):
                    logger.debug(f"[DomainIntel] CMS detected via body: {name}")
                    return name
            # Check header signals
            for hdr_key, hdr_pat in hdr_sigs.items():
                val = headers.get(hdr_key, "")
                if val and hdr_pat.search(val):
                    logger.debug(f"[DomainIntel] CMS detected via header '{hdr_key}': {name}")
                    return name
        return ""

    # ------------------------------------------------------------------
    #  CDN Detection
    # ------------------------------------------------------------------

    async def _detect_cdn(self, headers: Dict[str, str], domain: str) -> str:
        """Return CDN provider name or empty string."""
        for name, hdr_checks, cname_pats in _CDN_PATTERNS:
            for hdr_key, hdr_pat in hdr_checks.items():
                val = headers.get(hdr_key, "")
                if val and hdr_pat.search(val):
                    logger.debug(f"[DomainIntel] CDN detected via header '{hdr_key}': {name}")
                    return name
            # CNAME-based check (best-effort) — use socket.getaddrinfo for actual DNS,
            # NOT socket.getfqdn() which returns the LOCAL machine's FQDN.
            if cname_pats:
                try:
                    _loop = asyncio.get_running_loop()
                    results = await _loop.run_in_executor(
                        None, lambda: socket.getaddrinfo(domain, None, socket.AF_INET, 0, 0, socket.AI_CANONNAME)
                    )
                    if results:
                        # Get the canonical hostname from DNS (AI_CANONNAME populates field [3])
                        canonical = results[0][3]  # canonname field
                        if not canonical:
                            # Fallback: resolve and do reverse lookup
                            ip = results[0][4][0]
                            try:
                                canonical = (await _loop.run_in_executor(None, socket.gethostbyaddr, ip))[0]
                            except (socket.herror, socket.gaierror):
                                canonical = ""
                        for cpat in cname_pats:
                            if canonical and cpat.search(canonical):
                                logger.debug(f"[DomainIntel] CDN detected via CNAME ({canonical}): {name}")
                                return name
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    pass
        return ""

    # ------------------------------------------------------------------
    #  Technology Detection
    # ------------------------------------------------------------------

    def _detect_technologies(self, html: str, headers: Dict[str, str]) -> List[str]:
        """Return a de-duplicated list of detected technologies."""
        detected: List[str] = []

        for name, body_pats, hdr_sigs in _TECH_PATTERNS:
            found = False
            # Body patterns
            for pat in body_pats:
                m = pat.search(html)
                if m:
                    version = m.group(1) if m.lastindex and m.lastindex >= 1 else ""
                    label = f"{name} {version}".strip() if version else name
                    detected.append(label)
                    found = True
                    break
            if found:
                continue
            # Header signals
            for hdr_key, hdr_pat in hdr_sigs.items():
                val = headers.get(hdr_key, "")
                if val and hdr_pat.search(val):
                    ver_m = re.search(r"[\d]+(?:\.[\d]+)+", val)
                    label = f"{name} {ver_m.group()}" if ver_m else name
                    detected.append(label)
                    found = True
                    break

        # Additional: extract generator meta tag contents
        for m in re.finditer(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html, re.I):
            gen = m.group(1).strip()
            if gen and gen not in detected:
                detected.append(gen)

        return list(dict.fromkeys(detected))  # preserve order, dedupe

    # ------------------------------------------------------------------
    #  Security Headers Analysis
    # ------------------------------------------------------------------

    def _analyze_security_headers(self, headers: Dict[str, str]) -> Dict[str, Any]:
        """
        Check for the presence of recommended security headers.

        Returns dict with keys:
          present  -- list of present security headers
          missing  -- list of missing security headers
          details  -- dict mapping header -> value (for present ones)
        """
        present: List[str] = []
        missing: List[str] = []
        details: Dict[str, str] = {}

        for hdr in _SECURITY_HEADERS:
            val = headers.get(hdr, "")
            if val:
                present.append(hdr)
                details[hdr] = val
            else:
                missing.append(hdr)

        return {"present": present, "missing": missing, "details": details}

    # ------------------------------------------------------------------
    #  DNS Resolution
    # ------------------------------------------------------------------

    async def _resolve_dns(self, domain: str, profile: DomainProfile) -> None:
        """Resolve A / AAAA records via the system resolver."""
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(
                domain, None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
            seen: set[str] = set()
            for family, _type, _proto, _canon, sockaddr in infos:
                ip = sockaddr[0]
                if ip not in seen:
                    seen.add(ip)
                    profile.ip_addresses.append(ip)
        except socket.gaierror as exc:
            logger.warning(f"[DomainIntel] DNS resolution failed for {domain}: {exc}")

        # Attempt MX / NS / TXT via subprocess (dig or nslookup) -----------
        for rtype in ("MX", "NS", "TXT"):
            try:
                records = await self._resolve_record(domain, rtype)
                if records:
                    logger.debug(f"[DomainIntel] {rtype} for {domain}: {records}")
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass

    async def _resolve_record(self, domain: str, rtype: str) -> List[str]:
        """
        Best-effort resolution of MX/NS/TXT records using
        dig subprocess with nslookup fallback.
        """
        results: List[str] = []
        try:
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", rtype, domain,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            if stdout:
                for line in stdout.decode(errors="replace").strip().splitlines():
                    line = line.strip().rstrip(".")
                    if line:
                        results.append(line)
        except FileNotFoundError:
            # dig not available -- try nslookup
            try:
                proc = await asyncio.create_subprocess_exec(
                    "nslookup", f"-type={rtype}", domain,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
                if stdout:
                    for line in stdout.decode(errors="replace").splitlines():
                        if "=" in line:
                            results.append(line.split("=")[-1].strip().rstrip("."))
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass
        except Exception as _exc:
            logger.debug(f"Suppressed Exception: {_exc}")
            pass
        return results

    # ------------------------------------------------------------------
    #  SSL Analysis
    # ------------------------------------------------------------------

    async def _analyze_ssl(self, domain: str, port: int = 443) -> Dict[str, Any]:
        """Pull certificate info and assign a rough grade."""
        info: Dict[str, Any] = {}
        loop = asyncio.get_running_loop()

        try:
            ctx = ssl.create_default_context()
            # Connect even if cert is invalid so we can inspect it
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            def _grab_cert() -> Dict[str, Any]:
                with socket.create_connection((domain, port), timeout=8) as sock:
                    with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                        der_cert = ssock.getpeercert(binary_form=True)
                        pem_info = ssl.DER_cert_to_PEM_cert(der_cert)
                        # Re-parse with validation for richer dict
                        try:
                            vctx = ssl.create_default_context()
                            with socket.create_connection((domain, port), timeout=8) as vs:
                                with vctx.wrap_socket(vs, server_hostname=domain) as vss:
                                    return {**vss.getpeercert(), "_valid": True}
                        except ssl.SSLCertVerificationError as ve:
                            return {"_raw_pem": pem_info, "_valid": False, "_error": str(ve)}

            cert_data = await loop.run_in_executor(None, _grab_cert)

            if cert_data.get("_valid"):
                issuer_parts = cert_data.get("issuer", ())
                issuer_str = ""
                for rdn in issuer_parts:
                    for attr_tuple in rdn:
                        if attr_tuple[0] in ("organizationName", "commonName"):
                            issuer_str = attr_tuple[1]
                            break
                    if issuer_str:
                        break

                not_after = cert_data.get("notAfter", "")
                expired = False
                if not_after:
                    try:
                        expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        expired = expiry_dt < datetime.now(timezone.utc)
                    except ValueError as _exc:
                        logger.debug(f"Suppressed ValueError: {_exc}")
                        pass

                info = {
                    "issuer": issuer_str,
                    "expiry": not_after,
                    "expired": expired,
                    "self_signed": False,
                    "grade": "A" if not expired else "F",
                }
            else:
                err_str = cert_data.get("_error", "")
                self_signed = "self-signed" in err_str.lower() or "self signed" in err_str.lower()
                info = {
                    "issuer": "unknown",
                    "expiry": "",
                    "expired": "expired" in err_str.lower(),
                    "self_signed": self_signed,
                    "grade": "F",
                    "error": err_str,
                }

        except Exception as exc:
            logger.debug(f"[DomainIntel] SSL analysis failed for {domain}: {exc}")
            info = {"error": str(exc), "grade": "F", "self_signed": False, "expired": False}

        return info

    # ------------------------------------------------------------------
    #  WAF heuristic (lite, header-only)
    # ------------------------------------------------------------------

    @staticmethod
    def _detect_waf_from_headers(headers: Dict[str, str]) -> str:
        """Lightweight WAF detection when waf_detector module is unavailable."""
        checks = [
            ("Cloudflare", ["cf-ray", "cf-cache-status"]),
            ("AWS WAF", ["x-amzn-waf-action"]),
            ("Sucuri", ["x-sucuri-id"]),
            ("Incapsula", ["x-cdn"]),
            ("Akamai", ["x-akamai-transformed"]),
            ("ModSecurity", ["server"]),
        ]
        for waf_name, hdr_keys in checks:
            for hk in hdr_keys:
                val = headers.get(hk, "")
                if val:
                    if waf_name == "ModSecurity" and "mod_security" not in val.lower():
                        continue
                    if waf_name == "Incapsula" and "incapsula" not in val.lower() and "imperva" not in val.lower():
                        continue
                    return waf_name
        return ""

    # ------------------------------------------------------------------
    #  Hosting Provider Guess
    # ------------------------------------------------------------------

    async def _guess_hosting(self, profile: DomainProfile) -> str:
        """Best-effort hosting provider identification from IPs & rDNS."""
        for ip in profile.ip_addresses:
            try:
                _loop = asyncio.get_running_loop()
                rdns = await _loop.run_in_executor(None, socket.gethostbyaddr, ip)
                rdns_name = rdns[0] if rdns else ""
                for provider, pat in _HOSTING_HINTS:
                    if pat.search(rdns_name):
                        return provider
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                continue
        # CDN as fallback hosting hint
        if profile.cdn_provider:
            return profile.cdn_provider
        # ASN name as last resort
        if hasattr(profile, 'asn_info') and profile.asn_info.get('name'):
            return profile.asn_info['name']
        return ""

    # ------------------------------------------------------------------
    #  ASN / BGP Lookup
    # ------------------------------------------------------------------

    async def _lookup_asn(self, ip: str) -> Dict[str, str]:
        """Look up ASN info for an IP via Team Cymru DNS or whois.

        Uses the DNS-based Team Cymru ASN lookup:
          dig +short <reversed-ip>.origin.asn.cymru.com TXT
        Returns: {"asn": "13335", "name": "CLOUDFLARENET", "prefix": "1.1.1.0/24", "country": "US"}
        """
        info: Dict[str, str] = {}
        try:
            # Reverse the IP octets for DNS query
            if ":" in ip:
                # IPv6 — skip for now (cymru uses ip6.arpa format which is complex)
                return info
            parts = ip.split(".")
            reversed_ip = ".".join(reversed(parts))

            # Step 1: Get ASN number + prefix
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", f"{reversed_ip}.origin.asn.cymru.com", "TXT",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
            if stdout:
                line = stdout.decode(errors="replace").strip().strip('"')
                # Format: "15169 | 8.8.8.0/24 | US | arin | 2023-01-01"
                fields = [f.strip() for f in line.split("|")]
                if len(fields) >= 3:
                    info["asn"] = fields[0]
                    info["prefix"] = fields[1]
                    info["country"] = fields[2]

            # Step 2: Get ASN name
            asn = info.get("asn", "")
            if asn and asn.isdigit():
                proc2 = await asyncio.create_subprocess_exec(
                    "dig", "+short", f"AS{asn}.asn.cymru.com", "TXT",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                stdout2, _ = await asyncio.wait_for(proc2.communicate(), timeout=8)
                if stdout2:
                    line2 = stdout2.decode(errors="replace").strip().strip('"')
                    # Format: "15169 | US | arin | 2000-03-30 | GOOGLE, US"
                    fields2 = [f.strip() for f in line2.split("|")]
                    if len(fields2) >= 5:
                        info["name"] = fields2[4]

            if info:
                logger.debug(f"[DomainIntel] ASN for {ip}: {info}")
        except FileNotFoundError:
            logger.debug("[DomainIntel] 'dig' not available for ASN lookup")
        except Exception as exc:
            logger.debug(f"[DomainIntel] ASN lookup failed for {ip}: {exc}")
        return info

    # ------------------------------------------------------------------
    #  WHOIS Lookup
    # ------------------------------------------------------------------

    async def _lookup_whois(self, domain: str) -> Dict[str, str]:
        """Look up WHOIS data for a domain via the 'whois' command.

        Returns: {"registrar": "...", "created": "...", "expires": "...", "org": "..."}
        """
        info: Dict[str, str] = {}
        try:
            proc = await asyncio.create_subprocess_exec(
                "whois", domain,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
            if not stdout:
                return info

            text = stdout.decode(errors="replace")

            # Parse key fields (case-insensitive, handles different WHOIS formats)
            patterns = {
                "registrar": re.compile(r"registrar\s*:\s*(.+)", re.I),
                "created": re.compile(r"(?:creation date|created|registered)\s*:\s*(.+)", re.I),
                "expires": re.compile(r"(?:expir(?:ation|y) date|expires)\s*:\s*(.+)", re.I),
                "org": re.compile(r"(?:registrant organization|org(?:anization)?)\s*:\s*(.+)", re.I),
                "name_servers": re.compile(r"name server\s*:\s*(.+)", re.I),
            }

            for key, pat in patterns.items():
                m = pat.search(text)
                if m:
                    info[key] = m.group(1).strip()

            # Collect all name servers
            ns_matches = patterns["name_servers"].findall(text)
            if ns_matches:
                info["name_servers"] = ", ".join(ns.strip().rstrip(".").lower() for ns in ns_matches[:4])

            if info:
                logger.debug(f"[DomainIntel] WHOIS for {domain}: {info}")
        except FileNotFoundError:
            logger.debug("[DomainIntel] 'whois' command not available")
        except Exception as exc:
            logger.debug(f"[DomainIntel] WHOIS lookup failed for {domain}: {exc}")
        return info
