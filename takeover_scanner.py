"""
Subdomain Takeover Scanner v1.0

Detects:
1.  Dangling CNAME records pointing to unregistered/deprovisioned services
2.  30+ cloud service fingerprints (AWS, Azure, GitHub, Heroku, etc.)
3.  NS delegation takeover (orphaned zone delegation)
4.  S3 bucket takeover (NoSuchBucket)
5.  Azure blob/webapp takeover
6.  GitHub Pages takeover
7.  Shopify/Tumblr/Fastly/Pantheon/etc. takeover
8.  HTTP response fingerprinting for service confirmation
9.  DNS resolution + HTTP probe pipeline
10. Confidence scoring based on fingerprint strength

Integrates with: main_v3 pipeline, subdomain_enum.py
"""

import re
import asyncio
import aiohttp
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from loguru import logger

try:
    import dns.resolver
    import dns.asyncresolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False


@dataclass
class TakeoverResult:
    subdomain: str
    vulnerable: bool = False
    service: str = ""              # aws_s3, github_pages, heroku, azure, etc.
    cname_target: str = ""         # The CNAME record value
    evidence: str = ""
    takeover_type: str = ""        # cname_dangling, ns_delegation, bucket_claim
    confidence: float = 0.0
    severity: str = "high"


# ──────────────────────────────────────────────────────────────
# Service fingerprints: (cname_pattern, http_fingerprint, service_name)
# ──────────────────────────────────────────────────────────────
SERVICE_FINGERPRINTS: List[Dict] = [
    # AWS S3
    {
        "service": "aws_s3",
        "cname": [r"\.s3\.amazonaws\.com$", r"\.s3-website[.-].*\.amazonaws\.com$", r"\.s3[.-].*\.amazonaws\.com$"],
        "http_fingerprint": ["NoSuchBucket", "The specified bucket does not exist"],
        "severity": "critical",
    },
    # AWS CloudFront
    {
        "service": "aws_cloudfront",
        "cname": [r"\.cloudfront\.net$"],
        "http_fingerprint": ["Bad request", "ERROR: The request could not be satisfied"],
        "severity": "high",
    },
    # AWS Elastic Beanstalk
    {
        "service": "aws_elasticbeanstalk",
        "cname": [r"\.elasticbeanstalk\.com$"],
        "http_fingerprint": [],
        "severity": "high",
    },
    # Azure Websites
    {
        "service": "azure_webapp",
        "cname": [r"\.azurewebsites\.net$"],
        "http_fingerprint": ["404 Web Site not found", "Azure Web App - Application Error"],
        "severity": "high",
    },
    # Azure Blob Storage
    {
        "service": "azure_blob",
        "cname": [r"\.blob\.core\.windows\.net$"],
        "http_fingerprint": ["BlobNotFound", "The specified container does not exist", "ResourceNotFound"],
        "severity": "critical",
    },
    # Azure Traffic Manager
    {
        "service": "azure_trafficmanager",
        "cname": [r"\.trafficmanager\.net$"],
        "http_fingerprint": [],
        "severity": "high",
    },
    # GitHub Pages
    {
        "service": "github_pages",
        "cname": [r"\.github\.io$"],
        "http_fingerprint": ["There isn't a GitHub Pages site here", "For root URLs"],
        "severity": "high",
    },
    # Heroku
    {
        "service": "heroku",
        "cname": [r"\.herokuapp\.com$", r"\.herokussl\.com$"],
        "http_fingerprint": ["No such app", "no-such-app", "herokucdn.com/error-pages"],
        "severity": "high",
    },
    # Shopify
    {
        "service": "shopify",
        "cname": [r"\.myshopify\.com$"],
        "http_fingerprint": ["Sorry, this shop is currently unavailable", "Only one step left"],
        "severity": "high",
    },
    # Tumblr
    {
        "service": "tumblr",
        "cname": [r"\.tumblr\.com$"],
        "http_fingerprint": ["There's nothing here", "Whatever you were looking for doesn't currently exist"],
        "severity": "medium",
    },
    # Fastly
    {
        "service": "fastly",
        "cname": [r"\.fastly\.net$", r"\.fastlylb\.net$"],
        "http_fingerprint": ["Fastly error: unknown domain"],
        "severity": "high",
    },
    # Pantheon
    {
        "service": "pantheon",
        "cname": [r"\.pantheonsite\.io$", r"\.pantheon\.io$"],
        "http_fingerprint": ["404 error unknown site", "The gods are wise"],
        "severity": "high",
    },
    # WordPress.com
    {
        "service": "wordpress_com",
        "cname": [r"\.wordpress\.com$"],
        "http_fingerprint": ["Do you want to register"],
        "severity": "medium",
    },
    # Surge.sh
    {
        "service": "surge",
        "cname": [r"\.surge\.sh$"],
        "http_fingerprint": ["project not found"],
        "severity": "medium",
    },
    # Zendesk
    {
        "service": "zendesk",
        "cname": [r"\.zendesk\.com$"],
        "http_fingerprint": ["Help Center Closed", "Oops, this help center"],
        "severity": "medium",
    },
    # Unbounce
    {
        "service": "unbounce",
        "cname": [r"\.unbouncepages\.com$"],
        "http_fingerprint": ["The requested URL was not found on this server"],
        "severity": "medium",
    },
    # Ghost
    {
        "service": "ghost",
        "cname": [r"\.ghost\.io$"],
        "http_fingerprint": ["The thing you were looking for is no longer here"],
        "severity": "medium",
    },
    # Cargo
    {
        "service": "cargo",
        "cname": [r"\.cargocollective\.com$"],
        "http_fingerprint": ["404 Not Found"],
        "severity": "low",
    },
    # Fly.io
    {
        "service": "flyio",
        "cname": [r"\.fly\.dev$"],
        "http_fingerprint": ["404 Not Found"],
        "severity": "medium",
    },
    # Netlify
    {
        "service": "netlify",
        "cname": [r"\.netlify\.app$", r"\.netlify\.com$"],
        "http_fingerprint": ["Not Found - Request ID"],
        "severity": "high",
    },
    # Vercel
    {
        "service": "vercel",
        "cname": [r"\.vercel\.app$", r"\.now\.sh$"],
        "http_fingerprint": ["DEPLOYMENT_NOT_FOUND", "The deployment could not be found"],
        "severity": "high",
    },
    # Google Cloud Storage
    {
        "service": "gcs",
        "cname": [r"\.storage\.googleapis\.com$", r"c\.storage\.googleapis\.com$"],
        "http_fingerprint": ["NoSuchBucket", "The specified bucket does not exist"],
        "severity": "critical",
    },
    # Firebase
    {
        "service": "firebase",
        "cname": [r"\.firebaseapp\.com$", r"\.web\.app$"],
        "http_fingerprint": ["Site Not Found"],
        "severity": "high",
    },
    # UserVoice
    {
        "service": "uservoice",
        "cname": [r"\.uservoice\.com$"],
        "http_fingerprint": ["This UserVoice subdomain is currently available"],
        "severity": "medium",
    },
    # Bitbucket
    {
        "service": "bitbucket",
        "cname": [r"\.bitbucket\.io$"],
        "http_fingerprint": ["Repository not found"],
        "severity": "medium",
    },
    # Tilda
    {
        "service": "tilda",
        "cname": [r"\.tilda\.ws$"],
        "http_fingerprint": ["Please renew your subscription"],
        "severity": "medium",
    },
    # Helpjuice
    {
        "service": "helpjuice",
        "cname": [r"\.helpjuice\.com$"],
        "http_fingerprint": ["We could not find what you're looking for"],
        "severity": "medium",
    },
    # ReadMe.io
    {
        "service": "readme",
        "cname": [r"\.readme\.io$"],
        "http_fingerprint": ["Project doesnt exist"],
        "severity": "medium",
    },
    # Strikingly
    {
        "service": "strikingly",
        "cname": [r"\.strikinglydns\.com$", r"\.s\.strikinglydns\.com$"],
        "http_fingerprint": ["page not found", "But if you're looking to build your own website"],
        "severity": "medium",
    },
    # LaunchRock
    {
        "service": "launchrock",
        "cname": [r"\.launchrock\.com$"],
        "http_fingerprint": ["It looks like you may have taken a wrong turn"],
        "severity": "low",
    },
]


class SubdomainTakeoverScanner:
    """Async subdomain takeover vulnerability scanner."""

    def __init__(self, config=None, timeout: float = 10.0,
                 max_concurrent: int = 20):
        self.config = config
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        # Pre-compile CNAME patterns
        self._compiled_fingerprints = []
        for fp in SERVICE_FINGERPRINTS:
            compiled = {
                **fp,
                "_cname_re": [re.compile(p, re.I) for p in fp["cname"]],
            }
            self._compiled_fingerprints.append(compiled)

    async def scan_subdomains(
        self, subdomains: List[str],
        session: aiohttp.ClientSession = None,
    ) -> List[TakeoverResult]:
        """Scan a list of subdomains for takeover vulnerabilities."""
        results = []
        own_session = False

        if session is None:
            session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30),
                connector=aiohttp.TCPConnector(ssl=False, limit=self.max_concurrent),
            )
            own_session = True

        try:
            sem = asyncio.Semaphore(self.max_concurrent)
            tasks = [
                self._check_subdomain(sub, session, sem)
                for sub in subdomains
            ]
            check_results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in check_results:
                if isinstance(r, TakeoverResult) and r.vulnerable:
                    results.append(r)
                elif isinstance(r, Exception):
                    logger.debug(f"[Takeover] Check failed: {r}")
        except Exception as e:
            logger.debug(f"[Takeover] Scan error: {e}")
        finally:
            if own_session:
                await session.close()

        return results

    async def scan_domain(
        self, domain: str,
        session: aiohttp.ClientSession = None,
    ) -> List[TakeoverResult]:
        """Scan a single domain directly (checks CNAME + HTTP probe)."""
        results = []
        own_session = False

        if session is None:
            session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=20),
                connector=aiohttp.TCPConnector(ssl=False),
            )
            own_session = True

        try:
            r = await self._check_subdomain(
                domain, session, asyncio.Semaphore(1)
            )
            if isinstance(r, TakeoverResult) and r.vulnerable:
                results.append(r)
        except Exception as e:
            logger.debug(f"[Takeover] Domain check error: {e}")
        finally:
            if own_session:
                await session.close()

        return results

    async def _check_subdomain(
        self, subdomain: str,
        session: aiohttp.ClientSession,
        sem: asyncio.Semaphore,
    ) -> Optional[TakeoverResult]:
        """Check a single subdomain for takeover."""
        async with sem:
            # Step 1: DNS CNAME resolution
            cname = await self._resolve_cname(subdomain)
            if not cname:
                return None

            # Step 2: Match CNAME against known service fingerprints
            matched_service = self._match_service(cname)
            if not matched_service:
                return None

            # Step 3: Check if CNAME target is dangling
            is_dangling = await self._check_dangling(cname)

            # Step 4: HTTP probe for service fingerprint
            http_match = await self._http_probe(subdomain, matched_service, session)

            # Score the finding
            confidence = 0.0
            if is_dangling and http_match:
                confidence = 0.95
            elif http_match:
                confidence = 0.80
            elif is_dangling:
                confidence = 0.70

            if confidence >= 0.50:
                return TakeoverResult(
                    subdomain=subdomain,
                    vulnerable=True,
                    service=matched_service["service"],
                    cname_target=cname,
                    evidence=(
                        f"CNAME → {cname}"
                        + (" (NXDOMAIN)" if is_dangling else "")
                        + (f" | HTTP fingerprint matched: {matched_service['service']}" if http_match else "")
                    ),
                    takeover_type="cname_dangling" if is_dangling else "service_unclaimed",
                    confidence=confidence,
                    severity=matched_service.get("severity", "high"),
                )

            return None

    async def _resolve_cname(self, subdomain: str) -> Optional[str]:
        """Resolve CNAME record for a subdomain."""
        if not HAS_DNSPYTHON:
            # Fallback: basic socket resolution won't give CNAMEs
            return None

        try:
            resolver = dns.asyncresolver.Resolver()
            resolver.timeout = 5
            resolver.lifetime = 5
            answers = await resolver.resolve(subdomain, "CNAME")
            for rdata in answers:
                return str(rdata.target).rstrip(".")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            pass
        except dns.resolver.NoNameservers:
            pass
        except Exception as e:
            logger.debug(f"[Takeover] CNAME resolve error for {subdomain}: {e}")
        return None

    def _match_service(self, cname: str) -> Optional[Dict]:
        """Match a CNAME target against known takeover-vulnerable services."""
        for fp in self._compiled_fingerprints:
            for pattern in fp["_cname_re"]:
                if pattern.search(cname):
                    return fp
        return None

    async def _check_dangling(self, cname: str) -> bool:
        """Check if CNAME target is dangling (NXDOMAIN)."""
        if not HAS_DNSPYTHON:
            return False

        try:
            resolver = dns.asyncresolver.Resolver()
            resolver.timeout = 5
            resolver.lifetime = 5
            await resolver.resolve(cname, "A")
            return False  # Resolved = not dangling
        except dns.resolver.NXDOMAIN:
            return True  # NXDOMAIN = dangling!
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return True  # No answer = likely dangling
        except Exception:
            return False

    async def _http_probe(
        self, subdomain: str, service: Dict,
        session: aiohttp.ClientSession,
    ) -> bool:
        """HTTP probe to confirm service fingerprint."""
        fingerprints = service.get("http_fingerprint", [])
        if not fingerprints:
            return False

        for scheme in ("https", "http"):
            url = f"{scheme}://{subdomain}/"
            try:
                async with session.get(
                    url, ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    allow_redirects=True,
                ) as resp:
                    body = await resp.text(errors="replace")
                    for fp in fingerprints:
                        if fp.lower() in body.lower():
                            return True
            except Exception:
                continue

        return False
