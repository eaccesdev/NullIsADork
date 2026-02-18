"""
Subdomain Enumeration Module for MadyDorker

Discovers subdomains via:
1. crt.sh (Certificate Transparency logs)
2. DNS brute-force (common prefixes)
3. Common subdomain wordlist

Feeds discovered subdomains back as new URLs for the pipeline.
"""

import asyncio
import aiohttp
import socket
from dataclasses import dataclass, field
from typing import List, Set, Optional, Dict, Tuple
from urllib.parse import urlparse
from loguru import logger

try:
    import dns.resolver
    _HAS_DNSPYTHON = True
except ImportError:
    _HAS_DNSPYTHON = False


@dataclass
class SubdomainResult:
    """Result of subdomain enumeration."""
    base_domain: str
    subdomains: List[str] = field(default_factory=list)
    live_subdomains: List[str] = field(default_factory=list)
    total_found: int = 0
    total_live: int = 0
    sources: Dict[str, int] = field(default_factory=dict)
    error: Optional[str] = None


# Common subdomain prefixes (100 most common)
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "ns3", "ns4", "blog", "forum", "api", "dev", "staging", "stage", "test",
    "testing", "beta", "admin", "portal", "m", "mobile", "app", "store",
    "shop", "pay", "payment", "payments", "checkout", "cart", "billing",
    "dashboard", "panel", "cpanel", "whm", "plesk", "webmin",
    "secure", "ssl", "vpn", "remote", "gateway", "gw",
    "db", "database", "mysql", "postgres", "postgresql", "mongo", "redis",
    "elastic", "elasticsearch", "kibana", "grafana",
    "cdn", "static", "assets", "media", "images", "img", "files", "upload",
    "docs", "doc", "help", "support", "wiki", "kb", "status",
    "auth", "login", "sso", "oauth", "accounts", "account", "id",
    "v1", "v2", "v3", "api-v1", "api-v2", "rest", "graphql",
    "ws", "wss", "socket", "realtime", "events",
    "jenkins", "ci", "cd", "deploy", "build", "git", "gitlab", "github",
    "jira", "confluence", "slack", "teams",
    "internal", "intranet", "corp", "private", "office",
    "backup", "bk", "old", "legacy", "archive", "temp",
    "sandbox", "demo", "preview", "uat", "qa", "preprod", "pre-prod",
    "prod", "production", "live",
    "crm", "erp", "hr", "finance",
    "search", "analytics", "tracking", "monitor", "logs",
    "smtp2", "imap", "pop3", "mx", "autodiscover", "exchange",
    "s3", "aws", "cloud", "azure", "gcp",
    # v7.1.3: E-commerce & store-specific subdomains
    "orders", "order", "invoice", "invoices", "receipt",
    "catalog", "products", "inventory", "warehouse",
    "pos", "terminal", "register", "kiosk",
    "storefront", "webstore", "eshop", "estore", "ecommerce",
    "b2b", "b2c", "wholesale", "retail", "marketplace",
    "merchant", "vendor", "supplier", "partner",
    "shipping", "fulfillment", "delivery", "logistics",
    "returns", "refund", "exchange",
    "loyalty", "rewards", "points", "gift", "giftcard",
    "subscription", "subscribe", "recurring", "membership",
    "pricing", "quote", "estimate", "booking", "reservation",
]


# Fingerprints: (cname_keyword, service_name, body_fingerprint)
TAKEOVER_FINGERPRINTS: List[Tuple[str, str, str]] = [
    ("github.io", "GitHub Pages", "There isn't a GitHub Pages site here"),
    ("herokuapp.com", "Heroku", "No such app"),
    ("s3.amazonaws.com", "AWS S3", "NoSuchBucket"),
    ("myshopify.com", "Shopify", "Sorry, this shop is currently unavailable"),
    ("azurewebsites.net", "Azure", "404 Web Site not found"),
    ("fastly.net", "Fastly", "Fastly error: unknown domain"),
    ("pantheonsite.io", "Pantheon", "404 error unknown site"),
    ("domains.tumblr.com", "Tumblr", "There's nothing here"),
    ("wordpress.com", "WordPress.com", "Do you want to register"),
    ("zendesk.com", "Zendesk", "Help Center Closed"),
]


class SubdomainEnumerator:
    """Lightweight subdomain discovery for the pipeline."""
    
    def __init__(self, timeout: float = 5.0, max_concurrent: int = 50):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self._sem = asyncio.Semaphore(max_concurrent)
    
    async def enumerate(self, domain: str, check_live: bool = True) -> SubdomainResult:
        """Enumerate subdomains for a domain.
        
        Args:
            domain: Base domain (e.g., example.com)
            check_live: Whether to check if subdomains resolve
            
        Returns:
            SubdomainResult with all discovered subdomains
        """
        result = SubdomainResult(base_domain=domain)
        all_subs: Set[str] = set()
        
        # Strip www. and extract base domain
        if domain.startswith("www."):
            domain = domain[4:]
        
        # Run discovery sources in parallel
        crt_task = self._crt_sh(domain)
        dns_task = self._dns_brute(domain)
        hackertarget_task = self._hackertarget(domain)
        rapiddns_task = self._rapiddns(domain)
        wayback_task = self._wayback_subdomains(domain)
        
        try:
            results = await asyncio.gather(
                crt_task, dns_task, hackertarget_task,
                rapiddns_task, wayback_task,
                return_exceptions=True,
            )
            
            source_names = ["crt.sh", "dns_brute", "hackertarget", "rapiddns", "wayback"]
            for name, subs in zip(source_names, results):
                if isinstance(subs, set):
                    all_subs.update(subs)
                    result.sources[name] = len(subs)
                elif isinstance(subs, Exception):
                    logger.debug(f"{name} failed for {domain}: {subs}")
            
        except Exception as e:
            result.error = str(e)
            logger.error(f"Subdomain enumeration failed for {domain}: {e}")
        
        # AXFR zone transfer attempt (best-effort)
        axfr_subs = await self._try_axfr(domain)
        if axfr_subs:
            all_subs.update(axfr_subs)
            result.sources["axfr"] = len(axfr_subs)
        
        # Wildcard detection — remove false positives
        has_wildcard = await self._detect_wildcard(domain)
        if has_wildcard:
            logger.info(f"[SubEnum] {domain} has wildcard DNS — filtering results")
            # Remove subs that resolve to the wildcard IP
            all_subs = await self._filter_wildcard(domain, all_subs)
        
        result.subdomains = sorted(all_subs)
        result.total_found = len(all_subs)
        
        # Check which subdomains actually resolve
        if check_live and all_subs:
            live = await self._check_live(all_subs)
            result.live_subdomains = sorted(live)
            result.total_live = len(live)
        
        logger.info(
            f"[SubEnum] {domain}: {result.total_found} found, "
            f"{result.total_live} live ({result.sources})"
        )
        return result
    
    async def _crt_sh(self, domain: str) -> Set[str]:
        """Query crt.sh Certificate Transparency logs."""
        subs = set()
        try:
            timeout = aiohttp.ClientTimeout(total=10)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                url = f"https://crt.sh/?q=%25.{domain}&output=json"
                async with session.get(url) as resp:
                    if resp.status == 200:
                        data = await resp.json(content_type=None)
                        for entry in data:
                            name = entry.get("name_value", "")
                            for line in name.split("\n"):
                                line = line.strip().lower()
                                if line.endswith(f".{domain}") or line == domain:
                                    # Skip wildcards
                                    if not line.startswith("*"):
                                        subs.add(line)
        except Exception as e:
            logger.debug(f"crt.sh query failed: {e}")
        return subs
    
    async def _dns_brute(self, domain: str) -> Set[str]:
        """Brute-force common subdomain prefixes via DNS resolution."""
        subs = set()
        
        async def _check_one(prefix: str):
            subdomain = f"{prefix}.{domain}"
            async with self._sem:
                try:
                    loop = asyncio.get_running_loop()
                    await asyncio.wait_for(
                        loop.run_in_executor(None, socket.gethostbyname, subdomain),
                        timeout=self.timeout,
                    )
                    subs.add(subdomain)
                except (socket.gaierror, asyncio.TimeoutError, OSError):
                    pass
        
        tasks = [_check_one(prefix) for prefix in COMMON_SUBDOMAINS]
        await asyncio.gather(*tasks, return_exceptions=True)
        return subs
    
    async def _check_live(self, subdomains: Set[str]) -> Set[str]:
        """Check which subdomains have live HTTP(s) services."""
        live = set()
        
        async def _probe(sub: str):
            async with self._sem:
                for scheme in ("https", "http"):
                    try:
                        timeout = aiohttp.ClientTimeout(total=self.timeout)
                        async with aiohttp.ClientSession(timeout=timeout) as session:
                            async with session.head(
                                f"{scheme}://{sub}/",
                                allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0"},
                            ) as resp:
                                if resp.status < 500:
                                    live.add(sub)
                                    return
                    except Exception as _exc:
                        logger.debug(f"Suppressed Exception: {_exc}")
                        continue
        
        tasks = [_probe(sub) for sub in subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)
        return live

    # ------------------------------------------------------------------
    # Additional enumeration sources
    # ------------------------------------------------------------------

    async def _hackertarget(self, domain: str) -> Set[str]:
        """Query HackerTarget API for subdomains."""
        subs = set()
        try:
            timeout = aiohttp.ClientTimeout(total=10)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
                async with session.get(url) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        if "error" not in text.lower() and "API count exceeded" not in text:
                            for line in text.strip().splitlines():
                                parts = line.split(",")
                                if parts:
                                    sub = parts[0].strip().lower()
                                    if sub.endswith(f".{domain}") or sub == domain:
                                        subs.add(sub)
        except Exception as e:
            logger.debug(f"HackerTarget query failed: {e}")
        return subs

    async def _rapiddns(self, domain: str) -> Set[str]:
        """Scrape RapidDNS for subdomains."""
        import re as _re
        subs = set()
        try:
            timeout = aiohttp.ClientTimeout(total=10)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                url = f"https://rapiddns.io/subdomain/{domain}?full=1"
                headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}
                async with session.get(url, headers=headers) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        # Extract subdomains from table
                        for m in _re.finditer(r'<td>([a-zA-Z0-9._-]+\.' + _re.escape(domain) + r')</td>', text):
                            subs.add(m.group(1).lower())
        except Exception as e:
            logger.debug(f"RapidDNS query failed: {e}")
        return subs

    async def _wayback_subdomains(self, domain: str) -> Set[str]:
        """Extract subdomains from Wayback Machine CDX API."""
        subs = set()
        try:
            timeout = aiohttp.ClientTimeout(total=15)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                url = (
                    f"https://web.archive.org/cdx/search/cdx?"
                    f"url=*.{domain}&output=json&fl=original&collapse=urlkey&limit=500"
                )
                async with session.get(url) as resp:
                    if resp.status == 200:
                        data = await resp.json(content_type=None)
                        for row in data[1:] if len(data) > 1 else []:
                            if row:
                                try:
                                    parsed = urlparse(row[0] if isinstance(row, list) else row)
                                    host = parsed.hostname or ""
                                    host = host.lower().rstrip(".")
                                    if host.endswith(f".{domain}") or host == domain:
                                        subs.add(host)
                                except Exception:
                                    pass
        except Exception as e:
            logger.debug(f"Wayback subdomain query failed: {e}")
        return subs

    async def _try_axfr(self, domain: str) -> Set[str]:
        """Attempt DNS zone transfer (AXFR) against all NS servers.

        Zone transfers are rarely allowed but when they work, they
        reveal ALL records in the zone.
        """
        subs = set()
        if not _HAS_DNSPYTHON:
            return subs

        try:
            import dns.zone
            import dns.query as dns_query

            loop = asyncio.get_running_loop()
            # Get nameservers
            ns_answers = await loop.run_in_executor(
                None, lambda: dns.resolver.resolve(domain, "NS"),
            )

            for ns_rdata in ns_answers:
                ns_host = str(ns_rdata.target).rstrip(".")
                try:
                    # Resolve NS IP
                    ns_ips = await loop.run_in_executor(
                        None, lambda h=ns_host: socket.gethostbyname(h),
                    )
                    # Attempt AXFR
                    zone = await asyncio.wait_for(
                        loop.run_in_executor(
                            None,
                            lambda ip=ns_ips: dns.zone.from_xfr(
                                dns_query.xfr(ip, domain, timeout=5),
                            ),
                        ),
                        timeout=10,
                    )
                    for name, _node in zone.nodes.items():
                        fqdn = f"{name}.{domain}".lower().rstrip(".")
                        if fqdn != domain and not fqdn.startswith("*."):
                            subs.add(fqdn)
                    if subs:
                        logger.success(f"[SubEnum] AXFR succeeded on {ns_host} for {domain}!")
                        break  # One successful transfer is enough
                except Exception as _exc:
                    logger.debug(f"[SubEnum] AXFR failed on {ns_host}: {_exc}")
                    continue
        except Exception as e:
            logger.debug(f"[SubEnum] AXFR setup failed for {domain}: {e}")
        return subs

    # ------------------------------------------------------------------
    # Wildcard detection
    # ------------------------------------------------------------------

    async def _detect_wildcard(self, domain: str) -> bool:
        """Check if *.domain has a wildcard DNS record."""
        import random
        import string
        random_prefix = ''.join(random.choices(string.ascii_lowercase, k=12))
        test_host = f"{random_prefix}.{domain}"
        try:
            loop = asyncio.get_running_loop()
            await asyncio.wait_for(
                loop.run_in_executor(None, socket.gethostbyname, test_host),
                timeout=self.timeout,
            )
            return True  # Random subdomain resolved → wildcard
        except (socket.gaierror, asyncio.TimeoutError, OSError):
            return False

    async def _filter_wildcard(self, domain: str, subs: Set[str]) -> Set[str]:
        """Filter out subdomains that resolve to the wildcard IP."""
        import random
        import string
        # Get wildcard IP
        random_prefix = ''.join(random.choices(string.ascii_lowercase, k=12))
        test_host = f"{random_prefix}.{domain}"
        try:
            loop = asyncio.get_running_loop()
            wildcard_ip = await asyncio.wait_for(
                loop.run_in_executor(None, socket.gethostbyname, test_host),
                timeout=self.timeout,
            )
        except Exception:
            return subs  # Can't determine wildcard IP, return all

        # Filter: keep only subs that resolve to a DIFFERENT IP
        filtered = set()

        async def _check(sub: str):
            async with self._sem:
                try:
                    loop = asyncio.get_running_loop()
                    ip = await asyncio.wait_for(
                        loop.run_in_executor(None, socket.gethostbyname, sub),
                        timeout=self.timeout,
                    )
                    if ip != wildcard_ip:
                        filtered.add(sub)
                except (socket.gaierror, asyncio.TimeoutError, OSError):
                    # Doesn't resolve at all — skip
                    pass

        await asyncio.gather(*[_check(s) for s in subs], return_exceptions=True)
        logger.debug(f"[SubEnum] Wildcard filter: {len(subs)} → {len(filtered)} subs")
        return filtered

    # ------------------------------------------------------------------
    # Subdomain takeover detection
    # ------------------------------------------------------------------

    async def check_takeover(
        self,
        subdomain: str,
        session: aiohttp.ClientSession,
    ) -> Optional[dict]:
        """Check whether *subdomain* is vulnerable to subdomain takeover.

        1. Resolve CNAME records.
        2. Match CNAME against known vulnerable services.
        3. Fetch the subdomain and look for unclaimed-resource indicators.

        Returns a dict with takeover details, or ``None`` if not vulnerable.
        """
        cname_target = await self._resolve_cname(subdomain)
        if not cname_target:
            return None

        cname_lower = cname_target.lower().rstrip(".")

        for cname_keyword, service, fingerprint in TAKEOVER_FINGERPRINTS:
            if cname_keyword not in cname_lower:
                continue

            # CNAME matches a potentially-vulnerable service -- probe it
            body = await self._fetch_body(subdomain, session)
            if body is not None and fingerprint.lower() in body.lower():
                info = {
                    "subdomain": subdomain,
                    "cname": cname_target,
                    "service": service,
                    "fingerprint": fingerprint,
                    "vulnerable": True,
                }
                logger.warning(
                    f"[Takeover] {subdomain} -> {cname_target} "
                    f"({service}) VULNERABLE"
                )
                return info

        return None

    async def enumerate_with_takeover(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> Tuple[List[str], List[dict]]:
        """Run full enumeration, then check every live subdomain for takeover.

        Returns:
            (live_subdomains, takeover_results)
        """
        result = await self.enumerate(domain, check_live=True)
        targets = result.live_subdomains or result.subdomains

        takeover_results: List[dict] = []
        sem = asyncio.Semaphore(self.max_concurrent)

        async def _check(sub: str):
            async with sem:
                info = await self.check_takeover(sub, session)
                if info:
                    takeover_results.append(info)

        await asyncio.gather(
            *[_check(sub) for sub in targets],
            return_exceptions=True,
        )

        logger.info(
            f"[Takeover] {domain}: checked {len(targets)} subs, "
            f"{len(takeover_results)} vulnerable"
        )
        return list(targets), takeover_results

    # ------------------------------------------------------------------
    # Private helpers for takeover checks
    # ------------------------------------------------------------------

    @staticmethod
    async def _resolve_cname(subdomain: str) -> Optional[str]:
        """Resolve the CNAME record for *subdomain*."""
        if _HAS_DNSPYTHON:
            try:
                loop = asyncio.get_running_loop()
                answers = await loop.run_in_executor(
                    None,
                    lambda: dns.resolver.resolve(subdomain, "CNAME"),
                )
                for rdata in answers:
                    return str(rdata.target)
            except Exception:
                return None
        else:
            # Fallback: use socket to get the hostname (less reliable)
            try:
                loop = asyncio.get_running_loop()
                _, _, _, canonname, _ = (
                    await loop.run_in_executor(
                        None,
                        lambda: socket.getaddrinfo(
                            subdomain, None, socket.AF_INET, socket.SOCK_STREAM,
                        )[0],
                    )
                )
                if canonname and canonname != subdomain:
                    return canonname
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass
        return None

    async def _fetch_body(
        self,
        subdomain: str,
        session: aiohttp.ClientSession,
    ) -> Optional[str]:
        """GET the subdomain over HTTP(S) and return the body text."""
        for scheme in ("https", "http"):
            try:
                async with session.get(
                    f"{scheme}://{subdomain}/",
                    allow_redirects=True,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers={"User-Agent": "Mozilla/5.0"},
                ) as resp:
                    return await resp.text()
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                continue
        return None


# Convenience wrapper
async def enumerate_subdomains(
    domain: str,
    check_live: bool = True,
    timeout: float = 5.0,
) -> SubdomainResult:
    """Enumerate subdomains for a domain."""
    enumerator = SubdomainEnumerator(timeout=timeout)
    return await enumerator.enumerate(domain, check_live=check_live)
