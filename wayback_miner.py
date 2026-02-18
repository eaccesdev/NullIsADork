"""
Wayback Machine / Web Archive Mining Module

Mines historical URLs from:
1. Wayback Machine CDX API
2. OTX AlienVault passive URL discovery
3. Common Crawl index
4. URLScan.io search API
5. Web Archive (archive.org) availability API

Discovers forgotten endpoints, old configs, JS files, and parameterized URLs
for injection testing.
"""

import asyncio
import json as _json
import re
import aiohttp
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Set
from urllib.parse import urlparse, parse_qs
from loguru import logger


@dataclass
class WaybackResult:
    """Single archived URL result."""
    url: str
    archived_url: str
    timestamp: str
    status: int
    content_type: str


@dataclass
class MineResult:
    """Aggregate mining result with categorised URLs."""
    domain: str
    urls: List[str] = field(default_factory=list)
    param_urls: List[str] = field(default_factory=list)
    js_urls: List[str] = field(default_factory=list)
    interesting: Dict[str, List[str]] = field(default_factory=dict)
    sources: Dict[str, int] = field(default_factory=dict)
    total: int = 0


# URL categorisation patterns
_CATEGORY_PATTERNS: Dict[str, List[str]] = {
    "api_endpoints": ["/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/json/",
                      "/wp-json/", "/xmlrpc", "/.well-known/"],
    "admin_panels": ["/admin", "/wp-admin", "/dashboard", "/panel", "/manage", "/backend",
                     "/cpanel", "/webmail", "/phpmyadmin", "/adminer", "/manager/"],
    "config_files": [
        ".env", ".config", "web.config", "config.php",
        "settings.py", ".htaccess", "wp-config", ".git/config",
        "composer.json", "package.json", ".travis.yml", "Dockerfile",
        "docker-compose", ".dockerenv", "Vagrantfile",
    ],
    "backup_files": [".bak", ".old", ".backup", ".sql", ".dump", ".tar", ".zip", ".gz",
                     ".swp", ".sav", ".orig", ".copy", ".tmp", "~"],
    "debug_endpoints": ["/debug", "/trace", "/phpinfo", "/server-status", "/server-info",
                        "/_profiler", "/debug/default/", "/telescope", "/horizon",
                        "/__debug__/", "/silk/"],
    "login_pages": ["/login", "/signin", "/auth", "/sso", "/oauth", "/saml",
                    "/openid", "/cas/login", "/wp-login"],
    "upload_endpoints": ["/upload", "/import", "/attach", "/media", "/file",
                         "/filemanager", "/elfinder"],
    "payment_pages": ["/checkout", "/payment", "/pay", "/donate", "/billing",
                      "/subscribe", "/purchase", "/cart", "/order", "/invoice",
                      "/stripe", "/paypal", "/braintree",
                      # v7.1.3: Store-specific paths
                      "/shop", "/store", "/product", "/catalog", "/add-to-cart",
                      "/woocommerce", "/wp-json/wc/", "/rest/V1/", "/catalogsearch",
                      "/onepage", "/multishipping", "/basket", "/bag",
                      "/checkout/onepage", "/checkout/cart", "/checkout/payment",
                      "/cart/checkout", "/order/pay", "/order/review",
                      "/account/orders", "/customer/account",
                      ],
    "data_exports": ["/export", "/download", "/report", "/csv", "/xlsx",
                     "/backup", "/data/", "/logs/"],
}


class WaybackMiner:
    """Mine the Wayback Machine and other web archives for historical URLs."""

    CDX_API = "https://web.archive.org/cdx/search/cdx"
    OTX_API = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list"
    CC_COLLINFO = "https://index.commoncrawl.org/collinfo.json"  # v7.0: dynamic index
    CC_API_TEMPLATE = "https://index.commoncrawl.org/{index}-index"  # filled at runtime
    URLSCAN_API = "https://urlscan.io/api/v1/search/"

    # Class-level cache for resolved CC index (shared across instances)
    _cc_index_cache: Optional[str] = None
    _cc_index_ts: float = 0.0  # Last resolution timestamp

    def __init__(
        self,
        timeout: int = 20,
        proxy: Optional[str] = None,
        max_results: int = 500,
    ):
        self.timeout = timeout
        self.proxy = proxy
        self.max_results = max_results
        self._mined_domains: Set[str] = set()  # dedup across calls

    # ------------------------------------------------------------------
    # Unified mine() — called by main_v3.py
    # ------------------------------------------------------------------

    async def mine(
        self,
        domain: str,
        session: aiohttp.ClientSession = None,
    ) -> MineResult:
        """Unified mining: collect URLs from all sources, deduplicate, categorise.

        This is the main entry point called by main_v3.py. Returns a MineResult
        with .urls (all unique), .param_urls (with query params), .js_urls, etc.
        """
        result = MineResult(domain=domain)

        # Skip if already mined this domain this session
        if domain in self._mined_domains:
            return result
        self._mined_domains.add(domain)

        owns_session = session is None
        if owns_session:
            session = aiohttp.ClientSession()

        try:
            # Gather from all sources in parallel
            all_results = await self._collect_all_urls(domain, session)

            seen: Set[str] = set()
            for r in all_results:
                if r.url not in seen:
                    seen.add(r.url)
                    result.urls.append(r.url)

                    # Classify
                    parsed = urlparse(r.url)
                    if parsed.query:
                        result.param_urls.append(r.url)

                    lower = r.url.lower()
                    if lower.endswith('.js') or 'javascript' in r.content_type.lower():
                        result.js_urls.append(r.url)

                    cat = self._categorize_url(r.url)
                    if cat:
                        result.interesting.setdefault(cat, []).append(r.url)

            result.total = len(result.urls)

            # Track source counts
            result.sources = {
                'cdx': sum(1 for r in all_results if r.archived_url.startswith('https://web.archive.org')),
                'otx': sum(1 for r in all_results if not r.archived_url),
                'total': len(all_results),
            }

            logger.info(
                f"[Wayback] {domain}: {result.total} unique URLs "
                f"({len(result.param_urls)} with params, {len(result.js_urls)} JS)"
            )
        finally:
            if owns_session:
                await session.close()

        return result

    # ------------------------------------------------------------------
    # Core CDX mining
    # ------------------------------------------------------------------

    async def mine_domain(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> List[WaybackResult]:
        """Fetch archived URLs for *domain* from the Wayback CDX API.

        Returns up to ``max_results`` deduplicated records.
        """
        results: List[WaybackResult] = []
        params = {
            "url": f"*.{domain}/*",
            "output": "json",
            "collapse": "urlkey",
            "fl": "original,timestamp,statuscode,mimetype",
            "limit": str(self.max_results),
        }

        try:
            async with session.get(
                self.CDX_API,
                params=params,
                proxy=self.proxy,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                if resp.status != 200:
                    logger.warning(f"[Wayback] CDX returned {resp.status} for {domain}")
                    return results

                data = await resp.json(content_type=None)
                if not data or len(data) < 2:
                    return results

                # First row is the header
                for row in data[1:]:
                    if len(row) < 4:
                        continue
                    original, ts, status_str, mime = row[0], row[1], row[2], row[3]
                    try:
                        status = int(status_str) if status_str and status_str != "-" else 0
                    except ValueError:
                        status = 0

                    results.append(
                        WaybackResult(
                            url=original,
                            archived_url=f"https://web.archive.org/web/{ts}/{original}",
                            timestamp=ts,
                            status=status,
                            content_type=mime,
                        )
                    )
        except asyncio.TimeoutError:
            logger.warning(f"[Wayback] CDX timeout for {domain}")
        except Exception as exc:
            logger.error(f"[Wayback] CDX error for {domain}: {exc}")

        logger.info(f"[Wayback] {domain}: {len(results)} archived URLs from CDX")
        return results

    # ------------------------------------------------------------------
    # Categorised interesting URLs
    # ------------------------------------------------------------------

    async def find_interesting_urls(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> Dict[str, List[str]]:
        """Return archived URLs grouped by category (API, admin, config ...)."""
        results = await self._collect_all_urls(domain, session)

        categorised: Dict[str, List[str]] = {cat: [] for cat in _CATEGORY_PATTERNS}
        seen: Dict[str, Set[str]] = {cat: set() for cat in _CATEGORY_PATTERNS}

        for r in results:
            cat = self._categorize_url(r.url)
            if cat and r.url not in seen[cat]:
                seen[cat].add(r.url)
                categorised[cat].append(r.url)

        totals = {k: len(v) for k, v in categorised.items() if v}
        logger.info(f"[Wayback] Interesting URLs for {domain}: {totals}")
        return categorised

    # ------------------------------------------------------------------
    # Removed / forgotten endpoints
    # ------------------------------------------------------------------

    async def find_removed_endpoints(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> List[dict]:
        """Find URLs that returned 200 historically but now 404.

        These are potentially forgotten endpoints still worth probing.
        """
        archived = await self.mine_domain(domain, session)
        was_200 = [r for r in archived if r.status == 200]

        removed: List[dict] = []
        sem = asyncio.Semaphore(20)

        async def _probe(r: WaybackResult):
            async with sem:
                try:
                    async with session.head(
                        r.url,
                        allow_redirects=True,
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                        proxy=self.proxy,
                    ) as resp:
                        if resp.status == 404:
                            removed.append(
                                {
                                    "url": r.url,
                                    "archived_url": r.archived_url,
                                    "last_seen": r.timestamp,
                                    "content_type": r.content_type,
                                }
                            )
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    pass

        await asyncio.gather(*[_probe(r) for r in was_200], return_exceptions=True)

        logger.info(f"[Wayback] {domain}: {len(removed)} removed endpoints detected")
        return removed

    # ------------------------------------------------------------------
    # Parameter-bearing URLs (injection candidates)
    # ------------------------------------------------------------------

    async def find_parameter_urls(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> List[str]:
        """Extract archived URLs that contain query parameters."""
        results = await self._collect_all_urls(domain, session)
        param_urls: List[str] = []
        seen: Set[str] = set()

        for r in results:
            parsed = urlparse(r.url)
            if parsed.query and r.url not in seen:
                seen.add(r.url)
                param_urls.append(r.url)

        logger.info(f"[Wayback] {domain}: {len(param_urls)} parameterised URLs")
        return param_urls

    # ------------------------------------------------------------------
    # JS file discovery
    # ------------------------------------------------------------------

    async def find_js_files(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> List[str]:
        """Extract archived JavaScript files for secret / endpoint analysis."""
        results = await self._collect_all_urls(domain, session)
        js_urls: List[str] = []
        seen: Set[str] = set()

        for r in results:
            lower = r.url.lower()
            is_js = (
                lower.endswith(".js")
                or "javascript" in r.content_type.lower()
                or re.search(r"/js/[^?#]+\.js", lower)
            )
            if is_js and r.url not in seen:
                seen.add(r.url)
                js_urls.append(r.url)

        logger.info(f"[Wayback] {domain}: {len(js_urls)} JS files discovered")
        return js_urls

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _categorize_url(self, url: str) -> Optional[str]:
        """Classify a URL into a category based on known patterns."""
        lower = url.lower()
        for category, patterns in _CATEGORY_PATTERNS.items():
            for pat in patterns:
                if pat in lower:
                    return category
        return None

    async def _collect_all_urls(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> List[WaybackResult]:
        """Aggregate URLs from CDX, OTX, Common Crawl, and URLScan."""
        cdx_task = self.mine_domain(domain, session)
        otx_task = self._otx_urls(domain, session)
        cc_task = self._commoncrawl_urls(domain, session)
        urlscan_task = self._urlscan_urls(domain, session)

        cdx_res, otx_res, cc_res, us_res = await asyncio.gather(
            cdx_task, otx_task, cc_task, urlscan_task, return_exceptions=True,
        )

        combined: List[WaybackResult] = []
        if isinstance(cdx_res, list):
            combined.extend(cdx_res)
        if isinstance(otx_res, list):
            combined.extend(otx_res)
        if isinstance(cc_res, list):
            combined.extend(cc_res)
        if isinstance(us_res, list):
            combined.extend(us_res)

        return combined

    async def _otx_urls(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> List[WaybackResult]:
        """Pull URL list from OTX AlienVault."""
        results: List[WaybackResult] = []
        url = self.OTX_API.format(domain=domain)

        try:
            async with session.get(
                url,
                proxy=self.proxy,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                if resp.status != 200:
                    return results
                data = await resp.json(content_type=None)
                for entry in data.get("url_list", []):
                    raw = entry.get("url", "")
                    if raw:
                        results.append(
                            WaybackResult(
                                url=raw,
                                archived_url="",
                                timestamp=entry.get("date", ""),
                                status=int(entry.get("httpcode", 0) or 0),
                                content_type=entry.get("content_type", ""),
                            )
                        )
        except asyncio.TimeoutError:
            logger.debug(f"[Wayback] OTX timeout for {domain}")
        except Exception as exc:
            logger.debug(f"[Wayback] OTX error for {domain}: {exc}")

        logger.info(f"[Wayback] {domain}: {len(results)} URLs from OTX")
        return results

    async def _commoncrawl_urls(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> List[WaybackResult]:
        """Pull URLs from the Common Crawl index (auto-detected latest index)."""
        results: List[WaybackResult] = []

        # v7.0: Resolve latest CC index dynamically
        cc_api = await self._resolve_cc_index(session)
        if not cc_api:
            logger.debug("[Wayback] No CommonCrawl index available")
            return results

        params = {
            "url": f"*.{domain}",
            "output": "json",
        }

        try:
            async with session.get(
                cc_api,
                params=params,
                proxy=self.proxy,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                if resp.status != 200:
                    return results

                text = await resp.text()
                for line in text.strip().splitlines():
                    if not line.strip():
                        continue
                    try:
                        entry = _json.loads(line)
                        raw = entry.get("url", "")
                        if raw:
                            results.append(
                                WaybackResult(
                                    url=raw,
                                    archived_url="",
                                    timestamp=entry.get("timestamp", ""),
                                    status=int(entry.get("status", 0) or 0),
                                    content_type=entry.get("mime", ""),
                                )
                            )
                    except Exception as _exc:
                        logger.debug(f"Suppressed Exception: {_exc}")
                        continue
        except asyncio.TimeoutError:
            logger.debug(f"[Wayback] CommonCrawl timeout for {domain}")
        except Exception as exc:
            logger.debug(f"[Wayback] CommonCrawl error for {domain}: {exc}")

        logger.info(f"[Wayback] {domain}: {len(results)} URLs from CommonCrawl")
        return results

    async def _resolve_cc_index(self, session: aiohttp.ClientSession) -> Optional[str]:
        """v7.0: Auto-detect the latest Common Crawl index.

        Fetches https://index.commoncrawl.org/collinfo.json once per 24h,
        picks the most recent index, and caches the result.
        """
        import time as _time
        # Return cached result if fresh (< 24 hours)
        if WaybackMiner._cc_index_cache and (_time.time() - WaybackMiner._cc_index_ts) < 86400:
            return WaybackMiner._cc_index_cache

        try:
            async with session.get(
                self.CC_COLLINFO,
                proxy=self.proxy,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status != 200:
                    # Fallback to hardcoded recent index
                    return self.CC_API_TEMPLATE.format(index="CC-MAIN-2025-08")
                data = await resp.json(content_type=None)
                if not data or not isinstance(data, list):
                    return self.CC_API_TEMPLATE.format(index="CC-MAIN-2025-08")

                # Each entry has "id" like "CC-MAIN-2026-05" and "cdx-api" URL
                # Sort by id descending to get the latest
                sorted_indices = sorted(data, key=lambda x: x.get("id", ""), reverse=True)
                if sorted_indices:
                    latest = sorted_indices[0]
                    cdx_api = latest.get("cdx-api", "")
                    idx_id = latest.get("id", "")
                    if cdx_api:
                        WaybackMiner._cc_index_cache = cdx_api
                        WaybackMiner._cc_index_ts = _time.time()
                        logger.info(f"[Wayback] Resolved latest CommonCrawl index: {idx_id}")
                        return cdx_api
                    elif idx_id:
                        url = self.CC_API_TEMPLATE.format(index=idx_id)
                        WaybackMiner._cc_index_cache = url
                        WaybackMiner._cc_index_ts = _time.time()
                        logger.info(f"[Wayback] Resolved latest CommonCrawl index: {idx_id}")
                        return url
        except Exception as e:
            logger.debug(f"[Wayback] CC index resolution error: {e}")

        # Final fallback
        return self.CC_API_TEMPLATE.format(index="CC-MAIN-2025-08")

    async def _urlscan_urls(
        self,
        domain: str,
        session: aiohttp.ClientSession,
    ) -> List[WaybackResult]:
        """Pull URLs from URLScan.io search API (free, no key required for search)."""
        results: List[WaybackResult] = []
        params = {
            "q": f"domain:{domain}",
            "size": min(100, self.max_results),
        }

        try:
            async with session.get(
                self.URLSCAN_API,
                params=params,
                proxy=self.proxy,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                headers={"Accept": "application/json"},
            ) as resp:
                if resp.status != 200:
                    return results

                data = await resp.json(content_type=None)
                for result_entry in data.get("results", []):
                    page = result_entry.get("page", {})
                    raw = page.get("url", "")
                    if raw:
                        results.append(
                            WaybackResult(
                                url=raw,
                                archived_url=result_entry.get("result", ""),
                                timestamp=result_entry.get("indexedAt", ""),
                                status=int(page.get("status", 0) or 0),
                                content_type=page.get("mimeType", ""),
                            )
                        )
        except asyncio.TimeoutError:
            logger.debug(f"[Wayback] URLScan timeout for {domain}")
        except Exception as exc:
            logger.debug(f"[Wayback] URLScan error for {domain}: {exc}")

        logger.info(f"[Wayback] {domain}: {len(results)} URLs from URLScan.io")
        return results
