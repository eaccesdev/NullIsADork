"""
Wayback Machine / Web Archive Mining Module

Mines historical URLs from:
1. Wayback Machine CDX API
2. OTX AlienVault passive URL discovery
3. Common Crawl index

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


# URL categorisation patterns
_CATEGORY_PATTERNS: Dict[str, List[str]] = {
    "api_endpoints": ["/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/json/"],
    "admin_panels": ["/admin", "/wp-admin", "/dashboard", "/panel", "/manage", "/backend"],
    "config_files": [
        ".env", ".config", "web.config", "config.php",
        "settings.py", ".htaccess", "wp-config",
    ],
    "backup_files": [".bak", ".old", ".backup", ".sql", ".dump", ".tar", ".zip", ".gz"],
    "debug_endpoints": ["/debug", "/trace", "/phpinfo", "/server-status", "/server-info", "/_profiler"],
    "login_pages": ["/login", "/signin", "/auth", "/sso", "/oauth"],
    "upload_endpoints": ["/upload", "/import", "/attach", "/media"],
}


class WaybackMiner:
    """Mine the Wayback Machine and other web archives for historical URLs."""

    CDX_API = "https://web.archive.org/cdx/search/cdx"
    OTX_API = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list"
    CC_API = "https://index.commoncrawl.org/CC-MAIN-2024-10-index"

    def __init__(
        self,
        timeout: int = 20,
        proxy: Optional[str] = None,
        max_results: int = 500,
    ):
        self.timeout = timeout
        self.proxy = proxy
        self.max_results = max_results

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
                except Exception:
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
        """Aggregate URLs from CDX, OTX, and Common Crawl."""
        cdx_task = self.mine_domain(domain, session)
        otx_task = self._otx_urls(domain, session)
        cc_task = self._commoncrawl_urls(domain, session)

        cdx_res, otx_res, cc_res = await asyncio.gather(
            cdx_task, otx_task, cc_task, return_exceptions=True,
        )

        combined: List[WaybackResult] = []
        if isinstance(cdx_res, list):
            combined.extend(cdx_res)
        if isinstance(otx_res, list):
            combined.extend(otx_res)
        if isinstance(cc_res, list):
            combined.extend(cc_res)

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
        """Pull URLs from the Common Crawl index (fallback source)."""
        results: List[WaybackResult] = []
        params = {
            "url": f"*.{domain}",
            "output": "json",
        }

        try:
            async with session.get(
                self.CC_API,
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
                    except Exception:
                        continue
        except asyncio.TimeoutError:
            logger.debug(f"[Wayback] CommonCrawl timeout for {domain}")
        except Exception as exc:
            logger.debug(f"[Wayback] CommonCrawl error for {domain}: {exc}")

        logger.info(f"[Wayback] {domain}: {len(results)} URLs from CommonCrawl")
        return results
