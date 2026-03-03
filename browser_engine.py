"""
Headless Browser Search Engine — Playwright-based search resilience

Uses a real Chromium browser to perform searches on engines that aggressively
block aiohttp/requests (DDG, Startpage, Google). This is the last-resort
fallback when:
  1. Normal HTTP scraping → rate limited / 0 results
  2. Proxy rotation → still blocked
  3. Captcha solving → captcha solved but still no results
  4. Firecrawl → paid API, limited credits

Features:
- Persistent browser context (reuses across searches, not per-query)
- Stealth mode (anti-fingerprinting, realistic viewport/UA/timings)
- Random human-like delays, mouse movements, scroll behavior
- Multi-engine support: Google, Bing, DuckDuckGo, Startpage, Yahoo, Brave
- Proxy injection per-context
- Cookie persistence across sessions
- Automatic captcha detection (integrates with captcha_solver if available)
- Configurable concurrency (semaphore-bounded browser tabs)

v3.7 — Phase: Search Engine Resilience
"""

import asyncio
import random
import re
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse, parse_qs, unquote

from loguru import logger

# Import crawl data classes for browser_crawl integration
from recursive_crawler import CrawlResult, CrawlPage, extract_links, extract_title, generate_seed_urls

# Playwright is optional — graceful fallback if not installed
_HAS_PLAYWRIGHT = False
try:
    from playwright.async_api import (
        async_playwright,
        Browser,
        BrowserContext,
        Page,
        Playwright,
        TimeoutError as PlaywrightTimeout,
    )
    _HAS_PLAYWRIGHT = True
except ImportError:
    pass

# Captcha solver integration (optional)
_HAS_CAPTCHA = False
try:
    from captcha_solver import CaptchaSolver, SitekeyExtractor
    _HAS_CAPTCHA = True
except ImportError:
    pass

# Stealth plugin (optional — helps bypass Cloudflare)
_HAS_STEALTH = False
_stealth_instance = None
try:
    from playwright_stealth import Stealth
    _stealth_instance = Stealth()
    _HAS_STEALTH = True
except ImportError:
    pass

# ── Camoufox / BrowserForge (next-gen fingerprint evasion) ──
_HAS_CAMOUFOX = False
try:
    from camoufox.async_api import AsyncCamoufox
    _HAS_CAMOUFOX = True
except ImportError:
    pass

_HAS_BROWSERFORGE = False
try:
    from browserforge.fingerprints import FingerprintGenerator
    from browserforge.headers import HeaderGenerator
    _HAS_BROWSERFORGE = True
except ImportError:
    pass


# ====================== STEALTH CONFIG ======================

STEALTH_ARGS = [
    "--disable-blink-features=AutomationControlled",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-infobars",
    "--disable-extensions",
    "--disable-popup-blocking",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--no-sandbox",
    "--lang=en-US",
    # 2025 stealth additions
    "--disable-features=IsolateOrigins,site-per-process,AutomationControlled",
    "--disable-site-isolation-trials",
    "--disable-background-networking",
    "--disable-client-side-phishing-detection",
    "--disable-default-apps",
    "--metrics-recording-only",
    "--mute-audio",
    "--disable-hang-monitor",
    "--disable-prompt-on-repost",
    "--disable-sync",
    "--disable-translate",
    "--disable-domain-reliability",
    "--disable-renderer-backgrounding",
    "--disable-background-timer-throttling",
    "--disable-backgrounding-occluded-windows",
    "--disable-ipc-flooding-protection",
    "--enable-features=NetworkService,NetworkServiceInProcess",
    "--force-color-profile=srgb",
    "--password-store=basic",
    "--use-mock-keychain",
    "--export-tagged-pdf",
]

VIEWPORTS = [
    {"width": 1920, "height": 1080},
    {"width": 1366, "height": 768},
    {"width": 1440, "height": 900},
    {"width": 1536, "height": 864},
    {"width": 1280, "height": 720},
    {"width": 2560, "height": 1440},
    {"width": 1680, "height": 1050},
    {"width": 1600, "height": 900},
]

USER_AGENTS = [
    # Chrome 131-136 (2025 current)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    # Firefox 133-135 (2025)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0",
    # Safari 17.x-18.x (2025)
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    # Edge 131+ (2025)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0",
    # Linux Chrome 131+ (2025)
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
]


# ====================== SEARCH ENGINE PARSERS ======================

class SearchParser:
    """Parses search result pages from different engines."""

    @staticmethod
    def google(html: str) -> List[str]:
        """Parse Google search results."""
        urls = []
        # Google result links in <a> with /url?q= pattern
        for match in re.finditer(r'<a[^>]+href="(/url\?q=([^"&]+))', html):
            url = unquote(match.group(2))
            if url.startswith("http") and not _is_search_domain(url):
                urls.append(url)
        # Direct result links
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*data-', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def bing(html: str) -> List[str]:
        """Parse Bing search results."""
        urls = []
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*(?:class="[^"]*tilk|<h2)', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        # Bing cite elements
        for match in re.finditer(r'<cite[^>]*>(https?://[^<]+)</cite>', html):
            url = match.group(1).strip()
            if url.startswith("http"):
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def duckduckgo(html: str) -> List[str]:
        """Parse DuckDuckGo search results."""
        urls = []
        for match in re.finditer(r'uddg=([^&"]+)', html):
            url = unquote(match.group(1))
            if url.startswith("http") and not _is_search_domain(url):
                urls.append(url)
        # Direct result links
        for match in re.finditer(r'class="result__a"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def startpage(html: str) -> List[str]:
        """Parse Startpage search results."""
        urls = []
        for match in re.finditer(r'class="w-gl__result-url"[^>]*>(https?://[^<]+)<', html):
            url = match.group(1).strip()
            urls.append(url)
        for match in re.finditer(r'<a[^>]+class="[^"]*result[^"]*"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def yahoo(html: str) -> List[str]:
        """Parse Yahoo search results."""
        urls = []
        for match in re.finditer(r'<a[^>]+class="[^"]*d-ib[^"]*"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if "r.search.yahoo.com" in url:
                # Extract real URL from redirect
                m2 = re.search(r'/RU=([^/]+)/', url)
                if m2:
                    url = unquote(m2.group(1))
            if not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def brave(html: str) -> List[str]:
        """Parse Brave search results."""
        urls = []
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="[^"]*result-header', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        for match in re.finditer(r'<cite[^>]*class="[^"]*snippet-url[^"]*"[^>]*>(https?://[^<]+)<', html):
            url = match.group(1).strip()
            urls.append(url)
        return _dedup(urls)

    # v8.2: Additional browser engine parsers for throughput
    @staticmethod
    def ecosia(html: str) -> List[str]:
        """Parse Ecosia search results (Bing-backed)."""
        urls = []
        for match in re.finditer(r'<a[^>]+class="[^"]*result-url[^"]*"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="[^"]*result__link', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        # Generic fallback: any <a> inside result containers
        for match in re.finditer(r'class="result[^"]*"[^>]*>.*?<a[^>]+href="(https?://[^"]+)"', html, re.DOTALL):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def qwant(html: str) -> List[str]:
        """Parse Qwant search results."""
        urls = []
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]+data-testid="[^"]*serp', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        for match in re.finditer(r'"url"\s*:\s*"(https?://[^"]+)"', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)

    # v8.3: Browser-only engine parsers (sites that block HTTP scraping / require JS)
    @staticmethod
    def swisscows(html: str) -> List[str]:
        """Parse Swisscows search results (Next.js SPA — must be browser-rendered)."""
        urls = []
        # Swisscows renders results as article/div elements after JS hydration
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="[^"]*web-results', html):
            url = match.group(1)
            if not _is_search_domain(url) and "swisscows" not in url:
                urls.append(url)
        # Fallback: any external link inside result-like containers
        for match in re.finditer(r'<article[^>]*>.*?<a[^>]+href="(https?://[^"]+)"', html, re.DOTALL):
            url = match.group(1)
            if not _is_search_domain(url) and "swisscows" not in url:
                urls.append(url)
        # Generic: links with cite or URL-like text
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*>[^<]*(?:\.com|\.org|\.net|\.io)', html):
            url = match.group(1)
            if not _is_search_domain(url) and "swisscows" not in url:
                urls.append(url)
        # Last resort: all external links with meaningful text
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.{10,80}?)</a>', html, re.DOTALL):
            url = match.group(1)
            if not _is_search_domain(url) and "swisscows" not in url:
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def mojeek(html: str) -> List[str]:
        """Parse Mojeek search results (own UK index, blocks HTTP scrapers)."""
        urls = []
        # Primary: result list items
        for match in re.finditer(r'<li[^>]+class="[^"]*results-standard[^"]*"[^>]*>.*?<a[^>]+href="(https?://[^"]+)"', html, re.DOTALL):
            url = match.group(1)
            if "mojeek" not in url:
                urls.append(url)
        # Organic block links
        for match in re.finditer(r'<a[^>]+class="[^"]*ob[^"]*"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if "mojeek" not in url:
                urls.append(url)
        # Generic result links
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.{10,80}?)</a>', html, re.DOTALL):
            url = match.group(1)
            text = match.group(2)
            if "mojeek" not in url and not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def dogpile(html: str) -> List[str]:
        """Parse Dogpile search results (Cloudflare-protected, needs browser)."""
        urls = []
        # Dogpile organic: web-bing result blocks
        for match in re.finditer(r'<a[^>]+class="[^"]*web-bing__title[^"]*"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if "dogpile.com" not in url and "infospace.com" not in url:
                urls.append(url)
        # Result links
        for match in re.finditer(r'<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if "dogpile.com" not in url:
                urls.append(url)
        # Fallback: any external link
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.{10,80}?)</a>', html, re.DOTALL):
            url = match.group(1)
            if "dogpile.com" not in url and "infospace.com" not in url and not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def ask(html: str) -> List[str]:
        """Parse Ask.com search results (needs browser rendering)."""
        urls = []
        for match in re.finditer(r'<a[^>]+class="[^"]*PartialSearchResults-item-title-link[^"]*"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if "ask.com" not in url:
                urls.append(url)
        for match in re.finditer(r'<a[^>]+class="[^"]*result-link[^"]*"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if "ask.com" not in url:
                urls.append(url)
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.{10,80}?)</a>', html, re.DOTALL):
            url = match.group(1)
            if "ask.com" not in url and not _is_search_domain(url) and "/web?" not in url:
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def metager(html: str) -> List[str]:
        """Parse MetaGer search results (German meta-search)."""
        urls = []
        for match in re.finditer(r'<a[^>]+class="[^"]*result-title[^"]*"[^>]+href="(https?://[^"]+)"', html):
            url = match.group(1)
            if "metager" not in url:
                urls.append(url)
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.{10,80}?)</a>', html, re.DOTALL):
            url = match.group(1)
            if "metager" not in url and not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)

    @staticmethod
    def searxng(html: str) -> List[str]:
        """Parse SearXNG search results (meta-search, multiple instances)."""
        urls = []
        for match in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*class="[^"]*result[^"]*"', html):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        for match in re.finditer(r'<h[34][^>]*>.*?<a[^>]+href="(https?://[^"]+)"', html, re.DOTALL):
            url = match.group(1)
            if not _is_search_domain(url):
                urls.append(url)
        return _dedup(urls)


# Engines config: name → (search URL template, parser function, wait selector)
BROWSER_ENGINES = {
    "google": {
        "url": "https://www.google.com/search?q={query}&num={num}",
        "parser": SearchParser.google,
        "wait": "#search, #rso, .g",
        "captcha_indicators": ["recaptcha", "captcha", "unusual traffic"],
    },
    "bing": {
        "url": "https://www.bing.com/search?q={query}&count={num}",
        "parser": SearchParser.bing,
        "wait": "#b_results, .b_algo",
        "captcha_indicators": ["captcha"],
    },
    "duckduckgo": {
        "url": "https://html.duckduckgo.com/html/?q={query}",
        "parser": SearchParser.duckduckgo,
        "wait": ".result, .results",
        "captcha_indicators": ["captcha", "robot", "automated"],
    },
    "startpage": {
        "url": "https://www.startpage.com/sp/search?q={query}",
        "parser": SearchParser.startpage,
        "wait": ".w-gl, .mainline-results",
        "captcha_indicators": ["captcha", "robot"],
    },
    "yahoo": {
        "url": "https://search.yahoo.com/search?p={query}&n={num}",
        "parser": SearchParser.yahoo,
        "wait": "#web, .searchCenterMiddle",
        "captcha_indicators": ["captcha", "robot", "not a robot"],
    },
    "brave": {
        "url": "https://search.brave.com/search?q={query}",
        "parser": SearchParser.brave,
        "wait": "#results, .snippet",
        "captcha_indicators": ["captcha"],
    },
    # v8.2: Additional browser engines for throughput
    "ecosia": {
        "url": "https://www.ecosia.org/search?method=index&q={query}",
        "parser": SearchParser.ecosia,
        "wait": ".result, .mainline-results, .js-result",
        "captcha_indicators": ["captcha", "robot"],
    },
    "qwant": {
        "url": "https://www.qwant.com/?q={query}&t=web",
        "parser": SearchParser.qwant,
        "wait": "[data-testid], .is-web, .result",
        "captcha_indicators": ["captcha", "robot"],
    },
    # v8.3: Browser-only engines (block HTTP scraping, need JS rendering)
    "swisscows": {
        "url": "https://swisscows.com/en/web?query={query}",
        "parser": SearchParser.swisscows,
        "wait": "article, .web-results, [class*='result']",
        "captcha_indicators": ["captcha", "robot"],
    },
    "mojeek": {
        "url": "https://www.mojeek.com/search?q={query}",
        "parser": SearchParser.mojeek,
        "wait": ".results-standard, .result, ul.results",
        "captcha_indicators": ["automated queries", "captcha", "robot"],
    },
    "dogpile": {
        "url": "https://www.dogpile.com/serp?q={query}",
        "parser": SearchParser.dogpile,
        "wait": ".web-bing__result, .result, .organic",
        "captcha_indicators": ["captcha", "challenge", "moment"],
    },
    "ask": {
        "url": "https://www.ask.com/web?q={query}",
        "parser": SearchParser.ask,
        "wait": ".PartialSearchResults, .result, .algo",
        "captcha_indicators": ["captcha", "robot"],
    },
    "metager": {
        "url": "https://metager.org/meta/meta.ger3?eingabe={query}",
        "parser": SearchParser.metager,
        "wait": ".result, .result-title, #results",
        "captcha_indicators": ["captcha", "robot"],
    },
}


# ====================== HELPER FUNCTIONS ======================

SEARCH_DOMAINS = {
    "google.com", "google.co", "bing.com", "duckduckgo.com",
    "startpage.com", "yahoo.com", "brave.com", "ecosia.org",
    "qwant.com", "aol.com", "msn.com", "yandex.com",
    "swisscows.com", "mojeek.com", "dogpile.com", "ask.com",
    "metager.org", "infospace.com", "searx.me",
}

def _is_search_domain(url: str) -> bool:
    """Check if URL belongs to a search engine (not a real result)."""
    try:
        host = urlparse(url).hostname or ""
        for sd in SEARCH_DOMAINS:
            if host.endswith(sd):
                return True
    except Exception as e:
        logger.debug(f"checking search domain: {e}")
    return False

def _dedup(urls: List[str]) -> List[str]:
    """Deduplicate URLs preserving order."""
    seen = set()
    result = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            result.append(u)
    return result


# ====================== BROWSER MANAGER ======================

class BrowserManager:
    """
    Manages a persistent Playwright browser instance for search engine scraping.
    
    Lifecycle:
    - Lazy init: browser starts on first search request
    - Persistent context: reuses browser across searches
    - Auto-restart on crash
    - Graceful shutdown
    
    v7.0: Supports Camoufox (Firefox-based, C++ fingerprint injection) when available.
          Falls back to Playwright Chromium + JS stealth when Camoufox is not installed.
          BrowserForge generates realistic fingerprints per-target when available.
    """

    def __init__(self,
                 headless: bool = True,
                 proxy: Optional[str] = None,
                 max_concurrent: int = 3,
                 page_timeout: int = 30000,
                 user_data_dir: Optional[str] = None,
                 use_camoufox: bool = True,
                 browserforge_rotate: bool = True,
                 camoufox_geoip: bool = False):
        self.headless = headless
        self.proxy = proxy
        self.max_concurrent = max_concurrent
        self.page_timeout = page_timeout
        self.user_data_dir = user_data_dir
        self.use_camoufox = use_camoufox and _HAS_CAMOUFOX
        self.browserforge_rotate = browserforge_rotate
        self.camoufox_geoip = camoufox_geoip
        
        self._playwright: Optional['Playwright'] = None
        self._browser: Optional['Browser'] = None
        self._context: Optional['BrowserContext'] = None
        self._camoufox_ctx = None  # AsyncCamoufox context manager
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._lock = asyncio.Lock()
        self._started = False
        self._engine_type = "unknown"  # "camoufox" or "chromium"
        
        # BrowserForge generators
        self._fp_generator = FingerprintGenerator() if _HAS_BROWSERFORGE else None
        self._header_generator = HeaderGenerator() if _HAS_BROWSERFORGE else None
        
        # Stats
        self.searches_done: int = 0
        self.total_results: int = 0
        self.errors: int = 0
        self.captchas_hit: int = 0

    # ────────────────────────────────────────────────────────────────────
    # CRITICAL FIX #4: Async Context Manager Support
    # Guarantees browser cleanup even on exceptions
    # ────────────────────────────────────────────────────────────────────
    
    async def __aenter__(self):
        """
        Enter async context - start browser if needed.
        
        Usage:
            async with BrowserManager() as browser:
                results = await browser.search("google", "query")
                # Browser automatically cleaned up on exit
        """
        try:
            if not self._started:
                await self.start()
            return self
        except Exception as e:
            logger.error(f"[Browser] Failed to enter context: {e}")
            # Clean up before raising
            await self._cleanup()
            raise
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """
        Exit async context - clean up browser resources.
        
        CRITICAL FIX #4: Guarantees cleanup even if exception occurred.
        
        Args:
            exc_type: Exception type if an exception occurred, None otherwise
            exc_val: Exception value if an exception occurred
            exc_tb: Exception traceback if an exception occurred
            
        Returns:
            False - always propagate exceptions (don't suppress)
        """
        # Log exit reason if exception occurred
        if exc_type:
            logger.warning(
                f"[Browser] Exiting context due to {exc_type.__name__}: {exc_val}"
            )
        
        # Always cleanup, even if there was an exception
        try:
            await self._cleanup()
        except Exception as cleanup_error:
            logger.error(f"[Browser] Cleanup error during exit: {cleanup_error}")
            # Don't suppress the original exception with cleanup errors
        
        # Return False to propagate any exception that occurred
        return False

    @property
    def available(self) -> bool:
        return _HAS_PLAYWRIGHT or _HAS_CAMOUFOX

    def _generate_fingerprint(self) -> Dict:
        """Generate a realistic browser fingerprint via BrowserForge (if available).
        
        Returns dict with keys: viewport, user_agent, headers, screen, navigator.
        Falls back to random selection from static lists.
        """
        if self._fp_generator:
            try:
                fp = self._fp_generator.generate(
                    browser=("firefox",) if self.use_camoufox else ("chrome",),
                    os=("windows", "macos", "linux"),
                )
                nav = fp.navigator or {}
                scr = fp.screen or {}
                viewport = {
                    "width": getattr(scr, "width", 1920) or 1920,
                    "height": getattr(scr, "height", 1080) or 1080,
                }
                ua = getattr(nav, "userAgent", "") or random.choice(USER_AGENTS)
                return {
                    "viewport": viewport,
                    "user_agent": ua,
                    "platform": getattr(nav, "platform", "Win32") or "Win32",
                    "hardware_concurrency": getattr(nav, "hardwareConcurrency", 8) or 8,
                    "device_memory": getattr(nav, "deviceMemory", 8) or 8,
                    "languages": getattr(nav, "languages", ["en-US", "en"]) or ["en-US", "en"],
                    "vendor": getattr(nav, "vendor", "Google Inc.") or "Google Inc.",
                }
            except Exception as e:
                logger.debug(f"[Browser] BrowserForge fingerprint generation failed: {e}")
        
        # Fallback to static lists
        return {
            "viewport": random.choice(VIEWPORTS),
            "user_agent": random.choice(USER_AGENTS),
            "platform": "Win32",
            "hardware_concurrency": random.choice([4, 8, 12, 16]),
            "device_memory": random.choice([4, 8, 16]),
            "languages": ["en-US", "en"],
            "vendor": "Google Inc.",
        }

    def _generate_headers(self, url: str = "") -> Dict[str, str]:
        """Generate realistic HTTP headers via BrowserForge (if available)."""
        if self._header_generator:
            try:
                headers = self._header_generator.generate(
                    browser=("firefox",) if self.use_camoufox else ("chrome",),
                )
                return dict(headers) if headers else {}
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass
        return {}

    async def _start_camoufox(self):
        """Launch browser via Camoufox (Firefox-based, native fingerprint injection)."""
        camoufox_kwargs = {
            "headless": self.headless,
            "humanize": True,  # Human-like mouse/keyboard behavior
            "i_know_what_im_doing": True,  # Skip Camoufox safety warnings
        }
        
        if self.proxy:
            camoufox_kwargs["proxy"] = {"server": self.proxy}
        
        if self.camoufox_geoip and self.proxy:
            camoufox_kwargs["geoip"] = True
        
        # v7.0: Use BrowserForge fingerprint to configure Camoufox
        fp = self._generate_fingerprint()
        camoufox_kwargs["screen"] = fp["viewport"]
        
        self._camoufox_ctx = AsyncCamoufox(**camoufox_kwargs)
        page = await self._camoufox_ctx.__aenter__()
        # Camoufox returns a page directly; extract browser + context from it
        self._context = page.context
        self._browser = self._context.browser
        self._engine_type = "camoufox"
        self._started = True
        logger.info(
            f"[Browser] Camoufox started (headless={self.headless}, "
            f"browserforge={_HAS_BROWSERFORGE}, "
            f"geoip={self.camoufox_geoip})"
        )

    async def _start_chromium(self):
        """Launch browser via Playwright Chromium + JS stealth (fallback)."""
        self._playwright = await async_playwright().start()
        
        stealth_args = list(STEALTH_ARGS)
        stealth_args.extend([
            "--js-flags=--max-old-space-size=128",
            "--disable-gpu",
            "--renderer-process-limit=2",
        ])
        if self.headless:
            stealth_args.append("--headless=new")
        
        launch_args = {
            "headless": False,  # We pass --headless=new via args instead
            "args": stealth_args if self.headless else STEALTH_ARGS,
        }
        
        if self.proxy:
            launch_args["proxy"] = {"server": self.proxy}
        
        self._browser = await self._playwright.chromium.launch(**launch_args)
        
        # Create a stealth context with BrowserForge or static fingerprint
        fp = self._generate_fingerprint()
        
        self._context = await self._browser.new_context(
            viewport=fp["viewport"],
            user_agent=fp["user_agent"],
            locale="en-US",
            timezone_id="America/New_York",
            color_scheme="light",
            java_script_enabled=True,
            ignore_https_errors=True,
        )
        
        # Anti-detection: comprehensive 2025 stealth overrides
        # Use BrowserForge values for navigator properties when available
        platform = fp.get("platform", "Win32")
        hw_concurrency = fp.get("hardware_concurrency", 8)
        device_mem = fp.get("device_memory", 8)
        languages = fp.get("languages", ["en-US", "en"])
        vendor = fp.get("vendor", "Google Inc.")
        lang_js = str(languages).replace("'", '"')
        
        await self._context.add_init_script(f"""
            // ── Core automation signal removal ──
            Object.defineProperty(navigator, 'webdriver', {{get: () => undefined}});
            delete navigator.__proto__.webdriver;
            Object.defineProperty(navigator, 'languages', {{get: () => {lang_js}}});
            Object.defineProperty(navigator, 'maxTouchPoints', {{get: () => 0}});
            Object.defineProperty(navigator, 'hardwareConcurrency', {{get: () => {hw_concurrency}}});
            Object.defineProperty(navigator, 'deviceMemory', {{get: () => {device_mem}}});
            Object.defineProperty(navigator, 'platform', {{get: () => '{platform}'}});
            Object.defineProperty(navigator, 'vendor', {{get: () => '{vendor}'}});
            
            // ── Chrome runtime stub ──
            window.chrome = window.chrome || {{}};
            window.chrome.runtime = window.chrome.runtime || {{}};
            window.chrome.loadTimes = function(){{return {{}}}};
            window.chrome.csi = function(){{return {{}}}};
            window.chrome.app = {{isInstalled: false, getDetails: function(){{}}, getIsInstalled: function(){{}}, installState: function(){{return 'disabled'}}}};
            
            // ── Plugins array (realistic Chrome) ──
            Object.defineProperty(navigator, 'plugins', {{
                get: () => {{
                    const plugins = [
                        {{name:'Chrome PDF Plugin',filename:'internal-pdf-viewer',description:'Portable Document Format',length:1}},
                        {{name:'Chrome PDF Viewer',filename:'mhjfbmdgcfjbbpaeojofohoefgiehjai',description:'',length:1}},
                        {{name:'Native Client',filename:'internal-nacl-plugin',description:'',length:2}},
                    ];
                    plugins.refresh = function(){{}};
                    Object.setPrototypeOf(plugins, PluginArray.prototype);
                    return plugins;
                }}
            }});
            
            // ── MimeTypes array ──
            Object.defineProperty(navigator, 'mimeTypes', {{
                get: () => {{
                    const mt = [{{type:'application/pdf',suffixes:'pdf',description:'Portable Document Format',enabledPlugin:{{name:'Chrome PDF Plugin'}}}}];
                    Object.setPrototypeOf(mt, MimeTypeArray.prototype);
                    return mt;
                }}
            }});
            
            // ── Permissions API override ──
            const origQuery = window.Permissions?.prototype?.query;
            if (origQuery) {{
                window.Permissions.prototype.query = function(params) {{
                    if (params.name === 'notifications') {{
                        return Promise.resolve({{state: Notification.permission}});
                    }}
                    return origQuery.call(this, params);
                }};
            }}
            
            // ── Network connection spoofing ──
            if (navigator.connection) {{
                Object.defineProperty(navigator.connection, 'rtt', {{get: () => 50}});
                Object.defineProperty(navigator.connection, 'downlink', {{get: () => 10}});
                Object.defineProperty(navigator.connection, 'effectiveType', {{get: () => '4g'}});
                Object.defineProperty(navigator.connection, 'saveData', {{get: () => false}});
            }}
            
            // ── WebGL vendor/renderer spoofing (both WebGL1 & WebGL2) ──
            const spoofWebGL = (proto) => {{
                const origGetParameter = proto.getParameter;
                proto.getParameter = function(param) {{
                    if (param === 37445) return 'Intel Inc.';
                    if (param === 37446) return 'Intel Iris OpenGL Engine';
                    return origGetParameter.call(this, param);
                }};
                const origGetExt = proto.getExtension;
                proto.getExtension = function(name) {{
                    if (name === 'WEBGL_debug_renderer_info') {{
                        return {{UNMASKED_VENDOR_WEBGL: 37445, UNMASKED_RENDERER_WEBGL: 37446}};
                    }}
                    return origGetExt.call(this, name);
                }};
            }};
            spoofWebGL(WebGLRenderingContext.prototype);
            if (typeof WebGL2RenderingContext !== 'undefined') {{
                spoofWebGL(WebGL2RenderingContext.prototype);
            }}
            
            // ── Canvas fingerprint poisoning (tiny noise) ──
            const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
            HTMLCanvasElement.prototype.toDataURL = function(type) {{
                const ctx = this.getContext('2d');
                if (ctx && this.width > 0 && this.height > 0) {{
                    const imgData = ctx.getImageData(0, 0, Math.min(this.width, 2), 1);
                    imgData.data[0] = imgData.data[0] ^ 1;
                    ctx.putImageData(imgData, 0, 0);
                }}
                return origToDataURL.call(this, type);
            }};
            
            // ── Prevent CDP detection via Error.stack ──
            const origError = Error;
            Error = function(...args) {{
                const err = new origError(...args);
                const origStack = err.stack;
                if (origStack) {{
                    Object.defineProperty(err, 'stack', {{
                        get: () => origStack.replace(/pptr:|puppeteer|playwright|cdp/gi, '')
                    }});
                }}
                return err;
            }};
            Error.prototype = origError.prototype;
            Error.prototype.constructor = Error;
            Object.keys(origError).forEach(k => {{ Error[k] = origError[k]; }});
            
            // ── window.outerWidth/Height consistency ──
            Object.defineProperty(window, 'outerWidth', {{get: () => window.innerWidth}});
            Object.defineProperty(window, 'outerHeight', {{get: () => window.innerHeight + 85}});
            
            // ── Hide Notification permission prompt ──
            if (typeof Notification !== 'undefined' && Notification.permission === 'default') {{
                Object.defineProperty(Notification, 'permission', {{get: () => 'denied'}});
            }}
        """)
        
        # Apply stealth patches to the context
        if _HAS_STEALTH and _stealth_instance:
            try:
                await _stealth_instance.apply_stealth_async(self._context)
                logger.info("[Browser] Stealth patches applied to context")
            except Exception as e:
                logger.warning(f"[Browser] Stealth apply failed: {e}")
        
        self._engine_type = "chromium"
        self._started = True
        vp = fp["viewport"]
        logger.info(
            f"[Browser] Chromium started (headless={self.headless}, "
            f"stealth={_HAS_STEALTH}, browserforge={_HAS_BROWSERFORGE}, "
            f"viewport={vp['width']}x{vp['height']})"
        )

    async def start(self):
        """Start the browser (lazy, only called when needed).
        
        v7.0: Tries Camoufox first (if enabled + installed), falls back to
        Playwright Chromium with JS stealth.
        """
        if not (_HAS_PLAYWRIGHT or _HAS_CAMOUFOX):
            logger.warning(
                "[Browser] No browser engine available. Install one of:\n"
                "  pip install playwright && playwright install chromium\n"
                "  pip install camoufox && python -m camoufox fetch"
            )
            return
        
        async with self._lock:
            if self._started:
                return
            
            try:
                if self.use_camoufox:
                    await self._start_camoufox()
                else:
                    await self._start_chromium()
            except Exception as e:
                # If Camoufox fails, fall back to Chromium
                if self.use_camoufox and _HAS_PLAYWRIGHT:
                    logger.warning(f"[Browser] Camoufox failed ({e}), falling back to Chromium")
                    try:
                        await self._start_chromium()
                    except Exception as e2:
                        logger.error(f"[Browser] Chromium fallback also failed: {e2}")
                        await self._cleanup()
                else:
                    logger.error(f"[Browser] Failed to start: {e}")
                    await self._cleanup()

    async def stop(self):
        """Shut down the browser."""
        await self._cleanup()
        logger.info("[Browser] Stopped")

    async def _cleanup(self):
        """Clean up browser resources."""
        self._started = False
        # Camoufox context manager cleanup — __aexit__ closes context+browser internally
        if self._camoufox_ctx:
            try:
                await self._camoufox_ctx.__aexit__(None, None, None)
            except Exception as e:
                logger.debug(f"closing camoufox: {e}")
            self._camoufox_ctx = None
            # Camoufox already closed these — null them to avoid double-close
            self._context = None
            self._browser = None
        try:
            if self._context:
                await self._context.close()
        except Exception as e:
            logger.debug(f"closing browser context: {e}")
        try:
            if self._browser:
                await self._browser.close()
        except Exception as e:
            logger.debug(f"closing browser: {e}")
        try:
            if self._playwright:
                await self._playwright.stop()
        except Exception as e:
            logger.debug(f"stopping playwright: {e}")
        self._context = None
        self._browser = None
        self._playwright = None

    async def _ensure_started(self):
        """Start browser if not already running. Auto-restart if process died."""
        if not self._started:
            await self.start()
        else:
            # Liveness check — browser process may have been killed while
            # _started stayed True (no callback unsets it on external crash)
            _dead = False
            try:
                if self._context is None or self._browser is None:
                    _dead = True
                elif hasattr(self._browser, 'is_connected') and not self._browser.is_connected():
                    _dead = True
            except Exception:
                _dead = True
            if _dead:
                logger.warning("[Browser] Dead browser detected — restarting...")
                async with self._lock:
                    # Double-check after acquiring lock
                    if self._context is None or self._browser is None or (
                        hasattr(self._browser, 'is_connected') and not self._browser.is_connected()
                    ):
                        await self._cleanup()
                        await self.start()
        if not self._started:
            raise RuntimeError("Browser failed to start")

    async def search(self, engine_name: str, query: str,
                     num_results: int = 15,
                     captcha_solver: Optional['CaptchaSolver'] = None) -> List[str]:
        """
        Perform a search using the headless browser.
        
        Args:
            engine_name: Key from BROWSER_ENGINES (google, bing, duckduckgo, etc.)
            query: Search query string
            num_results: Desired number of results
            captcha_solver: Optional CaptchaSolver for auto-solving
            
        Returns:
            List of result URLs
        """
        if not (_HAS_PLAYWRIGHT or _HAS_CAMOUFOX):
            return []
        
        engine_cfg = BROWSER_ENGINES.get(engine_name)
        if not engine_cfg:
            logger.warning(f"[Browser] Unknown engine: {engine_name}")
            return []
        
        await self._ensure_started()
        
        async with self._semaphore:
            page = None
            try:
                page = await self._context.new_page()
                page.set_default_timeout(self.page_timeout)
                
                # Build search URL
                search_url = engine_cfg["url"].format(
                    query=quote(query),
                    num=num_results,
                )
                
                # Navigate with human-like behavior
                await self._human_navigate(page, search_url)
                
                # Wait for results to load
                try:
                    await page.wait_for_selector(
                        engine_cfg["wait"],
                        timeout=self.page_timeout,
                    )
                except Exception:
                    # Results might still be there even if selector didn't match
                    pass
                
                # Small human-like delay
                await asyncio.sleep(random.uniform(0.8, 2.0))
                
                # Scroll down slightly (triggers lazy-loading on some engines)
                await self._human_scroll(page)
                
                # Get page content
                html = await page.content()
                
                # Check for captcha
                captcha_detected = self._check_captcha(html, engine_cfg)
                if captcha_detected:
                    self.captchas_hit += 1
                    logger.debug(f"[Browser] Captcha on {engine_name}")
                    
                    # Try to solve — free auto-click first, then paid API
                    # Auto-click works even without a paid solver configured
                    solved = await self._try_solve_captcha(
                        page, html, captcha_solver, engine_cfg
                    )
                    if solved:
                        html = await page.content()
                    else:
                        return []
                
                # Parse results
                urls = engine_cfg["parser"](html)
                
                # If few results, try scrolling more and re-parsing
                if len(urls) < num_results // 2:
                    await self._human_scroll(page, times=3)
                    await asyncio.sleep(random.uniform(1.0, 2.0))
                    html = await page.content()
                    urls = engine_cfg["parser"](html)
                
                self.searches_done += 1
                self.total_results += len(urls)
                
                logger.info(f"[Browser] {engine_name}: {len(urls)} results for: {query[:60]}")
                return urls[:num_results]
                
            except Exception as e:
                self.errors += 1
                _err = str(e)
                # If the context/browser died mid-search, mark for restart so
                # the next _ensure_started() call relaunches cleanly
                if any(k in _err for k in ("closed", "disconnected", "Target page", "Browser has been")):
                    logger.warning(f"[Browser] Context died during {engine_name} — scheduling restart")
                    self._started = False
                    try:
                        await self._cleanup()
                    except Exception:
                        pass
                logger.error(f"[Browser] Search error ({engine_name}): {e}")
                return []
            finally:
                if page:
                    try:
                        await page.close()
                    except Exception as e:
                        logger.debug(f"closing page after error: {e}")

    async def search_multi_engine(self, query: str, num_results: int = 15,
                                   engines: Optional[List[str]] = None,
                                   captcha_solver: Optional['CaptchaSolver'] = None,
                                   parallel: bool = True) -> List[str]:
        """
        Search multiple engines. v8.2: parallel mode fires all engines at once.
        
        When parallel=True, all engines run concurrently (bounded by semaphore).
        When parallel=False, falls through sequentially (legacy behavior).
        """
        engine_order = engines or ["google", "bing", "duckduckgo", "startpage", "brave"]
        
        if parallel:
            # v8.2: Fire ALL engines simultaneously — semaphore limits concurrency
            async def _search_one(engine_name: str) -> List[str]:
                try:
                    return await self.search(engine_name, query, num_results, captcha_solver)
                except Exception as e:
                    logger.debug(f"[Browser] {engine_name} parallel error: {e}")
                    return []

            tasks = [_search_one(name) for name in engine_order]
            results_per_engine = await asyncio.gather(*tasks, return_exceptions=True)
            all_urls = []
            for urls in results_per_engine:
                if isinstance(urls, Exception):
                    logger.debug(f"[Browser] Parallel search error: {urls}")
                    continue
                all_urls.extend(urls)
            return _dedup(all_urls)[:num_results]
        else:
            # Sequential fallback
            all_urls = []
            for engine_name in engine_order:
                urls = await self.search(engine_name, query, num_results, captcha_solver)
                if urls:
                    all_urls.extend(urls)
                    if len(all_urls) >= num_results:
                        break
                await asyncio.sleep(random.uniform(1.5, 3.0))
            return _dedup(all_urls)[:num_results]

    # ==================== HUMAN SIMULATION ====================

    async def _human_navigate(self, page: 'Page', url: str):
        """Navigate to URL with human-like timing."""
        # Random pre-navigation delay
        await asyncio.sleep(random.uniform(0.3, 1.0))
        await page.goto(url, wait_until="domcontentloaded")
        await asyncio.sleep(random.uniform(0.5, 1.5))

    async def _human_scroll(self, page: 'Page', times: int = 1):
        """Scroll down the page like a human would."""
        for _ in range(times):
            scroll_amount = random.randint(200, 600)
            await page.evaluate(f"window.scrollBy(0, {scroll_amount})")
            await asyncio.sleep(random.uniform(0.3, 0.8))

    async def _human_type(self, page: 'Page', selector: str, text: str):
        """Type text with human-like delays between keystrokes."""
        element = await page.query_selector(selector)
        if not element:
            return
        await element.click()
        for char in text:
            await element.type(char, delay=random.randint(30, 120))
        await asyncio.sleep(random.uniform(0.2, 0.5))

    # ==================== CAPTCHA HANDLING ====================

    def _check_captcha(self, html: str, engine_cfg: Dict) -> bool:
        """Check if the page contains a captcha."""
        lower = html.lower()[:5000]
        for indicator in engine_cfg.get("captcha_indicators", []):
            if indicator.lower() in lower:
                # More specific checks to avoid false positives
                if re.search(
                    r'captcha|recaptcha|hcaptcha|challenge|verify.*human|unusual.*traffic|robot',
                    lower
                ):
                    return True
        return False

    # ── Browser-based auto-click captcha solving (FREE, no API key) ──
    # Ported from UsagiAutoX v1.0.6 hcaptcha.js — auto-clicks captcha
    # checkboxes in their iframes. Works when the captcha provider's risk
    # score is low enough to grant a pass on checkbox click alone.
    # Tried BEFORE paid API providers to save money.

    async def _try_browser_auto_solve(self, page: 'Page', html: str) -> bool:
        """
        Attempt to auto-solve captcha by clicking the checkbox in the iframe.

        Supports: hCaptcha, reCAPTCHA v2, Cloudflare Turnstile.
        Returns True if captcha was solved without needing an API provider.
        """
        lower_html = html.lower()[:8000]

        # Determine captcha type present on page
        has_hcaptcha = 'hcaptcha' in lower_html or 'h-captcha' in lower_html
        has_recaptcha = ('recaptcha' in lower_html or 'g-recaptcha' in lower_html) and 'v3' not in lower_html
        has_turnstile = 'turnstile' in lower_html or 'cf-turnstile' in lower_html

        if has_hcaptcha:
            return await self._auto_click_hcaptcha(page)
        elif has_recaptcha:
            return await self._auto_click_recaptcha(page)
        elif has_turnstile:
            return await self._auto_wait_turnstile(page)

        return False

    async def _auto_click_hcaptcha(self, page: 'Page') -> bool:
        """
        Auto-click hCaptcha checkbox in its iframe.
        Ported from UsagiAutoX v1.0.6 hcaptcha.js.

        Finds the hCaptcha iframe, clicks #checkbox, polls for aria-checked="true".
        Uses retry delays [100, 500, 1000]ms and 500ms periodic check, 30s timeout.
        """
        try:
            # Find the hCaptcha checkbox iframe
            hc_frame = None
            for frame in page.frames:
                url = frame.url or ""
                if "hcaptcha.com" in url and ("checkbox" in url or "anchor" in url or "captcha-api" in url):
                    hc_frame = frame
                    break

            if not hc_frame:
                # Try by iframe selector
                iframe_el = await page.query_selector(
                    'iframe[src*="hcaptcha.com"], iframe[data-hcaptcha-widget-id]'
                )
                if iframe_el:
                    hc_frame = await iframe_el.content_frame()

            if not hc_frame:
                logger.debug("[Browser/AutoSolve] hCaptcha iframe not found")
                return False

            # Inject the auto-click script into the hCaptcha frame
            solved = await hc_frame.evaluate("""() => {
                return new Promise((resolve) => {
                    const OVERALL_TIMEOUT = 30000;
                    const CHECK_INTERVAL = 500;
                    const RETRY_DELAYS = [100, 500, 1000];
                    let stopped = false;
                    const timers = [];

                    function findCheckbox() {
                        return document.querySelector('#checkbox');
                    }

                    function isSolved(cb) {
                        if (!cb) return false;
                        return cb.getAttribute('aria-checked') === 'true';
                    }

                    function tryClick() {
                        if (stopped) return false;
                        try {
                            const cb = findCheckbox();
                            if (!cb) return false;
                            if (isSolved(cb)) { cleanup(); resolve(true); return false; }
                            cb.click();
                            return true;
                        } catch(e) { return false; }
                    }

                    function cleanup() {
                        stopped = true;
                        timers.forEach(t => { clearTimeout(t); clearInterval(t); });
                        timers.length = 0;
                    }

                    // Try immediately
                    tryClick();

                    // Retry at multiple delays
                    RETRY_DELAYS.forEach(delay => {
                        timers.push(setTimeout(() => tryClick(), delay));
                    });

                    // Periodic check every 500ms
                    const iv = setInterval(() => {
                        if (stopped) { clearInterval(iv); return; }
                        const cb = findCheckbox();
                        if (cb && isSolved(cb)) { cleanup(); resolve(true); return; }
                        tryClick();
                    }, CHECK_INTERVAL);
                    timers.push(iv);

                    // Overall timeout: stop after 30s
                    timers.push(setTimeout(() => {
                        cleanup();
                        resolve(false);
                    }, OVERALL_TIMEOUT));
                });
            }""")

            if solved:
                logger.info("[Browser/AutoSolve] hCaptcha auto-clicked and passed!")
                await asyncio.sleep(2)  # Wait for page to process the solution
                return True
            else:
                logger.debug("[Browser/AutoSolve] hCaptcha auto-click did not pass (challenge required)")
                return False

        except Exception as e:
            logger.debug(f"[Browser/AutoSolve] hCaptcha auto-click error: {e}")
            return False

    async def _auto_click_recaptcha(self, page: 'Page') -> bool:
        """
        Auto-click reCAPTCHA v2 checkbox in its iframe.

        Finds the reCAPTCHA anchor iframe, clicks .recaptcha-checkbox-border,
        polls for aria-checked="true". Same timeout/retry pattern as hCaptcha.
        """
        try:
            # Find the reCAPTCHA anchor iframe
            rc_frame = None
            for frame in page.frames:
                url = frame.url or ""
                if "google.com/recaptcha" in url and "anchor" in url:
                    rc_frame = frame
                    break

            if not rc_frame:
                iframe_el = await page.query_selector(
                    'iframe[src*="google.com/recaptcha/api2/anchor"], '
                    'iframe[src*="google.com/recaptcha/enterprise/anchor"]'
                )
                if iframe_el:
                    rc_frame = await iframe_el.content_frame()

            if not rc_frame:
                logger.debug("[Browser/AutoSolve] reCAPTCHA iframe not found")
                return False

            solved = await rc_frame.evaluate("""() => {
                return new Promise((resolve) => {
                    const OVERALL_TIMEOUT = 30000;
                    const CHECK_INTERVAL = 500;
                    const RETRY_DELAYS = [100, 500, 1000];
                    let stopped = false;
                    const timers = [];

                    function findCheckbox() {
                        return document.querySelector('.recaptcha-checkbox-border, #recaptcha-anchor');
                    }

                    function isSolved() {
                        const anchor = document.querySelector('#recaptcha-anchor');
                        if (!anchor) return false;
                        return anchor.getAttribute('aria-checked') === 'true';
                    }

                    function tryClick() {
                        if (stopped) return false;
                        try {
                            if (isSolved()) { cleanup(); resolve(true); return false; }
                            const cb = findCheckbox();
                            if (!cb) return false;
                            cb.click();
                            return true;
                        } catch(e) { return false; }
                    }

                    function cleanup() {
                        stopped = true;
                        timers.forEach(t => { clearTimeout(t); clearInterval(t); });
                        timers.length = 0;
                    }

                    tryClick();
                    RETRY_DELAYS.forEach(delay => {
                        timers.push(setTimeout(() => tryClick(), delay));
                    });

                    const iv = setInterval(() => {
                        if (stopped) { clearInterval(iv); return; }
                        if (isSolved()) { cleanup(); resolve(true); return; }
                        tryClick();
                    }, CHECK_INTERVAL);
                    timers.push(iv);

                    timers.push(setTimeout(() => {
                        cleanup();
                        resolve(false);
                    }, OVERALL_TIMEOUT));
                });
            }""")

            if solved:
                logger.info("[Browser/AutoSolve] reCAPTCHA v2 auto-clicked and passed!")
                await asyncio.sleep(2)
                return True
            else:
                logger.debug("[Browser/AutoSolve] reCAPTCHA auto-click did not pass (challenge required)")
                return False

        except Exception as e:
            logger.debug(f"[Browser/AutoSolve] reCAPTCHA auto-click error: {e}")
            return False

    async def _auto_wait_turnstile(self, page: 'Page') -> bool:
        """
        Wait for Cloudflare Turnstile to auto-solve.

        Turnstile often solves itself without user interaction if the browser
        fingerprint passes. We just wait for the success callback.
        """
        try:
            # Find Turnstile iframe
            ts_frame = None
            for frame in page.frames:
                url = frame.url or ""
                if "challenges.cloudflare.com" in url:
                    ts_frame = frame
                    break

            if not ts_frame:
                iframe_el = await page.query_selector(
                    'iframe[src*="challenges.cloudflare.com"]'
                )
                if iframe_el:
                    ts_frame = await iframe_el.content_frame()

            if not ts_frame:
                logger.debug("[Browser/AutoSolve] Turnstile iframe not found")
                return False

            # Turnstile may auto-solve; also try clicking the checkbox
            solved = await page.evaluate("""() => {
                return new Promise((resolve) => {
                    let stopped = false;
                    const timers = [];

                    function checkSolved() {
                        // Turnstile sets a hidden input with cf-turnstile-response
                        const resp = document.querySelector(
                            '[name="cf-turnstile-response"], [name="cf-chl-widget-response"]'
                        );
                        return resp && resp.value && resp.value.length > 10;
                    }

                    const iv = setInterval(() => {
                        if (stopped) { clearInterval(iv); return; }
                        if (checkSolved()) {
                            stopped = true;
                            timers.forEach(t => { clearTimeout(t); clearInterval(t); });
                            resolve(true);
                        }
                    }, 500);
                    timers.push(iv);

                    // Timeout after 20s
                    timers.push(setTimeout(() => {
                        stopped = true;
                        timers.forEach(t => { clearTimeout(t); clearInterval(t); });
                        resolve(false);
                    }, 20000));
                });
            }""")

            if solved:
                logger.info("[Browser/AutoSolve] Turnstile auto-solved!")
                await asyncio.sleep(1)
                return True
            else:
                logger.debug("[Browser/AutoSolve] Turnstile did not auto-solve")
                return False

        except Exception as e:
            logger.debug(f"[Browser/AutoSolve] Turnstile error: {e}")
            return False

    async def _try_solve_captcha(self, page: 'Page', html: str,
                                   solver: Optional['CaptchaSolver'] = None,
                                   engine_cfg: Optional[Dict] = None) -> bool:
        """
        Attempt to solve a detected captcha.

        Strategy (cost-optimized):
          1. Try FREE browser auto-click first (hCaptcha / reCAPTCHA / Turnstile)
          2. Fall back to PAID API providers if auto-click doesn't pass
        """
        # ── Phase 1: Free browser auto-click ──
        try:
            if await self._try_browser_auto_solve(page, html):
                return True
            logger.debug("[Browser] Auto-click didn't pass, trying API solver...")
        except Exception as e:
            logger.debug(f"[Browser] Auto-click error: {e}")

        # ── Phase 2: Paid API solver fallback ──
        if not _HAS_CAPTCHA or not solver or not solver.available:
            return False
        
        try:
            captcha_info = SitekeyExtractor.detect(html)
            if not captcha_info or not captcha_info.get("sitekey"):
                logger.debug("[Browser] Captcha detected but no sitekey found")
                return False
            
            page_url = page.url
            result = await solver.solve(captcha_info, page_url)
            
            if result.success:
                logger.info(f"[Browser] Captcha solved via {result.provider} in {result.solve_time:.1f}s")
                
                # Inject the captcha token into the page
                token = result.token or result.solution
                if token:
                    # SECURITY: Pass token as argument to avoid JS injection
                    await page.evaluate("""(tkn) => {
                        // Try reCAPTCHA v2
                        const textarea = document.querySelector('#g-recaptcha-response, [name="g-recaptcha-response"]');
                        if (textarea) {
                            textarea.value = tkn;
                            textarea.style.display = 'block';
                        }
                        // Try hCaptcha
                        const hc = document.querySelector('[name="h-captcha-response"]');
                        if (hc) {
                            hc.value = tkn;
                        }
                        // Try Turnstile
                        const ts = document.querySelector('[name="cf-turnstile-response"]');
                        if (ts) {
                            ts.value = tkn;
                        }
                        // Try submitting the form
                        const form = document.querySelector('form');
                        if (form) form.submit();
                    }""", token)
                    await asyncio.sleep(3)
                    return True
            
            logger.warning(f"[Browser] Captcha solve failed: {result.error}")
        except Exception as e:
            logger.error(f"[Browser] Captcha solve error: {e}")
        
        return False

    # ==================== FLARESOLVERR CF BYPASS ====================

    async def _flaresolverr_solve(self, url: str, timeout: int = 60000) -> Optional[Dict]:
        """
        Use FlareSolverr to solve Cloudflare challenges.

        FlareSolverr runs as a Docker service on localhost:8191 and uses its own
        headless browser to solve CF Turnstile/managed challenges.

        Returns dict with: {cookies: [...], user_agent: str, html: str} or None on failure.
        """
        flare_url = "http://localhost:8191/v1"
        payload = {
            "cmd": "request.get",
            "url": url,
            "maxTimeout": timeout,
        }

        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.post(flare_url, json=payload, timeout=aiohttp.ClientTimeout(total=timeout / 1000 + 10)) as resp:
                    if resp.status != 200:
                        logger.warning(f"[FlareSolverr] HTTP {resp.status}")
                        return None

                    data = await resp.json()
                    if data.get("status") != "ok":
                        logger.warning(f"[FlareSolverr] Failed: {data.get('message', 'unknown')}")
                        return None

                    solution = data.get("solution", {})
                    cookies = solution.get("cookies", [])
                    html = solution.get("response", "")
                    user_agent = solution.get("userAgent", "")

                    logger.info(f"[FlareSolverr] Solved {url} — {len(cookies)} cookies, {len(html)} bytes HTML")
                    return {
                        "cookies": cookies,
                        "user_agent": user_agent,
                        "html": html,
                        "status": solution.get("status", 200),
                    }
        except Exception as e:
            logger.debug(f"[FlareSolverr] Error: {e}")
            return None

    @staticmethod
    async def _flaresolverr_available() -> bool:
        """Quick check if FlareSolverr is running on localhost:8191."""
        try:
            import aiohttp
            async with aiohttp.ClientSession() as session:
                async with session.get("http://localhost:8191/", timeout=aiohttp.ClientTimeout(total=3)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return data.get("msg") == "FlareSolverr is ready!"
        except Exception as e:
            logger.debug(f"checking FlareSolverr readiness: {e}")
        return False

    async def _inject_flaresolverr_cookies(self, page: 'Page', flare_result: Dict, domain: str):
        """Inject FlareSolverr cookies into the Playwright browser context."""
        cookies_to_add = []
        for cookie in flare_result.get("cookies", []):
            cookies_to_add.append({
                "name": cookie["name"],
                "value": cookie["value"],
                "domain": cookie.get("domain", f".{domain}"),
                "path": cookie.get("path", "/"),
                "httpOnly": cookie.get("httpOnly", False),
                "secure": cookie.get("secure", True),
                "sameSite": cookie.get("sameSite", "Lax"),
            })

        if cookies_to_add:
            try:
                await self._context.add_cookies(cookies_to_add)
                logger.info(f"[FlareSolverr] Injected {len(cookies_to_add)} cookies into browser context")
            except Exception as e:
                logger.warning(f"[FlareSolverr] Cookie injection error: {e}")

    # ==================== BROWSER SITE CRAWL (Cloudflare bypass) ====================

    async def browser_crawl(
        self,
        seed_url: str,
        max_pages: int = 30,
        max_depth: int = 3,
        page_timeout: int = 20000,
        delay: float = 1.5,
    ) -> 'CrawlResult':
        """
        Crawl a website using a real Playwright browser to bypass Cloudflare/WAF.

        This is the fallback for sites where aiohttp gets blocked. The real
        Chromium browser executes JS challenges, passes fingerprint checks, and
        renders full page content.

        BFS crawl: starts at seed_url, follows same-domain links up to max_depth.
        Extracts: HTML, cookies, forms, scripts, param URLs — returned as a
        standard CrawlResult compatible with the existing pipeline.

        Args:
            seed_url:     Starting URL to crawl
            max_pages:    Maximum number of pages to fetch
            max_depth:    Maximum link-follow depth from seed
            page_timeout: Per-page navigation timeout in ms
            delay:        Delay between page loads (seconds) for politeness

        Returns:
            CrawlResult with all extracted data
        """
        if not _HAS_PLAYWRIGHT:
            logger.warning("[BrowserCrawl] Playwright not available")
            parsed = urlparse(seed_url)
            return CrawlResult(seed_url=seed_url, domain=parsed.netloc)

        await self._ensure_started()

        parsed_seed = urlparse(seed_url)
        base_domain = parsed_seed.netloc.lower().split(":")[0]
        base_scheme_host = f"{parsed_seed.scheme}://{parsed_seed.netloc}"

        result = CrawlResult(seed_url=seed_url, domain=base_domain)

        # Check if FlareSolverr is available for CF bypass
        has_flaresolverr = await self._flaresolverr_available()
        if has_flaresolverr:
            logger.info("[BrowserCrawl] FlareSolverr detected — will use for CF bypass")

        # BFS queue: (url, depth)
        from collections import deque
        queue: deque = deque()
        queue.append((seed_url, 0))
        seen: set = {seed_url}
        fetched = 0

        # URLs to skip (WAF/CDN internal paths)
        SKIP_PATTERNS = [
            "/cdn-cgi/", "/challenge-platform/", "/__cf_chl_",
            "/captcha/", "/recaptcha/", "/hcaptcha/",
        ]

        B3_COOKIE_NAMES = {
            "x-b3-traceid", "x-b3-spanid", "x-b3-parentspanid",
            "x-b3-sampled", "x-b3-flags", "b3",
        }

        start_time = time.time()

        logger.info(f"[BrowserCrawl] Starting: {seed_url} (max_pages={max_pages}, max_depth={max_depth})")

        page = None
        try:
            page = await self._context.new_page()
            page.set_default_timeout(page_timeout)
            
            while queue and fetched < max_pages:
                url, depth = queue.popleft()
                
                # Skip WAF/CDN internal URLs
                url_lower = url.lower()
                if any(pat in url_lower for pat in SKIP_PATTERNS):
                    logger.debug(f"[BrowserCrawl] Skipping CDN/WAF URL: {url[:80]}")
                    continue
                
                crawl_page = CrawlPage(url=url, depth=depth)
                t0 = time.time()

                try:
                    # Navigate with human-like behavior
                    await self._human_navigate(page, url)

                    # Wait a bit for dynamic content / Cloudflare challenge to clear
                    await asyncio.sleep(random.uniform(0.5, 1.2))

                    # Check for Cloudflare challenge page
                    cf_cleared = False
                    
                    # Quick check: is this a CF challenge page?
                    title = await page.title()
                    content_snippet = await page.evaluate(
                        "() => document.body ? document.body.innerText.substring(0, 500) : ''"
                    )
                    page_text = (title + content_snippet).lower()
                    cf_indicators = [
                        "just a moment", "checking your browser",
                        "attention required", "please wait", "verifying",
                        "enable javascript", "checking if the site",
                    ]
                    is_cf_challenge = any(sig in page_text for sig in cf_indicators)
                    
                    if is_cf_challenge and has_flaresolverr:
                        # Go straight to FlareSolverr — don't waste time with Playwright waiting
                        logger.debug(f"[BrowserCrawl] CF challenge on {url}, using FlareSolverr directly")
                    elif is_cf_challenge:
                        # No FlareSolverr — try Playwright-based bypass (2 attempts)
                        for attempt in range(2):
                            logger.debug(f"[BrowserCrawl] CF challenge on {url}, attempt {attempt+1}/2")
                            
                            # Try to find and click Turnstile checkbox/iframe
                            try:
                                cf_frames = page.frames
                                for frame in cf_frames:
                                    if "challenges.cloudflare.com" in (frame.url or ""):
                                        try:
                                            checkbox = await frame.query_selector(
                                                'input[type="checkbox"], .cb-i, #challenge-stage'
                                            )
                                            if checkbox:
                                                await checkbox.click()
                                                await asyncio.sleep(3)
                                        except Exception as e:
                                            logger.debug(f"clicking CF checkbox: {e}")
                                
                                for sel in ['input[type="checkbox"]', '.cf-turnstile',
                                            '#challenge-form input[type="submit"]']:
                                    try:
                                        el = await page.query_selector(sel)
                                        if el and await el.is_visible():
                                            await el.click()
                                            await asyncio.sleep(2)
                                    except Exception as e:
                                        logger.debug(f"clicking bypass element: {e}")
                            except Exception as e:
                                logger.debug(f"CF bypass block: {e}")
                            
                            wait_time = 5 + attempt * 3 + random.uniform(1, 3)
                            await asyncio.sleep(wait_time)
                            
                            # Re-check
                            title = await page.title()
                            content_snippet = await page.evaluate(
                                "() => document.body ? document.body.innerText.substring(0, 500) : ''"
                            )
                            page_text = (title + content_snippet).lower()
                            if not any(sig in page_text for sig in cf_indicators):
                                is_cf_challenge = False
                                break
                    
                    if not is_cf_challenge:
                        cf_cleared = True
                    
                    if not cf_cleared:
                        logger.warning(f"[BrowserCrawl] CF challenge not cleared for {url}, trying FlareSolverr...")
                        
                        # Try FlareSolverr as last resort
                        flare_result = await self._flaresolverr_solve(url)
                        if flare_result and flare_result.get("html"):
                            flare_html = flare_result["html"]
                            flare_title = extract_title(flare_html)
                            # Check if FlareSolverr actually got real content (not another challenge)
                            cf_indicators = ["just a moment", "checking your browser", "attention required",
                                             "please wait", "checking if the site"]
                            if not any(sig in flare_title.lower() for sig in cf_indicators) and len(flare_html) > 500:
                                logger.info(f"[BrowserCrawl] FlareSolverr bypassed CF for {url} ({len(flare_html)} bytes)")
                                cf_cleared = True
                                # Inject cookies so subsequent pages work too
                                await self._inject_flaresolverr_cookies(page, flare_result, base_domain)
                                # Use the FlareSolverr HTML directly for this page
                                crawl_page.html = flare_html
                                crawl_page.title = flare_title
                            else:
                                logger.warning(f"[BrowserCrawl] FlareSolverr also got challenge page for {url}")
                        
                        if not cf_cleared:
                            # Mark as error — this isn't real content
                            crawl_page.error = "cloudflare_challenge_not_cleared"
                            crawl_page.html = ""
                            
                            # If this is the seed URL, inject common paths as seeds
                            if fetched == 0:
                                extra_seeds = generate_seed_urls(base_scheme_host)
                                for es in extra_seeds:
                                    if es not in seen:
                                        es_lower = es.lower()
                                        if not any(pat in es_lower for pat in SKIP_PATTERNS):
                                            seen.add(es)
                                            queue.append((es, 0))
                                logger.info(f"[BrowserCrawl] Added {len(extra_seeds)} seed URLs to bypass CF on root")
                    else:
                        # Scroll to trigger lazy-loaded content
                        await self._human_scroll(page, times=2)
                        await asyncio.sleep(random.uniform(0.3, 0.7))

                    # Get final URL (after redirects / challenges)
                    final_url = page.url
                    crawl_page.status_code = 200  # if we got here, page loaded

                    # Get full HTML (only if CF was cleared and not already set by FlareSolverr)
                    if cf_cleared and not crawl_page.html:
                        html = await page.content()
                        crawl_page.html = html
                        crawl_page.title = extract_title(html)
                    elif cf_cleared and crawl_page.html:
                        # HTML was set by FlareSolverr — also try to reload via browser with
                        # injected cookies for richer content
                        try:
                            await self._human_navigate(page, url)
                            await asyncio.sleep(random.uniform(1.0, 2.0))
                            await self._human_scroll(page, times=2)
                            browser_html = await page.content()
                            browser_title = extract_title(browser_html)
                            # Use browser version if it's real content and bigger
                            if ("just a moment" not in browser_title.lower()
                                    and len(browser_html) > len(crawl_page.html)):
                                crawl_page.html = browser_html
                                crawl_page.title = browser_title
                                final_url = page.url
                                logger.debug(f"[BrowserCrawl] Browser reload after cookie injection got better content")
                        except Exception:
                            pass  # Keep FlareSolverr HTML
                        html = crawl_page.html
                    else:
                        html = ""

                    # Extract cookies from browser context
                    try:
                        browser_cookies = await self._context.cookies(final_url)
                        for cookie in browser_cookies:
                            cname = cookie.get("name", "")
                            cval = cookie.get("value", "")
                            if cname and cval:
                                crawl_page.cookies[cname] = cval
                                result.all_cookies[cname] = cval
                                if cname.lower() in B3_COOKIE_NAMES:
                                    result.b3_cookies[cname] = cval
                    except Exception as e:
                        logger.debug(f"[BrowserCrawl] Cookie extraction error: {e}")

                    # Extract response headers via Performance API
                    try:
                        perf_headers = await page.evaluate("""
                            () => {
                                const entries = performance.getEntriesByType('navigation');
                                if (entries.length > 0) {
                                    const e = entries[0];
                                    return {
                                        server: e.serverTiming ? e.serverTiming.map(s => s.name).join(',') : '',
                                        type: e.type,
                                    };
                                }
                                return {};
                            }
                        """)
                        if perf_headers:
                            crawl_page.response_headers = perf_headers
                    except Exception as e:
                        logger.debug(f"setting performance headers: {e}")

                    # Extract links, forms, scripts using the same parser as RecursiveCrawler
                    if html and depth < max_depth:
                        new_links, forms, scripts = extract_links(html, final_url, base_domain)

                        crawl_page.links_found = len(new_links)
                        crawl_page.forms = forms
                        crawl_page.scripts = list(scripts)

                        for link in new_links:
                            if link not in seen:
                                # Skip CDN/WAF internal URLs
                                if any(pat in link.lower() for pat in SKIP_PATTERNS):
                                    continue
                                seen.add(link)
                                result.all_urls.add(link)
                                if urlparse(link).query:
                                    result.param_urls.add(link)
                                queue.append((link, depth + 1))

                        for form in forms:
                            result.form_targets.append(form)
                            if form.get("action"):
                                result.param_urls.add(form["action"])

                        for script in scripts:
                            result.script_urls.add(script)

                    # Track param URLs from the page itself
                    if urlparse(final_url).query:
                        result.param_urls.add(final_url)

                except Exception as e:
                    crawl_page.error = f"browser_error: {str(e)[:150]}"
                    result.errors += 1
                    logger.debug(f"[BrowserCrawl] Error on {url}: {e}")

                crawl_page.fetch_time = time.time() - t0
                fetched += 1
                result.pages.append(crawl_page)
                result.all_urls.add(url)
                result.total_fetched = fetched

                if depth > result.max_depth_reached:
                    result.max_depth_reached = depth

                # Polite delay between pages
                if queue and fetched < max_pages:
                    await asyncio.sleep(delay + random.uniform(0.2, 0.8))

        except Exception as e:
            _err = str(e)
            if any(k in _err for k in ("closed", "disconnected", "Target page", "Browser has been")):
                logger.warning("[Browser] Context died during deep_crawl — scheduling restart")
                self._started = False
                try:
                    await self._cleanup()
                except Exception:
                    pass
            logger.error(f"[BrowserCrawl] Fatal error: {e}")
        finally:
            if page:
                try:
                    await page.close()
                except Exception as e:
                    logger.debug(f"closing page after crawl: {e}")

        result.elapsed = time.time() - start_time

        logger.info(
            f"[BrowserCrawl] Done: {base_domain} | "
            f"pages={result.total_fetched} | depth={result.max_depth_reached} | "
            f"urls={len(result.all_urls)} | params={len(result.param_urls)} | "
            f"forms={len(result.form_targets)} | cookies={len(result.all_cookies)} | "
            f"b3={len(result.b3_cookies)} | errors={result.errors} | "
            f"elapsed={result.elapsed:.1f}s"
        )

        return result

    def get_stats(self) -> Dict:
        """Return browser engine stats."""
        return {
            "available": self.available,
            "running": self._started,
            "engine": self._engine_type,
            "camoufox": _HAS_CAMOUFOX,
            "browserforge": _HAS_BROWSERFORGE,
            "searches": self.searches_done,
            "total_results": self.total_results,
            "errors": self.errors,
            "captchas_hit": self.captchas_hit,
            "avg_results": (
                self.total_results / self.searches_done
                if self.searches_done > 0 else 0
            ),
        }


# ====================== FLARESOLVERR CRAWLER ======================

async def flaresolverr_crawl(
    seed_url: str,
    max_pages: int = 30,
    max_depth: int = 3,
    delay: float = 1.0,
    timeout: int = 60000,
) -> CrawlResult:
    """
    Crawl a website using FlareSolverr to bypass Cloudflare on every request.

    This is a pure-FlareSolverr crawler — doesn't need Playwright at all.
    Each page is fetched via FlareSolverr's managed browser which handles
    CF Turnstile/managed challenges automatically.

    BFS crawl: extracts links from each page and follows same-domain links.

    Args:
        seed_url:  Starting URL
        max_pages: Max pages to fetch
        max_depth: Max link-follow depth
        delay:     Delay between requests (seconds)
        timeout:   FlareSolverr timeout per request (ms)

    Returns:
        CrawlResult compatible with the pipeline
    """
    import aiohttp
    from collections import deque

    parsed_seed = urlparse(seed_url)
    base_domain = parsed_seed.netloc.lower().split(":")[0]
    flare_url = "http://localhost:8191/v1"

    result = CrawlResult(seed_url=seed_url, domain=base_domain)

    queue: deque = deque()
    queue.append((seed_url, 0))
    seen: set = {seed_url}
    fetched = 0

    B3_COOKIE_NAMES = {
        "x-b3-traceid", "x-b3-spanid", "x-b3-parentspanid",
        "x-b3-sampled", "x-b3-flags", "b3",
    }

    SKIP_PATTERNS = [
        "/cdn-cgi/", "/challenge-platform/", "/__cf_chl_",
        "/captcha/", "/recaptcha/", "/hcaptcha/",
    ]

    # CF challenge indicators
    CF_INDICATORS = [
        "just a moment", "checking your browser", "attention required",
        "please wait", "checking if the site", "enable javascript",
    ]

    start_time = time.time()
    logger.debug(f"[FlareCrawl] Starting: {seed_url} (max_pages={max_pages}, max_depth={max_depth})")

    # Reuse a single FlareSolverr session for cookie persistence
    session_id = None

    async with aiohttp.ClientSession() as session:
        # Create a FlareSolverr session for cookie persistence
        try:
            create_resp = await session.post(flare_url, json={"cmd": "sessions.create"},
                                              timeout=aiohttp.ClientTimeout(total=15))
            if create_resp.status == 200:
                create_data = await create_resp.json()
                if create_data.get("status") == "ok":
                    session_id = create_data.get("session")
                    logger.debug(f"[FlareCrawl] Created FlareSolverr session: {session_id}")
        except Exception as e:
            logger.debug(f"[FlareCrawl] Session create failed: {e}")

        while queue and fetched < max_pages:
            url, depth = queue.popleft()

            # Skip WAF/CDN internal URLs
            url_lower = url.lower()
            if any(pat in url_lower for pat in SKIP_PATTERNS):
                continue

            crawl_page = CrawlPage(url=url, depth=depth)
            t0 = time.time()

            try:
                payload = {
                    "cmd": "request.get",
                    "url": url,
                    "maxTimeout": timeout,
                }
                if session_id:
                    payload["session"] = session_id

                async with session.post(
                    flare_url, json=payload,
                    timeout=aiohttp.ClientTimeout(total=timeout / 1000 + 15)
                ) as resp:
                    if resp.status != 200:
                        crawl_page.error = f"flaresolverr_http_{resp.status}"
                        logger.debug(f"[FlareCrawl] HTTP {resp.status} for {url}")
                    else:
                        data = await resp.json()
                        if data.get("status") != "ok":
                            crawl_page.error = f"flaresolverr_error: {data.get('message', '')[:100]}"
                        else:
                            solution = data.get("solution", {})
                            html = solution.get("response", "")
                            cookies = solution.get("cookies", [])

                            crawl_page.status_code = solution.get("status", 200)
                            crawl_page.html = html
                            crawl_page.title = extract_title(html)

                            # Check if we still got a CF challenge
                            if any(sig in crawl_page.title.lower() for sig in CF_INDICATORS):
                                crawl_page.error = "cloudflare_not_bypassed"
                                crawl_page.html = ""
                                logger.debug(f"[FlareCrawl] CF not bypassed for {url}")
                            else:
                                # Extract cookies
                                for cookie in cookies:
                                    cname = cookie.get("name", "")
                                    cval = cookie.get("value", "")
                                    if cname and cval:
                                        crawl_page.cookies[cname] = cval
                                        result.all_cookies[cname] = cval
                                        if cname.lower() in B3_COOKIE_NAMES:
                                            result.b3_cookies[cname] = cval

                                # Extract links, forms, scripts
                                if html and depth < max_depth:
                                    new_links, forms, scripts = extract_links(
                                        html, url, base_domain
                                    )
                                    crawl_page.links_found = len(new_links)
                                    crawl_page.forms = forms
                                    crawl_page.scripts = list(scripts)

                                    for link in new_links:
                                        if link not in seen:
                                            if any(pat in link.lower() for pat in SKIP_PATTERNS):
                                                continue
                                            seen.add(link)
                                            result.all_urls.add(link)
                                            if urlparse(link).query:
                                                result.param_urls.add(link)
                                            queue.append((link, depth + 1))

                                    for form in forms:
                                        result.form_targets.append(form)
                                        if form.get("action"):
                                            result.param_urls.add(form["action"])

                                    for script in scripts:
                                        result.script_urls.add(script)

                                # Track param URLs from the page itself
                                if urlparse(url).query:
                                    result.param_urls.add(url)

            except asyncio.TimeoutError:
                crawl_page.error = "flaresolverr_timeout"
            except Exception as e:
                crawl_page.error = f"flaresolverr_error: {str(e)[:100]}"
                logger.debug(f"[FlareCrawl] Error on {url}: {e}")

            crawl_page.fetch_time = time.time() - t0
            fetched += 1
            result.pages.append(crawl_page)
            result.all_urls.add(url)
            result.total_fetched = fetched

            if depth > result.max_depth_reached:
                result.max_depth_reached = depth

            # Delay between requests
            if queue and fetched < max_pages:
                await asyncio.sleep(delay + random.uniform(0.2, 0.5))

        # Destroy FlareSolverr session
        if session_id:
            try:
                await session.post(flare_url, json={
                    "cmd": "sessions.destroy",
                    "session": session_id,
                }, timeout=aiohttp.ClientTimeout(total=10))
            except Exception as e:
                logger.debug(f"destroying FlareSolverr session: {e}")

    result.elapsed = time.time() - start_time

    logger.debug(
        f"[FlareCrawl] Done: {base_domain} | "
        f"pages={result.total_fetched} | depth={result.max_depth_reached} | "
        f"urls={len(result.all_urls)} | params={len(result.param_urls)} | "
        f"forms={len(result.form_targets)} | cookies={len(result.all_cookies)} | "
        f"b3={len(result.b3_cookies)} | errors={result.errors} | "
        f"elapsed={result.elapsed:.1f}s"
    )

    return result


# ====================== SPA CONTENT EXTRACTION (v3.16) =================================

from dataclasses import dataclass, field

@dataclass
class SPAExtractionResult:
    """Result of rendering a SPA page with Playwright and extracting content."""
    url: str
    rendered_html: str = ""
    rendered_text: str = ""
    # Forms found in rendered DOM
    forms: List[Dict] = field(default_factory=list)
    # URL params found in rendered links
    param_urls: List[str] = field(default_factory=list)
    # Internal links
    internal_links: List[str] = field(default_factory=list)
    # Intercepted network requests (XHR/fetch)
    api_calls: List[Dict] = field(default_factory=list)
    # Cookies set during rendering
    cookies: Dict[str, str] = field(default_factory=dict)
    # JS errors encountered
    js_errors: List[str] = field(default_factory=list)
    # Console messages
    console_msgs: List[str] = field(default_factory=list)
    # Rendered page title
    title: str = ""
    # Framework detected
    framework: str = ""
    error: str = ""


async def spa_extract(
    url: str,
    cookies: Optional[Dict[str, str]] = None,
    wait_seconds: float = 3.0,
    scroll: bool = True,
    intercept_api: bool = True,
    headless: bool = True,
    timeout: int = 30000,
) -> SPAExtractionResult:
    """
    Render a SPA page with Playwright and extract the REAL content.
    
    This solves the core problem with modern SPAs:
    - aiohttp gets empty HTML shell (no forms, no params, no links)
    - Playwright renders the full React/Vue/Angular app
    - We intercept all XHR/fetch calls to discover API endpoints
    - We extract forms, links, and params from the rendered DOM
    
    Features:
      - Full JS rendering (React, Vue, Angular, Next.js, etc.)
      - Network request interception (captures all API calls)
      - Cookie injection (for authenticated scanning) 
      - Auto-scroll to trigger lazy-loaded content
      - Console/JS error capture
      - Returns rendered HTML + extracted attack surface
    """
    result = SPAExtractionResult(url=url)
    
    if not (_HAS_PLAYWRIGHT or _HAS_CAMOUFOX):
        result.error = "No browser engine installed (need playwright or camoufox)"
        return result
    
    api_calls_captured: List[Dict] = []
    console_messages: List[str] = []
    js_errors: List[str] = []
    
    playwright_instance = None
    browser = None
    camoufox_ctx = None
    
    try:
        # v7.0: Try Camoufox first for better fingerprint evasion
        if _HAS_CAMOUFOX:
            try:
                camoufox_kwargs = {
                    "headless": headless,
                    "humanize": True,
                    "i_know_what_im_doing": True,
                }
                camoufox_ctx = AsyncCamoufox(**camoufox_kwargs)
                page = await camoufox_ctx.__aenter__()
                context = page.context
                browser = context.browser
                logger.debug("[SPA] Using Camoufox engine")
            except Exception as cfx_err:
                logger.debug(f"[SPA] Camoufox failed ({cfx_err}), falling back to Playwright")
                camoufox_ctx = None
                if not _HAS_PLAYWRIGHT:
                    result.error = f"Camoufox failed and Playwright not available: {cfx_err}"
                    return result
        
        if not camoufox_ctx:
            # Playwright Chromium fallback
            playwright_instance = await async_playwright().start()
            browser = await playwright_instance.chromium.launch(
                headless=headless,
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--no-first-run",
                    "--disable-extensions",
                    "--disable-dev-shm-usage",
                ],
            )
            
            context = await browser.new_context(
                viewport={"width": 1920, "height": 1080},
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                java_script_enabled=True,
                bypass_csp=True,
                ignore_https_errors=True,
            )
            
            # Apply stealth if available
            if _HAS_STEALTH and _stealth_instance:
                try:
                    await _stealth_instance.apply_stealth_async(context)
                except Exception as e:
                    logger.warning(f"[SPA] Stealth apply failed: {e}")
            
            page = await context.new_page()
        
        # Inject cookies
        if cookies:
            parsed = urlparse(url)
            domain = parsed.hostname  # hostname only, no port
            cookie_list = []
            for name, value in cookies.items():
                from urllib.parse import unquote
                c = {
                    "name": name,
                    "value": unquote(value),
                    "domain": domain,
                    "path": "/",
                }
                # __Secure- prefix requires secure flag
                if name.startswith("__Secure-") or name.startswith("__Host-"):
                    c["secure"] = True
                cookie_list.append(c)
            await context.add_cookies(cookie_list)
        
        page.set_default_timeout(timeout)
        
        # Setup network interception
        if intercept_api:
            async def on_request(request):
                req_url = request.url
                # Capture XHR/fetch requests (not images, CSS, etc.)
                if request.resource_type in ("xhr", "fetch", "websocket"):
                    api_calls_captured.append({
                        "url": req_url,
                        "method": request.method,
                        "resource_type": request.resource_type,
                        "headers": dict(request.headers) if request.headers else {},
                        "post_data": request.post_data[:500] if request.post_data else None,
                    })
                # Also capture API-looking document requests
                elif request.resource_type == "document" and "/api/" in req_url:
                    api_calls_captured.append({
                        "url": req_url,
                        "method": request.method,
                        "resource_type": "document_api",
                        "headers": {},
                        "post_data": None,
                    })
            
            page.on("request", on_request)
        
        # Capture console messages
        def on_console(msg):
            text = f"[{msg.type}] {msg.text}"
            console_messages.append(text)
        
        page.on("console", on_console)
        
        # Capture JS errors
        def on_page_error(error):
            js_errors.append(str(error))
        
        page.on("pageerror", on_page_error)
        
        # Navigate to the page
        logger.info(f"[SPA] Rendering {url} with Playwright...")
        try:
            response = await page.goto(url, wait_until="networkidle", timeout=timeout)
        except PlaywrightTimeout:
            # Even on timeout, we may have partial content
            logger.warning(f"[SPA] Navigation timeout for {url}, extracting partial content")
        
        # Wait for SPA to fully render
        await asyncio.sleep(wait_seconds)
        
        # Scroll to trigger lazy loading
        if scroll:
            for _ in range(5):
                await page.evaluate("window.scrollBy(0, window.innerHeight)")
                await asyncio.sleep(0.5)
            # Scroll back to top
            await page.evaluate("window.scrollTo(0, 0)")
            await asyncio.sleep(1.0)
        
        # Extract rendered HTML
        result.rendered_html = await page.content()
        result.rendered_text = await page.evaluate("document.body?.innerText || ''")
        result.title = await page.title()
        
        # Extract forms from rendered DOM
        forms_data = await page.evaluate("""() => {
            const forms = [];
            document.querySelectorAll('form').forEach(form => {
                const inputs = [];
                form.querySelectorAll('input, textarea, select').forEach(el => {
                    inputs.push({
                        tag: el.tagName.toLowerCase(),
                        type: el.type || '',
                        name: el.name || '',
                        id: el.id || '',
                        value: el.value || '',
                        placeholder: el.placeholder || '',
                    });
                });
                forms.push({
                    action: form.action || '',
                    method: form.method || 'GET',
                    id: form.id || '',
                    inputs: inputs,
                });
            });
            return forms;
        }""")
        result.forms = forms_data
        
        # Extract all links from rendered DOM
        links_data = await page.evaluate("""() => {
            const links = [];
            document.querySelectorAll('a[href]').forEach(a => {
                links.push(a.href);
            });
            return links;
        }""")
        
        parsed_base = urlparse(url)
        base_domain = parsed_base.netloc.lower()
        for link in links_data:
            try:
                lp = urlparse(link)
                if lp.netloc.lower() == base_domain or not lp.netloc:
                    result.internal_links.append(link)
                    if lp.query:
                        result.param_urls.append(link)
            except Exception as e:
                logger.debug(f"extracting param URLs from links: {e}")
        
        # Extract cookies
        browser_cookies = await context.cookies()
        for c in browser_cookies:
            result.cookies[c["name"]] = c["value"]
        
        # Store captured API calls
        result.api_calls = api_calls_captured
        result.console_msgs = console_messages
        result.js_errors = js_errors
        
        # Framework detection from rendered content
        if "__NEXT_DATA__" in result.rendered_html or "_next/static" in result.rendered_html:
            result.framework = "next.js"
        elif "__NUXT__" in result.rendered_html:
            result.framework = "nuxt"
        elif "ng-version" in result.rendered_html:
            result.framework = "angular"
        elif "data-reactroot" in result.rendered_html or "__REACT" in result.rendered_html:
            result.framework = "react"
        elif "__vue__" in result.rendered_html.lower():
            result.framework = "vue"
        
        logger.info(
            f"[SPA] Extraction complete for {parsed_base.netloc}: "
            f"forms={len(result.forms)}, param_urls={len(result.param_urls)}, "
            f"links={len(result.internal_links)}, api_calls={len(result.api_calls)}, "
            f"cookies={len(result.cookies)}, framework={result.framework or 'unknown'}"
        )
        
    except Exception as e:
        result.error = str(e)
        logger.error(f"[SPA] Extraction error for {url}: {e}")
    finally:
        if camoufox_ctx:
            try:
                await camoufox_ctx.__aexit__(None, None, None)
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass
        if browser and not camoufox_ctx:
            await browser.close()
        if playwright_instance:
            await playwright_instance.stop()
    
    return result


async def spa_extract_with_flaresolverr(
    url: str,
    cookies: Optional[Dict[str, str]] = None,
    wait_seconds: float = 3.0,
) -> SPAExtractionResult:
    """
    Fallback SPA extraction using FlareSolverr when Playwright fails
    or when Cloudflare blocks direct browser access.
    
    FlareSolverr handles CF Turnstile automatically, then we parse
    the rendered HTML it returns for forms, links, params.
    """
    import aiohttp
    from bs4 import BeautifulSoup
    
    result = SPAExtractionResult(url=url)
    flare_url = "http://localhost:8191/v1"
    
    try:
        async with aiohttp.ClientSession() as session:
            # Create FlareSolverr session
            payload = {"cmd": "sessions.create"}
            async with session.post(flare_url, json=payload) as resp:
                data = await resp.json()
                flare_session = data.get("session", "")
            
            if not flare_session:
                result.error = "Failed to create FlareSolverr session"
                return result
            
            try:
                # Fetch page through FlareSolverr
                payload = {
                    "cmd": "request.get",
                    "url": url,
                    "session": flare_session,
                    "maxTimeout": 60000,
                }
                if cookies:
                    payload["cookies"] = [
                        {"name": k, "value": v, "url": url}
                        for k, v in cookies.items()
                    ]
                
                async with session.post(flare_url, json=payload, timeout=aiohttp.ClientTimeout(total=90)) as resp:
                    data = await resp.json()
                
                solution = data.get("solution", {})
                html = solution.get("response", "")
                
                if not html:
                    result.error = "FlareSolverr returned empty response"
                    return result
                
                result.rendered_html = html
                
                # Parse cookies
                for cookie in solution.get("cookies", []):
                    result.cookies[cookie["name"]] = cookie["value"]
                
                # Parse rendered HTML
                soup = BeautifulSoup(html, "lxml")
                
                # Title
                title_tag = soup.find("title")
                result.title = title_tag.get_text(strip=True) if title_tag else ""
                
                # Text content
                result.rendered_text = soup.get_text(separator="\n", strip=True)[:10000]
                
                # Forms
                for form in soup.find_all("form"):
                    inputs = []
                    for inp in form.find_all(["input", "textarea", "select"]):
                        inputs.append({
                            "tag": inp.name,
                            "type": inp.get("type", ""),
                            "name": inp.get("name", ""),
                            "id": inp.get("id", ""),
                            "value": inp.get("value", ""),
                            "placeholder": inp.get("placeholder", ""),
                        })
                    result.forms.append({
                        "action": form.get("action", ""),
                        "method": form.get("method", "GET"),
                        "id": form.get("id", ""),
                        "inputs": inputs,
                    })
                
                # Links
                parsed_base = urlparse(url)
                base_domain = parsed_base.netloc.lower()
                for a in soup.find_all("a", href=True):
                    href = a["href"]
                    if href.startswith("/"):
                        href = f"{parsed_base.scheme}://{parsed_base.netloc}{href}"
                    try:
                        lp = urlparse(href)
                        if lp.netloc.lower() == base_domain or not lp.netloc:
                            result.internal_links.append(href)
                            if lp.query:
                                result.param_urls.append(href)
                    except Exception as e:
                        logger.debug(f"extracting param URLs from href: {e}")
                
                # Framework detection
                if "__NEXT_DATA__" in html or "_next/static" in html:
                    result.framework = "next.js"
                elif "__NUXT__" in html:
                    result.framework = "nuxt"
                elif "ng-version" in html:
                    result.framework = "angular"
                
                logger.info(
                    f"[SPA-Flare] Extraction complete: forms={len(result.forms)}, "
                    f"links={len(result.internal_links)}, params={len(result.param_urls)}, "
                    f"cookies={len(result.cookies)}"
                )
                
            finally:
                # Destroy session
                try:
                    payload = {"cmd": "sessions.destroy", "session": flare_session}
                    await session.post(flare_url, json=payload)
                except Exception as e:
                    logger.debug(f"destroying FlareSolverr session cleanup: {e}")
    
    except Exception as e:
        result.error = str(e)
        logger.error(f"[SPA-Flare] Extraction error for {url}: {e}")
    
    return result


# ====================== BROWSER SEARCH ENGINE (for ENGINE_REGISTRY) ======================

class BrowserSearchEngine:
    """
    SearchEngine-compatible wrapper for BrowserManager.
    
    v8.2: Promoted from last-resort fallback to primary parallel engine.
    Runs alongside HTTP scrapers for maximum throughput.
    """
    name = "browser"

    def __init__(self, browser_manager: BrowserManager,
                 captcha_solver=None,
                 engines: Optional[List[str]] = None,
                 parallel: bool = True):
        self.browser = browser_manager
        self.captcha_solver = captcha_solver
        self.engines = engines or ["google", "bing", "duckduckgo", "startpage", "brave"]
        self.parallel = parallel

    async def search(self, query: str, num_results: int = 15) -> List[str]:
        """Search using the headless browser — parallel by default (v8.2)."""
        return await self.browser.search_multi_engine(
            query=query,
            num_results=num_results,
            engines=self.engines,
            captcha_solver=self.captcha_solver,
            parallel=self.parallel,
        )
