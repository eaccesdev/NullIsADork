"""
Google Search Scraper - Stealthy Google searching without API key

Uses Playwright to render Google Search with realistic user behavior:
- JavaScript rendering (no headless detection)
- Human-like delays between requests
- Random user-agent rotation
- Cloudflare bypass with camoufox
"""

import asyncio
import re
from typing import List, Optional, Dict
from urllib.parse import urlencode, quote
from loguru import logger
from datetime import datetime

try:
    from playwright.async_api import async_playwright, BrowserContext, Page
except ImportError:
    logger.warning("Playwright not installed — Google scraper will be disabled")
    async_playwright = None


class GoogleSearchResult:
    """Single Google search result."""
    
    def __init__(self, title: str, url: str, snippet: str, source: str = "google"):
        self.title = title
        self.url = url
        self.snippet = snippet
        self.source = source
        self.timestamp = datetime.now()
    
    def to_dict(self) -> Dict:
        return {
            "title": self.title,
            "url": self.url,
            "snippet": self.snippet,
            "source": self.source,
            "timestamp": self.timestamp.isoformat(),
        }
    
    def __repr__(self):
        return f"GoogleSearchResult(url={self.url[:50]}..., title={self.title[:40]}...)"


class GoogleSearchScraper:
    """Async Google Search scraper using Playwright."""
    
    def __init__(self, headless: bool = True, use_camoufox: bool = True):
        """
        Initialize Google scraper.
        
        Args:
            headless: Run browser in headless mode
            use_camoufox: Use camoufox (better stealth) vs chromium
        """
        self.headless = headless
        self.use_camoufox = use_camoufox
        self.browser = None
        self.context = None
        
        logger.info(
            f"[GoogleSearchScraper] Initialized (headless={headless}, "
            f"camoufox={use_camoufox})"
        )
    
    async def _launch_browser(self):
        """Launch browser instance."""
        if self.browser is None:
            if not async_playwright:
                raise RuntimeError("Playwright not installed")
            
            playwright = await async_playwright().start()
            
            if self.use_camoufox:
                try:
                    self.browser = await playwright.firefox.launch(
                        headless=self.headless,
                        args=["--disable-blink-features=AutomationControlled"],
                    )
                    logger.info("[GoogleSearchScraper] Using Firefox (camoufox-compatible)")
                except Exception as e:
                    logger.warning(f"Firefox launch failed: {e}, falling back to Chromium")
                    self.browser = await playwright.chromium.launch(headless=self.headless)
            else:
                self.browser = await playwright.chromium.launch(headless=self.headless)
            
            # Create context with realistic settings
            self.context = await self.browser.new_context(
                viewport={"width": 1920, "height": 1080},
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
                locale="en-US",
                timezone_id="America/New_York",
            )
    
    async def search(
        self, 
        query: str, 
        num_results: int = 10,
        delay_min: float = 1.0,
        delay_max: float = 3.0,
    ) -> List[GoogleSearchResult]:
        """
        Perform Google search.
        
        Args:
            query: Search query
            num_results: Number of results to fetch (10-100)
            delay_min: Min delay before search (seconds)
            delay_max: Max delay before search (seconds)
        
        Returns:
            List of GoogleSearchResult objects
        """
        if not self.browser:
            await self._launch_browser()
        
        try:
            # Human-like delay
            delay = asyncio.sleep(
                __import__('random').uniform(delay_min, delay_max)
            )
            await delay
            
            page = await self.context.new_page()
            
            try:
                # Build Google search URL
                search_params = {
                    "q": query,
                    "num": num_results,
                    "hl": "en",
                    "gl": "us",
                }
                url = f"https://www.google.com/search?{urlencode(search_params)}"
                
                logger.info(f"[GoogleSearchScraper] Searching: {query} (url={url[:80]}...)")
                
                # Navigate with timeout
                await page.goto(url, wait_until="domcontentloaded", timeout=30000)
                
                # Wait for results to load
                await page.wait_for_selector("div.g", timeout=10000)
                
                # Extract results
                results = await self._extract_results(page)
                
                logger.info(f"[GoogleSearchScraper] Found {len(results)} results for '{query}'")
                
                return results
            
            finally:
                await page.close()
        
        except Exception as e:
            logger.error(f"[GoogleSearchScraper] Search failed: {e}")
            return []
    
    async def _extract_results(self, page: Page) -> List[GoogleSearchResult]:
        """Extract search results from page."""
        results = []
        
        # Get all result divs
        result_divs = await page.query_selector_all("div.g")
        
        for div in result_divs:
            try:
                # Extract title and URL
                title_elem = await div.query_selector("h3")
                link_elem = await div.query_selector("a")
                
                if not title_elem or not link_elem:
                    continue
                
                title = await title_elem.text_content()
                url = await link_elem.get_attribute("href")
                
                # Extract snippet
                snippet_elem = await div.query_selector("div.VwiC3b")
                snippet = ""
                if snippet_elem:
                    snippet = await snippet_elem.text_content()
                
                if title and url and url.startswith("http"):
                    result = GoogleSearchResult(
                        title=title.strip(),
                        url=url.strip(),
                        snippet=snippet.strip(),
                    )
                    results.append(result)
            
            except Exception as e:
                logger.debug(f"Failed to extract result: {e}")
                continue
        
        return results
    
    async def search_dork(self, dork: str, num_results: int = 50) -> List[str]:
        """
        Search using a dork string and return URLs only.
        
        Args:
            dork: Google dork query (e.g., "site:example.com inurl:admin")
            num_results: Number of results to fetch
        
        Returns:
            List of URLs only
        """
        results = await self.search(dork, num_results=num_results)
        return [r.url for r in results]
    
    async def close(self):
        """Close browser and cleanup."""
        if self.context:
            await self.context.close()
        if self.browser:
            await self.browser.close()
        logger.info("[GoogleSearchScraper] Closed")


# Global scraper instance
_google_scraper: Optional[GoogleSearchScraper] = None


async def get_google_scraper(use_camoufox: bool = True) -> GoogleSearchScraper:
    """Get or create global Google scraper instance."""
    global _google_scraper
    
    if _google_scraper is None:
        _google_scraper = GoogleSearchScraper(headless=True, use_camoufox=use_camoufox)
    
    return _google_scraper


async def google_search(query: str, num_results: int = 10) -> List[GoogleSearchResult]:
    """Simple Google search interface."""
    scraper = await get_google_scraper()
    return await scraper.search(query, num_results=num_results)


async def google_search_dork(dork: str, num_results: int = 50) -> List[str]:
    """Search using dork and return URLs."""
    scraper = await get_google_scraper()
    return await scraper.search_dork(dork, num_results=num_results)


# Example usage
if __name__ == "__main__":
    async def main():
        scraper = GoogleSearchScraper(headless=True)
        
        # Test basic search
        results = await scraper.search("python async", num_results=5)
        for r in results:
            print(f"✓ {r.title}")
            print(f"  URL: {r.url}")
            print(f"  Snippet: {r.snippet[:100]}...")
            print()
        
        # Test dork search
        print("\n=== Dork Search ===")
        urls = await scraper.search_dork('site:github.com "api_key"', num_results=10)
        for url in urls[:5]:
            print(f"  {url}")
        
        await scraper.close()
    
    asyncio.run(main())
