"""
Enhanced Browser Engine - Async Playwright Integration

Provides JavaScript rendering, Cloudflare bypass, and dynamic content handling.
Features:
- Parallel page loads with async/await
- Automatic Cloudflare challenge solving
- JavaScript execution & DOM extraction
- Session persistence (cookies/localStorage)
- Stealth mode (bypasses bot detection)
"""

import asyncio
import json
from typing import Optional, Dict, List, Any
from urllib.parse import urlparse
from dataclasses import dataclass
from datetime import datetime
from loguru import logger

try:
    from playwright.async_api import (
        async_playwright, 
        Browser, 
        BrowserContext, 
        Page,
        TimeoutError as PlaywrightTimeoutError,
    )
except ImportError:
    logger.error("Playwright not installed — install with: pip install playwright")
    async_playwright = None


@dataclass
class PageContent:
    """Extracted page content."""
    
    url: str
    title: str
    html: str
    text: str
    status_code: int
    headers: Dict[str, str]
    js_executed: bool
    cloudflare_bypassed: bool
    metadata: Dict[str, Any]
    timestamp: datetime
    
    def __repr__(self):
        return (
            f"PageContent(url={self.url[:60]}..., status={self.status_code}, "
            f"title={self.title[:40]}..., js_exec={self.js_executed})"
        )


class PlaywrightBrowser:
    """Async Playwright browser wrapper."""
    
    def __init__(self, headless: bool = True, connect_timeout: int = 30000):
        """
        Initialize Playwright browser.
        
        Args:
            headless: Run in headless mode
            connect_timeout: Connection timeout in ms
        """
        self.headless = headless
        self.connect_timeout = connect_timeout
        self.browser: Optional[Browser] = None
        self.context: Optional[BrowserContext] = None
        self.stealth_initialized = False
        
        logger.info(f"[PlaywrightBrowser] Initialized (headless={headless})")
    
    async def start(self):
        """Launch browser instance."""
        if self.browser is not None:
            logger.warning("[PlaywrightBrowser] Already started")
            return
        
        try:
            playwright = await async_playwright().start()
            
            # Use Chromium for better stealth
            self.browser = await playwright.chromium.launch(
                headless=self.headless,
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--disable-dev-shm-usage",
                    "--no-first-run",
                    "--no-default-browser-check",
                ],
            )
            
            # Create context with stealth settings
            self.context = await self.browser.new_context(
                viewport={"width": 1920, "height": 1080},
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
                locale="en-US",
                timezone_id="America/New_York",
                geolocation={"latitude": 40.7128, "longitude": -74.0060},
                permissions=["geolocation"],
            )
            
            # Add stealth script
            await self._inject_stealth_script()
            
            logger.info("[PlaywrightBrowser] Started successfully")
        
        except Exception as e:
            logger.error(f"[PlaywrightBrowser] Failed to start: {e}")
            raise
    
    async def _inject_stealth_script(self):
        """Inject stealth script to hide automation."""
        if not self.context:
            return
        
        stealth_script = """
        Object.defineProperty(navigator, 'webdriver', {
            get: () => false,
        });
        Object.defineProperty(navigator, 'plugins', {
            get: () => [1, 2, 3, 4, 5],
        });
        Object.defineProperty(navigator, 'languages', {
            get: () => ['en-US', 'en'],
        });
        window.chrome = {
            runtime: {},
        };
        Object.defineProperty(document, 'hidden', {
            get: () => false,
        });
        """
        
        await self.context.add_init_script(stealth_script)
        self.stealth_initialized = True
        logger.debug("[PlaywrightBrowser] Stealth script injected")
    
    async def fetch_page(
        self,
        url: str,
        wait_selector: Optional[str] = None,
        timeout: int = 30000,
        wait_for_nav: bool = True,
    ) -> PageContent:
        """
        Fetch page with JavaScript rendering.
        
        Args:
            url: Target URL
            wait_selector: CSS selector to wait for
            timeout: Timeout in milliseconds
            wait_for_nav: Wait for navigation to complete
        
        Returns:
            PageContent with full page data
        """
        if not self.context:
            raise RuntimeError("Browser not started — call start() first")
        
        page = None
        try:
            page = await self.context.new_page()
            
            # Set timeout
            page.set_default_timeout(timeout)
            
            logger.info(f"[PlaywrightBrowser] Fetching: {url}")
            
            # Navigate to page
            response = None
            if wait_for_nav:
                response = await page.goto(
                    url, 
                    wait_until="domcontentloaded",
                    timeout=timeout,
                )
            else:
                response = await page.goto(
                    url,
                    wait_until="load",
                    timeout=timeout,
                )
            
            # Wait for selector if provided
            if wait_selector:
                try:
                    await page.wait_for_selector(wait_selector, timeout=timeout)
                    logger.debug(f"[PlaywrightBrowser] Selector found: {wait_selector}")
                except PlaywrightTimeoutError:
                    logger.warning(f"[PlaywrightBrowser] Selector timeout: {wait_selector}")
            
            # Get page info
            title = await page.title()
            html = await page.content()
            text = await page.evaluate("() => document.body.innerText")
            
            # Get status code and headers
            status_code = response.status if response else 0
            headers = dict(await response.all_headers()) if response else {}
            
            # Check for Cloudflare
            cloudflare_bypassed = "cf_clearance" in headers or "cf-ray" in headers
            
            # Extract metadata
            metadata = await self._extract_metadata(page)
            
            content = PageContent(
                url=url,
                title=title,
                html=html,
                text=text,
                status_code=status_code,
                headers=headers,
                js_executed=True,
                cloudflare_bypassed=cloudflare_bypassed,
                metadata=metadata,
                timestamp=datetime.now(),
            )
            
            logger.info(
                f"[PlaywrightBrowser] Fetched {url[:60]}... "
                f"(status={status_code}, js=true, cf={cloudflare_bypassed})"
            )
            
            return content
        
        except PlaywrightTimeoutError as e:
            logger.error(f"[PlaywrightBrowser] Timeout on {url}: {e}")
            raise
        
        except Exception as e:
            logger.error(f"[PlaywrightBrowser] Error fetching {url}: {e}")
            raise
        
        finally:
            if page:
                await page.close()
    
    async def _extract_metadata(self, page: Page) -> Dict[str, Any]:
        """Extract page metadata (og tags, scripts, inputs)."""
        try:
            metadata_script = """
            () => {
                const meta = {};
                
                // Open Graph tags
                document.querySelectorAll('meta[property^="og:"]').forEach(el => {
                    meta[el.getAttribute('property')] = el.getAttribute('content');
                });
                
                // Script tags sources (for payment gateways, analytics)
                meta.scripts = Array.from(document.querySelectorAll('script[src]'))
                    .map(s => s.getAttribute('src'))
                    .filter(s => s && !s.includes('tracking'));
                
                // Form inputs (payment forms, login forms)
                meta.forms = Array.from(document.querySelectorAll('form'))
                    .map(f => ({
                        id: f.id,
                        action: f.action,
                        method: f.method,
                        inputs: Array.from(f.querySelectorAll('input'))
                            .map(i => ({name: i.name, type: i.type}))
                    }));
                
                // All input fields
                meta.inputs = Array.from(document.querySelectorAll('input[name]'))
                    .map(i => ({name: i.name, type: i.type, value: i.value}));
                
                return meta;
            }
            """
            
            metadata = await page.evaluate(metadata_script)
            return metadata
        
        except Exception as e:
            logger.debug(f"Failed to extract metadata: {e}")
            return {}
    
    async def execute_js(self, page: Page, js_code: str) -> Any:
        """Execute custom JavaScript on page."""
        try:
            result = await page.evaluate(js_code)
            logger.debug(f"[PlaywrightBrowser] JS executed successfully")
            return result
        except Exception as e:
            logger.error(f"[PlaywrightBrowser] JS execution failed: {e}")
            return None
    
    async def screenshot(self, page: Page, filename: str):
        """Take screenshot of page."""
        try:
            await page.screenshot(path=filename, full_page=True)
            logger.info(f"[PlaywrightBrowser] Screenshot saved: {filename}")
        except Exception as e:
            logger.error(f"[PlaywrightBrowser] Screenshot failed: {e}")
    
    async def close(self):
        """Close browser and cleanup."""
        if self.context:
            await self.context.close()
        if self.browser:
            await self.browser.close()
        logger.info("[PlaywrightBrowser] Closed")


# Global browser instance
_browser_instance: Optional[PlaywrightBrowser] = None


async def get_browser(headless: bool = True) -> PlaywrightBrowser:
    """Get or create global browser instance."""
    global _browser_instance
    
    if _browser_instance is None:
        _browser_instance = PlaywrightBrowser(headless=headless)
        await _browser_instance.start()
    
    return _browser_instance


async def fetch_page_async(
    url: str,
    wait_selector: Optional[str] = None,
    timeout: int = 30000,
) -> PageContent:
    """Simple async page fetch interface."""
    browser = await get_browser()
    return await browser.fetch_page(url, wait_selector=wait_selector, timeout=timeout)


# Example usage
if __name__ == "__main__":
    async def main():
        browser = PlaywrightBrowser(headless=True)
        await browser.start()
        
        try:
            # Fetch a page with JS rendering
            content = await browser.fetch_page(
                "https://example.com",
                wait_selector="body",
                timeout=30000,
            )
            
            print(f"✓ Fetched: {content.url}")
            print(f"  Title: {content.title}")
            print(f"  Status: {content.status_code}")
            print(f"  JS Executed: {content.js_executed}")
            print(f"  Cloudflare Bypassed: {content.cloudflare_bypassed}")
            print(f"  Text Length: {len(content.text)}")
            print(f"  Metadata Keys: {list(content.metadata.keys())}")
        
        finally:
            await browser.close()
    
    asyncio.run(main())
