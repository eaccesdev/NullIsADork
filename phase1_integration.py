"""
Phase 1 Integration - Unified interface for new capabilities

Combines:
- Playwright headless browser (JS rendering, Cloudflare bypass)
- Google Search scraper (stealthy dork searching)
- Async task queue (non-blocking operations)
- Smart output handler (Telegram optimized formatting)
- Access control (authentication/authorization)
"""

from typing import List, Dict, Any, Optional
from loguru import logger
import asyncio

# Import new modules
from playwright_browser_engine import (
    PlaywrightBrowser,
    PageContent,
    get_browser,
    fetch_page_async,
)
from google_search_scraper import (
    GoogleSearchScraper,
    GoogleSearchResult,
    get_google_scraper,
    google_search,
    google_search_dork,
)
from async_task_queue import (
    AsyncTaskQueue,
    Task,
    TaskPriority,
    get_task_queue,
)
from smart_output_handler import (
    SmartOutputHandler,
    FormattedResult,
)
from access_control import (
    AccessControl,
    User,
    UserRole,
    requires_auth,
    requires_admin,
    rate_limited,
)


class Phase1Integration:
    """Unified Phase 1 interface."""
    
    def __init__(
        self,
        admin_ids: List[int],
        telegram_chat_id: int,
        max_workers: int = 10,
        enable_playwright: bool = True,
        enable_google_search: bool = True,
    ):
        """
        Initialize Phase 1 integration.
        
        Args:
            admin_ids: Admin user IDs
            telegram_chat_id: Telegram group/channel ID
            max_workers: Task queue workers
            enable_playwright: Enable Playwright browser
            enable_google_search: Enable Google Search scraper
        """
        self.admin_ids = admin_ids
        self.telegram_chat_id = telegram_chat_id
        
        # Components
        self.browser: Optional[PlaywrightBrowser] = None
        self.google_scraper: Optional[GoogleSearchScraper] = None
        self.task_queue: Optional[AsyncTaskQueue] = None
        self.output_handler = SmartOutputHandler(export_dir="exports")
        self.access_control = AccessControl(admin_ids=admin_ids)
        
        self.enable_playwright = enable_playwright
        self.enable_google_search = enable_google_search
        self.max_workers = max_workers
        
        logger.info(
            f"[Phase1Integration] Initialized ("
            f"playwright={enable_playwright}, "
            f"google_search={enable_google_search}, "
            f"workers={max_workers})"
        )
    
    async def initialize(self):
        """Initialize all components."""
        logger.info("[Phase1Integration] Initializing components...")
        
        try:
            if self.enable_playwright:
                self.browser = PlaywrightBrowser(headless=True)
                await self.browser.start()
                logger.info("[Phase1Integration] ✓ Playwright browser started")
            
            if self.enable_google_search:
                self.google_scraper = GoogleSearchScraper(headless=True)
                logger.info("[Phase1Integration] ✓ Google Search scraper ready")
            
            self.task_queue = AsyncTaskQueue(max_workers=self.max_workers)
            await self.task_queue.start()
            logger.info(f"[Phase1Integration] ✓ Task queue started ({self.max_workers} workers)")
            
            logger.info("[Phase1Integration] All components initialized successfully")
        
        except Exception as e:
            logger.error(f"[Phase1Integration] Initialization failed: {e}")
            raise
    
    async def fetch_page(
        self,
        url: str,
        wait_selector: Optional[str] = None,
    ) -> PageContent:
        """
        Fetch page with Playwright (JS rendering).
        
        Args:
            url: Target URL
            wait_selector: CSS selector to wait for
        
        Returns:
            PageContent
        """
        if not self.browser:
            raise RuntimeError("Playwright not initialized")
        
        logger.info(f"[Phase1Integration] Fetching page: {url}")
        
        content = await self.browser.fetch_page(
            url,
            wait_selector=wait_selector,
            timeout=30000,
        )
        
        logger.info(
            f"[Phase1Integration] Fetched {url} "
            f"(status={content.status_code}, js=true)"
        )
        
        return content
    
    async def search_google(
        self,
        query: str,
        num_results: int = 10,
    ) -> List[GoogleSearchResult]:
        """
        Search Google with stealth mode.
        
        Args:
            query: Search query
            num_results: Results to fetch
        
        Returns:
            List of GoogleSearchResult
        """
        if not self.google_scraper:
            raise RuntimeError("Google Search scraper not initialized")
        
        logger.info(f"[Phase1Integration] Searching Google: {query}")
        
        results = await self.google_scraper.search(query, num_results=num_results)
        
        logger.info(f"[Phase1Integration] Found {len(results)} Google results")
        
        return results
    
    async def search_dork(
        self,
        dork: str,
        num_results: int = 50,
    ) -> List[str]:
        """
        Search using Google dork.
        
        Args:
            dork: Dork query
            num_results: Results to fetch
        
        Returns:
            List of URLs
        """
        if not self.google_scraper:
            raise RuntimeError("Google Search scraper not initialized")
        
        logger.info(f"[Phase1Integration] Searching dork: {dork}")
        
        urls = await self.google_scraper.search_dork(dork, num_results=num_results)
        
        logger.info(f"[Phase1Integration] Found {len(urls)} URLs from dork")
        
        return urls
    
    async def submit_task(
        self,
        func,
        *args,
        priority: TaskPriority = TaskPriority.NORMAL,
        timeout: Optional[float] = 30.0,
        retries: int = 3,
        scanner: str = "phase1",
        callback: Optional[Any] = None,
        **kwargs,
    ) -> Task:
        """
        Submit task to queue.
        
        Args:
            func: Callable (async or sync)
            args: Positional arguments
            priority: Task priority
            timeout: Timeout in seconds
            retries: Max retries
            scanner: Source scanner
            callback: Completion callback
            kwargs: Keyword arguments
        
        Returns:
            Task object
        """
        if not self.task_queue:
            raise RuntimeError("Task queue not initialized")
        
        task = await self.task_queue.submit(
            func,
            *args,
            priority=priority,
            timeout=timeout,
            retries=retries,
            scanner=scanner,
            callback=callback,
            **kwargs,
        )
        
        logger.debug(f"[Phase1Integration] Submitted task: {task.id}")
        
        return task
    
    async def wait_for_task(
        self,
        task_id: str,
        timeout: Optional[float] = None,
    ) -> Task:
        """Wait for task completion."""
        if not self.task_queue:
            raise RuntimeError("Task queue not initialized")
        
        return await self.task_queue.wait_for_task(task_id, timeout=timeout)
    
    def format_findings(
        self,
        findings: List[Dict[str, Any]],
        finding_type: str,
        source: str = "scanner",
    ) -> FormattedResult:
        """
        Format findings for Telegram.
        
        Args:
            findings: List of findings
            finding_type: Type (sqli, xss, payment, etc.)
            source: Source name
        
        Returns:
            FormattedResult
        """
        result = self.output_handler.format_findings(
            findings,
            finding_type,
            source=source,
            auto_export=True,
        )
        
        logger.info(
            f"[Phase1Integration] Formatted {len(findings)} {finding_type} findings "
            f"({len(result.messages)} messages, {len(result.exports)} exports)"
        )
        
        return result
    
    def check_authorization(
        self,
        user_id: int,
        min_role: UserRole = UserRole.USER,
        group_id: Optional[int] = None,
    ) -> bool:
        """Check user authorization."""
        return self.access_control.is_authorized(
            user_id,
            min_role=min_role,
            group_id=group_id,
        )
    
    def register_user(
        self,
        user_id: int,
        username: Optional[str] = None,
        name: Optional[str] = None,
    ) -> User:
        """Register user."""
        return self.access_control.register_user(user_id, username=username, name=name)
    
    def get_queue_stats(self) -> Dict[str, Any]:
        """Get task queue statistics."""
        if not self.task_queue:
            return {}
        
        return self.task_queue.get_stats()
    
    async def shutdown(self):
        """Shutdown all components."""
        logger.info("[Phase1Integration] Shutting down...")
        
        if self.browser:
            await self.browser.close()
        
        if self.google_scraper:
            await self.google_scraper.close()
        
        if self.task_queue:
            await self.task_queue.stop()
        
        logger.info("[Phase1Integration] Shutdown complete")


# Example usage
if __name__ == "__main__":
    async def example_task(name: str, delay: float):
        """Example task."""
        await asyncio.sleep(delay)
        return f"{name} completed"
    
    async def main():
        # Initialize integration
        integration = Phase1Integration(
            admin_ids=[123456, 789012],
            telegram_chat_id=-1003806155526,
            max_workers=5,
        )
        
        await integration.initialize()
        
        try:
            # Example 1: Fetch page with Playwright
            print("\n=== Playwright Page Fetch ===")
            try:
                content = await integration.fetch_page(
                    "https://example.com",
                    wait_selector="body",
                )
                print(f"✓ Fetched: {content.url}")
                print(f"  Title: {content.title}")
                print(f"  Status: {content.status_code}")
            except Exception as e:
                print(f"! Skipped (no network): {e}")
            
            # Example 2: Submit async tasks
            print("\n=== Task Queue ===")
            task1 = await integration.submit_task(
                example_task,
                "Task1",
                0.5,
                priority=TaskPriority.HIGH,
            )
            
            task2 = await integration.submit_task(
                example_task,
                "Task2",
                1.0,
                priority=TaskPriority.NORMAL,
            )
            
            await integration.task_queue.wait_all(timeout=30)
            
            print(f"Task1 result: {task1.result}")
            print(f"Task2 result: {task2.result}")
            
            # Example 3: Format findings
            print("\n=== Output Formatting ===")
            findings = [
                {"url": "http://example.com/search?q=test", "parameter": "q", "payload": "' OR '1'='1", "db_type": "MySQL"},
                {"url": "http://example.com/user?id=1", "parameter": "id", "payload": "1 AND 1=1", "db_type": "PostgreSQL"},
            ]
            
            result = integration.format_findings(findings, "sqli", source="phase1")
            print(f"Messages: {len(result.messages)}, Exports: {len(result.exports)}")
            for msg in result.messages:
                print(f"  {msg[:100]}...")
            
            # Example 4: User authorization
            print("\n=== Access Control ===")
            admin = integration.register_user(123456, username="admin")
            user = integration.register_user(999999, username="user")
            
            print(f"Admin authorized: {integration.check_authorization(123456)}")
            print(f"User authorized: {integration.check_authorization(999999)}")
            
            # Print stats
            print("\n=== Statistics ===")
            stats = integration.get_queue_stats()
            print(f"Queue Stats: {stats}")
        
        finally:
            await integration.shutdown()
    
    asyncio.run(main())
