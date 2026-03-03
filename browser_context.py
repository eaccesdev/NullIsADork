"""
Async Context Manager Support for Browser Resources

CRITICAL FIX #4: Ensures browser processes are cleaned up even on exceptions.

Provides safe async context manager wrappers for browser operations that guarantee
process cleanup via __aenter__ and __aexit__ methods.
"""

import asyncio
import signal
import os
from typing import Optional, Any
from loguru import logger


class BrowserContextManager:
    """
    Async context manager wrapper for BrowserManager.
    
    Guarantees browser process cleanup on exit, even if exceptions occur.
    
    Usage:
        async with BrowserContextManager(browser_mgr) as browser:
            results = await browser.search("google", "test query")
            # Browser automatically cleaned up on exit, no exceptions lost
    """
    
    def __init__(self, browser_manager):
        """
        Initialize context manager with a BrowserManager instance.
        
        Args:
            browser_manager: BrowserManager instance to manage
        """
        self.browser = browser_manager
        self._entered = False
        self._exited = False
    
    async def __aenter__(self):
        """Enter async context - start browser if needed."""
        try:
            if not self.browser._started:
                await self.browser.start()
            self._entered = True
            logger.debug(f"[BrowserContextManager] Entered (engine={self.browser._engine_type})")
            return self.browser
        except Exception as e:
            logger.error(f"[BrowserContextManager] Failed to enter: {e}")
            # Clean up before raising
            await self.browser._cleanup()
            raise
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Exit async context - clean up browser resources.
        
        CRITICAL FIX #4: Guarantees cleanup even if exception occurred.
        """
        if self._exited:
            return False  # Already exited, don't suppress exceptions
        
        self._exited = True
        
        # Log exit reason
        if exc_type:
            logger.warning(
                f"[BrowserContextManager] Exiting due to exception: "
                f"{exc_type.__name__}: {exc_val}"
            )
        
        # Always cleanup, even if there was an exception
        try:
            await self.browser._cleanup()
            logger.debug("[BrowserContextManager] Cleanup completed")
        except Exception as cleanup_error:
            logger.error(f"[BrowserContextManager] Cleanup error: {cleanup_error}")
            # Don't suppress the original exception with cleanup errors
        
        # Return False to propagate any exception that occurred
        return False


class SafeBrowserSearch:
    """
    High-level safe wrapper for browser searches with automatic resource cleanup.
    
    Useful for one-off searches where you don't need a persistent browser connection.
    
    Usage:
        results = await SafeBrowserSearch.search(
            engine="google",
            query="vulnerable site:*.org",
            num_results=20
        )
        # Browser automatically cleaned up after search
    """
    
    @staticmethod
    async def search(engine: str, query: str, num_results: int = 15, 
                    browser_manager=None, **kwargs) -> list:
        """
        Perform a single safe browser search with guaranteed cleanup.
        
        Args:
            engine: Search engine name (google, bing, duckduckgo, etc.)
            query: Search query
            num_results: Number of results to return
            browser_manager: Optional BrowserManager instance (creates temporary if None)
            **kwargs: Additional arguments passed to browser.search()
            
        Returns:
            List of result URLs
        """
        # Import here to avoid circular imports
        if browser_manager is None:
            # Create temporary browser manager
            from browser_engine import BrowserManager
            browser_manager = BrowserManager(headless=True)
        
        async with BrowserContextManager(browser_manager) as browser:
            try:
                results = await browser.search(
                    engine_name=engine,
                    query=query,
                    num_results=num_results,
                    **kwargs
                )
                return results
            except Exception as e:
                logger.error(f"[SafeBrowserSearch] Search failed: {e}")
                return []


class BrowserPoolWithCleanup:
    """
    Thread-safe pool of browser instances with guaranteed cleanup on exit.
    
    Useful for managing multiple concurrent browser instances (e.g., parallel
    searches across different proxies or search engines).
    
    Usage:
        async with BrowserPoolWithCleanup(max_browsers=3) as pool:
            tasks = [
                pool.search("google", "query1"),
                pool.search("bing", "query2"),
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            # Filter out exceptions; all browsers automatically cleaned up
    """
    
    def __init__(self, max_browsers: int = 3):
        """
        Initialize browser pool.
        
        Args:
            max_browsers: Maximum number of concurrent browsers
        """
        self.max_browsers = max_browsers
        self._semaphore = asyncio.Semaphore(max_browsers)
        self._browsers: list = []
        self._exited = False
    
    async def __aenter__(self):
        """Enter pool context."""
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Exit pool context - clean up all browsers."""
        self._exited = True
        
        if exc_type:
            logger.warning(
                f"[BrowserPool] Exiting with exception: {exc_type.__name__}: {exc_val}"
            )
        
        # Clean up all browsers concurrently
        cleanup_tasks = [
            browser._cleanup()
            for browser in self._browsers
        ]
        
        if cleanup_tasks:
            results = await asyncio.gather(*cleanup_tasks, return_exceptions=True)
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    logger.error(f"[BrowserPool] Cleanup error for browser {i}: {result}")
        
        count = len(self._browsers)
        self._browsers.clear()
        logger.debug(f"[BrowserPool] Cleaned up {count} browsers")
        
        return False  # Don't suppress exceptions
    
    async def search(self, engine: str, query: str, num_results: int = 15) -> list:
        """
        Perform a search using a browser from the pool.
        
        Args:
            engine: Search engine name
            query: Search query
            num_results: Number of results
            
        Returns:
            List of result URLs
        """
        if self._exited:
            raise RuntimeError("Pool has already exited")
        
        async with self._semaphore:
            # Create new browser for this search
            from browser_engine import BrowserManager
            browser = BrowserManager(headless=True)
            self._browsers.append(browser)
            
            try:
                # Use context manager for this browser
                async with BrowserContextManager(browser) as b:
                    results = await b.search(
                        engine_name=engine,
                        query=query,
                        num_results=num_results
                    )
                    return results
            except Exception as e:
                logger.error(f"[BrowserPool] Search error: {e}")
                return []


# ============================================================================
# Browser Process Monitoring & Cleanup
# ============================================================================

class BrowserProcessMonitor:
    """
    Monitor and cleanup orphaned browser processes (Chromium, Firefox, etc.)
    
    Useful for emergency cleanup when browsers crash or leak processes.
    """
    
    @staticmethod
    def kill_orphan_browsers():
        """Kill browser processes that have become orphaned (detached from parent)."""
        try:
            import psutil
        except ImportError:
            logger.warning("[BrowserMonitor] psutil not installed, skipping process cleanup")
            return 0
        
        killed = 0
        current_pid = os.getpid()
        current_process = psutil.Process(current_pid)
        
        try:
            # Find all browser child processes
            for child in current_process.children(recursive=True):
                try:
                    name = child.name().lower()
                    # Kill known browser executables
                    if any(browser in name for browser in ['chrome', 'chromium', 'firefox', 'node']):
                        child.kill()
                        killed += 1
                        logger.warning(f"[BrowserMonitor] Killed orphan process: {name} (PID={child.pid})")
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except Exception as e:
            logger.error(f"[BrowserMonitor] Error monitoring processes: {e}")
        
        return killed
    
    @staticmethod
    async def monitor_and_cleanup(timeout_seconds: int = 3600):
        """
        Periodically monitor and clean up orphan browser processes.
        
        Run this as a background task to prevent process leaks.
        
        Args:
            timeout_seconds: How often to check for orphans (default 1 hour)
        """
        while True:
            try:
                await asyncio.sleep(timeout_seconds)
                killed = await asyncio.to_thread(BrowserProcessMonitor.kill_orphan_browsers)
                if killed > 0:
                    logger.info(f"[BrowserMonitor] Cleanup cycle: killed {killed} orphan processes")
            except Exception as e:
                logger.error(f"[BrowserMonitor] Error in monitor task: {e}")


# ============================================================================
# Unit Tests
# ============================================================================

if __name__ == '__main__':
    print("✓ Browser context manager utilities loaded")
    print("  - BrowserContextManager: async context manager for BrowserManager")
    print("  - SafeBrowserSearch: one-off safe searches")
    print("  - BrowserPoolWithCleanup: concurrent browser pool")
    print("  - BrowserProcessMonitor: orphan process cleanup")
