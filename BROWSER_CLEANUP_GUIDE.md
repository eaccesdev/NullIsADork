"""
CRITICAL FIX #4: Browser Resource Cleanup - Usage Guide

Demonstrates how to use async context managers for guaranteed browser cleanup.
"""

# ============================================================================
# Example 1: Basic BrowserManager context manager
# ============================================================================

async def example_basic_context_manager():
    """
    Simplest usage - browser automatically cleans up on exit.
    
    This is the recommended way to use BrowserManager:
    """
    from browser_engine import BrowserManager
    
    # BrowserManager is now an async context manager
    async with BrowserManager(headless=True) as browser:
        # Browser automatically starts on entry
        results = await browser.search("google", "vulnerable site:*.org", num_results=20)
        # Browser automatically cleans up on exit - even if exception occurs!
        return results


# ============================================================================
# Example 2: Guaranteed cleanup even on exception
# ============================================================================

async def example_exception_handling():
    """
    Browser cleanup happens even when exceptions occur.
    
    This prevents browser process leaks when something goes wrong.
    """
    from browser_engine import BrowserManager
    
    try:
        async with BrowserManager(headless=True) as browser:
            # Something might throw an exception here
            results = await browser.search("bing", "some query")
            
            # But the browser is GUARANTEED to clean up,
            # even if this raises an exception
            if not results:
                raise ValueError("No results found!")
            
            return results
            
    except ValueError as e:
        print(f"Caught exception: {e}")
        # Browser process was already cleaned up by __aexit__


# ============================================================================
# Example 3: Using BrowserContextManager wrapper
# ============================================================================

async def example_context_manager_wrapper():
    """
    Explicit wrapper for extra control and error handling.
    """
    from browser_engine import BrowserManager
    from browser_context import BrowserContextManager
    
    browser = BrowserManager(headless=False, proxy="http://proxy.example.com:8080")
    
    async with BrowserContextManager(browser) as b:
        # Perform multiple searches
        urls_google = await b.search("google", "query1", num_results=10)
        urls_bing = await b.search("bing", "query2", num_results=10)
        
        # All cleanup happens automatically
        return urls_google + urls_bing


# ============================================================================
# Example 4: Safe single-search wrapper
# ============================================================================

async def example_safe_search():
    """
    High-level wrapper for simple one-off searches.
    
    Perfect for simple use cases where you just want to search once.
    """
    from browser_context import SafeBrowserSearch
    
    # Browser is created, used, and cleaned up automatically
    results = await SafeBrowserSearch.search(
        engine="duckduckgo",
        query="vulnerable database exposed",
        num_results=15
    )
    
    # No need to worry about resources - all cleaned up
    return results


# ============================================================================
# Example 5: Browser pool for concurrent searches
# ============================================================================

async def example_browser_pool():
    """
    Manage multiple browsers concurrently with guaranteed cleanup.
    
    Ideal for parallel searches across different engines or proxies.
    """
    from browser_context import BrowserPoolWithCleanup
    import asyncio
    
    async with BrowserPoolWithCleanup(max_browsers=3) as pool:
        # Launch 5 searches concurrently (limited to 3 browsers)
        tasks = [
            pool.search("google", "vulnerable sites", num_results=10),
            pool.search("bing", "exposed credentials", num_results=10),
            pool.search("duckduckgo", "misconfigured apis", num_results=10),
            pool.search("startpage", "sql injection", num_results=10),
            pool.search("brave", "xss vulnerability", num_results=10),
        ]
        
        # All run with semaphore-bounded concurrency
        all_results = await asyncio.gather(*tasks)
        
        # All browsers cleaned up automatically when pool exits
        return all_results


# ============================================================================
# Example 6: Emergency process cleanup
# ============================================================================

async def example_process_monitor():
    """
    Background task to detect and cleanup orphan browser processes.
    
    Run this as a background task in your application.
    """
    from browser_context import BrowserProcessMonitor
    import asyncio
    
    # Start background monitoring (checks every hour)
    monitor_task = asyncio.create_task(
        BrowserProcessMonitor.monitor_and_cleanup(timeout_seconds=3600)
    )
    
    # Your main code here...
    await your_main_application()
    
    # Stop monitoring when done
    monitor_task.cancel()


# ============================================================================
# Example 7: Integration with existing BrowserManager usage
# ============================================================================

async def example_existing_code():
    """
    If you already have code using BrowserManager without context managers,
    just wrap it with 'async with':
    """
    from browser_engine import BrowserManager
    
    # OLD WAY (still works, but could leak resources):
    # browser = BrowserManager()
    # await browser.start()
    # try:
    #     results = await browser.search(...)
    # finally:
    #     await browser.stop()
    
    # NEW WAY (guaranteed cleanup + cleaner code):
    async with BrowserManager() as browser:
        results = await browser.search("google", "query", num_results=20)
        return results


# ============================================================================
# CRITICAL FIX #4 Summary
# ============================================================================

"""
WHAT WAS FIXED:
- BrowserManager now implements __aenter__ and __aexit__
- Browser processes are guaranteed to clean up on exit
- No more resource leaks even if exceptions occur

KEY IMPROVEMENTS:
1. ✓ Async context manager support (__aenter__ & __aexit__)
2. ✓ Guaranteed cleanup on exit (normal or exception)
3. ✓ BrowserContextManager wrapper for explicit control
4. ✓ SafeBrowserSearch for simple one-off searches
5. ✓ BrowserPoolWithCleanup for concurrent management
6. ✓ BrowserProcessMonitor for emergency cleanup

BEST PRACTICES:
1. Always use: async with BrowserManager(...) as browser:
2. Don't call browser.stop() manually - context manager handles it
3. For parallel searches, use BrowserPoolWithCleanup
4. For simple searches, use SafeBrowserSearch helper
5. Run BrowserProcessMonitor as background task for extra safety

PERFORMANCE IMPACT:
- No performance penalty
- Slightly faster cleanup due to guaranteed __aexit__ execution
- Better resource utilization in long-running applications
"""

if __name__ == '__main__':
    print(__doc__)
