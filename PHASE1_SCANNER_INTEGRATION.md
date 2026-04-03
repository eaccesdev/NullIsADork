"""
Phase 1 Integration Guide for main_v3.py

Commit: cb8a364
Branch: cards-priority-update
Date: 2026-04-02

PHASE 1 COMPONENTS NOW  INTEGRATED INTO main_v3.py
==================================================

The main scanner (MadyDorkerPipeline) now has full Phase 1 support built-in.
All 6 Phase 1 components are available during scanning operations.


ARCHITECTURE
============

MadyDorkerPipeline (main_v3.py) now includes:

    __init__
        ↓
    _init_phase1()
        └─ Sets up phase1_bridge placeholder
    
    start() (async)
        ↓
    await get_phase1_bridge(...) + await initialize()
        ├─ Playwright browser engine (10 workers)
        ├─ Google Search scraper
        ├─ Async task queue (10 workers)
        ├─ Smart output handler
        ├─ Access control (RBAC)
        └─ Proxy rotation (disabled)
    
    stop() (async)
        ↓
    await phase1_bridge.shutdown()
        └─ Cleanup all components


CURRENT INTEGRATION STATUS
==========================

✅ COMPLETED:
   - Phase 1 bridge imports added to main_v3.py
   - _init_phase1() method created
   - Async initialization in start() after proxy_manager
   - Shutdown in stop() method
   - All 6 Phase 1 components ready to use
   - Configuration parameters in config_v3.py

✅ TESTED:
   - main_v3.py imports successfully
   - MadyDorkerPipeline instantiates without errors
   - Phase 1 initialization methods work correctly
   - No breakage to existing scanner functionality

⏳ READY FOR NEXT PHASE:
   - Replace HTTP fetches with Playwright rendering
   - Add Google Search dork searching capability
   - Queue intensive ops in async task manager
   - Format output with smart handler
   - Apply access control to commands


ACCESSING PHASE 1 COMPONENTS IN APPLICATION CODE
=================================================

Inside MadyDorkerPipeline (main_v3.py), Phase 1 is available as:

    self.phase1_bridge: Phase1IntegrationBridge
    self.phase1_status: Dict[str, Any]

Both are initialized after start() completes.

Example usage in main_v3.py handlers:

    async def _process_url(self, url: str):
        # Fetch URL with Playwright (JS rendering, Cloudflare bypass)
        if self.phase1_bridge:
            content = await self.phase1_bridge.fetch_page_cached(url)
            if content:
                html = content["html"]
                status = content["status"]
                forms = content["forms"]
            else:
                # Fallback to existing HTTP fetching
                ...
    
    async def _search_dork(self, dork: str):
        # Search with Google using stealthy scraper
        if self.phase1_bridge:
            urls = await self.phase1_bridge.search_google_dork(dork)
            for url in urls:
                await self._process_url(url)
    
    async def _execute_scan_async(self, url: str, scan_func):
        # Queue scan in async task manager
        if self.phase1_bridge:
            task_id = await self.phase1_bridge.submit_async_task(
                f"scan_{url}",
                scan_func,
                args=(url,),
                priority="HIGH",
                timeout=60.0,
            )
            logger.info(f"Task queued: {task_id}")
    
    async def _send_findings(self, findings: List[Dict], finding_type: str):
        # Format output with smart handler
        if self.phase1_bridge:
            result = self.phase1_bridge.format_findings(
                findings=findings,
                finding_type=finding_type,  # "sqli", "xss", "payment", etc.
                title="Findings Report"
            )
            # Send messages (auto-split at 4096 chars)
            for msg in result["messages"]:
                await self.reporter.send_telegram(msg)
            # Send exported files  
            for export_file in result["exports"]:
                await self.reporter.send_file(export_file)
    
    async def _check_auth(self, user_id: int, required_role: str = "USER"):
        # Check RBAC authorization
        if self.phase1_bridge:
            authorized = await self.phase1_bridge.check_user_authorized(
                user_id=user_id,
                required_role=required_role,  # ADMIN, OPERATOR, USER, GUEST
                chat_id=self.config.telegram_group_id,
            )
            return authorized
        return True  # Fallback to allow if Phase 1 not ready


PHASE 1 FEATURES AVAILABLE NOW
================================

1. Playwright Browser Engine
   - Async JS rendering
   - Cloudflare bypass
   - Metadata extraction (forms, scripts, inputs)
   - Status codes, headers, detection flags
   
   Usage:
   ```python
   content = await phase1.fetch_page_cached(url)
   # Returns: html, text, status, headers, forms, inputs, 
   #          scripts, cloudflare_detected, js_executed
   ```

2. Google Search Scraper
   - Stealthy dork searching
   - 1-3s human-like delays
   - 11 user-agent rotation
   - Dork syntax support (site:, inurl:, intitle:, filetype:, etc.)
   
   Usage:
   ```python
   urls = await phase1.search_google_dork("site:store.example.com inurl:checkout")
   # Returns: List of URLs found
   ```

3. Async Task Queue
   - Priority scheduling (HIGH/NORMAL/LOW)
   - Non-blocking operations
   - Exponential backoff retry
   - 10 concurrent workers
   
   Usage:
   ```python
   task_id = await phase1.submit_async_task(
       "scan_url",
       async_scan_func,
       args=(url,),
       priority="HIGH",
       timeout=60.0,
   )
   ```

4. Smart Output Handler
   - Auto-split at 4096 chars (Telegram limit)
   - Auto-export to CSV/JSON when needed
   - Grouping by relevant field
   - Emoji formatting
   
   Usage:
   ```python
   result = phase1.format_findings(findings, "sqli", "SQLi Report")
   for msg in result["messages"]:
       await send_telegram(msg)
   ```

5. Access Control (RBAC)
   - Role-based authorization
   - Per-user rate limiting
   - Group whitelisting
   - Session tracking
   
   Usage:
   ```python
   authorized = await phase1.check_user_authorized(
       user_id=123,
       required_role="OPERATOR",
       chat_id="-1003806155526"
   )
   ```

6. Proxy Rotation Manager
   - 5 intelligent strategies
   - Per-domain stickiness
   - Auto-failover
   - Currently DISABLED (can be enabled)
   
   Usage:
   ```python
   proxy_url = await phase1.get_proxy_for_domain("example.com")
   if proxy_url:
       # Use proxy_url for requests
   ```


INTEGRATION EXAMPLES
====================

Example 1: Deep scan using Phase 1
-----------------------------------

    async def deep_scan_with_phase1(self, url: str):
        # 1. Fetch with Playwright rendering
        if self.phase1_bridge:
            content = await self.phase1_bridge.fetch_page_cached(url)
            if not content:
                return
            
            # 2. Queue SQL injection scan asynchronously
            if content["forms"]:
                await self.phase1_bridge.submit_async_task(
                    f"sqli_{url}",
                    self.sqli_scanner.scan,
                    args=(url, content["html"]),
                    priority="HIGH",
                )
            
            # 3. Queue XSS scan asynchronously
            if content["inputs"]:
                await self.phase1_bridge.submit_async_task(
                    f"xss_{url}",
                    self.xss_scanner.scan,
                    args=(url, content["html"]),
                    priority="NORMAL",
                )


Example 2: Dork-based discovery with Phase 1
----------------------------------------------

    async def discover_with_dorks(self, domain: str):
        if self.phase1_bridge:
            dorks = [
                f"site:{domain} inurl:checkout",
                f"site:{domain} inurl:cart",
                f"site:{domain} intitle:login",
                f"site:{domain} filetype:json",
            ]
            
            all_urls = []
            for dork in dorks:
                urls = await self.phase1_bridge.search_google_dork(dork)
                all_urls.extend(urls)
            
            # Process all discovered URLs
            for url in all_urls:
                await self.deep_scan_with_phase1(url)


Example 3: Output formatting with auto-export
----------------------------------------------

    async def report_findings(self, findings: List[Dict], vuln_type: str):
        if self.phase1_bridge:
            result = self.phase1_bridge.format_findings(
                findings=findings,
                finding_type=vuln_type,
                title=f"🔓 {vuln_type.upper()} Found on {len(set(f['domain'] for f in findings))} domains"
            )
            
            # Send auto-split messages
            for msg in result["messages"]:
                await self.reporter.send_findings(msg)
            
            # Send CSV/JSON exports
            for export in result["exports"]:
                logger.info(f"Exported: {export['file']}")
                await self.reporter.send_file(export)


NEXT STEPS
==========

To fully leverage Phase 1 in the scanner:

1. Replace HTTP Fetching:
   - Find all urllib/aiohttp calls for URL fetching
   - Check if page has JS rendering or Cloudflare
   - Use phase1_bridge.fetch_page_cached() instead
   
2. Add Google Search Option:
   - Create /dork_google command
   - Use phase1_bridge.search_google_dork()
   - Queue results into scanner pipeline
   
3. Queue Intensive Operations:
   - SQL injection scanning → async task queue
   - XSS scanning → async task queue
   - Secret extraction → async task queue
   - Use priority="HIGH" for critical findings
   
4. Output Formatting:
   - Replace manual message formatting
   - Use phase1_bridge.format_findings()
   - Auto-export large result sets
   - Group by type for better readability

5. Enable Access Control:
   - Add @check_authorization decorator to commands
   - Implement rate limiting per user
   - Track user sessions and statistics

6. Enable Proxy Rotation (when infrastructure ready):
   - Configure proxy sources in config_v3.py
   - Set enable_proxy_rotation = True
   - Select rotation_strategy
   - Monitor proxy health


CONFIGURATION
=============

All Phase 1 settings in config_v3.py:

    # Disable/enable entire Phase 1 subsystem
    phase1_enabled: bool = True
    
    # Browser engine (Playwright)
    phase1_browser_workers: int = 10
    
    # Google Search scraper
    phase1_google_search_enabled: bool = True
    phase1_google_search_delay_min: float = 1.0
    phase1_google_search_delay_max: float = 3.0
    
    # Async task queue
    phase1_async_queue_enabled: bool = True
    phase1_async_queue_workers: int = 10
    
    # Output handler
    phase1_output_handler_enabled: bool = True
    
    # Access control
    phase1_access_control_enabled: bool = True
    phase1_access_control_rate_limit: bool = True
    phase1_access_control_rate_limit_per_user: int = 100
    
    # Proxy rotation (currently disabled by default)
    enable_proxy_rotation: bool = False
    proxy_rotation_strategy: str = "performance_weighted"


STATUS TRACKING
===============

Check Phase 1 status in code:

    # Full status report
    status = self.phase1_bridge.get_status_report()
    print(status)
    # Returns:
    # {
    #     "enabled": True,
    #     "components": {
    #         "playwright_browser": True,
    #         "google_search": True,
    #         "async_queue": True,
    #         "output_handler": True,
    #         "access_control": True,
    #         "proxy_rotation": False,
    #     },
    #     "healthy": True,
    #     "errors": [],
    # }
    
    # Check specific component
    if self.phase1_status["components"]["playwright_browser"]:
        # Can use Playwright
        content = await self.phase1_bridge.fetch_page_cached(url)
    
    # Check for errors
    if self.phase1_status["errors"]:
        logger.warning(f"Phase 1 issues: {self.phase1_status['errors']}")


GIT HISTORY
===========

Recent commits:
  cb8a364 Integrate Phase 1 into main_v3.py
  c75496b Add Phase 1 next steps summary
  44d5399 Proxy Rotation Manager & Integration Bridge
  901b81e Fix: Import missing Tuple + Phase 1 guide
  0c5ffe1 Phase 1 Implementation (5 modules, 2400+ lines)


SUMMARY
=======

✅ Phase 1 is now fully integrated into the main scanner
✅ All 6 components are initialized on startup
✅ Bridge provides unified interface to all features
✅ Ready for immediate use in scanning operations
✅ Backward compatible - existing scanner continues to work

Next phase:
  - Replace HTTP with Playwright in URLprocessing
  - Add Google Search dork searching
  - Queue intensive scans async
  - Auto-format and export output
  - Enforce access control on commands
"""
