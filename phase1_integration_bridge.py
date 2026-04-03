"""
Phase 1 Integration Bridge v15.0

Bridges Phase 1 components (Playwright, Google Search, Async Queue, etc.)
into the existing MadyDorker scanner. Provides backward-compatible interface
while enabling modern async/await patterns.

Components integrated:
  - playwright_browser_engine: JS rendering, Cloudflare bypass
  - google_search_scraper: Stealthy Google dork searching
  - async_task_queue: Non-blocking task execution with priority scheduling
  - smart_output_handler: Telegram-optimized output with auto-export
  - access_control: RBAC, per-user rate limiting, session tracking
  - proxy_rotation_manager: Advanced IP rotation (currently disabled)
"""

import logging
import asyncio
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass

from config_v3 import DorkerConfig

logger = logging.getLogger("phase1_integration_bridge")


@dataclass
class Phase1Status:
    """Status of Phase 1 component initialization."""
    playwright_ready: bool = False
    google_search_ready: bool = False
    async_queue_ready: bool = False
    output_handler_ready: bool = False
    access_control_ready: bool = False
    proxy_rotation_ready: bool = False
    errors: List[str] = None
    
    def __post_init__(self):
        if self.errors is None:
            self.errors = []
    
    def is_healthy(self) -> bool:
        """Check if all enabled components are ready."""
        return not self.errors and (
            self.playwright_ready or 
            self.google_search_ready or 
            self.async_queue_ready or 
            self.output_handler_ready or 
            self.access_control_ready
        )


class Phase1IntegrationBridge:
    """
    Integration bridge for Phase 1 components.
    
    This bridge provides a unified interface for accessing Phase 1 features
    while maintaining backward compatibility with existing scanner code.
    """
    
    def __init__(self, config: DorkerConfig, owner_user_id: int = 0, telegram_chat_id: str = ""):
        """
        Initialize Phase 1 integration bridge.
        
        Args:
            config: DorkerConfig instance
            owner_user_id: Telegram user ID of owner
            telegram_chat_id: Telegram chat/group ID for notifications
        """
        self.config = config
        self.owner_user_id = owner_user_id
        self.telegram_chat_id = telegram_chat_id
        
        # Component instances
        self.browser = None
        self.google_scraper = None
        self.task_queue = None
        self.output_handler = None
        self.access_control = None
        self.proxy_rotation = None
        
        # Status tracking
        self.status = Phase1Status()
        
        logger.info("Phase1IntegrationBridge initialized")
    
    async def initialize(self) -> bool:
        """
        Initialize all enabled Phase 1 components.
        
        Returns:
            True if at least one component initialized successfully
        """
        if not self.config.phase1_enabled:
            logger.warning("Phase 1 disabled in config")
            return False
        
        results = []
        
        # Initialize Playwright browser
        if self.config.phase1_browser_workers > 0:
            try:
                from playwright_browser_engine import get_browser
                self.browser = await get_browser()
                self.status.playwright_ready = True
                logger.info(f"✓ Playwright browser ready ({self.config.phase1_browser_workers} workers)")
                results.append(True)
            except Exception as e:
                error_msg = f"Failed to initialize Playwright: {e}"
                logger.error(error_msg)
                self.status.errors.append(error_msg)
                results.append(False)
        
        # Initialize Google Search scraper
        if self.config.phase1_google_search_enabled:
            try:
                from google_search_scraper import get_google_scraper
                self.google_scraper = await get_google_scraper(
                    delay_min=self.config.phase1_google_search_delay_min,
                    delay_max=self.config.phase1_google_search_delay_max,
                )
                self.status.google_search_ready = True
                logger.info(f"✓ Google Search scraper ready")
                results.append(True)
            except Exception as e:
                error_msg = f"Failed to initialize Google Search: {e}"
                logger.error(error_msg)
                self.status.errors.append(error_msg)
                results.append(False)
        
        # Initialize async task queue
        if self.config.phase1_async_queue_enabled:
            try:
                from async_task_queue import get_task_queue
                self.task_queue = await get_task_queue(
                    max_workers=self.config.phase1_async_queue_workers,
                )
                self.status.async_queue_ready = True
                logger.info(f"✓ Async task queue ready ({self.config.phase1_async_queue_workers} workers)")
                results.append(True)
            except Exception as e:
                error_msg = f"Failed to initialize async task queue: {e}"
                logger.error(error_msg)
                self.status.errors.append(error_msg)
                results.append(False)
        
        # Initialize smart output handler
        if self.config.phase1_output_handler_enabled:
            try:
                from smart_output_handler import SmartOutputHandler
                self.output_handler = SmartOutputHandler(
                    telegram_chat_id=self.telegram_chat_id,
                )
                self.status.output_handler_ready = True
                logger.info(f"✓ Smart output handler ready")
                results.append(True)
            except Exception as e:
                error_msg = f"Failed to initialize smart output handler: {e}"
                logger.error(error_msg)
                self.status.errors.append(error_msg)
                results.append(False)
        
        # Initialize access control
        if self.config.phase1_access_control_enabled:
            try:
                from access_control import AccessControl
                self.access_control = AccessControl(
                    admin_user_ids=[self.owner_user_id] if self.owner_user_id else [],
                    rate_limit_enabled=self.config.phase1_access_control_rate_limit,
                    rate_limit_per_user=self.config.phase1_access_control_rate_limit_per_user,
                )
                self.status.access_control_ready = True
                logger.info(f"✓ Access control ready (RBAC + rate limiting)")
                results.append(True)
            except Exception as e:
                error_msg = f"Failed to initialize access control: {e}"
                logger.error(error_msg)
                self.status.errors.append(error_msg)
                results.append(False)
        
        # Initialize proxy rotation
        if self.config.enable_proxy_rotation:
            try:
                from proxy_rotation_manager import get_proxy_rotation_manager
                from proxy_manager import ProxyManager
                
                # This would need actual proxy sources from config
                proxy_manager = ProxyManager([])  # Would load from config in real implementation
                self.proxy_rotation = await get_proxy_rotation_manager(proxy_manager)
                self.status.proxy_rotation_ready = True
                logger.info(f"✓ Proxy rotation manager ready ({self.config.proxy_rotation_strategy})")
                results.append(True)
            except Exception as e:
                error_msg = f"Failed to initialize proxy rotation: {e}"
                logger.warning(error_msg)  # Warning, not error—proxy rotation is optional
                self.status.errors.append(error_msg)
                results.append(False)
        else:
            logger.info("⚠️  Proxy rotation disabled (ENABLE_PROXY_ROTATION=False)")
        
        success_count = sum(results)
        logger.info(f"Phase 1 initialization complete: {success_count}/{len(results)} components ready")
        
        return self.status.is_healthy()
    
    async def fetch_page_cached(self, url: str, use_cache: bool = True) -> Optional[Dict[str, Any]]:
        """
        Fetch page with Playwright (JS rendering, Cloudflare bypass).
        
        Args:
            url: URL to fetch
            use_cache: Whether to use cached result
            
        Returns:
            Dict with html, text, status, headers, metadata, etc.
        """
        if not self.status.playwright_ready or not self.browser:
            logger.warning(f"Playwright not ready, skipping fetch: {url}")
            return None
        
        try:
            from playwright_browser_engine import fetch_page_async
            content = await fetch_page_async(url)
            return {
                "html": content.html_content,
                "text": content.text_content,
                "status": content.status_code,
                "headers": content.headers,
                "forms": len(content.forms),
                "inputs": len(content.inputs),
                "scripts": len(content.scripts),
                "cloudflare_detected": content.cloudflare_detected,
                "js_executed": content.js_executed,
            }
        except Exception as e:
            logger.error(f"Error fetching page {url}: {e}")
            return None
    
    async def search_google_dork(self, dork: str) -> List[str]:
        """
        Search Google using dork (stealthy, no proxies needed).
        
        Args:
            dork: Google dork string (e.g. "site:example.com inurl:pay")
            
        Returns:
            List of URLs found
        """
        if not self.status.google_search_ready or not self.google_scraper:
            logger.warning(f"Google Search not ready, skipping dork: {dork}")
            return []
        
        try:
            from google_search_scraper import google_search_dork
            results = await google_search_dork(dork)
            return [r.url for r in results] if results else []
        except Exception as e:
            logger.error(f"Error searching dork '{dork}': {e}")
            return []
    
    async def submit_async_task(
        self,
        task_name: str,
        func,
        args: Tuple = (),
        kwargs: Dict = None,
        priority: str = "NORMAL",
        timeout: float = 30.0,
    ) -> Optional[str]:
        """
        Submit async task to queue.
        
        Args:
            task_name: Name of task
            func: Async function to execute
            args: Positional arguments
            kwargs: Keyword arguments
            priority: Task priority (HIGH, NORMAL, LOW)
            timeout: Task timeout in seconds
            
        Returns:
            Task ID, or None if queue not ready
        """
        if not self.status.async_queue_ready or not self.task_queue:
            logger.warning(f"Async queue not ready, skipping task: {task_name}")
            return None
        
        try:
            from async_task_queue import TaskPriority
            task_id = await self.task_queue.submit(
                name=task_name,
                coro=func(*args, **(kwargs or {})),
                priority=TaskPriority[priority],
                timeout=timeout,
            )
            logger.debug(f"Task submitted: {task_name} (ID: {task_id}, Priority: {priority})")
            return task_id
        except Exception as e:
            logger.error(f"Error submitting task '{task_name}': {e}")
            return None
    
    def format_findings(
        self,
        findings: List[Dict],
        finding_type: str,  # "sqli", "xss", "payment", "urls", etc.
        title: str = "",
    ) -> Optional[Dict[str, Any]]:
        """
        Format findings for Telegram with auto-export.
        
        Args:
            findings: List of findings dicts
            finding_type: Type of finding
            title: Optional title/header
            
        Returns:
            Dict with 'messages' (list of Telegram messages) and 'exports' (list of export files)
        """
        if not self.status.output_handler_ready or not self.output_handler:
            logger.warning(f"Output handler not ready, returning raw findings")
            return {"messages": [], "exports": []}
        
        try:
            result = self.output_handler.format_findings(
                findings=findings,
                finding_type=finding_type,
                title=title,
            )
            return {
                "messages": result.messages,
                "exports": result.exports,
            }
        except Exception as e:
            logger.error(f"Error formatting findings: {e}")
            return {"messages": [], "exports": []}
    
    async def check_user_authorized(
        self,
        user_id: int,
        required_role: str = "USER",
        chat_id: str = "",
    ) -> bool:
        """
        Check if user is authorized (RBAC).
        
        Args:
            user_id: Telegram user ID
            required_role: Required role (ADMIN, OPERATOR, USER, GUEST)
            chat_id: Chat/group ID (for whitelist checking)
            
        Returns:
            True if authorized
        """
        if not self.status.access_control_ready or not self.access_control:
            logger.warning(f"Access control not ready, allowing user {user_id}")
            return True
        
        try:
            return await self.access_control.is_authorized(
                user_id=user_id,
                required_role=required_role,
                chat_id=chat_id or self.telegram_chat_id,
            )
        except Exception as e:
            logger.error(f"Error checking authorization for user {user_id}: {e}")
            return False
    
    async def get_proxy_for_domain(self, domain: str) -> Optional[str]:
        """
        Get proxy for domain (if rotation enabled).
        
        Args:
            domain: Domain being accessed
            
        Returns:
            Proxy URL (e.g. "http://ip:port"), or None if disabled/unavailable
        """
        if not self.status.proxy_rotation_ready or not self.proxy_rotation:
            return None
        
        try:
            proxy = await self.proxy_rotation.select_next_proxy(domain)
            return proxy.url if proxy else None
        except Exception as e:
            logger.error(f"Error getting proxy for {domain}: {e}")
            return None
    
    async def shutdown(self):
        """Cleanup all Phase 1 components."""
        logger.info("Shutting down Phase 1 components...")
        
        try:
            if self.browser:
                await self.browser.close()
                logger.info("✓ Browser closed")
        except Exception as e:
            logger.error(f"Error closing browser: {e}")
        
        try:
            if self.google_scraper:
                await self.google_scraper.close()
                logger.info("✓ Google scraper closed")
        except Exception as e:
            logger.error(f"Error closing Google scraper: {e}")
        
        try:
            if self.task_queue:
                await self.task_queue.stop()
                logger.info("✓ Task queue stopped")
        except Exception as e:
            logger.error(f"Error stopping task queue: {e}")
        
        try:
            if self.proxy_rotation:
                await self.proxy_rotation.cleanup()
                logger.info("✓ Proxy rotation cleaned up")
        except Exception as e:
            logger.error(f"Error cleaning up proxy rotation: {e}")
        
        logger.info("Phase 1 shutdown complete")
    
    def get_status_report(self) -> Dict[str, Any]:
        """Get comprehensive Phase 1 status report."""
        return {
            "enabled": self.config.phase1_enabled,
            "components": {
                "playwright_browser": self.status.playwright_ready,
                "google_search": self.status.google_search_ready,
                "async_queue": self.status.async_queue_ready,
                "output_handler": self.status.output_handler_ready,
                "access_control": self.status.access_control_ready,
                "proxy_rotation": self.status.proxy_rotation_ready,
            },
            "healthy": self.status.is_healthy(),
            "errors": self.status.errors,
        }


# ═══════════════════════════════════════════
# Global bridge instance
# ═══════════════════════════════════════════
_phase1_bridge: Optional[Phase1IntegrationBridge] = None


async def get_phase1_bridge(
    config: Optional[DorkerConfig] = None,
    owner_user_id: int = 0,
    telegram_chat_id: str = "",
) -> Phase1IntegrationBridge:
    """Get or create Phase 1 integration bridge singleton."""
    global _phase1_bridge
    
    if _phase1_bridge is None:
        if config is None:
            from config_v3 import DorkerConfig
            config = DorkerConfig()
        
        _phase1_bridge = Phase1IntegrationBridge(config, owner_user_id, telegram_chat_id)
        await _phase1_bridge.initialize()
    
    return _phase1_bridge


if __name__ == "__main__":
    print("Phase 1 Integration Bridge v15.0")
    print()
    print("Components:")
    print("  - Playwright browser engine (JS rendering, Cloudflare bypass)")
    print("  - Google Search scraper (stealthy dork searching)")
    print("  - Async task queue (non-blocking operations with priority)")
    print("  - Smart output handler (Telegram 4096-char limit enforcement)")
    print("  - Access control (RBAC, per-user rate limiting)")
    print("  - Proxy rotation manager (IP rotation strategies — disabled by default)")
    print()
    print("Usage:")
    print("  from phase1_integration_bridge import get_phase1_bridge")
    print("  bridge = await get_phase1_bridge(config, owner_id, telegram_id)")
    print("  await bridge.initialize()")
    print("  content = await bridge.fetch_page_cached(url)")
    print("  urls = await bridge.search_google_dork(dork)")
