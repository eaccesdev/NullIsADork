"""
Session Management and Cleanup for MadyDorker v7.1

CRITICAL FIX #5: Centralized management of aiohttp.ClientSession instances
with guaranteed cleanup via async context managers.

Problem: Current code has 40+ fragmented session.close() calls scattered across
engines.py, often missing error paths leading to resource leaks.

Solution: SessionPool provides:
- Singleton pattern for shared session per proxy/config
- Async context manager for automatic cleanup
- Connection pooling and reuse
- Timeout management
- Automatic session recreation on failure
"""

import asyncio
import aiohttp
import time
from typing import Optional, Dict, Any
from loguru import logger
from functools import wraps
import signal
import os


class SessionPool:
    """
    Centralized pool of aiohttp.ClientSession instances.
    
    Manages session lifecycle with guaranteed cleanup via async context managers.
    Prevents resource leaks by ensuring all sessions are properly closed.
    
    Features:
    - Singleton pattern per unique proxy/config combination
    - Connection pooling and reuse
    - Automatic retry on session failure
    - Graceful shutdown with timeout
    - Memory-efficient session reuse
    """
    
    _instances: Dict[str, 'SessionPool'] = {}
    _lock: Optional[asyncio.Lock] = None  # Lazily initialized inside running loop
    # v10h: TTL for idle session eviction (seconds).  Sessions not used for
    # longer than this are eligible for automatic cleanup.
    DEFAULT_TTL: float = 1800.0  # 30 minutes

    @classmethod
    def _get_lock(cls) -> asyncio.Lock:
        """Get or create the class lock (lazy init inside running event loop)."""
        if cls._lock is None:
            cls._lock = asyncio.Lock()
        return cls._lock
    
    def __init__(self, 
                 proxy: Optional[str] = None,
                 timeout: int = 30,
                 connector_limit: int = 1000,
                 connector_limit_per_host: int = 8,
                 ttl: float = 0):
        """
        Initialize session pool.
        
        Args:
            proxy: Optional proxy URL (http://proxy:port or socks5://proxy:port)
            timeout: Request timeout in seconds
            connector_limit: Total connection limit (1000 — supports 418 engines × 40 batch)
            connector_limit_per_host: Per-host limit (8 — spread load, avoid hammering single engine)
        """
        self.proxy = proxy
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.connector_limit = connector_limit
        self.connector_limit_per_host = connector_limit_per_host
        self.ttl = ttl or self.DEFAULT_TTL
        
        # Session management
        self._session: Optional[aiohttp.ClientSession] = None
        self._closed = False
        self._session_lock = asyncio.Lock()
        
        # v10h: Lifecycle timestamps
        self._created_at: float = time.monotonic()
        self._last_used_at: float = self._created_at
        
        # Stats
        self.requests_made = 0
        self.request_errors = 0
        self._session_recreations = 0
        
        logger.info(
            f"[SessionPool] Created (proxy={proxy or 'none'}, "
            f"timeout={timeout}s, limit={connector_limit})"
        )
    
    @classmethod
    async def get_pool(cls, proxy: Optional[str] = None) -> 'SessionPool':
        """
        Get or create singleton pool for given proxy.
        
        Also evicts any stale pools whose TTL has expired.
        
        Args:
            proxy: Optional proxy URL
            
        Returns:
            SessionPool instance (cached)
        """
        pool_key = proxy or "default"
        
        # v10h: Opportunistic TTL eviction on every lookup
        await cls._evict_stale_pools()
        
        if pool_key not in cls._instances:
            async with cls._get_lock():
                # Double-check after acquiring lock
                if pool_key not in cls._instances:
                    cls._instances[pool_key] = cls(proxy=proxy)
        
        pool = cls._instances[pool_key]
        pool._last_used_at = time.monotonic()
        return pool

    @classmethod
    async def _evict_stale_pools(cls):
        """v10h: Close and remove pools that have been idle longer than their TTL."""
        now = time.monotonic()
        stale_keys = [
            key for key, pool in cls._instances.items()
            if (now - pool._last_used_at) > pool.ttl and not pool._closed
        ]
        for key in stale_keys:
            pool = cls._instances.pop(key, None)
            if pool:
                logger.info(
                    f"[SessionPool] Evicting stale pool '{key}' "
                    f"(idle {now - pool._last_used_at:.0f}s > TTL {pool.ttl:.0f}s, "
                    f"reqs={pool.requests_made})"
                )
                await pool.close()
    
    async def get_session(self) -> aiohttp.ClientSession:
        """
        Get or create the session for this pool.
        
        Returns:
            aiohttp.ClientSession instance (reused)
        
        Raises:
            RuntimeError: If the pool has been closed.
        """
        if self._closed:
            raise RuntimeError("Session pool is closed")
        async with self._session_lock:
            if self._session is None or self._session.closed:
                await self._create_session()
            
            return self._session
    
    async def _create_session(self):
        """Create new session with proper connector configuration."""
        try:
            # Create connector with connection limits
            connector = aiohttp.TCPConnector(
                limit=self.connector_limit,
                limit_per_host=self.connector_limit_per_host,
                ttl_dns_cache=600,  # 10 minute DNS cache — reduce lookup overhead
                enable_cleanup_closed=True,  # Auto-cleanup closed connections
                force_close=False,  # Reuse keep-alive connections
            )
            
            # Create session
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=self.timeout,
                trust_env=True,  # Respect proxy env vars
            )
            
            self._session_recreations += 1
            logger.debug(
                f"[SessionPool] Session created (recreations={self._session_recreations})"
            )
            
        except Exception as e:
            logger.error(f"[SessionPool] Failed to create session: {e}")
            self._session = None
            raise
    
    async def close(self):
        """
        Close the session and clean up resources.
        
        Safe to call multiple times.
        """
        if self._closed:
            return
        
        async with self._session_lock:
            if self._session and not self._session.closed:
                try:
                    await self._session.close()
                    # Give pending requests time to finish
                    await asyncio.sleep(0.25)
                except Exception as e:
                    logger.debug(f"[SessionPool] Error closing session: {e}")
            
            self._session = None
            self._closed = True
            logger.debug(
                f"[SessionPool] Closed (requests={self.requests_made}, "
                f"errors={self.request_errors})"
            )
    
    async def request(self,
                     method: str,
                     url: str,
                     **kwargs) -> aiohttp.ClientResponse:
        """
        Make HTTP request using pooled session.
        
        Args:
            method: HTTP method (GET, POST, etc.)
            url: Request URL
            **kwargs: Additional arguments to pass to session.request()
            
        Returns:
            aiohttp.ClientResponse
            
        Raises:
            Exception if request fails
        """
        if self._closed:
            raise RuntimeError("Session pool is closed")
        
        session = await self.get_session()
        self.requests_made += 1
        self._last_used_at = time.monotonic()
        
        try:
            if self.proxy and 'proxy' not in kwargs:
                kwargs['proxy'] = self.proxy
            
            response = await session.request(method, url, **kwargs)
            return response
            
        except Exception as e:
            self.request_errors += 1
            logger.error(f"[SessionPool] Request error ({method} {url}): {e}")
            raise
    
    async def __aenter__(self):
        """Enter async context."""
        await self.get_session()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Exit async context - close session."""
        if exc_type:
            logger.warning(
                f"[SessionPool] Exiting context due to {exc_type.__name__}: {exc_val}"
            )
        
        await self.close()
        return False


class SharedSessionContext:
    """
    Async context manager for using a shared session.
    
    Usage:
        async with SharedSessionContext(proxy="http://proxy:8080") as session:
            response = await session.get("https://example.com")
    """
    
    def __init__(self, proxy: Optional[str] = None):
        """Initialize with optional proxy."""
        self.proxy = proxy
        self.pool: Optional[SessionPool] = None
        self.session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self):
        """Get session and enter context."""
        try:
            self.pool = await SessionPool.get_pool(self.proxy)
            self.session = await self.pool.get_session()
            return self.session
        except Exception as e:
            logger.error(f"[SharedSessionContext] Failed to enter: {e}")
            raise
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Exit context (note: doesn't close session - pool reuses it)."""
        if exc_type:
            logger.debug(
                f"[SharedSessionContext] Exiting with {exc_type.__name__}: {exc_val}"
            )
        
        # Don't close the session - the pool manages it
        # This allows session reuse across calls
        return False


class IsolatedSessionContext:
    """
    Async context manager for a session isolated to a single use.
    
    This creates a new session just for this context and closes it on exit.
    Use when you need a fresh session (e.g., different User-Agent).
    
    Usage:
        async with IsolatedSessionContext(timeout=10) as session:
            response = await session.get("https://example.com")
            # Session automatically closed on exit
    """
    
    def __init__(self,
                 timeout: int = 30,
                 proxy: Optional[str] = None,
                 connector_limit: int = 50):
        """Initialize isolated session."""
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.proxy = proxy
        self.connector_limit = connector_limit
        self.session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self):
        """Create and enter isolated session."""
        try:
            connector = aiohttp.TCPConnector(
                limit=self.connector_limit,
                limit_per_host=10,
                ttl_dns_cache=300,
                enable_cleanup_closed=True,
            )
            
            self.session = aiohttp.ClientSession(
                connector=connector,
                timeout=self.timeout,
                trust_env=True,
            )
            
            if self.proxy:
                # Proxy will be passed per-request if needed
                pass
            
            return self.session
            
        except Exception as e:
            logger.error(f"[IsolatedSessionContext] Failed to create session: {e}")
            if self.session:
                await self.session.close()
            raise
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Close isolated session."""
        if exc_type:
            logger.warning(
                f"[IsolatedSessionContext] Exiting due to {exc_type.__name__}: {exc_val}"
            )
        
        if self.session and not self.session.closed:
            try:
                await self.session.close()
                await asyncio.sleep(0.1)
            except Exception as e:
                logger.debug(f"[IsolatedSessionContext] Close error: {e}")
        
        self.session = None
        return False


async def cleanup_all_pools():
    """
    Close all singleton session pools.
    
    Call this at application shutdown.
    """
    logger.info("[SessionPool] Cleaning up all pools...")
    
    tasks = [
        pool.close()
        for pool in SessionPool._instances.values()
    ]
    

    results = []
    if tasks:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"[SessionPool] Cleanup error for pool {i}: {result}")
    
    SessionPool._instances.clear()
    logger.info(f"[SessionPool] Cleaned up {len(results)} pools")


# ============================================================================
# Unit Tests
# ============================================================================

if __name__ == '__main__':
    import sys
    
    async def test_session_pool():
        """Test SessionPool functionality."""
        print("\n" + "="*70)
        print("CRITICAL FIX #5: Session Cleanup - Unit Tests")
        print("="*70 + "\n")
        
        try:
            # Test 1: Create pool
            print("Test 1: SessionPool creation...")
            pool = await SessionPool.get_pool()
            assert pool is not None, "Pool should be created"
            print("  ✓ Pool created successfully")
            
            # Test 2: Singleton pattern
            print("Test 2: Singleton pattern...")
            pool2 = await SessionPool.get_pool()
            assert pool2 is pool, "Should return same pool instance"
            print("  ✓ Singleton pattern works")
            
            # Test 3: Get session
            print("Test 3: Get session...")
            session = await pool.get_session()
            assert session is not None and isinstance(session, aiohttp.ClientSession)
            assert not session.closed, "Session should be open"
            print("  ✓ Session obtained successfully")
            
            # Test 4: Async context manager
            print("Test 4: SharedSessionContext...")
            async with SharedSessionContext() as sess:
                assert isinstance(sess, aiohttp.ClientSession)
                assert not sess.closed
            print("  ✓ SharedSessionContext works")
            
            # Test 5: Isolated context
            print("Test 5: IsolatedSessionContext...")
            async with IsolatedSessionContext(timeout=5) as sess:
                assert isinstance(sess, aiohttp.ClientSession)
                assert not sess.closed
            print("  ✓ IsolatedSessionContext works")
            
            # Test 6: Cleanup all
            print("Test 6: Cleanup all pools...")
            await cleanup_all_pools()
            assert len(SessionPool._instances) == 0
            print("  ✓ All pools cleaned up")
            
            print("\n" + "="*70)
            print("✓ ALL SESSION CLEANUP TESTS PASSED")
            print("="*70 + "\n")
            return True
            
        except AssertionError as e:
            print(f"\n✗ TEST FAILED: {e}\n")
            return False
        except Exception as e:
            print(f"\n✗ ERROR: {e}\n")
            import traceback
            traceback.print_exc()
            return False
    
    success = asyncio.run(test_session_pool())
    sys.exit(0 if success else 1)
