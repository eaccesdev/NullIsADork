"""
pipeline/utilities.py - Utility functions, caching, and monitoring

Contains:
- URL normalization and fingerprinting
- Response caching layer
- Memory monitoring and cleanup
- Logging configuration
- Global pipeline instance management
"""

import os
import sys
import json
import re
import asyncio
import gc
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from collections import OrderedDict
from functools import lru_cache
import time as _t

from loguru import logger

# Configure logging
logger.remove()
logger.add(
    sys.stderr,
    level="INFO",
    format="<green>{time:HH:mm:ss}</green> | <level>{level:<7}</level> | {message}",
)
logger.add("madydorker.log", rotation="10 MB", retention=3, level="DEBUG")
# Dedicated error log — only WARNING+ with full tracebacks & context
logger.add(
    "madydorker_errors.log",
    rotation="5 MB",
    retention=5,
    level="WARNING",
    format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level:<8} | {name}:{function}:{line} | {message}",
    backtrace=True,
    diagnose=True,
)

# Tracking parameters for normalization
TRACKING_PARAMS = frozenset({
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
    'fbclid', 'gclid', 'gclsrc', 'dclid', 'msclkid', 'twclid',
    'mc_cid', 'mc_eid', '_ga', '_gl', '_gid',
    'ref', 'source', 'referrer', 'affiliate',
    'hsCtaTracking', 'hsa_acc', 'hsa_cam', 'hsa_grp', 'hsa_ad', 'hsa_src',
    'si', 'igshid', 'share', 'feature',
    'yclid', 'ymclid', 'wickedid',
    'spm', 'scm', 'pvid', 'algo_pvid',
    'ICID', 'icid', 'zanpid', 'kenshoo_clickid',
})

# Useless injection parameters
USELESS_INJECTION_PARAMS = frozenset({
    'hl', 'lang', 'language', 'locale', 'l10n', 'i18n',
    'theme', 'template', 'style', 'color', 'size', 'font',
    'display', 'view', 'mode', 'layout', 'columns', 'rows',
    'width', 'height', 'zoom', 'scale', 'quality', 'dpi',
    'output',
    '_', 'timestamp', 't', 'v', 'ver', 'version', 'cache', 'nocache',
    'tab', 'section', 'anchor', 'hash', 'fragment',
    'print', 'pdf', 'embed', 'iframe', 'popup', 'modal', 'ajax',
})


# ===========================================================================
# URL UTILITIES
# ===========================================================================

def _endpoint_fingerprint(url: str) -> str:
    """Structural endpoint fingerprint for cross-cycle dedup.

    Two URLs are the "same endpoint" if they have the same:
      host + path + sorted param names (values ignored)

    This catches cases like:
      /product.php?id=1  vs  /product.php?id=99  → same endpoint
      /search.php?q=foo  vs  /search.php?q=bar   → same endpoint

    Returns a compact string key (not a hash) for fast set membership.
    """
    try:
        parsed = urlparse(url)
        host = parsed.netloc.lower().split(':')[0]
        path = parsed.path.rstrip('/') or '/'
        params = parse_qs(parsed.query, keep_blank_values=True)
        # Strip tracking params, keep only meaningful param names
        pnames = sorted(k for k in params if k.lower() not in TRACKING_PARAMS)
        return f"{host}{path}?{'&'.join(pnames)}"
    except Exception:
        return url


def normalize_url(url: str) -> str:
    """Normalize URL for deduplication — strip tracking params, lowercase host, remove trailing slash."""
    try:
        parsed = urlparse(url)
        host = parsed.netloc.lower()
        path = parsed.path.rstrip('/') or '/'
        params = parse_qs(parsed.query, keep_blank_values=True)
        # Remove tracking/analytics params
        clean = {k: v for k, v in params.items() if k.lower() not in TRACKING_PARAMS}
        # Sort params for consistent ordering
        query = urlencode(clean, doseq=True) if clean else ''
        return urlunparse((parsed.scheme, host, path, '', query, ''))
    except Exception:
        return url


# ===========================================================================
# RESPONSE CACHING LAYER
# ===========================================================================

class _CachedResponse:
    """Lightweight cached HTTP response."""
    __slots__ = ("status", "headers", "body", "url", "ts")

    def __init__(self, status: int, headers: dict, body: str, url: str):
        self.status = status
        self.headers = headers
        self.body = body
        self.url = url
        self.ts = _t.monotonic()


class ResponseCache:
    """URL → CachedResponse LRU cache with TTL expiry.

    Uses OrderedDict for O(1) LRU operations instead of O(n) list.remove().

    Usage:
        cache = ResponseCache(max_entries=5000, ttl=30)
        cached = cache.get(url)
        if cached is None:
            resp = await session.get(url)
            body = await resp.text()
            cache.put(url, resp.status, dict(resp.headers), body)

    Used by process_url() to avoid redundant fetches across pipeline stages.
    """

    def __init__(self, max_entries: int = 5000, ttl: int = 30):
        self._store: OrderedDict[str, _CachedResponse] = OrderedDict()
        self.max_entries = max_entries
        self.ttl = ttl
        self.hits = 0
        self.misses = 0

    def get(self, url: str) -> Optional[_CachedResponse]:
        """Get cached response for URL. Returns None if missing or expired."""
        entry = self._store.get(url)
        if entry is None:
            self.misses += 1
            return None
        if _t.monotonic() - entry.ts > self.ttl:
            # Expired — O(1) delete
            del self._store[url]
            self.misses += 1
            return None
        self.hits += 1
        # Move to end (most recently used) — O(1)
        self._store.move_to_end(url)
        return entry

    def put(self, url: str, status: int, headers: dict, body: str):
        """Cache a response. Evicts LRU entries if at capacity."""
        if url in self._store:
            # Update existing — move to end
            del self._store[url]
        elif len(self._store) >= self.max_entries:
            # Evict oldest (first item) — O(1) via popitem(last=False)
            while self._store and len(self._store) >= self.max_entries:
                self._store.popitem(last=False)

        self._store[url] = _CachedResponse(status, headers, body, url)

    def clear(self):
        """Clear all cached responses."""
        self._store.clear()
        self.hits = 0
        self.misses = 0

    @property
    def size(self) -> int:
        return len(self._store)


# ===========================================================================
# MEMORY MONITORING
# ===========================================================================

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False


class MemoryMonitor:
    """Monitor memory usage and trigger cleanup when thresholds are exceeded."""
    
    def __init__(self, max_rss_mb: int = 768, warn_pct: float = 0.80):
        self.max_rss_mb = max_rss_mb
        self.warn_pct = warn_pct
        self._warned = False
        self._gc_count = 0
    
    @property
    def rss_mb(self) -> float:
        """Current RSS in MB."""
        if not HAS_PSUTIL:
            return 0.0
        try:
            return psutil.Process().memory_info().rss / (1024 * 1024)
        except Exception:
            return 0.0
    
    @property
    def pct(self) -> float:
        """Current RSS as fraction of max_rss_mb."""
        return self.rss_mb / self.max_rss_mb if self.max_rss_mb > 0 else 0.0
    
    def check(self) -> str:
        """Check memory and return status: 'ok', 'warn', or 'critical'.
        
        Checks SYSTEM-wide memory to account for child Chromium processes.
        """
        pct = self.pct
        # Also check system-wide available memory
        if HAS_PSUTIL:
            try:
                sys_mem = psutil.virtual_memory()
                sys_avail_mb = sys_mem.available / (1024 * 1024)
                # Critical if system has less than 1000MB free (OOM imminent)
                if sys_avail_mb < 1000:
                    return "critical"
                # Warn if system has less than 2000MB free 
                if sys_avail_mb < 2000:
                    return "warn"
            except Exception:
                pass
        
        if pct >= 1.0:
            return "critical"
        if pct >= self.warn_pct:
            return "warn"
        return "ok"
    
    def trim_if_needed(self, caches: Optional[dict] = None) -> bool:
        """Trim caches and run GC if memory is high. Returns True if trimmed."""
        status = self.check()
        if status == "ok":
            return False
        
        logger.warning(f"[MEM] {status.upper()}: {self.rss_mb:.0f}MB / {self.max_rss_mb}MB ({self.pct:.0%})")
        
        # Trim provided caches
        if caches:
            for name, cache in caches.items():
                if hasattr(cache, 'clear'):
                    old_size = len(cache) if hasattr(cache, '__len__') else '?'
                    if status == "critical":
                        cache.clear()
                        logger.info(f"[MEM] Cleared cache '{name}' ({old_size} entries)")
                    elif hasattr(cache, '__len__') and len(cache) > 100:
                        # Trim to half for warning level
                        if isinstance(cache, dict):
                            keys = list(cache.keys())
                            for k in keys[:len(keys)//2]:
                                del cache[k]
                        elif isinstance(cache, set):
                            items = list(cache)
                            for i in items[:len(items)//2]:
                                cache.discard(i)
                        logger.info(f"[MEM] Trimmed cache '{name}' from {old_size}")
        
        # Force garbage collection
        collected = gc.collect()
        self._gc_count += 1
        logger.info(f"[MEM] GC #{self._gc_count}: collected {collected} objects, now {self.rss_mb:.0f}MB")
        
        # If critical, also kill orphan browser processes to reclaim system RAM
        if status in ("critical", "warn"):
            self._kill_orphan_browsers()
        
        return True
    
    def _kill_orphan_browsers(self):
        """Kill browser child processes to free system memory."""
        if not HAS_PSUTIL:
            return
        
        try:
            current = psutil.Process()
            killed = 0
            for child in current.children(recursive=True):
                try:
                    cname = child.name().lower()
                    if any(k in cname for k in ("chrome", "chromium", "node", "firefox", "camoufox")):
                        child.kill()
                        killed += 1
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            if killed:
                logger.warning(f"[MEM] Emergency: killed {killed} orphan browser processes to prevent OOM")
        except Exception as e:
            logger.debug(f"[MEM] Browser cleanup error: {e}")
    
    def get_stats(self) -> dict:
        """Get memory statistics."""
        sys_avail_mb = -1
        if HAS_PSUTIL:
            try:
                sys_mem = psutil.virtual_memory()
                sys_avail_mb = round(sys_mem.available / (1024 * 1024), 1)
            except Exception:
                pass
        
        return {
            "rss_mb": round(self.rss_mb, 1),
            "max_rss_mb": self.max_rss_mb,
            "pct": round(self.pct, 3),
            "status": self.check(),
            "gc_count": self._gc_count,
            "sys_avail_mb": sys_avail_mb,
        }


# ===========================================================================
# GLOBAL PIPELINE MANAGEMENT
# ===========================================================================

_global_pipeline = None
_pipeline_lock = asyncio.Lock()


def get_pipeline(config=None):
    """Get or create global pipeline instance."""
    global _global_pipeline
    
    if _global_pipeline is not None:
        return _global_pipeline
    
    # Import here to avoid circular imports
    from pipeline.orchestrator import MadyDorkerPipeline
    from config_v3 import DorkerConfig
    
    if config is None:
        config = DorkerConfig.from_file()
    
    _global_pipeline = MadyDorkerPipeline(config)
    return _global_pipeline


def set_pipeline(pipeline):
    """Set global pipeline instance."""
    global _global_pipeline
    _global_pipeline = pipeline
