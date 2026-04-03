"""
Rate Limiter & User-Agent Rotation for Anti-Detection

Replaces proxy rotation with adaptive rate-limiting and user-agent rotation.
- Implements exponential backoff on 429 (Too Many Requests) and 503 (Service Unavailable)
- Rotates user-agents to avoid fingerprinting
- Caches delay state per domain to avoid redundant resets
"""

import asyncio
import random
import time
from typing import Dict, Optional
from datetime import datetime, timedelta
from functools import wraps
from loguru import logger

# Comprehensive user-agent set covering modern browsers + headless clients
USER_AGENTS = [
    # Chrome Desktop
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    
    # Firefox Desktop
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    
    # Edge Desktop
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
    
    # Safari Desktop
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    
    # Chrome Mobile
    "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    
    # Headless clients
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/125.0.0.0 Safari/537.36",
]


class RateLimiter:
    """Adaptive rate limiter with per-domain backoff tracking."""
    
    def __init__(self, base_delay: float = 2.0, backoff_multiplier: float = 1.5, max_delay: float = 60.0):
        """
        Initialize rate limiter.
        
        Args:
            base_delay: Base delay between requests (seconds)
            backoff_multiplier: Multiplier for exponential backoff
            max_delay: Maximum delay cap (prevents infinite backoff)
        """
        self.base_delay = base_delay
        self.backoff_multiplier = backoff_multiplier
        self.max_delay = max_delay
        
        # Track per-domain state: {domain: {"delay": float, "until": datetime, "backoff_level": int}}
        self._domain_state: Dict[str, Dict] = {}
        
        # Last request time for global rate limiting
        self._last_request_time = 0.0
        
        logger.info(
            f"[RateLimiter] Initialized: base_delay={base_delay}s, "
            f"backoff_multiplier={backoff_multiplier}x, max_delay={max_delay}s"
        )
    
    async def wait(self, domain: str = "global"):
        """
        Sleep appropriate time before making next request.
        
        Args:
            domain: Domain to rate-limit (for per-domain tracking)
        """
        delay = self._calculate_delay(domain)
        
        if delay > 0.1:  # Only log significant delays
            logger.debug(f"[RateLimiter] Waiting {delay:.1f}s for {domain}")
        
        await asyncio.sleep(delay)
    
    def _calculate_delay(self, domain: str) -> float:
        """Calculate appropriate delay based on domain state."""
        now = datetime.now()
        
        # Clean up expired domain states
        if domain in self._domain_state:
            state = self._domain_state[domain]
            if state.get("until") and now < state["until"]:
                # Still in backoff period
                remaining = (state["until"] - now).total_seconds()
                return max(0, remaining)
            elif state.get("until") and now >= state["until"]:
                # Backoff expired, start decay
                state["backoff_level"] = max(0, state["backoff_level"] - 1)
                state["until"] = None
                del self._domain_state[domain]  # Reset state
        
        # Return base delay
        return self.base_delay
    
    def on_429(self, domain: str):
        """Handle 429 (Too Many Requests) response."""
        self._increase_backoff(domain, "429 Too Many Requests")
    
    def on_503(self, domain: str):
        """Handle 503 (Service Unavailable) response."""
        self._increase_backoff(domain, "503 Service Unavailable")
    
    def _increase_backoff(self, domain: str, reason: str):
        """Increase backoff delay for a domain."""
        if domain not in self._domain_state:
            self._domain_state[domain] = {"backoff_level": 1, "until": None}
        
        state = self._domain_state[domain]
        state["backoff_level"] += 1
        
        # Calculate new delay: base_delay * (multiplier ^ backoff_level)
        delay = min(
            self.base_delay * (self.backoff_multiplier ** state["backoff_level"]),
            self.max_delay
        )
        
        state["until"] = datetime.now() + timedelta(seconds=delay)
        
        logger.warning(
            f"[RateLimiter] {reason} from {domain} | "
            f"Backoff level: {state['backoff_level']} | "
            f"Next request in {delay:.1f}s"
        )
    
    def get_random_user_agent(self) -> str:
        """Get random user-agent from pool."""
        return random.choice(USER_AGENTS)


class RateLimiterMiddleware:
    """Async context manager for rate limiting with automatic user-agent injection."""
    
    def __init__(self, limiter: RateLimiter, domain: str = "global", inject_ua: bool = True):
        """
        Initialize middleware.
        
        Args:
            limiter: RateLimiter instance
            domain: Domain to rate-limit
            inject_ua: Whether to return random user-agent
        """
        self.limiter = limiter
        self.domain = domain
        self.inject_ua = inject_ua
        self.user_agent = None
    
    async def __aenter__(self):
        """Wait before request, return headers dict with user-agent."""
        await self.limiter.wait(self.domain)
        
        headers = {}
        if self.inject_ua:
            self.user_agent = self.limiter.get_random_user_agent()
            headers["User-Agent"] = self.user_agent
        
        return headers
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Handle response codes to adjust backoff if needed."""
        # This will be called after the request, but we can't access response here
        # The caller should manually call limiter.on_429() or limiter.on_503()
        return False


# Global instance
_global_limiter: Optional[RateLimiter] = None


def get_rate_limiter(config=None) -> RateLimiter:
    """Get or create global rate limiter instance."""
    global _global_limiter
    
    if _global_limiter is None:
        if config:
            _global_limiter = RateLimiter(
                base_delay=getattr(config, 'rate_limit_delay_base', 2.0),
                backoff_multiplier=getattr(config, 'rate_limit_backoff_multiplier', 1.5),
                max_delay=getattr(config, 'rate_limit_max_delay', 60.0),
            )
        else:
            _global_limiter = RateLimiter()
    
    return _global_limiter


def rate_limited(domain: str = "global", inject_ua: bool = True):
    """Decorator for rate-limiting async functions."""
    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            limiter = get_rate_limiter()
            async with RateLimiterMiddleware(limiter, domain, inject_ua) as headers:
                # Inject headers into kwargs if function accepts them
                if 'headers' not in kwargs:
                    kwargs['headers'] = headers
                else:
                    kwargs['headers'].update(headers)
                
                return await func(*args, **kwargs)
        return wrapper
    return decorator
