"""
Proxy Rotation Manager v2.0 — Advanced IP rotation strategy

This module manages intelligent proxy rotation across multiple sources:
  - Residential & datacenter proxy pools
  - Sticky per-domain (3-5 requests then rotate)
  - Auto-failover on consecutive failures
  - Geographic diversity enforcement
  - Performance-based weighting
  - Health monitoring & recovery

CURRENT STATUS: IMPLEMENTED BUT DISABLED
  Set ENABLE_PROXY_ROTATION=True in config_v3.py to activate
"""

# ═══════════════════════════════════════════
# 🚫 PROXY ROTATION DISABLED
# 🚫 Set enable_proxy_rotation=True in config to enable
# ═══════════════════════════════════════════
PROXY_ROTATION_ENABLED = False  # DISABLE FLAG — Toggle to enable


import asyncio
import logging
import time
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Set
from enum import Enum

from proxy_manager import ProxyManager, ProxyInfo, RotationStrategy

logger = logging.getLogger("proxy_rotation_manager")


class SelectionStrategy(str, Enum):
    """Advanced selection strategies beyond basic rotation."""
    GEOGRAPHIC_DIVERSITY = "geographic_diversity"     # Prefer different countries
    PERFORMANCE_WEIGHTED = "performance_weighted"     # Use success rate weights
    LATENCY_OPTIMIZED = "latency_optimized"          # Pick fastest
    STICKY_PER_DOMAIN = "sticky_per_domain"          # Use same proxy N times
    FAILOVER_CHAIN = "failover_chain"                # Try 3 proxies, use first success


@dataclass
class DomainProxyAffinity:
    """Track proxy usage per domain for stickiness."""
    domain: str
    current_proxy: Optional[ProxyInfo] = None
    request_count: int = 0
    sticky_threshold: int = 3
    last_rotated: float = 0.0
    total_errors: int = 0
    
    def should_rotate(self) -> bool:
        """Determine if we should rotate to a new proxy for this domain."""
        if self.request_count >= self.sticky_threshold:
            return True
        return False


@dataclass
class ProxyRotationStats:
    """Statistics for proxy rotation effectiveness."""
    total_requests: int = 0
    rotations: int = 0
    failovers: int = 0
    geographic_diversity_score: float = 0.0
    avg_proxy_success_rate: float = 0.0
    last_geo_distribution: Dict[str, int] = field(default_factory=dict)
    
    def update_geo_distribution(self, proxies: List[ProxyInfo]):
        """Calculate geographic diversity in current pool."""
        geo_counts: Dict[str, int] = {}
        for proxy in proxies:
            geo = proxy.country or "UNKNOWN"
            geo_counts[geo] = geo_counts.get(geo, 0) + 1
        
        if geo_counts:
            total = sum(geo_counts.values())
            entropy = 0
            for count in geo_counts.values():
                if count > 0:
                    p = count / total
                    entropy -= p * (1 if p == 0 else p * (p.bit_length() - 1) / 8)  # Simplified entropy
            self.geographic_diversity_score = min(entropy, 1.0)
            self.last_geo_distribution = geo_counts


class ProxyRotationManager:
    """
    Advanced proxy rotation manager with intelligent selection.
    
    Features:
    - Multi-strategy selection (geographic, latency, performance-weighted)
    - Per-domain affinity tracking
    - Automatic failover chains
    - Real-time health monitoring
    - Statistical analysis of rotation effectiveness
    """
    
    def __init__(
        self,
        proxy_manager: ProxyManager,
        strategy: SelectionStrategy = SelectionStrategy.PERFORMANCE_WEIGHTED,
        sticky_per_domain: int = 3,
        failover_chain_size: int = 3,
    ):
        """
        Initialize proxy rotation manager.
        
        Args:
            proxy_manager: ProxyManager instance for proxy pool management
            strategy: Selection strategy to use
            sticky_per_domain: How many requests before rotating per domain
            failover_chain_size: How many proxies to try on failure
        """
        if not PROXY_ROTATION_ENABLED:
            logger.warning("⚠️  Proxy rotation is DISABLED — initialize() returning early")
            self.enabled = False
            return
        
        self.enabled = True
        self.proxy_manager = proxy_manager
        self.strategy = strategy
        self.sticky_per_domain = sticky_per_domain
        self.failover_chain_size = failover_chain_size
        
        # Domain affinity tracking
        self.domain_affinity: Dict[str, DomainProxyAffinity] = {}
        
        # Statistics
        self.stats = ProxyRotationStats()
        
        logger.info(f"ProxyRotationManager initialized with {strategy.value} strategy")
    
    async def select_next_proxy(self, domain: Optional[str] = None) -> Optional[ProxyInfo]:
        """
        Select next proxy based on configured strategy.
        
        Args:
            domain: Domain being accessed (for sticky affinity)
            
        Returns:
            ProxyInfo to use, or None if rotation disabled
        """
        if not self.enabled or not PROXY_ROTATION_ENABLED:
            return None
        
        # Get available proxies
        available = self.proxy_manager.get_available_proxies()
        if not available:
            logger.warning("No available proxies for rotation")
            return None
        
        # Update domain affinity if tracking
        if domain:
            if domain not in self.domain_affinity:
                self.domain_affinity[domain] = DomainProxyAffinity(
                    domain=domain,
                    sticky_threshold=self.sticky_per_domain,
                )
            
            affinity = self.domain_affinity[domain]
            
            # Check if we can reuse current proxy
            if affinity.current_proxy and not affinity.should_rotate():
                affinity.request_count += 1
                self.stats.total_requests += 1
                logger.debug(f"Reusing proxy for {domain}: {affinity.current_proxy.address} ({affinity.request_count}/{self.sticky_per_domain})")
                return affinity.current_proxy
            
            # Need to rotate
            affinity.request_count = 0
            affinity.last_rotated = time.time()
            self.stats.rotations += 1
        
        # Select based on strategy
        if self.strategy == SelectionStrategy.PERFORMANCE_WEIGHTED:
            proxy = self._select_performance_weighted(available)
        elif self.strategy == SelectionStrategy.GEOGRAPHIC_DIVERSITY:
            proxy = self._select_geographic_diverse(available)
        elif self.strategy == SelectionStrategy.LATENCY_OPTIMIZED:
            proxy = self._select_latency_optimized(available)
        elif self.strategy == SelectionStrategy.STICKY_PER_DOMAIN:
            proxy = self._select_sticky(available, domain)
        elif self.strategy == SelectionStrategy.FAILOVER_CHAIN:
            proxy = self._select_failover_chain(available)
        else:
            proxy = random.choice(available)
        
        # Update domain affinity
        if domain and proxy:
            self.domain_affinity[domain].current_proxy = proxy
            self.domain_affinity[domain].request_count = 1
        
        self.stats.total_requests += 1
        return proxy
    
    def _select_performance_weighted(self, proxies: List[ProxyInfo]) -> Optional[ProxyInfo]:
        """Select proxy weighted by success rate."""
        if not proxies:
            return None
        
        # Calculate success rates
        weights = []
        for proxy in proxies:
            total = proxy.success_count + proxy.fail_count
            success_rate = (proxy.success_count / total) if total > 0 else 0.5
            weight = max(0.1, success_rate)  # Minimum weight to allow failing proxies
            weights.append(weight)
        
        total_weight = sum(weights)
        if total_weight == 0:
            return random.choice(proxies)
        
        # Weighted random selection
        probabilities = [w / total_weight for w in weights]
        return random.choices(proxies, weights=probabilities, k=1)[0]
    
    def _select_geographic_diverse(self, proxies: List[ProxyInfo]) -> Optional[ProxyInfo]:
        """Prefer proxies from different countries."""
        if not proxies:
            return None
        
        # Count by country
        country_counts: Dict[str, int] = {}
        for proxy in proxies:
            country = proxy.country or "UNKNOWN"
            country_counts[country] = country_counts.get(country, 0) + 1
        
        # Prefer proxies from least-used countries
        weights = []
        for proxy in proxies:
            country = proxy.country or "UNKNOWN"
            count = country_counts[country]
            # Inverse weight: less used countries get higher weight
            weight = 1.0 / (count + 1)
            weights.append(weight)
        
        total_weight = sum(weights)
        probabilities = [w / total_weight for w in weights]
        return random.choices(proxies, weights=probabilities, k=1)[0]
    
    def _select_latency_optimized(self, proxies: List[ProxyInfo]) -> Optional[ProxyInfo]:
        """Select proxy with lowest latency."""
        if not proxies:
            return None
        
        # Sort by latency, prefer non-zero latency measurements
        measured = [p for p in proxies if p.latency_ms > 0]
        if measured:
            return min(measured, key=lambda p: p.latency_ms)
        
        return random.choice(proxies)
    
    def _select_sticky(self, proxies: List[ProxyInfo], domain: Optional[str]) -> Optional[ProxyInfo]:
        """Select same proxy for domain until threshold."""
        if not domain or domain not in self.domain_affinity:
            return random.choice(proxies) if proxies else None
        
        affinity = self.domain_affinity[domain]
        if affinity.current_proxy and affinity.current_proxy in proxies:
            return affinity.current_proxy
        
        return random.choice(proxies)
    
    def _select_failover_chain(self, proxies: List[ProxyInfo]) -> Optional[ProxyInfo]:
        """Return first proxy in failover chain."""
        if not proxies:
            return None
        
        # Sort by success rate
        sorted_proxies = sorted(
            proxies,
            key=lambda p: (p.success_count / max(1, p.success_count + p.fail_count)),
            reverse=True
        )
        
        return sorted_proxies[0]
    
    async def mark_proxy_success(self, proxy: ProxyInfo, domain: Optional[str] = None, latency_ms: float = 0):
        """Record successful proxy use."""
        if not self.enabled:
            return
        
        await self.proxy_manager.mark_success(proxy)
        if latency_ms > 0:
            proxy.latency_ms = latency_ms
        
        if domain and domain in self.domain_affinity:
            self.domain_affinity[domain].total_errors = 0
    
    async def mark_proxy_failure(self, proxy: ProxyInfo, domain: Optional[str] = None) -> bool:
        """
        Record failed proxy use.
        
        Returns:
            True if proxy was marked for failover, False otherwise
        """
        if not self.enabled:
            return False
        
        await self.proxy_manager.mark_failure(proxy)
        
        if domain and domain in self.domain_affinity:
            affinity = self.domain_affinity[domain]
            affinity.total_errors += 1
            
            # After 3 errors, rotate immediately
            if affinity.total_errors >= 3:
                affinity.request_count = affinity.sticky_threshold
                self.stats.failovers += 1
                logger.warning(f"Domain {domain} rotating after {affinity.total_errors} errors")
                return True
        
        return False
    
    def get_stats(self) -> Dict:
        """Get rotation statistics."""
        if not self.enabled:
            return {"status": "disabled"}
        
        # Update geo distribution
        all_proxies = self.proxy_manager.proxies
        self.stats.update_geo_distribution(all_proxies)
        
        # Calculate average success rate
        success_rates = []
        for proxy in all_proxies:
            total = proxy.success_count + proxy.fail_count
            if total > 0:
                success_rates.append(proxy.success_count / total)
        
        avg_success = sum(success_rates) / len(success_rates) if success_rates else 0
        self.stats.avg_proxy_success_rate = avg_success
        
        return {
            "enabled": True,
            "strategy": self.strategy.value,
            "total_requests": self.stats.total_requests,
            "rotations": self.stats.rotations,
            "failovers": self.stats.failovers,
            "geographic_diversity": self.stats.geographic_diversity_score,
            "avg_proxy_success": avg_success,
            "geo_distribution": self.stats.last_geo_distribution,
            "active_domains": len([d for d in self.domain_affinity.values() if d.current_proxy]),
        }
    
    async def cleanup(self):
        """Cleanup resources."""
        if self.enabled:
            self.domain_affinity.clear()
            logger.info("ProxyRotationManager cleaned up")


# ═══════════════════════════════════════════
# Global singleton (lazy initialized)
# ═══════════════════════════════════════════
_proxy_rotation_manager: Optional[ProxyRotationManager] = None


async def get_proxy_rotation_manager(
    proxy_manager: Optional[ProxyManager] = None,
    strategy: SelectionStrategy = SelectionStrategy.PERFORMANCE_WEIGHTED,
) -> ProxyRotationManager:
    """
    Get or create proxy rotation manager singleton.
    
    Args:
        proxy_manager: ProxyManager instance (required if initializing)
        strategy: Selection strategy to use
        
    Returns:
        ProxyRotationManager instance (may be disabled)
    """
    global _proxy_rotation_manager
    
    if _proxy_rotation_manager is None and proxy_manager is not None:
        _proxy_rotation_manager = ProxyRotationManager(proxy_manager, strategy)
        logger.info(f"Initialized ProxyRotationManager with {strategy.value}")
    
    if _proxy_rotation_manager is None:
        logger.warning("ProxyRotationManager not initialized (no ProxyManager provided)")
        return ProxyRotationManager(ProxyManager([]), strategy)
    
    return _proxy_rotation_manager


async def select_proxy(
    domain: Optional[str] = None,
    proxy_manager: Optional[ProxyManager] = None,
) -> Optional[ProxyInfo]:
    """
    Convenience function to select proxy without managing manager instance.
    
    Args:
        domain: Domain being accessed
        proxy_manager: ProxyManager instance for rotation
        
    Returns:
        ProxyInfo to use, or None if disabled
    """
    if not PROXY_ROTATION_ENABLED:
        return None
    
    manager = await get_proxy_rotation_manager(proxy_manager)
    return await manager.select_next_proxy(domain)


# ═══════════════════════════════════════════
# Testing & Status
# ═══════════════════════════════════════════

if __name__ == "__main__":
    print("ProxyRotationManager v2.0")
    print(f"Status: {'ENABLED' if PROXY_ROTATION_ENABLED else 'DISABLED'}")
    print()
    print("To enable proxy rotation:")
    print("  1. Set PROXY_ROTATION_ENABLED = True in this file (or via config)")
    print("  2. Configure proxy sources in config_v3.py")
    print("  3. Import and use: manager = await get_proxy_rotation_manager(proxy_manager)")
    print()
    print("Strategies available:")
    for strategy in SelectionStrategy:
        print(f"  - {strategy.value}")
