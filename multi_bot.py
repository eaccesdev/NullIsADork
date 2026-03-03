"""
MadyDorker — Multi-Bot Coordination via Redis

Allows multiple MadyDorker instances to share work:
  - Shard dork lists across bots
  - Distributed URL dedup (seen URLs shared)
  - Finding aggregation across instances

Purely opt-in — requires Redis connection.  Falls back gracefully
if Redis is unavailable (single-bot mode, no behavior change).

Usage:
    from multi_bot import BotCoordinator

    coord = BotCoordinator(redis_url="redis://localhost:6379/0", bot_id="bot-1")
    await coord.connect()

    # Get this bot's share of dorks
    my_dorks = await coord.claim_dorks(all_dorks, total_bots=3)

    # Check if a URL was already processed by any bot
    if not await coord.is_url_seen(url):
        await coord.mark_url_seen(url)
        # ... process url ...

    # Share a finding across all bots
    await coord.publish_finding(finding_dict)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from typing import Any, Dict, List, Optional, Set

from loguru import logger


class BotCoordinator:
    """
    Redis-backed multi-bot coordination.

    All methods are no-ops if Redis is not connected, ensuring
    zero impact on single-bot deployments.
    """

    # Redis key prefixes
    PREFIX = "madydorker:"
    SEEN_URLS_KEY = PREFIX + "seen_urls"
    DORK_CLAIMS_KEY = PREFIX + "dork_claims"
    FINDINGS_CHANNEL = PREFIX + "findings"
    HEARTBEAT_KEY = PREFIX + "heartbeats"
    LOCK_PREFIX = PREFIX + "lock:"

    def __init__(
        self,
        redis_url: str = "",
        bot_id: str = "",
        ttl_hours: int = 24,
    ):
        self.redis_url = redis_url or os.getenv("REDIS_URL", "")
        self.bot_id = bot_id or os.getenv("BOT_ID", f"bot-{os.getpid()}")
        self.ttl_seconds = ttl_hours * 3600
        self._redis = None
        self._pubsub = None
        self._connected = False
        self._finding_callbacks: list = []

    @property
    def available(self) -> bool:
        return self._connected and self._redis is not None

    # ──── Connection ────

    async def connect(self) -> bool:
        """Connect to Redis.  Returns True if successful, False otherwise."""
        if not self.redis_url:
            logger.debug("[MultiBot] No Redis URL configured — single-bot mode")
            return False
        try:
            import redis.asyncio as aioredis
            self._redis = aioredis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_timeout=5,
                socket_connect_timeout=5,
            )
            await self._redis.ping()
            self._connected = True
            await self._heartbeat()
            logger.info(f"[MultiBot] Connected to Redis as '{self.bot_id}'")
            return True
        except ImportError:
            logger.debug("[MultiBot] redis package not installed — single-bot mode")
            return False
        except Exception as e:
            logger.warning(f"[MultiBot] Redis connection failed: {e} — single-bot mode")
            self._redis = None
            self._connected = False
            return False

    async def disconnect(self) -> None:
        if self._redis:
            try:
                await self._redis.delete(f"{self.HEARTBEAT_KEY}:{self.bot_id}")
                await self._redis.aclose()
            except Exception:
                pass
            self._connected = False
            self._redis = None

    # ──── Heartbeat ────

    async def _heartbeat(self) -> None:
        """Register this bot as alive."""
        if not self.available:
            return
        try:
            data = json.dumps({
                "bot_id": self.bot_id,
                "ts": time.time(),
                "pid": os.getpid(),
            })
            await self._redis.setex(
                f"{self.HEARTBEAT_KEY}:{self.bot_id}",
                300,  # 5-minute TTL
                data,
            )
        except Exception:
            pass

    async def get_active_bots(self) -> List[str]:
        """Return list of bot IDs with active heartbeats."""
        if not self.available:
            return [self.bot_id]
        try:
            keys = []
            async for key in self._redis.scan_iter(f"{self.HEARTBEAT_KEY}:*"):
                keys.append(key.split(":")[-1])
            return keys or [self.bot_id]
        except Exception:
            return [self.bot_id]

    # ──── Dork Sharding ────

    async def claim_dorks(self, all_dorks: List[str], total_bots: int = 0) -> List[str]:
        """
        Shard a dork list across bots.  Each bot gets a deterministic slice
        based on its bot_id hash.  Returns this bot's portion.

        If Redis is unavailable, returns all dorks (single-bot behavior).
        """
        if not self.available:
            return all_dorks

        if total_bots <= 0:
            active = await self.get_active_bots()
            total_bots = max(len(active), 1)

        if total_bots <= 1:
            return all_dorks

        # Deterministic shard index from bot_id
        shard = int(hashlib.md5(self.bot_id.encode()).hexdigest(), 16) % total_bots
        my_dorks = [d for i, d in enumerate(all_dorks) if i % total_bots == shard]

        logger.info(f"[MultiBot] Shard {shard}/{total_bots}: "
                     f"{len(my_dorks)}/{len(all_dorks)} dorks for '{self.bot_id}'")
        return my_dorks

    # ──── URL Dedup ────

    async def is_url_seen(self, url: str) -> bool:
        """Check if any bot has already processed this URL."""
        if not self.available:
            return False  # Let local dedup handle it
        try:
            url_hash = hashlib.sha256(url.encode()).hexdigest()[:16]
            return bool(await self._redis.sismember(self.SEEN_URLS_KEY, url_hash))
        except Exception:
            return False

    async def mark_url_seen(self, url: str) -> None:
        """Mark a URL as processed by this bot."""
        if not self.available:
            return
        try:
            url_hash = hashlib.sha256(url.encode()).hexdigest()[:16]
            await self._redis.sadd(self.SEEN_URLS_KEY, url_hash)
            # Keep the set bounded — expire after TTL
            await self._redis.expire(self.SEEN_URLS_KEY, self.ttl_seconds)
        except Exception:
            pass

    async def mark_urls_seen_bulk(self, urls: List[str]) -> None:
        """Batch mark URLs as seen."""
        if not self.available or not urls:
            return
        try:
            hashes = [hashlib.sha256(u.encode()).hexdigest()[:16] for u in urls]
            await self._redis.sadd(self.SEEN_URLS_KEY, *hashes)
            await self._redis.expire(self.SEEN_URLS_KEY, self.ttl_seconds)
        except Exception:
            pass

    # ──── Finding Pub/Sub ────

    async def publish_finding(self, finding: Dict[str, Any]) -> None:
        """Publish a finding to all bots via Redis pub/sub."""
        if not self.available:
            return
        try:
            finding["_bot_id"] = self.bot_id
            finding["_ts"] = time.time()
            await self._redis.publish(self.FINDINGS_CHANNEL, json.dumps(finding, default=str))
        except Exception:
            pass

    async def subscribe_findings(self, callback) -> None:
        """Subscribe to findings from other bots.  callback(finding_dict) is called for each."""
        if not self.available:
            return
        self._finding_callbacks.append(callback)
        if self._pubsub is None:
            self._pubsub = self._redis.pubsub()
            await self._pubsub.subscribe(self.FINDINGS_CHANNEL)
            asyncio.create_task(self._listen_findings())

    async def _listen_findings(self) -> None:
        """Background listener for finding pub/sub."""
        try:
            async for msg in self._pubsub.listen():
                if msg["type"] != "message":
                    continue
                try:
                    data = json.loads(msg["data"])
                    if data.get("_bot_id") == self.bot_id:
                        continue  # Skip own findings
                    for cb in self._finding_callbacks:
                        try:
                            await cb(data)
                        except Exception:
                            pass
                except json.JSONDecodeError:
                    pass
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.debug(f"[MultiBot] Pub/sub listener error: {e}")

    # ──── Distributed Lock ────

    async def acquire_lock(self, resource: str, ttl: int = 60) -> bool:
        """Simple Redis-based distributed lock."""
        if not self.available:
            return True  # Always succeed in single-bot mode
        try:
            key = f"{self.LOCK_PREFIX}{resource}"
            return bool(await self._redis.set(key, self.bot_id, nx=True, ex=ttl))
        except Exception:
            return True

    async def release_lock(self, resource: str) -> None:
        if not self.available:
            return
        try:
            key = f"{self.LOCK_PREFIX}{resource}"
            # Atomic check-and-delete via Lua script
            _script = "if redis.call('get',KEYS[1])==ARGV[1] then return redis.call('del',KEYS[1]) else return 0 end"
            await self._redis.eval(_script, 1, key, self.bot_id)
        except Exception:
            pass

    # ──── Stats ────

    async def global_stats(self) -> Dict[str, Any]:
        """Return aggregated stats across all bots."""
        if not self.available:
            return {"mode": "single-bot"}
        try:
            bots = await self.get_active_bots()
            seen_count = await self._redis.scard(self.SEEN_URLS_KEY)
            return {
                "mode": "multi-bot",
                "active_bots": len(bots),
                "bot_ids": bots,
                "shared_urls_seen": seen_count,
                "this_bot": self.bot_id,
            }
        except Exception:
            return {"mode": "multi-bot", "error": "stats unavailable"}
