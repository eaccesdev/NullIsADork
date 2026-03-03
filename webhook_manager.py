"""
MadyDorker — Webhook Manager

Full lifecycle management for Discord/Slack webhook notifications.
Persists webhook configurations to a JSON file and provides
add/remove/list/test operations.

Builds on the existing WebhookNotifier in reporter.py without modifying it.

Usage:
    from webhook_manager import WebhookManager

    mgr = WebhookManager()
    wh_id = mgr.add("discord", "https://discord.com/api/webhooks/...")
    await mgr.test(wh_id)
    await mgr.notify_all(finding_type="sqli", message="New SQLi found...")
    mgr.remove(wh_id)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from loguru import logger

try:
    import aiohttp
    HAS_AIOHTTP = True
except ImportError:
    HAS_AIOHTTP = False


# ──── Data Models ────

@dataclass
class WebhookConfig:
    """A single webhook endpoint configuration."""
    id: str                         # Short hash ID
    platform: str                   # "discord" or "slack"
    url: str                        # Webhook URL
    label: str = ""                 # User-friendly label
    enabled: bool = True
    created_at: float = 0.0
    last_sent: float = 0.0
    send_count: int = 0
    last_error: str = ""
    # Filtering
    min_severity: str = "medium"    # Only send findings >= this severity
    finding_types: List[str] = field(default_factory=list)  # Empty = all types

    def __post_init__(self):
        if not self.created_at:
            self.created_at = time.time()


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class WebhookManager:
    """
    Manages webhook endpoints with persistence and delivery.

    Stores configuration in a JSON file.  Provides async delivery to
    Discord and Slack with retry logic.
    """

    def __init__(self, filepath: str = "webhook_config.json"):
        self.filepath = Path(filepath)
        self._webhooks: Dict[str, WebhookConfig] = {}
        self._load()

    # ──── Persistence ────

    def _load(self):
        if self.filepath.exists():
            try:
                data = json.loads(self.filepath.read_text())
                for wh_id, entry in data.items():
                    # Handle finding_types being stored as list
                    self._webhooks[wh_id] = WebhookConfig(**entry)
                logger.debug(f"[Webhooks] Loaded {len(self._webhooks)} webhooks")
            except Exception as e:
                logger.error(f"[Webhooks] Failed to load config: {e}")

    def _save(self):
        try:
            self.filepath.write_text(
                json.dumps(
                    {wid: asdict(wh) for wid, wh in self._webhooks.items()},
                    indent=2,
                )
            )
        except Exception as e:
            logger.error(f"[Webhooks] Failed to save config: {e}")

    # ──── CRUD ────

    def add(self, platform: str, url: str, label: str = "",
            min_severity: str = "medium",
            finding_types: Optional[List[str]] = None) -> str:
        """Add a webhook. Returns the generated ID."""
        platform = platform.lower()
        if platform not in ("discord", "slack"):
            raise ValueError(f"Unsupported platform: {platform}")

        if not url.startswith("http"):
            raise ValueError("Webhook URL must start with http:// or https://")

        wh_id = hashlib.sha256(f"{platform}:{url}".encode()).hexdigest()[:12]

        self._webhooks[wh_id] = WebhookConfig(
            id=wh_id,
            platform=platform,
            url=url,
            label=label or f"{platform}-{wh_id[:6]}",
            min_severity=min_severity,
            finding_types=finding_types or [],
        )
        self._save()
        logger.info(f"[Webhooks] Added {platform} webhook: {wh_id}")
        return wh_id

    def remove(self, wh_id: str) -> bool:
        """Remove a webhook by ID. Returns True if found."""
        if wh_id in self._webhooks:
            del self._webhooks[wh_id]
            self._save()
            logger.info(f"[Webhooks] Removed webhook: {wh_id}")
            return True
        return False

    def get(self, wh_id: str) -> Optional[WebhookConfig]:
        return self._webhooks.get(wh_id)

    def list_all(self) -> List[WebhookConfig]:
        return list(self._webhooks.values())

    def toggle(self, wh_id: str) -> Optional[bool]:
        """Toggle a webhook's enabled state. Returns new state or None if not found."""
        wh = self._webhooks.get(wh_id)
        if wh:
            wh.enabled = not wh.enabled
            self._save()
            return wh.enabled
        return None

    # ──── Delivery ────

    async def send(self, wh_id: str, message: str, severity: str = "medium") -> bool:
        """Send a message to a specific webhook."""
        wh = self._webhooks.get(wh_id)
        if not wh or not wh.enabled:
            return False
        return await self._deliver(wh, message)

    async def test(self, wh_id: str) -> bool:
        """Send a test message to verify webhook connectivity."""
        wh = self._webhooks.get(wh_id)
        if not wh:
            return False
        msg = "🌸 MadyDorker Webhook Test — Connection verified!"
        return await self._deliver(wh, msg)

    async def notify_all(
        self,
        message: str,
        finding_type: str = "",
        severity: str = "medium",
    ) -> int:
        """
        Send a finding notification to all matching webhooks.
        Returns count of successful deliveries.
        """
        sev_rank = SEVERITY_ORDER.get(severity.lower(), 2)
        sent = 0

        for wh in self._webhooks.values():
            if not wh.enabled:
                continue
            # Severity filter
            min_rank = SEVERITY_ORDER.get(wh.min_severity.lower(), 2)
            if sev_rank < min_rank:
                continue
            # Type filter
            if wh.finding_types and finding_type and finding_type not in wh.finding_types:
                continue
            if await self._deliver(wh, message):
                sent += 1

        return sent

    async def _deliver(self, wh: WebhookConfig, message: str) -> bool:
        """Deliver a message to a webhook endpoint with retry."""
        if not HAS_AIOHTTP:
            logger.warning("[Webhooks] aiohttp not available — skipping delivery")
            return False

        payload = self._build_payload(wh.platform, message)

        async with aiohttp.ClientSession() as session:
            for attempt in range(3):
                try:
                    async with session.post(
                        wh.url,
                        json=payload,
                        timeout=aiohttp.ClientTimeout(total=10),
                    ) as resp:
                        if resp.status in (200, 204):
                            wh.last_sent = time.time()
                            wh.send_count += 1
                            wh.last_error = ""
                            self._save()
                            return True
                        elif resp.status == 429:
                            try:
                                body = await resp.json(content_type=None)
                                retry_after = body.get("retry_after", 5)
                            except Exception:
                                retry_after = 5
                            await asyncio.sleep(retry_after)
                            continue
                        else:
                            body_text = await resp.text()
                            wh.last_error = f"HTTP {resp.status}: {body_text[:100]}"
                            logger.warning(
                                f"[Webhooks] {wh.platform} {wh.id[:8]} "
                                f"returned {resp.status}: {body_text[:80]}"
                            )
                except Exception as e:
                    wh.last_error = str(e)[:200]
                    if attempt < 2:
                        await asyncio.sleep(2 ** attempt)

        self._save()
        return False

    @staticmethod
    def _build_payload(platform: str, message: str) -> Dict[str, Any]:
        """Build platform-specific payload."""
        if platform == "discord":
            # Strip HTML tags for Discord
            clean = re.sub(r'<[^>]+>', '', message)
            return {
                "content": clean[:2000],
                "username": "MadyDorker",
                "avatar_url": "https://em-content.zobj.net/source/twitter/53/cherry-blossom_1f338.png",
            }
        elif platform == "slack":
            # Convert HTML bold to Slack bold
            clean = re.sub(r'<b>(.*?)</b>', r'*\1*', message)
            clean = re.sub(r'<code>(.*?)</code>', r'`\1`', clean)
            clean = re.sub(r'<[^>]+>', '', clean)
            return {
                "text": clean[:3000],
                "username": "MadyDorker",
                "icon_emoji": ":cherry_blossom:",
            }
        return {"text": message}

    # ──── Telegram Helpers ────

    def status_text(self) -> str:
        """Return formatted webhook status for Telegram."""
        if not self._webhooks:
            return "🔔 No webhooks configured.\n\nUse <code>/webhooks add discord &lt;url&gt;</code> to add one."

        lines = ["🔔 <b>Webhook Endpoints</b>\n"]
        for wh in self._webhooks.values():
            status = "🟢" if wh.enabled else "🔴"
            platform = wh.platform.upper()
            lines.append(
                f"{status} <code>{wh.id[:8]}</code> — {platform} "
                f"({wh.label})"
            )
            if wh.last_sent:
                age = int(time.time() - wh.last_sent)
                if age < 3600:
                    lines.append(f"    Last sent: {age // 60}m ago · {wh.send_count} total")
                else:
                    lines.append(f"    Last sent: {age // 3600}h ago · {wh.send_count} total")
            if wh.last_error:
                lines.append(f"    ⚠️ Last error: {wh.last_error[:60]}")

        return "\n".join(lines)
