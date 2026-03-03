"""
SkyBin Auto-Feed Integration

Posts MadyDorker findings (secrets, cards, credentials, SQLi dumps)
to SkyBin dashboard at missnull.me as formatted pastes.

Each finding is posted once (dedup via content hash in SkyBin).
Runs async, non-blocking — failures are logged but never crash the scanner.
"""

import asyncio
import json
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from loguru import logger

try:
    import aiohttp
except ImportError:
    aiohttp = None  # type: ignore


# ═══════════════════════════════════════════════════════
#  Configuration
# ═══════════════════════════════════════════════════════

@dataclass
class SkyBinFeederConfig:
    """SkyBin feed configuration."""
    enabled: bool = True
    # URL to the SkyBin API (internal — goes through localhost on server)
    api_url: str = "http://127.0.0.1:8082"
    # Batch interval: accumulate findings for N seconds before posting
    batch_interval: float = 10.0
    # Maximum batch size before force-flush
    max_batch_size: int = 25
    # Timeout for HTTP requests (seconds)
    timeout: int = 15
    # Category filters — which finding types to post
    post_secrets: bool = True
    post_cards: bool = True
    post_credentials: bool = True
    post_sqli_dumps: bool = True
    post_vulnerabilities: bool = True
    # Masking
    mask_card_numbers: bool = True   # Show only last 4 of PAN
    mask_credentials: bool = True    # Partial mask passwords


# ═══════════════════════════════════════════════════════
#  SkyBin Feeder
# ═══════════════════════════════════════════════════════

class SkyBinFeeder:
    """Async feeder that posts MadyDorker findings to SkyBin.

    Usage:
        feeder = SkyBinFeeder(config)
        await feeder.start()

        # From scanner pipeline:
        await feeder.post_secret(url, secret_type, value, category)
        await feeder.post_card(url, card_dict)
        await feeder.post_credential(url, cred_dict)

        # On shutdown:
        await feeder.stop()
    """

    def __init__(self, config: Optional[SkyBinFeederConfig] = None):
        self.config = config or SkyBinFeederConfig()
        self._queue: asyncio.Queue = asyncio.Queue()
        self._session: Optional[aiohttp.ClientSession] = None
        self._worker_task: Optional[asyncio.Task] = None
        self._running = False
        self._stats = {
            "posted": 0,
            "failed": 0,
            "deduped": 0,
            "batches": 0,
        }
        self._posted_hashes: set = set()  # local dedup (supplements SkyBin hash)

    # ─── Lifecycle ────────────────────────────────────

    async def start(self):
        """Start the background batch poster."""
        if not self.config.enabled:
            logger.info("[SkyBin] Feeder disabled in config")
            return
        if aiohttp is None:
            logger.warning("[SkyBin] aiohttp not installed — feeder disabled")
            return
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.config.timeout)
        )
        self._running = True
        self._worker_task = asyncio.create_task(self._batch_worker())
        logger.info(f"[SkyBin] Feeder started → {self.config.api_url}")

    async def stop(self):
        """Flush remaining items and shut down."""
        self._running = False
        if self._worker_task:
            # Flush anything remaining
            await self._flush_batch()
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
        if self._session and not self._session.closed:
            await self._session.close()
        logger.info(
            f"[SkyBin] Feeder stopped — posted={self._stats['posted']} "
            f"failed={self._stats['failed']} deduped={self._stats['deduped']}"
        )

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    # ─── Public Feed Methods ──────────────────────────

    async def post_secret(
        self,
        url: str,
        secret_type: str,
        value: str,
        category: str = "",
        key_name: str = "",
        confidence: float = 0.0,
        is_live: Optional[bool] = None,
    ):
        """Queue a secret finding for posting to SkyBin."""
        if not self.config.enabled or not self.config.post_secrets:
            return

        live_tag = ""
        if is_live is True:
            live_tag = " [LIVE ✓]"
        elif is_live is False:
            live_tag = " [DEAD ✗]"

        title = f"🔐 {secret_type}{live_tag}"
        content = self._format_secret(url, secret_type, value, category,
                                       key_name, confidence, is_live)
        await self._enqueue(title, content, f"secret:{secret_type}:{value[:32]}")

    async def post_card(self, url: str, card: Dict[str, str]):
        """Queue a card finding for posting to SkyBin."""
        if not self.config.enabled or not self.config.post_cards:
            return

        card_number = card.get("number", card.get("card_number", ""))
        card_type = card.get("type", "Card")
        display_num = self._mask_pan(card_number) if self.config.mask_card_numbers else card_number

        title = f"💳 {card_type} — {display_num}"
        content = self._format_card(url, card)
        await self._enqueue(title, content, f"card:{card_number[-8:]}")

    async def post_credential(self, url: str, cred: Dict[str, str]):
        """Queue a credential finding for posting to SkyBin."""
        if not self.config.enabled or not self.config.post_credentials:
            return

        username = cred.get("username", cred.get("email", ""))
        title = f"🔑 Credential — {username[:40]}"
        content = self._format_credential(url, cred)
        await self._enqueue(title, content, f"cred:{username}:{url[:40]}")

    async def post_sqli_dump(self, url: str, table: str, rows: List[Dict],
                              db_type: str = ""):
        """Queue a SQLi dump result for posting to SkyBin."""
        if not self.config.enabled or not self.config.post_sqli_dumps:
            return

        title = f"💉 SQLi Dump — {table} ({len(rows)} rows)"
        content = self._format_sqli_dump(url, table, rows, db_type)
        await self._enqueue(title, content, f"sqli:{table}:{url[:50]}")

    async def post_vulnerability(self, url: str, vuln_type: str,
                                   detail: str = "", severity: str = ""):
        """Queue a vulnerability finding for posting to SkyBin."""
        if not self.config.enabled or not self.config.post_vulnerabilities:
            return

        sev_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"
                     }.get(severity.lower(), "⚪")
        title = f"{sev_icon} {vuln_type}"
        content = self._format_vulnerability(url, vuln_type, detail, severity)
        await self._enqueue(title, content, f"vuln:{vuln_type}:{url[:50]}")

    async def post_raw(self, title: str, content: str):
        """Post arbitrary content to SkyBin."""
        if not self.config.enabled:
            return
        await self._enqueue(title, content, f"raw:{hash(content)}")

    # ─── Batch Worker ─────────────────────────────────

    async def _batch_worker(self):
        """Background worker that batches and posts findings."""
        while self._running:
            try:
                await asyncio.sleep(self.config.batch_interval)
                await self._flush_batch()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.debug(f"[SkyBin] Batch worker error: {e}")

    async def _flush_batch(self):
        """Drain the queue and post all pending items."""
        items = []
        while not self._queue.empty() and len(items) < self.config.max_batch_size:
            try:
                items.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break

        if not items:
            return

        self._stats["batches"] += 1
        posted = 0
        for item in items:
            try:
                ok = await self._post_paste(item["title"], item["content"])
                if ok:
                    posted += 1
                    self._stats["posted"] += 1
                else:
                    self._stats["deduped"] += 1
            except Exception as e:
                self._stats["failed"] += 1
                logger.debug(f"[SkyBin] Post failed: {e}")

        if posted:
            logger.info(f"[SkyBin] Batch #{self._stats['batches']}: "
                        f"posted {posted}/{len(items)} findings")

    async def _enqueue(self, title: str, content: str, dedup_key: str):
        """Add item to the post queue with local dedup."""
        if dedup_key in self._posted_hashes:
            self._stats["deduped"] += 1
            return
        self._posted_hashes.add(dedup_key)
        # Trim memory if dedup set grows too large — use OrderedDict-style eviction
        if len(self._posted_hashes) > 50_000:
            # Convert to list and keep the LAST 25k (insertion order is preserved in Python 3.7+)
            # But set doesn't preserve order — just clear oldest half by rebuilding
            # This is inherently lossy; accept it as a memory bound
            excess = len(self._posted_hashes) - 25_000
            it = iter(self._posted_hashes)
            to_remove = [next(it) for _ in range(excess)]
            self._posted_hashes -= set(to_remove)

        await self._queue.put({"title": title, "content": content})

        # Force flush if batch is full
        if self._queue.qsize() >= self.config.max_batch_size:
            await self._flush_batch()

    async def _post_paste(self, title: str, content: str) -> bool:
        """POST a single paste to SkyBin. Returns True if created, False if dedup."""
        if not self._session or self._session.closed:
            return False

        payload = {"title": title, "content": content}
        url = f"{self.config.api_url}/api/paste"

        try:
            async with self._session.post(url, json=payload) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data.get("success"):
                        return True
                    # SkyBin returns success=true even for dedup (existing paste)
                    return True
                elif resp.status == 400:
                    # Duplicate content or rate limited
                    body = await resp.text()
                    if "already been submitted" in body:
                        return False
                    logger.debug(f"[SkyBin] API 400: {body[:200]}")
                    return False
                elif resp.status == 429:
                    logger.debug("[SkyBin] Rate limited — backing off before retry")
                    await asyncio.sleep(30)
                    # Re-enqueue with retry count
                    _retries = payload.get("_retries", 0) + 1 if isinstance(payload, dict) else 1
                    if _retries < 3:
                        await self._queue.put({"title": title, "content": content, "_retries": _retries})
                    else:
                        logger.warning("[SkyBin] Dropping paste after 3 rate-limit retries")
                        self._stats["failed"] = self._stats.get("failed", 0) + 1
                    return False
                else:
                    logger.debug(f"[SkyBin] API {resp.status}")
                    return False
        except asyncio.TimeoutError:
            logger.debug("[SkyBin] POST timeout")
            return False
        except Exception as e:
            logger.debug(f"[SkyBin] POST error: {e}")
            return False

    # ─── Formatters ───────────────────────────────────

    def _format_secret(self, url: str, secret_type: str, value: str,
                        category: str, key_name: str, confidence: float,
                        is_live: Optional[bool]) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        lines = [
            f"╔══════════════════════════════════════════════╗",
            f"║  🔐 SECRET FOUND — MadyDorker               ║",
            f"╚══════════════════════════════════════════════╝",
            f"",
            f"Type:       {secret_type}",
            f"Category:   {category or 'unknown'}",
        ]
        if key_name:
            lines.append(f"Key Name:   {key_name}")
        lines.extend([
            f"Confidence: {confidence:.0%}" if confidence else "",
            f"Status:     {'🟢 LIVE' if is_live is True else '🔴 DEAD' if is_live is False else '⚪ Unknown'}",
            f"",
            f"Value:",
            f"  {value}",
            f"",
            f"Source URL:",
            f"  {url}",
            f"",
            f"Timestamp:  {ts}",
            f"Scanner:    MadyDorker v8.6.1",
        ])
        return "\n".join(line for line in lines if line is not None)

    def _format_card(self, url: str, card: Dict[str, str]) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        card_number = card.get("number", card.get("card_number", ""))
        card_type = card.get("type", "Unknown")
        expiry = card.get("expiry", "")
        cvv = card.get("cvv", "")
        holder = card.get("cardholder", card.get("holder", ""))

        display_num = self._mask_pan(card_number) if self.config.mask_card_numbers else card_number

        lines = [
            f"╔══════════════════════════════════════════════╗",
            f"║  💳 CARD FOUND — MadyDorker                  ║",
            f"╚══════════════════════════════════════════════╝",
            f"",
            f"Type:       {card_type}",
            f"Number:     {display_num}",
        ]
        if expiry:
            lines.append(f"Expiry:     {expiry}")
        if cvv:
            lines.append(f"CVV:        {'***' if self.config.mask_card_numbers else cvv}")
        if holder:
            lines.append(f"Holder:     {holder}")
        lines.extend([
            f"",
            f"Source URL:",
            f"  {url}",
            f"",
            f"Timestamp:  {ts}",
            f"Scanner:    MadyDorker v8.6.1",
        ])
        return "\n".join(lines)

    def _format_credential(self, url: str, cred: Dict[str, str]) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        username = cred.get("username", cred.get("user", ""))
        email = cred.get("email", "")
        password = cred.get("password", cred.get("pass", ""))
        hash_val = cred.get("hash", cred.get("hash_value", ""))
        hash_type = cred.get("hash_type", "")

        if self.config.mask_credentials and password:
            password = password[:2] + "*" * min(len(password) - 4, 12) + password[-2:] if len(password) > 4 else "****"

        lines = [
            f"╔══════════════════════════════════════════════╗",
            f"║  🔑 CREDENTIAL FOUND — MadyDorker            ║",
            f"╚══════════════════════════════════════════════╝",
            f"",
        ]
        if email:
            lines.append(f"Email:      {email}")
        if username:
            lines.append(f"Username:   {username}")
        if password:
            lines.append(f"Password:   {password}")
        if hash_val:
            lines.append(f"Hash:       {hash_val}")
        if hash_type:
            lines.append(f"Hash Type:  {hash_type}")
        lines.extend([
            f"",
            f"Source URL:",
            f"  {url}",
            f"",
            f"Timestamp:  {ts}",
            f"Scanner:    MadyDorker v8.6.1",
        ])
        return "\n".join(lines)

    def _format_sqli_dump(self, url: str, table: str, rows: List[Dict],
                           db_type: str) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        lines = [
            f"╔══════════════════════════════════════════════╗",
            f"║  💉 SQLi DUMP — MadyDorker                   ║",
            f"╚══════════════════════════════════════════════╝",
            f"",
            f"Table:      {table}",
            f"Rows:       {len(rows)}",
        ]
        if db_type:
            lines.append(f"DB Type:    {db_type}")
        lines.extend([
            f"Source URL:",
            f"  {url}",
            f"",
            f"{'─' * 50}",
        ])

        # Format up to 50 rows
        for i, row in enumerate(rows[:50]):
            row_str = " | ".join(f"{k}={v}" for k, v in row.items())
            lines.append(f"  [{i+1}] {row_str}")

        if len(rows) > 50:
            lines.append(f"  ... and {len(rows) - 50} more rows")

        lines.extend([
            f"{'─' * 50}",
            f"",
            f"Timestamp:  {ts}",
            f"Scanner:    MadyDorker v8.6.1",
        ])
        return "\n".join(lines)

    def _format_vulnerability(self, url: str, vuln_type: str,
                               detail: str, severity: str) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        sev_display = severity.upper() if severity else "UNKNOWN"
        lines = [
            f"╔══════════════════════════════════════════════╗",
            f"║  ⚡ VULNERABILITY — MadyDorker               ║",
            f"╚══════════════════════════════════════════════╝",
            f"",
            f"Type:       {vuln_type}",
            f"Severity:   {sev_display}",
            f"",
            f"Source URL:",
            f"  {url}",
        ]
        if detail:
            lines.extend([
                f"",
                f"Details:",
                f"  {detail}",
            ])
        lines.extend([
            f"",
            f"Timestamp:  {ts}",
            f"Scanner:    MadyDorker v8.6.1",
        ])
        return "\n".join(lines)

    # ─── Helpers ──────────────────────────────────────

    @staticmethod
    def _mask_pan(number: str) -> str:
        """Mask card number: show first 6 and last 4."""
        digits = "".join(c for c in number if c.isdigit())
        if len(digits) < 10:
            return number
        return f"{digits[:6]}{'*' * (len(digits) - 10)}{digits[-4:]}"


# ─── Convenience: backfill existing findings ──────────

async def backfill_to_skybin(db, config: Optional[SkyBinFeederConfig] = None):
    """One-shot: post all existing DB findings to SkyBin.

    Useful for initial sync after deployment. SkyBin deduplicates
    by content hash, so running this multiple times is safe.

    Usage:
        from skybin_feeder import backfill_to_skybin
        await backfill_to_skybin(db)
    """
    if aiohttp is None:
        logger.error("[SkyBin] aiohttp required for backfill")
        return

    cfg = config or SkyBinFeederConfig()
    feeder = SkyBinFeeder(cfg)
    await feeder.start()

    # Secrets
    try:
        secrets = db.get_secrets(limit=5000)
        logger.info(f"[SkyBin] Backfilling {len(secrets)} secrets")
        for s in secrets:
            await feeder.post_secret(
                url=s.get("url", ""),
                secret_type=s.get("secret_type", ""),
                value=s.get("value", ""),
                category=s.get("category", ""),
                key_name=s.get("key_name", ""),
                confidence=s.get("confidence", 0.0),
            )
    except Exception as e:
        logger.warning(f"[SkyBin] Secret backfill error: {e}")

    # Cards
    try:
        cards = db.get_cards(limit=2000) if hasattr(db, "get_cards") else []
        logger.info(f"[SkyBin] Backfilling {len(cards)} cards")
        for c in cards:
            await feeder.post_card(
                url=c.get("url", ""),
                card={
                    "number": c.get("card_number", ""),
                    "type": c.get("source", "Card"),
                    "expiry": c.get("expiry", ""),
                    "cvv": c.get("cvv", ""),
                    "cardholder": c.get("cardholder", ""),
                },
            )
    except Exception as e:
        logger.warning(f"[SkyBin] Card backfill error: {e}")

    # Credentials
    try:
        creds = db.get_credentials(limit=5000) if hasattr(db, "get_credentials") else []
        logger.info(f"[SkyBin] Backfilling {len(creds)} credentials")
        for cred in creds:
            await feeder.post_credential(
                url=cred.get("url", ""),
                cred=cred,
            )
    except Exception as e:
        logger.warning(f"[SkyBin] Credential backfill error: {e}")

    # Final flush
    await feeder.stop()
    logger.info(f"[SkyBin] Backfill complete — {feeder.stats}")
