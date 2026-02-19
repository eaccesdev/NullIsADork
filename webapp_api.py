"""
MadyDorker WebApp API — aiohttp server for Telegram WebApp panel.

Provides REST + WebSocket endpoints consumed by the single-page WebApp frontend.
Auth: Telegram WebApp initData validation (HMAC-SHA256) — owner-only.
"""

import asyncio
import collections
import hashlib
import hmac
import json
import logging
import os
import struct
import time
import urllib.parse
from dataclasses import asdict
from pathlib import Path
from typing import Optional, Dict, Any, List

from aiohttp import web

logger = logging.getLogger("madydorker.webapp")

# ────────────────────────── Auth helpers ──────────────────────────

def _validate_telegram_webapp_data(init_data: str, bot_token: str) -> Optional[Dict]:
    """Validate Telegram WebApp initData using HMAC-SHA256.
    
    Returns parsed user dict on success, None on failure.
    Ref: https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app
    """
    try:
        parsed = dict(urllib.parse.parse_qsl(init_data, keep_blank_values=True))
        recv_hash = parsed.pop("hash", "")
        if not recv_hash:
            return None

        # data-check-string: alphabetically sorted key=value pairs
        data_check = "\n".join(f"{k}={v}" for k, v in sorted(parsed.items()))

        # secret_key = HMAC-SHA256("WebAppData", bot_token)
        secret = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
        computed = hmac.new(secret, data_check.encode(), hashlib.sha256).hexdigest()

        if not hmac.compare_digest(computed, recv_hash):
            return None

        # Check auth_date freshness (allow 24h)
        auth_date = int(parsed.get("auth_date", "0"))
        if time.time() - auth_date > 86400:
            return None

        user_data = json.loads(parsed.get("user", "{}"))
        return user_data
    except Exception as e:
        logger.debug(f"WebApp auth validation failed: {e}")
        return None


def _validate_api_key(request: web.Request, api_key: str) -> bool:
    """Fallback auth: static API key for non-Telegram clients (testing/debugging)."""
    if not api_key:
        return False
    auth = request.headers.get("Authorization", "")
    if auth == f"Bearer {api_key}":
        return True
    # Also accept ?api_key= query param (for direct download links)
    return request.query.get("api_key", "") == api_key


# ────────────────────────── WebApp Server ──────────────────────────

class MadyWebApp:
    """aiohttp server serving the Telegram WebApp panel + REST API + WebSocket."""

    def __init__(self, pipeline, host: str = "0.0.0.0", port: int = 8443,
                 api_key: str = ""):
        self.pipeline = pipeline  # MadyDorkerPipeline instance
        self.host = host
        self.port = port
        self.api_key = api_key
        self.app = web.Application(middlewares=[self._auth_middleware])
        self._ws_clients: list = []
        self._log_buffer: collections.deque = collections.deque(maxlen=500)
        self._log_id = 0
        self._setup_routes()
        self._runner = None
        self._broadcast_task = None
        self._log_hook_installed = False

    def _setup_routes(self):
        """Register all API routes."""
        r = self.app.router

        # Static frontend (served at root)
        webapp_dir = Path(__file__).parent / "webapp"
        if webapp_dir.is_dir():
            # Serve index.html at root
            r.add_get("/", self._serve_index)
            # Only add /static/ route if directory exists
            static_dir = webapp_dir / "static"
            if static_dir.is_dir():
                r.add_static("/static/", path=str(static_dir), name="static",
                             show_index=False, append_version=True)

        # Health (no auth)
        r.add_get("/health", self._health)

        # API endpoints
        r.add_get("/api/stats", self._api_stats)
        r.add_get("/api/findings", self._api_findings)
        r.add_get("/api/cards", self._api_cards)
        r.add_get("/api/secrets", self._api_secrets)
        r.add_get("/api/keys", self._api_keys)
        r.add_get("/api/credentials", self._api_credentials)
        r.add_get("/api/vulns", self._api_vulns)
        r.add_get("/api/dorks", self._api_dorks)
        r.add_get("/api/engines", self._api_engines)
        r.add_get("/api/payments", self._api_payments)
        r.add_get("/api/dumps", self._api_dumps)
        r.add_get("/api/dumps/{name}", self._api_dump_download)
        r.add_get("/api/dumps/{name}/preview", self._api_dump_preview)
        r.add_get("/api/logs", self._api_logs)

        # Control endpoints
        r.add_post("/api/control/start", self._ctrl_start)
        r.add_post("/api/control/stop", self._ctrl_stop)
        r.add_post("/api/control/skip", self._ctrl_skip)

        # WebSocket live feed
        r.add_get("/ws/live", self._ws_handler)

    # ──────────────── Middleware ────────────────

    @web.middleware
    async def _auth_middleware(self, request: web.Request, handler):
        """Auth middleware: skip for health/static, require auth for /api and /ws."""
        path = request.path

        # No auth needed for health check and static files
        if path in ("/health", "/") or path.startswith("/static/") or path.startswith("/assets/"):
            return await handler(request)

        # Telegram WebApp auth (initData in header or query)
        init_data = request.headers.get("X-Telegram-Init-Data", "")
        if not init_data:
            init_data = request.query.get("initData", "")

        bot_token = self.pipeline.config.telegram_bot_token
        owner_id = self.pipeline.config.owner_user_id

        if init_data:
            user = _validate_telegram_webapp_data(init_data, bot_token)
            if user and user.get("id") == owner_id:
                request["tg_user"] = user
                return await handler(request)
            # Check if activated user
            if user:
                uid = user.get("id", 0)
                if self.pipeline.db.is_user_activated(uid):
                    request["tg_user"] = user
                    return await handler(request)

        # Fallback: API key auth
        if self.api_key and _validate_api_key(request, self.api_key):
            request["tg_user"] = {"id": owner_id, "first_name": "API"}
            return await handler(request)

        # Dev mode bypass (only when DORKER_WEBAPP_DEV=1)
        if os.getenv("DORKER_WEBAPP_DEV") == "1":
            request["tg_user"] = {"id": owner_id, "first_name": "Dev"}
            return await handler(request)

        return web.json_response({"error": "Unauthorized"}, status=401)

    # ──────────────── Static serving ────────────────

    async def _serve_index(self, request: web.Request):
        """Serve the webapp index.html."""
        index_path = Path(__file__).parent / "webapp" / "index.html"
        if index_path.exists():
            return web.FileResponse(index_path)
        return web.json_response({"error": "WebApp not found"}, status=404)

    async def _health(self, request: web.Request):
        return web.json_response({"status": "ok", "version": "8.4.1"})

    # ──────────────── API: Stats ────────────────

    async def _api_stats(self, request: web.Request):
        """Live dashboard stats: reporter counters + memory + cycle info."""
        import psutil
        p = self.pipeline
        stats = asdict(p.reporter.stats)

        # Memory info
        proc = psutil.Process()
        mem = proc.memory_info()
        sys_mem = psutil.virtual_memory()

        # Cycle progress
        cycle_info = {
            "running": p.running,
            "current_cycle": getattr(p, '_cycle_count', 0),
            "dorks_this_cycle": getattr(p, '_dorks_this_cycle', 0),
            "dorks_total_cycle": getattr(p, '_dorks_total_in_cycle', 0),
        }

        # DB counts
        db_counts = {
            "total_vulns": p.db.get_vuln_count(),
            "total_secrets": p.db.get_secret_count(),
            "total_cards": p.db.get_card_count(),
            "total_keys": p.db.get_gateway_count(),
            "total_creds": p.db.get_credential_count(),
            "total_urls_processed": p.db.get_processed_url_count(),
            "total_domains_seen": p.db.get_seen_domain_count(),
        }

        return web.json_response({
            "stats": stats,
            "memory": {
                "rss_mb": round(mem.rss / 1024 / 1024, 1),
                "vms_mb": round(mem.vms / 1024 / 1024, 1),
                "system_used_gb": round(sys_mem.used / 1024**3, 1),
                "system_total_gb": round(sys_mem.total / 1024**3, 1),
                "system_percent": sys_mem.percent,
            },
            "cycle": cycle_info,
            "db": db_counts,
        })

    # ──────────────── API: Findings ────────────────

    async def _api_findings(self, request: web.Request):
        """Paginated findings summary across all types."""
        p = self.pipeline
        limit = min(int(request.query.get("limit", "50")), 200)
        
        return web.json_response({
            "vulns": p.db.get_vulnerable_urls(limit=limit),
            "secrets": p.db.get_secrets(limit=limit),
            "keys": p.db.get_gateway_keys(limit=limit),
        })

    async def _api_cards(self, request: web.Request):
        """Card data from DB."""
        limit = min(int(request.query.get("limit", "50")), 500)
        offset = int(request.query.get("offset", "0"))
        
        conn = self.pipeline.db._get_conn()
        rows = conn.execute(
            "SELECT id, url, card_number, expiry, cvv, cardholder, source, "
            "datetime(found_at, 'unixepoch') as found_at "
            "FROM card_data ORDER BY found_at DESC LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM card_data").fetchone()[0]

        return web.json_response({
            "cards": [dict(r) for r in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        })

    async def _api_secrets(self, request: web.Request):
        """Secrets from DB."""
        limit = min(int(request.query.get("limit", "50")), 500)
        offset = int(request.query.get("offset", "0"))
        
        conn = self.pipeline.db._get_conn()
        rows = conn.execute(
            "SELECT id, url, secret_type, value, category, "
            "datetime(found_at, 'unixepoch') as found_at "
            "FROM found_secrets ORDER BY found_at DESC LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM found_secrets").fetchone()[0]

        return web.json_response({
            "secrets": [dict(r) for r in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        })

    async def _api_keys(self, request: web.Request):
        """Gateway keys from DB."""
        limit = min(int(request.query.get("limit", "50")), 500)
        offset = int(request.query.get("offset", "0"))
        
        conn = self.pipeline.db._get_conn()
        rows = conn.execute(
            "SELECT id, url, key_type, key_value, source, confidence, "
            "datetime(found_at, 'unixepoch') as found_at "
            "FROM gateway_keys ORDER BY found_at DESC LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM gateway_keys").fetchone()[0]

        return web.json_response({
            "keys": [dict(r) for r in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        })

    async def _api_credentials(self, request: web.Request):
        """Dumped credentials from DB.""" 
        limit = min(int(request.query.get("limit", "50")), 500)
        offset = int(request.query.get("offset", "0"))
        creds = self.pipeline.db.get_credentials(limit=limit, offset=offset)
        total = self.pipeline.db.get_credential_count()

        return web.json_response({
            "credentials": creds,
            "total": total,
            "limit": limit,
            "offset": offset,
        })

    async def _api_vulns(self, request: web.Request):
        """Vulnerable URLs from DB."""
        limit = min(int(request.query.get("limit", "50")), 500)
        offset = int(request.query.get("offset", "0"))
        
        conn = self.pipeline.db._get_conn()
        rows = conn.execute(
            "SELECT id, url, parameter, injection_type, dbms, technique, "
            "confidence, payload_used, "
            "datetime(found_at, 'unixepoch') as found_at "
            "FROM vulnerable_urls ORDER BY found_at DESC LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM vulnerable_urls").fetchone()[0]

        return web.json_response({
            "vulns": [dict(r) for r in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        })

    async def _api_dorks(self, request: web.Request):
        """Top-performing dorks."""
        limit = min(int(request.query.get("limit", "50")), 200)
        sort = request.query.get("sort", "vulns_found")
        allowed_sorts = {"hits", "uses", "vulns_found", "cards_found", "secrets_found"}
        if sort not in allowed_sorts:
            sort = "vulns_found"
        conn = self.pipeline.db._get_conn()
        rows = conn.execute(
            f"SELECT dork, hits, uses, vulns_found, cards_found, secrets_found, last_used "
            f"FROM dork_scores ORDER BY {sort} DESC LIMIT ?",
            (limit,)
        ).fetchall()

        return web.json_response({
            "dorks": [dict(r) for r in rows],
        })

    async def _api_engines(self, request: web.Request):
        """Search engine health status."""
        conn = self.pipeline.db._get_conn()
        rows = conn.execute(
            "SELECT engine, successes, failures, consecutive_failures, "
            "cooldown_until, last_used FROM engine_health ORDER BY successes DESC"
        ).fetchall()

        return web.json_response({
            "engines": [dict(r) for r in rows],
        })

    async def _api_payments(self, request: web.Request):
        """Payment site discovery stats."""
        try:
            pay_stats = self.pipeline.db.get_payment_stats()
            pay_sites = self.pipeline.db.get_payment_sites()
        except Exception:
            pay_stats = {}
            pay_sites = []

        return web.json_response({
            "stats": pay_stats,
            "sites": pay_sites[:100],
        })

    # ──────────────── API: Activity Log ────────────────

    def push_log(self, level: str, source: str, message: str, extra: Dict = None):
        """Push a log entry to the ring buffer and broadcast to WS clients."""
        self._log_id += 1
        entry = {
            "id": self._log_id,
            "ts": time.time(),
            "level": level,         # info, warn, error, finding, scan
            "source": source,       # scanner name, pipeline, etc.
            "message": message,
            "extra": extra or {},
        }
        self._log_buffer.append(entry)
        # Fire-and-forget broadcast
        if self._ws_clients:
            asyncio.ensure_future(self.broadcast("log", {"entry": entry}))

    async def _api_logs(self, request: web.Request):
        """Return recent activity log entries."""
        limit = min(int(request.query.get("limit", "100")), 500)
        since_id = int(request.query.get("since_id", "0"))
        level_filter = request.query.get("level", "")  # info, warn, error, finding, scan
        
        entries = list(self._log_buffer)
        if since_id:
            entries = [e for e in entries if e["id"] > since_id]
        if level_filter:
            entries = [e for e in entries if e["level"] == level_filter]
        # Return most recent
        entries = entries[-limit:]
        return web.json_response({"logs": entries, "total": len(self._log_buffer)})

    async def _api_dumps(self, request: web.Request):
        """List dump files."""
        dumps_dir = Path(__file__).parent / "dumps"
        files = []
        if dumps_dir.is_dir():
            for f in sorted(dumps_dir.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)[:50]:
                if f.is_file():
                    files.append({
                        "name": f.name,
                        "size": f.stat().st_size,
                        "modified": f.stat().st_mtime,
                    })
        return web.json_response({"dumps": files})

    async def _api_dump_download(self, request: web.Request):
        """Download a dump file."""
        name = request.match_info["name"]
        # Sanitize: no path traversal
        if "/" in name or "\\" in name or ".." in name:
            return web.json_response({"error": "Invalid filename"}, status=400)
        dumps_dir = Path(__file__).parent / "dumps"
        fpath = dumps_dir / name
        if not fpath.is_file() or not fpath.resolve().parent == dumps_dir.resolve():
            return web.json_response({"error": "Not found"}, status=404)
        ct_map = {
            ".json": "application/json",
            ".csv": "text/csv",
            ".txt": "text/plain",
            ".sql": "text/plain",
        }
        ct = ct_map.get(fpath.suffix.lower(), "application/octet-stream")
        return web.FileResponse(
            fpath,
            headers={
                "Content-Disposition": f'attachment; filename="{name}"',
                "Content-Type": ct,
            },
        )

    async def _api_dump_preview(self, request: web.Request):
        """Return dump file content for inline preview (max 500KB)."""
        name = request.match_info["name"]
        if "/" in name or "\\" in name or ".." in name:
            return web.json_response({"error": "Invalid filename"}, status=400)
        dumps_dir = Path(__file__).parent / "dumps"
        fpath = dumps_dir / name
        if not fpath.is_file() or not fpath.resolve().parent == dumps_dir.resolve():
            return web.json_response({"error": "Not found"}, status=404)
        max_bytes = 512 * 1024  # 500KB
        size = fpath.stat().st_size
        truncated = size > max_bytes
        try:
            raw = fpath.read_bytes()[:max_bytes]
            content = raw.decode("utf-8", errors="replace")
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)
        return web.json_response({
            "name": name,
            "size": size,
            "truncated": truncated,
            "content": content,
        })

    # ──────────────── API: Control ────────────────

    async def _ctrl_start(self, request: web.Request):
        """Start the pipeline."""
        p = self.pipeline
        if p.running:
            return web.json_response({"status": "already_running"})
        
        # Need bot context for Telegram notifications
        if p._bot:
            asyncio.create_task(p.start())
            return web.json_response({"status": "started"})
        return web.json_response({"error": "No bot context — start via /dorkon first"}, status=400)

    async def _ctrl_stop(self, request: web.Request):
        """Stop the pipeline."""
        p = self.pipeline
        if not p.running:
            return web.json_response({"status": "not_running"})
        await p.stop()
        return web.json_response({"status": "stopped"})

    async def _ctrl_skip(self, request: web.Request):
        """Skip current dork cycle."""
        p = self.pipeline
        p.skip_cycle = True
        return web.json_response({"status": "skip_requested"})

    # ──────────────── WebSocket Live Feed ────────────────

    async def _ws_handler(self, request: web.Request):
        """WebSocket endpoint for real-time updates."""
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        self._ws_clients.append(ws)
        logger.info(f"WebSocket client connected ({len(self._ws_clients)} total)")

        try:
            # Send initial state
            await ws.send_json({
                "type": "connected",
                "stats": asdict(self.pipeline.reporter.stats),
                "running": self.pipeline.running,
            })

            async for msg in ws:
                if msg.type == web.WSMsgType.TEXT:
                    # Client can send ping/command
                    data = json.loads(msg.data)
                    if data.get("type") == "ping":
                        await ws.send_json({"type": "pong"})
                elif msg.type == web.WSMsgType.ERROR:
                    break
        finally:
            self._ws_clients.remove(ws)
            logger.info(f"WebSocket client disconnected ({len(self._ws_clients)} remaining)")

        return ws

    async def broadcast(self, event_type: str, data: Dict[str, Any]):
        """Broadcast an event to all WebSocket clients."""
        if not self._ws_clients:
            return
        msg = json.dumps({"type": event_type, **data})
        dead = []
        for ws in self._ws_clients:
            try:
                await ws.send_str(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._ws_clients.remove(ws)

    async def _periodic_stats_broadcast(self):
        """Broadcast stats to all WS clients every 5 seconds."""
        while True:
            try:
                await asyncio.sleep(5)
                if self._ws_clients:
                    stats = asdict(self.pipeline.reporter.stats)
                    await self.broadcast("stats_update", {
                        "stats": stats,
                        "running": self.pipeline.running,
                        "cycle": getattr(self.pipeline, '_cycle_count', 0),
                    })
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.debug(f"WS broadcast error: {e}")

    # ──────────────── Server lifecycle ────────────────

    def _install_log_hook(self):
        """Install a logging handler that feeds into the ring buffer."""
        if self._log_hook_installed:
            return
        self._log_hook_installed = True
        webapp = self

        class WebAppLogHandler(logging.Handler):
            """Captures madydorker.* log messages into the webapp ring buffer."""
            def emit(self, record):
                try:
                    level_map = {
                        logging.DEBUG: "debug",
                        logging.INFO: "info",
                        logging.WARNING: "warn",
                        logging.ERROR: "error",
                        logging.CRITICAL: "error",
                    }
                    lvl = level_map.get(record.levelno, "info")
                    # Only capture info+ to avoid debug spam
                    if record.levelno < logging.INFO:
                        return
                    src = record.name.replace("madydorker.", "")
                    webapp.push_log(lvl, src, record.getMessage())
                except Exception:
                    pass

        handler = WebAppLogHandler()
        handler.setLevel(logging.INFO)
        root_logger = logging.getLogger("madydorker")
        root_logger.addHandler(handler)
        logger.debug("WebApp log hook installed")

    async def start(self):
        """Start the aiohttp server."""
        self._runner = web.AppRunner(self.app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, self.host, self.port)
        await site.start()
        self._broadcast_task = asyncio.create_task(self._periodic_stats_broadcast())
        self._install_log_hook()
        self.push_log("info", "webapp", "🌸 WebApp server started")
        logger.info(f"🌸 MadyDorker WebApp started on http://{self.host}:{self.port}")

    async def stop(self):
        """Stop the aiohttp server."""
        if self._broadcast_task:
            self._broadcast_task.cancel()
        # Close all WebSocket connections
        for ws in list(self._ws_clients):
            await ws.close()
        if self._runner:
            await self._runner.cleanup()
        logger.info("WebApp server stopped")
