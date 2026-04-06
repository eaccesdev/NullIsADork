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
import re
import ssl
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
        self._feed_jobs: dict = {}          # job_id → job_meta dict
        self._feed_job_counter = 0
        self._active_scans: Dict[str, Dict[str, Any]] = {}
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
        r.add_get("/api/dump_metas", self._api_dump_metas)
        r.add_get("/api/dumps/{name}", self._api_dump_download)
        r.add_get("/api/dumps/{name}/preview", self._api_dump_preview)
        r.add_get("/api/logs", self._api_logs)

        # Identity / role check
        r.add_get("/api/whoami", self._api_whoami)

        # Control endpoints (owner-only)
        r.add_post("/api/control/start", self._ctrl_start)
        r.add_post("/api/control/stop", self._ctrl_stop)
        r.add_post("/api/control/skip", self._ctrl_skip)
        r.add_post("/api/control/clear_dumps", self._ctrl_clear_dumps)

        # Scanner + Key Checker (v9.2)
        r.add_post("/api/scan", self._api_scan)
        r.add_get("/api/scan/status/{scan_id}", self._api_scan_status)
        r.add_post("/api/validate-key", self._api_validate_key)
        r.add_get("/api/key-types", self._api_key_types)

        # Phase 8: Threat Correlation (Phase 7g data)
        r.add_get("/api/chains", self._api_chains)
        r.add_get("/api/chains/top", self._api_chains_top)
        r.add_get("/api/chains/complete", self._api_chains_complete)
        r.add_get("/api/chains/stats", self._api_chains_stats)
        r.add_get("/api/chains/patterns", self._api_chains_patterns)
        r.add_get("/api/chains/{domain:.*}/timeline", self._api_chain_timeline)
        r.add_get("/api/chains/{domain:.*}", self._api_chain_detail)

        # Phase 8b: Direct Site Feeder (Shopify + Stripe bulk scanners)
        r.add_post("/api/feed/shopify", self._api_feed_shopify)
        r.add_post("/api/feed/stripe", self._api_feed_stripe)
        r.add_get("/api/feed/status", self._api_feed_status)
        r.add_delete("/api/feed/{job_id}", self._api_feed_cancel)

        # D26: Domain aggregation & CSV export
        r.add_get("/api/domains", self._api_domains)
        r.add_get("/api/export/findings.csv", self._api_export_csv)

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
                request["is_owner"] = True
                return await handler(request)
            # Check if activated user (read-only + scan, no bot control)
            if user:
                uid = user.get("id", 0)
                if self.pipeline.db.is_user_activated(uid):
                    request["tg_user"] = user
                    request["is_owner"] = False
                    return await handler(request)

        # Fallback: API key auth (treated as owner)
        if self.api_key and _validate_api_key(request, self.api_key):
            request["tg_user"] = {"id": owner_id, "first_name": "API"}
            request["is_owner"] = True
            return await handler(request)

        # Dev mode bypass (only when DORKER_WEBAPP_DEV=1)
        if os.getenv("DORKER_WEBAPP_DEV") == "1":
            request["tg_user"] = {"id": owner_id, "first_name": "Dev"}
            request["is_owner"] = True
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
        import psutil
        proc = psutil.Process()
        mem = proc.memory_info()
        return web.json_response({
            "status": "ok",
            "version": "8.6.1",
            "uptime_s": int(time.time() - proc.create_time()),
            "rss_mb": round(mem.rss / 1048576, 1),
            "pipeline_running": getattr(self.pipeline, "running", False) if self.pipeline else False,
        })

    async def _api_whoami(self, request: web.Request):
        """Return the caller's role so the frontend can hide owner-only controls."""
        user = request.get("tg_user", {})
        return web.json_response({
            "user_id": user.get("id"),
            "first_name": user.get("first_name", ""),
            "is_owner": request.get("is_owner", False),
        })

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
        try:
            db_counts["total_dumps"] = p.db.get_dump_meta_count()
        except Exception:
            db_counts["total_dumps"] = 0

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
        
        with self.pipeline.db._lock:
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
        
        with self.pipeline.db._lock:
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
        
        with self.pipeline.db._lock:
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
        
        with self.pipeline.db._lock:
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
        with self.pipeline.db._lock:
            conn = self.pipeline.db._get_conn()
            # sort is validated against allowed_sorts whitelist above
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
        with self.pipeline.db._lock:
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

    async def _api_dump_metas(self, request: web.Request):
        """List dump metadata from DB (richer info than file listing)."""
        limit = min(int(request.query.get('limit', 100)), 200)
        offset = int(request.query.get('offset', 0))
        try:
            metas = self.db.get_dump_metas(limit=limit, offset=offset)
            total = self.db.get_dump_meta_count()
        except Exception:
            # Table might not exist yet on older DB — fall back gracefully
            metas = []
            total = 0
        return web.json_response({"dump_metas": metas, "total": total})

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

    # ──────────────── API: Control (owner-only) ────────────────

    def _require_owner(self, request: web.Request):
        """Return an error response if caller is not the owner, else None."""
        if not request.get("is_owner", False):
            return web.json_response(
                {"error": "Owner-only: you don't have permission to control the bot"},
                status=403,
            )
        return None

    async def _ctrl_start(self, request: web.Request):
        """Start the pipeline (owner-only)."""
        if (denied := self._require_owner(request)):
            return denied
        p = self.pipeline
        if p.running:
            return web.json_response({"status": "already_running"})
        
        # Need bot context for Telegram notifications
        if p._bot:
            asyncio.create_task(p.start())
            return web.json_response({"status": "started"})
        return web.json_response({"error": "No bot context — start via /dorkon first"}, status=400)

    async def _ctrl_stop(self, request: web.Request):
        """Stop the pipeline (owner-only)."""
        if (denied := self._require_owner(request)):
            return denied
        p = self.pipeline
        if not p.running:
            return web.json_response({"status": "not_running"})
        await p.stop()
        return web.json_response({"status": "stopped"})

    async def _ctrl_skip(self, request: web.Request):
        """Skip current dork cycle (owner-only)."""
        if (denied := self._require_owner(request)):
            return denied
        p = self.pipeline
        p.skip_cycle = True
        return web.json_response({"status": "skip_requested"})

    async def _ctrl_clear_dumps(self, request: web.Request):
        """Clear the dump pool and optionally delete dump files from disk (owner-only).

        POST /api/control/clear_dumps
        Body (optional): {"delete_files": false}
        """
        if (denied := self._require_owner(request)):
            return denied
        try:
            body = await request.json()
        except Exception:
            body = {}
        delete_files = body.get("delete_files", False)

        # Clear DB metadata
        deleted_meta = self.db.clear_dump_pool()

        # Optionally delete dump files from disk
        deleted_files = 0
        if delete_files:
            dumps_dir = Path(__file__).parent / "dumps"
            if dumps_dir.is_dir():
                for f in dumps_dir.iterdir():
                    if f.is_file():
                        try:
                            f.unlink()
                            deleted_files += 1
                        except Exception:
                            pass

        return web.json_response({
            "status": "cleared",
            "meta_entries_deleted": deleted_meta,
            "files_deleted": deleted_files,
        })

    # ──────────────── API: Scanner (v9.2) ────────────────

    async def _api_scan(self, request: web.Request):
        """POST /api/scan — Launch a domain scan.

        Body: {"url": "https://example.com"}
        Returns: {"scan_id": "...", "status": "started"}
        Scan progress is streamed via WebSocket (type: "scan_progress").
        """
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON"}, status=400)

        url = (body.get("url") or "").strip()
        if not url:
            return web.json_response({"error": "url is required"}, status=400)
        if not url.startswith("http"):
            url = "https://" + url

        # Per-scanner toggles — default all enabled
        _default_scanners = {
            "sqli": True, "xss": True, "ssti": True, "lfi": True, "ssrf": True,
            "nosql": True, "xxe": True, "cors": True, "crlf": True, "jwt": True,
            "graphql": True, "deser": True, "prototype": True, "smuggling": True,
            "redirect": True, "checkout": True, "cookie_hunter": True, "ecommerce": True,
            "oob_sqli": True, "subdomain": True, "dir_fuzz": True, "api_brute": True,
            "nuclei": True, "waf": True, "secrets": True, "js_analysis": True,
            "crawl": True, "ports": True, "dump": True, "key_validation": True,
        }
        scanner_toggles = body.get("scanners", {})
        enabled_scanners = {k: scanner_toggles.get(k, v) for k, v in _default_scanners.items()}

        # SSRF protection — block internal IPs
        try:
            from urllib.parse import urlparse as _urlparse
            import socket
            host = _urlparse(url).hostname
            if host:
                for info in socket.getaddrinfo(host, None):
                    addr = info[4][0]
                    import ipaddress
                    ip = ipaddress.ip_address(addr)
                    if ip.is_private or ip.is_loopback or ip.is_reserved:
                        return web.json_response(
                            {"error": "Scanning internal/private IPs is not allowed"},
                            status=403,
                        )
        except Exception:
            pass  # DNS resolution failure is OK — let scanner handle it

        # Check if scan already running for this URL
        for sid, info in self._active_scans.items():
            if info.get("url") == url and info.get("status") == "running":
                return web.json_response({
                    "scan_id": sid,
                    "status": "already_running",
                    "message": "Scan already in progress for this URL",
                })

        import uuid
        scan_id = uuid.uuid4().hex[:12]

        # TTL cleanup: evict completed/errored scans older than 1 hour  
        _now = time.time()
        _stale = [
            sid for sid, info in self._active_scans.items()
            if info.get("status") in ("complete", "error", "cancelled")
            and (_now - info.get("started", _now)) > 3600
        ]
        for sid in _stale:
            self._active_scans.pop(sid, None)

        self._active_scans[scan_id] = {
            "url": url,
            "status": "running",
            "started": time.time(),
            "phases": [],
            "results": {
                "waf": None,
                "cookies": 0,
                "secrets": [],
                "sqli_results": [],
                "dump_results": [],
                "endpoints": {},
                "ports": [],
                "platform": {},
                "pages_crawled": 0,
                "param_urls": 0,
                "js_analysis": None,
                "api_discovery": None,
                "xss_results": [],
                "ssti_results": [],
                "lfi_results": [],
                "ssrf_results": [],
                "nosql_results": [],
                "xxe_results": [],
                "cors_results": [],
                "crlf_results": [],
                "jwt_results": [],
                "graphql_results": [],
                "deser_results": [],
                "prototype_results": [],
                "smuggling_results": [],
                "redirect_results": [],
                "checkout_results": [],
                "oob_results": [],
                "subdomains": [],
                "directories": [],
                "api_endpoints_brute": [],
                "cookie_hunt": [],
                "ecommerce": None,
                "nuclei_results": [],
            },
            "enabled_scanners": enabled_scanners,
            "task": None,
        }

        async def _run_webapp_scan():
            """Run the full domain scan in background, push progress via WS."""
            scan = self._active_scans[scan_id]
            p = self.pipeline

            async def _push(phase, detail="", data=None):
                scan["phases"].append({"phase": phase, "detail": detail, "time": time.time()})
                await self.broadcast("scan_progress", {
                    "scan_id": scan_id,
                    "phase": phase,
                    "detail": detail,
                    "data": data or {},
                })

            try:
                import aiohttp as _aiohttp
                from urllib.parse import urlparse as _urlparse

                parsed = _urlparse(url)
                base_domain = parsed.netloc
                base_url = f"{parsed.scheme}://{base_domain}"

                all_cookies = {}
                all_secrets = []
                all_sqli_results = []
                all_dump_results = []
                all_endpoints = {}
                all_port_results = []
                platform_info = {}
                pages_crawled = set()
                discovered_param_urls = set()
                discovered_all_urls = set()
                sqli_tested = 0
                waf_name = None
                waf_result = None

                timeout = _aiohttp.ClientTimeout(total=30)
                async with _aiohttp.ClientSession(
                    timeout=timeout,
                    cookie_jar=_aiohttp.CookieJar(unsafe=True),
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
                ) as session:

                    # ── Phase 1: WAF + Cookies + Port Scan ──
                    await _push("waf", "Detecting WAF, cookies, and running port scan...")

                    if p.config.waf_detection_enabled:
                        try:
                            waf_info = await p.waf_detector.detect(url, session)
                            waf_name = waf_info.waf
                            waf_result = {
                                "name": waf_info.waf, "cdn": waf_info.cdn,
                                "bot_protection": waf_info.bot_protection,
                                "risk": waf_info.risk_level, "cms": waf_info.cms,
                            }
                            scan["results"]["waf"] = waf_result
                        except Exception as e:
                            logger.debug(f"WAF detection error: {e}")

                    if p.config.cookie_extraction_enabled:
                        try:
                            jar = await p.sqli_scanner.extract_cookies(url, session)
                            if jar.cookies:
                                for name, value in jar.cookies.items():
                                    all_cookies[name] = value
                                    p.db.add_cookie(url, name, value, "webapp_scan")
                            scan["results"]["cookies"] = len(all_cookies)
                        except Exception as e:
                            logger.debug(f"Cookie extraction error: {e}")

                    if p.port_scanner:
                        try:
                            port_result = await p.port_scanner.scan_and_report(url)
                            if port_result and port_result.open_ports:
                                all_port_results = [
                                    {"port": pp.port, "service": pp.service,
                                     "banner": pp.banner, "version": pp.version, "risk": pp.risk}
                                    for pp in port_result.open_ports
                                ]
                                scan["results"]["ports"] = all_port_results
                        except Exception as e:
                            logger.debug(f"Port scan error: {e}")

                    await _push("waf_done", f"WAF: {waf_name or 'None'} | Cookies: {len(all_cookies)} | Ports: {len(all_port_results)}", {
                        "waf": waf_result, "cookies": len(all_cookies), "ports": len(all_port_results),
                    })

                    # ── Phase 2: Secret Extraction ──
                    await _push("secrets", "Extracting secrets and API keys...")
                    sqli_candidates = []
                    try:
                        scan_result = await p.secret_extractor.deep_extract_site(url, session)
                        all_secrets = scan_result.get("secrets", [])
                        platform_info = scan_result.get("platform", {})
                        all_endpoints = scan_result.get("endpoints", {})
                        sqli_candidates = scan_result.get("sqli_candidates", [])
                        scan["results"]["platform"] = platform_info
                        scan["results"]["endpoints"] = {
                            k: len(v) if isinstance(v, list) else 0
                            for k, v in all_endpoints.items()
                        }
                    except Exception as e:
                        logger.error(f"Secret extraction error: {e}")

                    gateway_secrets = [s for s in all_secrets if getattr(s, 'category', '') == 'gateway']
                    other_secrets = [s for s in all_secrets if getattr(s, 'category', '') != 'gateway']
                    scan["results"]["secrets"] = [
                        {"type": getattr(s, 'type', ''), "key_name": getattr(s, 'key_name', ''),
                         "value": getattr(s, 'value', '')[:80], "category": getattr(s, 'category', ''),
                         "confidence": getattr(s, 'confidence', 0), "url": getattr(s, 'url', '')}
                        for s in all_secrets
                    ]
                    await _push("secrets_done", f"Secrets: {len(all_secrets)} ({len(gateway_secrets)} gateway) | Endpoints: {sum(len(v) for v in all_endpoints.values() if isinstance(v, list))}", {
                        "total_secrets": len(all_secrets), "gateway": len(gateway_secrets),
                        "platform": platform_info,
                    })

                    # ── Phase 2.5: JS Analysis ──
                    await _push("js_analysis", "Analyzing JavaScript bundles...")
                    try:
                        from js_analyzer import analyze_js_bundles
                        js_result = await analyze_js_bundles(url)
                        if js_result and (js_result.api_endpoints or js_result.secrets or js_result.page_routes):
                            scan["results"]["js_analysis"] = {
                                "framework": js_result.framework,
                                "build_tool": js_result.build_tool,
                                "js_files": js_result.js_files_analyzed,
                                "api_endpoints": len(js_result.api_endpoints),
                                "secrets": len(js_result.secrets),
                                "routes": len(js_result.page_routes),
                                "graphql": len(js_result.graphql_endpoints) if js_result.graphql_endpoints else 0,
                                "source_maps": len(js_result.source_maps) if js_result.source_maps else 0,
                            }
                            for ep in js_result.api_endpoints:
                                ep_parsed = _urlparse(ep.url)
                                if ep_parsed.netloc == base_domain or not ep_parsed.netloc:
                                    discovered_all_urls.add(ep.url)
                                    if ep_parsed.query:
                                        discovered_param_urls.add(ep.url)
                            for route in js_result.page_routes:
                                if route.startswith("/"):
                                    discovered_all_urls.add(base_url + route)
                            for s in js_result.secrets:
                                all_secrets.append(type('Secret', (), {
                                    'url': url, 'type': s.secret_type, 'category': 'js_bundle',
                                    'key_name': s.key_name, 'value': s.value,
                                    'confidence': s.confidence, 'context': s.source_file,
                                })())
                    except Exception as e:
                        logger.debug(f"JS analysis error: {e}")

                    await _push("js_done", f"JS: {scan['results'].get('js_analysis', {}).get('api_endpoints', 0)} API endpoints")

                    # ── Phase 3: Deep Crawl ──
                    await _push("crawl", "Deep crawling site...")

                    for candidate in sqli_candidates:
                        discovered_param_urls.add(candidate["url"])

                    firecrawl_crawled = False
                    if (p.config.firecrawl_enabled and p.config.firecrawl_crawl_enabled
                            and getattr(p, '_firecrawl_engine', None)):
                        try:
                            mapped_urls = await p._firecrawl_engine.map_urls(url, limit=500)
                            if mapped_urls:
                                for mu in mapped_urls:
                                    p_mu = _urlparse(mu)
                                    if p_mu.netloc == base_domain:
                                        discovered_all_urls.add(mu)
                                        if p_mu.query:
                                            discovered_param_urls.add(mu)

                            fc_pages = await p._firecrawl_engine.crawl(url, limit=p.config.firecrawl_crawl_limit)
                            if fc_pages:
                                firecrawl_crawled = True
                                for page_data in fc_pages:
                                    page_url = ""
                                    pg_meta = page_data.get("metadata", {})
                                    if isinstance(pg_meta, dict):
                                        page_url = pg_meta.get("url", "") or pg_meta.get("source_url", "")
                                    if not page_url:
                                        page_url = page_data.get("url", "")
                                    if page_url:
                                        pages_crawled.add(page_url)
                                    fc_links = page_data.get("links", [])
                                    if fc_links and isinstance(fc_links, list):
                                        for fc_link in fc_links:
                                            if isinstance(fc_link, str) and fc_link.startswith("http"):
                                                p_link = _urlparse(fc_link)
                                                if p_link.netloc == base_domain:
                                                    discovered_all_urls.add(fc_link)
                                                    if p_link.query:
                                                        discovered_param_urls.add(fc_link)
                                    html_content = page_data.get("html", "") or page_data.get("rawHtml", "")
                                    if html_content and p.config.secret_extraction_enabled and page_url:
                                        try:
                                            page_secrets = p.secret_extractor.extract_from_text(html_content, page_url)
                                            if page_secrets:
                                                all_secrets.extend(page_secrets)
                                        except Exception:
                                            pass
                        except Exception as e:
                            logger.debug(f"Firecrawl scan error: {e}")

                    if not firecrawl_crawled and getattr(p, 'crawler', None):
                        try:
                            crawl_result = await p.crawler.crawl(
                                url, session=session,
                                max_depth=p.config.deep_crawl_max_depth,
                                max_pages=p.config.deep_crawl_max_pages,
                            )
                            discovered_all_urls.update(crawl_result.all_urls)
                            discovered_param_urls.update(crawl_result.param_urls)
                            pages_crawled.update(crawl_result.all_urls)
                        except Exception as e:
                            logger.debug(f"Crawl error: {e}")

                    scan["results"]["pages_crawled"] = len(pages_crawled)
                    scan["results"]["param_urls"] = len(discovered_param_urls)
                    await _push("crawl_done", f"Pages: {len(pages_crawled)} | Param URLs: {len(discovered_param_urls)}", {
                        "pages": len(pages_crawled), "param_urls": len(discovered_param_urls),
                    })

                    # ── Phase 4: SQLi Testing ──
                    all_sqli_targets = set()
                    for candidate in sqli_candidates:
                        all_sqli_targets.add(candidate["url"])
                    all_sqli_targets.update(discovered_param_urls)

                    def _sqli_priority(u):
                        qs = _urlparse(u).query.lower()
                        score = 0
                        for hp in ["id", "cat", "pid", "item", "product", "page", "article", "category"]:
                            if f"{hp}=" in qs:
                                score += 10
                        return score

                    sorted_targets = sorted(all_sqli_targets, key=_sqli_priority, reverse=True)
                    targets_to_test = sorted_targets[:50]

                    if targets_to_test:
                        await _push("sqli", f"Testing {len(targets_to_test)} URLs for SQL injection...")
                        for idx, target_url in enumerate(targets_to_test):
                            try:
                                results = await p.sqli_scanner.scan(target_url, session, waf_name=waf_name)
                                sqli_tested += 1
                                if results:
                                    for r in results:
                                        vuln = {
                                            "url": r.url, "param": r.parameter,
                                            "technique": r.technique,
                                            "injection_type": r.injection_type,
                                            "injection_point": getattr(r, "injection_point", "url"),
                                            "dbms": r.dbms or "Unknown",
                                            "column_count": r.column_count,
                                            "db_version": r.db_version,
                                            "current_db": r.current_db,
                                        }
                                        all_sqli_results.append(vuln)
                                        p.vulnerable_urls.append({
                                            "url": r.url, "param": r.parameter,
                                            "type": r.injection_type, "dbms": r.dbms,
                                            "injection_point": getattr(r, "injection_point", "url"),
                                            "time": time.time(),
                                        })
                                        p.db.add_vulnerable_url({
                                            "url": r.url, "param": r.parameter,
                                            "type": r.injection_type, "dbms": r.dbms,
                                            "injection_point": getattr(r, "injection_point", "url"),
                                            "time": time.time(),
                                        })
                                        await p.reporter.report_sqli_vuln(
                                            r.url, r.parameter, r.dbms or "Unknown", r.injection_type,
                                            {"db_version": r.db_version, "current_db": r.current_db,
                                             "column_count": r.column_count,
                                             "injection_point": getattr(r, "injection_point", "url"),
                                             "source": "webapp_scan"},
                                            port_data=all_port_results if all_port_results else None,
                                        )

                                        # Auto-dump
                                        if p.config.dumper_enabled and p.auto_dumper:
                                            try:
                                                parsed_dump = await p.auto_dumper.auto_dump(r, session, waf_name=waf_name)
                                                if parsed_dump and (parsed_dump.total_rows > 0 or parsed_dump.cards or parsed_dump.gateway_keys):
                                                    dump_info = {
                                                        "url": r.url, "param": r.parameter,
                                                        "type": parsed_dump.source or r.injection_type,
                                                        "dbms": r.dbms or "Unknown",
                                                        "tables": len(parsed_dump.tables_dumped),
                                                        "total_rows": parsed_dump.total_rows,
                                                        "cards": len(parsed_dump.cards),
                                                        "credentials": len(parsed_dump.credentials),
                                                        "gateway_keys": len(parsed_dump.gateway_keys),
                                                    }
                                                    all_dump_results.append(dump_info)
                                                    if parsed_dump.cards:
                                                        p.found_cards.extend(parsed_dump.cards)
                                                    await _push("dump_found", f"Dump: {parsed_dump.total_rows} rows, {len(parsed_dump.cards)} cards", dump_info)
                                            except Exception as dump_err:
                                                logger.debug(f"Auto-dump error: {dump_err}")

                                        await _push("sqli_found", f"SQLi: {r.injection_type} via {r.parameter}", vuln)

                                if (idx + 1) % 10 == 0:
                                    await _push("sqli_progress", f"{idx + 1}/{len(targets_to_test)} tested, {len(all_sqli_results)} found")
                            except Exception:
                                continue

                    scan["results"]["sqli_results"] = all_sqli_results
                    scan["results"]["dump_results"] = all_dump_results
                    await _push("sqli_done", f"Tested: {sqli_tested} | Vulns: {len(all_sqli_results)} | Dumps: {len(all_dump_results)}", {
                        "tested": sqli_tested, "vulns": len(all_sqli_results), "dumps": len(all_dump_results),
                    })

                    # ── Key validation for gateway secrets ──
                    if enabled_scanners.get("key_validation") and p.key_validator and gateway_secrets:
                        await _push("key_validation", f"Validating {len(gateway_secrets)} gateway keys...")
                        for secret in gateway_secrets:
                            try:
                                _det = p.key_validator.detect_keys(getattr(secret, 'value', ''))
                                if _det:
                                    _kv_r = await p.key_validator.validate_and_report(
                                        _det[0]["type"], _det[0]["value"],
                                        source_url=getattr(secret, 'url', ''),
                                    )
                            except Exception:
                                pass

                    # ═══════════════════════════════════════════════════════
                    # Phase 5: Vulnerability Scanners (all 15 in parallel)
                    # ═══════════════════════════════════════════════════════
                    vuln_total = 0

                    async def _vscan(name, scanner_attr, method='scan', extra_kw=None):
                        nonlocal vuln_total
                        scanner = getattr(p, scanner_attr, None)
                        if not scanner or not enabled_scanners.get(name):
                            return
                        await _push(name, f"Running {name.upper()} scanner...")
                        try:
                            fn = getattr(scanner, method)
                            kw = {"waf_name": waf_name} if method == 'scan' else {}
                            if extra_kw:
                                kw.update(extra_kw)
                            results = await fn(url, session, **kw)
                            if results:
                                items = results if isinstance(results, list) else [results]
                                res_key = f"{name}_results"
                                serialized = []
                                for item in items:
                                    entry = {}
                                    for attr in ['url', 'parameter', 'payload', 'technique',
                                                 'injection_type', 'severity', 'evidence',
                                                 'confidence', 'description', 'details',
                                                 'method', 'header', 'endpoint', 'vulnerability_type']:
                                        val = getattr(item, attr, None)
                                        if val is not None:
                                            entry[attr] = str(val) if not isinstance(val, (str, int, float, bool)) else val
                                    if not entry.get('url'):
                                        entry['url'] = url
                                    serialized.append(entry)
                                scan["results"][res_key] = serialized
                                vuln_total += len(serialized)
                                await _push(f"{name}_done", f"{name.upper()}: {len(serialized)} found", {"count": len(serialized)})
                            else:
                                await _push(f"{name}_done", f"{name.upper()}: clean")
                        except Exception as e:
                            logger.debug(f"{name} scanner error: {e}")
                            await _push(f"{name}_done", f"{name.upper()}: error")

                    vuln_scanners = [
                        ("xss", "xss_scanner"),
                        ("ssti", "ssti_scanner"),
                        ("lfi", "lfi_scanner"),
                        ("ssrf", "ssrf_scanner"),
                        ("nosql", "nosql_scanner"),
                        ("xxe", "xxe_scanner"),
                        ("cors", "cors_scanner"),
                        ("crlf", "crlf_scanner"),
                        ("jwt", "jwt_scanner"),
                        ("graphql", "graphql_scanner"),
                        ("deser", "deser_scanner"),
                        ("prototype", "prototype_scanner"),
                        ("smuggling", "smuggling_scanner"),
                        ("redirect", "redirect_scanner"),
                    ]
                    active_vuln_scans = [
                        _vscan(name, attr) for name, attr in vuln_scanners
                        if enabled_scanners.get(name) and getattr(p, attr, None)
                    ]
                    if active_vuln_scans:
                        await _push("vulns", f"Running {len(active_vuln_scans)} vulnerability scanners in parallel...")
                        await asyncio.gather(*active_vuln_scans, return_exceptions=True)
                        await _push("vulns_done", f"Vuln scan complete — {vuln_total} total findings", {"total": vuln_total})

                    # Checkout analyzer (uses .analyze not .scan)
                    if enabled_scanners.get("checkout") and getattr(p, 'checkout_analyzer', None):
                        await _push("checkout", "Analyzing checkout flow...")
                        try:
                            co_result = await p.checkout_analyzer.analyze(url, session)
                            if co_result:
                                co_data = {}
                                for attr in ['gateway', 'checkout_url', 'has_payment_form', 'confidence', 'details']:
                                    val = getattr(co_result, attr, None)
                                    if val is not None:
                                        co_data[attr] = val
                                scan["results"]["checkout_results"] = [co_data]
                                await _push("checkout_done", f"Checkout: {co_data.get('gateway', 'unknown')} gateway", co_data)
                            else:
                                await _push("checkout_done", "Checkout: no payment flow found")
                        except Exception as e:
                            logger.debug(f"Checkout analyzer error: {e}")
                            await _push("checkout_done", "Checkout: error")

                    # ═══════════════════════════════════════════════════════
                    # Phase 6: Extra Scanners (sequential)
                    # ═══════════════════════════════════════════════════════

                    # Cookie Hunter
                    if enabled_scanners.get("cookie_hunter") and getattr(p, 'cookie_hunter', None):
                        await _push("cookie_hunter", "Hunting for cookies & sessions...")
                        try:
                            hunt_result = await p.cookie_hunter.hunt_and_report(url, session)
                            if hunt_result:
                                ch_data = {}
                                for attr in ['cookies_found', 'sessions', 'auth_tokens', 'tracking']:
                                    val = getattr(hunt_result, attr, None)
                                    if val is not None:
                                        ch_data[attr] = len(val) if isinstance(val, (list, dict)) else val
                                scan["results"]["cookie_hunt"] = [ch_data]
                                await _push("cookie_hunter_done", f"Cookie hunt: {ch_data}", ch_data)
                            else:
                                await _push("cookie_hunter_done", "Cookie hunt: nothing found")
                        except Exception as e:
                            logger.debug(f"Cookie hunter error: {e}")
                            await _push("cookie_hunter_done", "Cookie hunt: error")

                    # Ecommerce Checker
                    if enabled_scanners.get("ecommerce") and getattr(p, 'ecom_checker', None):
                        await _push("ecommerce", "Checking e-commerce platform...")
                        try:
                            ecom_result = await p.ecom_checker.check_and_report(url, session)
                            if ecom_result:
                                scan["results"]["ecommerce"] = {"detected": True}
                                await _push("ecommerce_done", "E-commerce platform detected")
                            else:
                                await _push("ecommerce_done", "E-commerce: not detected")
                        except Exception as e:
                            logger.debug(f"Ecommerce checker error: {e}")
                            await _push("ecommerce_done", "E-commerce: error")

                    # OOB SQLi
                    if enabled_scanners.get("oob_sqli") and getattr(p, 'oob_injector', None):
                        await _push("oob_sqli", "Testing OOB/blind SQL injection...")
                        try:
                            oob_result = await p.oob_injector.test_and_report(url, session)
                            if oob_result:
                                oob_data = {}
                                for attr in ['url', 'parameter', 'technique', 'evidence', 'callback_received']:
                                    val = getattr(oob_result, attr, None)
                                    if val is not None:
                                        oob_data[attr] = val
                                scan["results"]["oob_results"] = [oob_data]
                                await _push("oob_sqli_done", f"OOB SQLi: found via {oob_data.get('technique', '?')}", oob_data)
                            else:
                                await _push("oob_sqli_done", "OOB SQLi: clean")
                        except Exception as e:
                            logger.debug(f"OOB SQLi error: {e}")
                            await _push("oob_sqli_done", "OOB SQLi: error")

                    # Subdomain Enumeration
                    if enabled_scanners.get("subdomain"):
                        await _push("subdomain", f"Enumerating subdomains for {base_domain}...")
                        try:
                            from subdomain_enum import enumerate_subdomains
                            sub_result = await enumerate_subdomains(base_domain, check_live=True, timeout=5.0)
                            if sub_result and hasattr(sub_result, 'subdomains') and sub_result.subdomains:
                                subs = [s if isinstance(s, str) else getattr(s, 'hostname', str(s)) for s in sub_result.subdomains[:50]]
                                scan["results"]["subdomains"] = subs
                                await _push("subdomain_done", f"Subdomains: {len(subs)} found", {"count": len(subs)})
                            else:
                                await _push("subdomain_done", "Subdomains: none found")
                        except Exception as e:
                            logger.debug(f"Subdomain enum error: {e}")
                            await _push("subdomain_done", "Subdomains: error")

                    # Directory Fuzzing
                    if enabled_scanners.get("dir_fuzz"):
                        await _push("dir_fuzz", "Fuzzing directories...")
                        try:
                            from dir_fuzzer import fuzz_directories
                            fuzz_result = await fuzz_directories(url, session=session, timeout=10)
                            if fuzz_result and hasattr(fuzz_result, 'found') and fuzz_result.found:
                                dirs = [{"path": d.path, "status": d.status_code, "size": getattr(d, 'content_length', 0)}
                                        for d in fuzz_result.found[:100]]
                                scan["results"]["directories"] = dirs
                                await _push("dir_fuzz_done", f"Dir fuzz: {len(dirs)} paths found", {"count": len(dirs)})
                            else:
                                await _push("dir_fuzz_done", "Dir fuzz: nothing found")
                        except Exception as e:
                            logger.debug(f"Dir fuzz error: {e}")
                            await _push("dir_fuzz_done", "Dir fuzz: error")

                    # API Brute Force
                    if enabled_scanners.get("api_brute"):
                        await _push("api_brute", "Brute forcing API endpoints...")
                        try:
                            from api_bruteforcer import bruteforce_api
                            api_result = await bruteforce_api(url)
                            if api_result and hasattr(api_result, 'endpoints') and api_result.endpoints:
                                eps = [{"url": e.url, "method": e.method, "status": e.status_code}
                                       for e in api_result.endpoints[:100]]
                                scan["results"]["api_endpoints_brute"] = eps
                                await _push("api_brute_done", f"API brute: {len(eps)} endpoints", {"count": len(eps)})
                            else:
                                await _push("api_brute_done", "API brute: nothing found")
                        except Exception as e:
                            logger.debug(f"API brute error: {e}")
                            await _push("api_brute_done", "API brute: error")

                    # Nuclei CVE Scan
                    if enabled_scanners.get("nuclei") and getattr(p, 'nuclei_runner', None):
                        await _push("nuclei", "Running Nuclei CVE scan...")
                        try:
                            nuc_result = await p.nuclei_runner.scan(url)
                            if nuc_result and hasattr(nuc_result, 'findings') and nuc_result.findings:
                                nucs = [{"template": f.template_id, "severity": f.severity,
                                         "name": f.name, "matched_at": f.matched_at}
                                        for f in nuc_result.findings[:50]]
                                scan["results"]["nuclei_results"] = nucs
                                await _push("nuclei_done", f"Nuclei: {len(nucs)} CVEs found", {"count": len(nucs)})
                            else:
                                await _push("nuclei_done", "Nuclei: clean")
                        except Exception as e:
                            logger.debug(f"Nuclei scan error: {e}")
                            await _push("nuclei_done", "Nuclei: error")

                # ── Scan complete ──
                all_vuln_count = len(all_sqli_results) + vuln_total
                scan["status"] = "completed"
                scan["completed"] = time.time()
                scan["results"]["secrets"] = [
                    {"type": getattr(s, 'type', ''), "key_name": getattr(s, 'key_name', ''),
                     "value": getattr(s, 'value', '')[:80], "category": getattr(s, 'category', ''),
                     "confidence": getattr(s, 'confidence', 0), "url": getattr(s, 'url', '')}
                    for s in all_secrets
                ]
                await _push("complete", f"Scan complete — {all_vuln_count} vulns, {len(all_secrets)} secrets, {len(all_dump_results)} dumps")
                p._save_state()

            except asyncio.CancelledError:
                scan["status"] = "cancelled"
                await _push("cancelled", "Scan was cancelled")
            except Exception as e:
                scan["status"] = "error"
                scan["error"] = str(e)
                await _push("error", f"Scan failed: {str(e)[:200]}")
                logger.error(f"WebApp scan error: {e}", exc_info=True)

        task = asyncio.create_task(_run_webapp_scan())
        self._active_scans[scan_id]["task"] = task
        return web.json_response({"scan_id": scan_id, "status": "started", "url": url})

    async def _api_scan_status(self, request: web.Request):
        """GET /api/scan/status/{scan_id} — Get scan progress."""
        scan_id = request.match_info["scan_id"]
        scan = self._active_scans.get(scan_id)
        if not scan:
            return web.json_response({"error": "Scan not found"}, status=404)
        return web.json_response({
            "scan_id": scan_id,
            "url": scan["url"],
            "status": scan["status"],
            "started": scan["started"],
            "completed": scan.get("completed"),
            "phases": scan["phases"],
            "results": scan["results"],
            "error": scan.get("error"),
        })

    # ──────────────── API: Key Checker (v9.2) ────────────────

    async def _api_validate_key(self, request: web.Request):
        """POST /api/validate-key — Validate an API key.

        Body: {"key_type": "stripe_sk", "key_value": "sk_live_..."}
          or: {"keys": [{"type": "stripe_sk", "value": "sk_live_..."}, ...]}
          or: {"auto_detect": "sk_live_abc123..."}  (auto-detect key type)
        """
        p = self.pipeline
        if not p.key_validator:
            return web.json_response({"error": "Key validator not available"}, status=503)

        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON"}, status=400)

        results = []

        # Mode 1: Auto-detect from raw text
        auto_text = body.get("auto_detect", "").strip()
        if auto_text:
            detected = p.key_validator.detect_keys(auto_text)
            if not detected:
                return web.json_response({"error": "No API keys detected in input", "results": []})
            for det in detected:
                try:
                    kv = await p.key_validator.validate_key(
                        det["type"], det["value"], source_url="webapp_keychecker",
                    )
                    results.append({
                        "key_type": kv.key_type,
                        "key_value": kv.display_key,
                        "is_live": kv.is_live,
                        "confidence": kv.confidence,
                        "risk_level": kv.risk_level,
                        "account_info": kv.account_info,
                        "permissions": kv.permissions,
                        "error": kv.error,
                        "checked_at": kv.checked_at,
                    })
                except Exception as e:
                    results.append({
                        "key_type": det["type"],
                        "key_value": det["value"][:20] + "...",
                        "is_live": False, "error": str(e),
                    })
            return web.json_response({"results": results})

        # Mode 2: Batch keys
        keys_list = body.get("keys", [])
        if keys_list:
            for key_info in keys_list[:20]:  # Max 20 keys per request
                ktype = key_info.get("type", "")
                kvalue = key_info.get("value", "").strip()
                if ktype and kvalue:
                    try:
                        kv = await p.key_validator.validate_key(
                            ktype, kvalue, source_url="webapp_keychecker",
                        )
                        results.append({
                            "key_type": kv.key_type,
                            "key_value": kv.display_key,
                            "is_live": kv.is_live,
                            "confidence": kv.confidence,
                            "risk_level": kv.risk_level,
                            "account_info": kv.account_info,
                            "permissions": kv.permissions,
                            "error": kv.error,
                            "checked_at": kv.checked_at,
                        })
                    except Exception as e:
                        results.append({
                            "key_type": ktype,
                            "key_value": kvalue[:20] + "...",
                            "is_live": False, "error": str(e),
                        })
            return web.json_response({"results": results})

        # Mode 3: Single key
        ktype = body.get("key_type", "").strip()
        kvalue = body.get("key_value", "").strip()
        if not ktype or not kvalue:
            return web.json_response({"error": "key_type and key_value required (or use auto_detect/keys)"}, status=400)

        try:
            kv = await p.key_validator.validate_key(
                ktype, kvalue, source_url="webapp_keychecker",
            )
            return web.json_response({
                "results": [{
                    "key_type": kv.key_type,
                    "key_value": kv.display_key,
                    "is_live": kv.is_live,
                    "confidence": kv.confidence,
                    "risk_level": kv.risk_level,
                    "account_info": kv.account_info,
                    "permissions": kv.permissions,
                    "error": kv.error,
                    "checked_at": kv.checked_at,
                }],
            })
        except Exception as e:
            return web.json_response({
                "results": [{
                    "key_type": ktype,
                    "key_value": kvalue[:20] + "...",
                    "is_live": False, "error": str(e),
                }],
            })

    async def _api_key_types(self, request: web.Request):
        """GET /api/key-types — List all supported key types for validation."""
        p = self.pipeline
        if not p.key_validator:
            return web.json_response({"types": []})

        types = []
        from key_validator import KEY_PATTERNS
        type_labels = {
            "stripe_sk": "Stripe Secret Key (Live)",
            "stripe_sk_test": "Stripe Secret Key (Test)",
            "stripe_pk": "Stripe Publishable Key (Live)",
            "stripe_pk_test": "Stripe Publishable Key (Test)",
            "stripe_rk": "Stripe Restricted Key (Live)",
            "stripe_rk_test": "Stripe Restricted Key (Test)",
            "aws_access": "AWS Access Key",
            "paypal_client": "PayPal Client ID",
            "paypal_secret": "PayPal Secret",
            "square_access": "Square Access Token",
            "square_app": "Square Application Token",
            "twilio_sid": "Twilio Account SID",
            "sendgrid": "SendGrid API Key",
            "mailgun": "Mailgun API Key",
            "slack_bot": "Slack Bot Token",
            "slack_user": "Slack User Token",
            "github_pat": "GitHub Personal Access Token",
            "github_oauth": "GitHub OAuth Token",
            "google_api": "Google API Key",
            "telegram_bot": "Telegram Bot Token",
            "discord_bot": "Discord Bot Token",
            "razorpay_key": "Razorpay Key ID",
            "razorpay_secret": "Razorpay Secret",
            "openai_key": "OpenAI API Key",
            "anthropic_key": "Anthropic API Key",
            "shopify_token": "Shopify Admin Token",
            "braintree_token": "Braintree Token",
            "adyen_key": "Adyen API Key",
            "adyen_client": "Adyen Client Key",
            "checkout_pk": "Checkout.com Public Key",
            "checkout_sk": "Checkout.com Secret Key",
            "flutterwave_sk": "Flutterwave Secret Key",
            "flutterwave_pk": "Flutterwave Public Key",
            "heroku": "Heroku API Key",
            "digitalocean": "DigitalOcean Token",
            "datadog": "Datadog API Key",
            "newrelic_license": "New Relic License Key",
            "sentry_dsn": "Sentry DSN",
            "pagerduty": "PagerDuty API Key",
            "cloudflare_api": "Cloudflare API Key",
            "cloudflare_token": "Cloudflare Token",
            "notion": "Notion API Key",
            "linear": "Linear API Key",
            "vercel": "Vercel Token",
            "supabase": "Supabase Service Key",
        }

        # Group by category
        payment_types = ["stripe_sk", "stripe_sk_test", "stripe_pk", "stripe_pk_test",
                         "stripe_rk", "stripe_rk_test", "paypal_client", "paypal_secret",
                         "square_access", "square_app", "razorpay_key", "razorpay_secret",
                         "braintree_token", "adyen_key", "adyen_client", "checkout_pk",
                         "checkout_sk", "flutterwave_sk", "flutterwave_pk"]
        cloud_types = ["aws_access", "heroku", "digitalocean", "cloudflare_api",
                       "cloudflare_token", "vercel", "supabase"]
        comms_types = ["twilio_sid", "sendgrid", "mailgun", "slack_bot", "slack_user",
                       "telegram_bot", "discord_bot"]
        dev_types = ["github_pat", "github_oauth", "google_api", "openai_key",
                     "anthropic_key", "shopify_token", "notion", "linear"]
        monitoring_types = ["datadog", "newrelic_license", "sentry_dsn", "pagerduty"]

        for ktype in p.key_validator._validators:
            category = "other"
            if ktype in payment_types:
                category = "payment"
            elif ktype in cloud_types:
                category = "cloud"
            elif ktype in comms_types:
                category = "communications"
            elif ktype in dev_types:
                category = "developer"
            elif ktype in monitoring_types:
                category = "monitoring"

            types.append({
                "type": ktype,
                "label": type_labels.get(ktype, ktype.replace("_", " ").title()),
                "category": category,
                "pattern_hint": KEY_PATTERNS.get(ktype, re.compile("")).pattern[:60] if ktype in KEY_PATTERNS else "",
            })

        return web.json_response({"types": types})

    # ──────────────── Phase 8: Threat Chain API ────────────────

    def _chain_to_dict(self, chain) -> dict:
        """Serialise an ExploitChain to a JSON-safe dict."""
        from datetime import datetime
        return {
            "domain": chain.domain,
            "chain_id": chain.chain_id,
            "risk_score": round(chain.risk_score, 1),
            "chain_complete": chain.chain_complete,
            "cards_found": chain.cards_found,
            "creds_found": chain.creds_found,
            "secrets_found": chain.secrets_found,
            "keys_found": chain.keys_found,
            "data_exfiltrated": chain.data_exfiltrated,
            "tags": chain.tags,
            "steps_count": len(chain.steps),
            "first_seen": chain.first_seen,
            "first_seen_str": datetime.fromtimestamp(chain.first_seen).strftime("%Y-%m-%d %H:%M"),
            "last_updated": chain.last_updated,
            "last_updated_str": datetime.fromtimestamp(chain.last_updated).strftime("%Y-%m-%d %H:%M"),
            "steps": [
                {
                    "phase": s.phase,
                    "action": s.action,
                    "timestamp": s.timestamp,
                    "age_str": s.age_str(),
                    "detail": s.detail,
                    "severity": s.severity,
                    "data_extracted": s.data_extracted,
                }
                for s in chain.steps[-20:]  # last 20 steps
            ],
        }

    async def _api_chains(self, request: web.Request):
        """GET /api/chains — All chains sorted by risk score (paginated)."""
        try:
            from threat_correlator import get_correlator
        except ImportError:
            return web.json_response({"chains": [], "total": 0, "error": "Correlation module not loaded"})
        try:
            correlator = get_correlator()
            page = int(request.query.get("page", 0))
            limit = min(int(request.query.get("limit", 50)), 200)
            all_chains = sorted(correlator.get_all_chains(),
                                key=lambda c: c.risk_score, reverse=True)
            total = len(all_chains)
            sliced = all_chains[page * limit:(page + 1) * limit]
            return web.json_response({
                "chains": [self._chain_to_dict(c) for c in sliced],
                "total": total,
                "page": page,
                "limit": limit,
            })
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)

    async def _api_chains_top(self, request: web.Request):
        """GET /api/chains/top?n=10 — Top N highest-value targets."""
        try:
            from threat_correlator import get_correlator
        except ImportError:
            return web.json_response({"chains": [], "error": "Correlation module not loaded"})
        try:
            n = min(int(request.query.get("n", 10)), 50)
            correlator = get_correlator()
            top = correlator.get_top_targets(n)
            return web.json_response({"chains": [self._chain_to_dict(c) for c in top]})
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)

    async def _api_chains_complete(self, request: web.Request):
        """GET /api/chains/complete — Only complete exploitation chains."""
        try:
            from threat_correlator import get_correlator
        except ImportError:
            return web.json_response({"chains": [], "error": "Correlation module not loaded"})
        try:
            correlator = get_correlator()
            complete = sorted(correlator.get_complete_chains(),
                              key=lambda c: c.risk_score, reverse=True)
            return web.json_response({
                "chains": [self._chain_to_dict(c) for c in complete],
                "total": len(complete),
            })
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)

    async def _api_chains_stats(self, request: web.Request):
        """GET /api/chains/stats — Correlator aggregate statistics."""
        try:
            from threat_correlator import get_correlator
        except ImportError:
            return web.json_response({"available": False})
        try:
            correlator = get_correlator()
            return web.json_response({"available": True, **correlator.get_stats()})
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)

    async def _api_chains_patterns(self, request: web.Request):
        """GET /api/chains/patterns — Cross-site reuse patterns."""
        try:
            from threat_correlator import get_correlator
        except ImportError:
            return web.json_response({"patterns": []})
        try:
            min_domains = int(request.query.get("min_domains", 2))
            correlator = get_correlator()
            patterns = correlator.get_cross_patterns(min_domains)
            return web.json_response({
                "patterns": [
                    {
                        "type": p.pattern_type,
                        "value_preview": p.value_preview,
                        "domains": p.domains[:20],
                        "domain_count": len(p.domains),
                        "count": p.count,
                        "first_seen": p.first_seen,
                    }
                    for p in patterns
                ],
                "total": len(patterns),
            })
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)

    async def _api_chain_detail(self, request: web.Request):
        """GET /api/chains/{domain} — Full chain detail for one domain."""
        try:
            from threat_correlator import get_correlator
        except ImportError:
            return web.json_response({"error": "Correlation module not loaded"}, status=503)
        domain = request.match_info["domain"]
        for _prefix in ("https://", "http://", "www."):
            if domain.startswith(_prefix):
                domain = domain[len(_prefix):]
        try:
            correlator = get_correlator()
            chain = correlator.get_chain(domain)
            if chain is None:
                return web.json_response({"error": f"No chain for domain: {domain}"}, status=404)
            return web.json_response(self._chain_to_dict(chain))
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)

    async def _api_chain_timeline(self, request: web.Request):
        """GET /api/chains/{domain}/timeline — Event timeline for a domain."""
        try:
            from threat_correlator import get_correlator
        except ImportError:
            return web.json_response({"events": [], "error": "Correlation module not loaded"})
        domain = request.match_info["domain"]
        for _prefix in ("https://", "http://", "www."):
            if domain.startswith(_prefix):
                domain = domain[len(_prefix):]
        try:
            from datetime import datetime
            correlator = get_correlator()
            events = correlator.get_domain_timeline(domain)
            return web.json_response({
                "domain": domain,
                "events": [
                    {
                        **e,
                        "ts_str": datetime.fromtimestamp(e["ts"]).strftime("%m-%d %H:%M"),
                    }
                    for e in events[-50:]  # last 50
                ],
                "total": len(events),
            })
        except Exception as e:
            return web.json_response({"error": str(e)}, status=500)

    # ──────────────── Phase 8b: Site Feeder ────────────────

    def _next_feed_job_id(self) -> str:
        self._feed_job_counter += 1
        return f"feed_{int(__import__('time').time())}_{self._feed_job_counter}"

    async def _run_feed_script(self, job_id: str, script: str,
                                urls: list, extra_args: list):
        """Run a feed script in a subprocess; track job state."""
        import tempfile, subprocess, sys as _sys
        job = self._feed_jobs[job_id]
        job["status"] = "running"
        job["started"] = __import__('datetime').datetime.utcnow().isoformat()
        job["processed"] = 0
        job["findings"] = 0

        # Write URLs to a temp file
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt",
                                         delete=False, prefix="mady_feed_") as tf:
            tf.write("\n".join(urls))
            tmp_path = tf.name

        ts = __import__('datetime').datetime.now().strftime("%Y%m%d_%H%M%S")
        out_csv = str(__import__('pathlib').Path(__file__).parent /
                      "exports" / f"{script.replace('feed_','').replace('.py','')}_{ts}.csv")

        cmd = [_sys.executable, str(__import__('pathlib').Path(__file__).parent / "scripts" / script),
               "--file", tmp_path,
               "--out", out_csv,
               "--workers", "20",
               ] + extra_args
        job["command"] = " ".join(cmd)
        job["out_csv"] = out_csv

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            job["pid"] = proc.pid
            stdout_lines = []
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                decoded = line.decode(errors="ignore").rstrip()
                stdout_lines.append(decoded)
                # Parse progress hints from output
                if "Scanned" in decoded or "scanned" in decoded:
                    job["log_tail"] = decoded
            await proc.wait()
            job["returncode"] = proc.returncode
            job["status"] = "complete" if proc.returncode == 0 else "error"
            job["log_tail"] = stdout_lines[-5:] if stdout_lines else []
            # Count findings from output CSV
            try:
                import csv as _csv
                with open(out_csv, newline="") as f:
                    job["findings"] = sum(1 for _ in _csv.reader(f)) - 1
            except Exception:
                job["findings"] = -1
        except Exception as e:
            job["status"] = "error"
            job["error"] = str(e)
        finally:
            try:
                __import__('os').unlink(tmp_path)
            except Exception:
                pass
        job["finished"] = __import__('datetime').datetime.utcnow().isoformat()

    def _parse_feed_body(self, body: dict) -> tuple[list, str]:
        """Extract URL list and optional note from request body."""
        urls = body.get("urls", [])
        if isinstance(urls, str):
            # Newline-separated text
            urls = [u.strip() for u in urls.splitlines() if u.strip()]
        elif not isinstance(urls, list):
            urls = []
        note = str(body.get("note", ""))
        return urls, note

    async def _api_feed_shopify(self, request: web.Request):
        """POST /api/feed/shopify — Queue a list of Shopify stores for scanning.
        Body: {"urls": ["https://shop1.com", ...], "note": "optional"}
        OR:   {"urls": "https://shop1.com\\nhttps://shop2.com\\n..."}
        """
        if not request.get("is_owner"):
            return web.json_response({"error": "Owner only"}, status=403)
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON"}, status=400)

        urls, note = self._parse_feed_body(body)
        if not urls:
            return web.json_response({"error": "No URLs provided"}, status=400)
        if len(urls) > 20000:
            return web.json_response({"error": "Max 20,000 URLs per job"}, status=400)

        job_id = self._next_feed_job_id()
        extra = []
        if body.get("proxy"):
            extra.append("--proxy")
        self._feed_jobs[job_id] = {
            "id": job_id, "type": "shopify", "note": note,
            "total": len(urls), "status": "queued",
            "submitted": __import__('datetime').datetime.utcnow().isoformat(),
        }
        asyncio.create_task(self._run_feed_script(job_id, "feed_shopify.py", urls, extra))
        return web.json_response({
            "job_id": job_id, "queued": len(urls),
            "message": f"Queued {len(urls)} Shopify targets",
        })

    async def _api_feed_stripe(self, request: web.Request):
        """POST /api/feed/stripe — Queue a list of Stripe sites for deep scanning.
        Body: {"urls": [...], "validate_keys": true/false}
        """
        if not request.get("is_owner"):
            return web.json_response({"error": "Owner only"}, status=403)
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON"}, status=400)

        urls, note = self._parse_feed_body(body)
        if not urls:
            return web.json_response({"error": "No URLs provided"}, status=400)
        if len(urls) > 5000:
            return web.json_response({"error": "Max 5,000 URLs per Stripe job"}, status=400)

        job_id = self._next_feed_job_id()
        extra = []
        if body.get("proxy"):
            extra.append("--proxy")
        if body.get("validate_keys"):
            extra.append("--validate")

        self._feed_jobs[job_id] = {
            "id": job_id, "type": "stripe", "note": note,
            "total": len(urls), "status": "queued",
            "submitted": __import__('datetime').datetime.utcnow().isoformat(),
        }
        asyncio.create_task(self._run_feed_script(job_id, "feed_stripe.py", urls, extra))
        return web.json_response({
            "job_id": job_id, "queued": len(urls),
            "message": f"Queued {len(urls)} Stripe targets",
        })

    async def _api_feed_status(self, request: web.Request):
        """GET /api/feed/status — All feed job statuses."""
        jobs = sorted(self._feed_jobs.values(),
                      key=lambda j: j.get("submitted", ""), reverse=True)
        return web.json_response({"jobs": jobs, "total": len(jobs)})

    async def _api_feed_cancel(self, request: web.Request):
        """DELETE /api/feed/{job_id} — Remove a completed/errored job from list."""
        job_id = request.match_info.get("job_id", "")
        if job_id not in self._feed_jobs:
            return web.json_response({"error": "Job not found"}, status=404)
        job = self._feed_jobs.pop(job_id)
        return web.json_response({"removed": job_id, "was_status": job.get("status")})

    # ──────────────── D26: Domain Aggregation & Export ────────────────

    async def _api_domains(self, request: web.Request):
        """GET /api/domains — Aggregate all findings by domain."""
        try:
            from urllib.parse import urlparse
            db = self.pipeline.db
            with db._lock:
                conn = db._get_conn()
                domains: dict = {}

                # Vulns
                for row in conn.execute("SELECT url, injection_type FROM vulnerable_urls").fetchall():
                    d = urlparse(row[0]).hostname or "unknown"
                    domains.setdefault(d, {"vulns": 0, "cards": 0, "secrets": 0, "keys": 0, "creds": 0})
                    domains[d]["vulns"] += 1

                # Cards
                for row in conn.execute("SELECT url FROM card_data").fetchall():
                    d = urlparse(row[0]).hostname or "unknown"
                    domains.setdefault(d, {"vulns": 0, "cards": 0, "secrets": 0, "keys": 0, "creds": 0})
                    domains[d]["cards"] += 1

                # Secrets
                for row in conn.execute("SELECT url FROM found_secrets").fetchall():
                    d = urlparse(row[0]).hostname or "unknown"
                    domains.setdefault(d, {"vulns": 0, "cards": 0, "secrets": 0, "keys": 0, "creds": 0})
                    domains[d]["secrets"] += 1

                # Keys
                for row in conn.execute("SELECT url FROM gateway_keys").fetchall():
                    d = urlparse(row[0]).hostname or "unknown"
                    domains.setdefault(d, {"vulns": 0, "cards": 0, "secrets": 0, "keys": 0, "creds": 0})
                    domains[d]["keys"] += 1

            # Build sorted list
            result = []
            for domain, counts in sorted(domains.items(), key=lambda x: sum(x[1].values()), reverse=True):
                counts["domain"] = domain
                counts["total"] = sum(v for v in counts.values() if isinstance(v, int))
                result.append(counts)

            return web.json_response({"domains": result[:200], "total_domains": len(domains)})
        except Exception as e:
            logger.error(f"Domain aggregation error: {e}")
            return web.json_response({"error": str(e)}, status=500)

    async def _api_export_csv(self, request: web.Request):
        """GET /api/export/findings.csv — Export all findings as CSV."""
        import csv
        import io

        try:
            db = self.pipeline.db
            with db._lock:
                conn = db._get_conn()
                output = io.StringIO()
                writer = csv.writer(output)

                # Header
                writer.writerow(["type", "url", "detail", "severity", "found_at"])

                # Vulns
                for row in conn.execute(
                    "SELECT url, injection_type, confidence, datetime(found_at,'unixepoch') FROM vulnerable_urls"
                ).fetchall():
                    writer.writerow(["vuln", row[0], row[1], row[2] or "high", row[3]])

                # Secrets
                for row in conn.execute(
                    "SELECT url, secret_type, category, datetime(found_at,'unixepoch') FROM found_secrets"
                ).fetchall():
                    writer.writerow(["secret", row[0], row[1], row[2] or "medium", row[3]])

                # Keys
                for row in conn.execute(
                    "SELECT url, key_type, confidence, datetime(found_at,'unixepoch') FROM gateway_keys"
                ).fetchall():
                    writer.writerow(["key", row[0], row[1], row[2] or "high", row[3]])

                # Cards
                for row in conn.execute(
                    "SELECT url, source, 'critical', datetime(found_at,'unixepoch') FROM card_data"
                ).fetchall():
                    writer.writerow(["card", row[0], row[1], "critical", row[3]])

            body = output.getvalue()
            return web.Response(
                body=body,
                content_type="text/csv",
                headers={"Content-Disposition": "attachment; filename=findings.csv"},
            )
        except Exception as e:
            logger.error(f"CSV export error: {e}")
            return web.json_response({"error": str(e)}, status=500)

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
        for ws in list(self._ws_clients):
            try:
                await ws.send_str(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            try:
                self._ws_clients.remove(ws)
            except ValueError:
                pass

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
        """Start the aiohttp server with SSL support."""
        self._runner = web.AppRunner(self.app)
        await self._runner.setup()
        
        # Try to load SSL certificate for HTTPS
        ssl_context = None
        cert_file = Path(__file__).parent / "webapp.crt"
        key_file = Path(__file__).parent / "webapp.key"
        
        if cert_file.exists() and key_file.exists():
            try:
                ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
                ssl_context.load_cert_chain(str(cert_file), str(key_file))
                logger.info(f"Loading SSL certificate: {cert_file}")
            except Exception as e:
                logger.warning(f"Failed to load SSL certificate: {e}. Running on HTTP.")
        
        # Create site with SSL if certificate is available
        site = web.TCPSite(self._runner, self.host, self.port, ssl_context=ssl_context)
        protocol = "https" if ssl_context else "http"
            
        await site.start()
        self._broadcast_task = asyncio.create_task(self._periodic_stats_broadcast())
        self._install_log_hook()
        self.push_log("info", "webapp", "🌸 WebApp server started")
        logger.info(f"🌸 MadyDorker WebApp started on {protocol}://{self.host}:{self.port}")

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
