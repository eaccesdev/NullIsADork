"""
MadyDorker — Prometheus Metrics Exporter

Exposes scan/finding metrics at /metrics for Prometheus scraping.
Runs as an independent lightweight HTTP server on a configurable port.

Usage (optional — does NOT modify existing code):

    from metrics_exporter import MetricsServer
    server = MetricsServer(pipeline=my_pipeline, port=9090)
    await server.start()     # Call once at startup
    await server.stop()      # Call at shutdown

Or standalone:
    python metrics_exporter.py   # Starts on :9090 with dummy data
"""

from __future__ import annotations

import asyncio
import os
import time
from typing import Any, Dict, Optional

from aiohttp import web

try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False
from loguru import logger

# ──────────────────── Metric Counters ────────────────────

class Metrics:
    """Thread-safe metric counters updated by the pipeline."""

    def __init__(self):
        self.start_time = time.time()
        # Counters (monotonically increasing)
        self.urls_scanned = 0
        self.dorks_searched = 0
        self.vulns_found = 0
        self.cards_found = 0
        self.credentials_found = 0
        self.secrets_found = 0
        self.gateway_keys_found = 0
        self.dumps_completed = 0
        self.errors_total = 0
        self.telegram_messages_sent = 0
        # Gauges (current value)
        self.active_workers = 0
        self.queue_size = 0
        self.rss_mb = 0.0
        self.cycle_number = 0
        self.engines_alive = 0

    def to_prometheus(self) -> str:
        """Render all metrics in Prometheus exposition format."""
        lines = [
            "# HELP madydorker_up Whether the bot is running",
            "# TYPE madydorker_up gauge",
            "madydorker_up 1",
            "",
            "# HELP madydorker_uptime_seconds Seconds since process start",
            "# TYPE madydorker_uptime_seconds gauge",
            f"madydorker_uptime_seconds {time.time() - self.start_time:.0f}",
            "",
            "# HELP madydorker_urls_scanned_total Total URLs scanned",
            "# TYPE madydorker_urls_scanned_total counter",
            f"madydorker_urls_scanned_total {self.urls_scanned}",
            "",
            "# HELP madydorker_dorks_searched_total Total dork searches",
            "# TYPE madydorker_dorks_searched_total counter",
            f"madydorker_dorks_searched_total {self.dorks_searched}",
            "",
            "# HELP madydorker_vulns_found_total Vulnerabilities discovered",
            "# TYPE madydorker_vulns_found_total counter",
            f"madydorker_vulns_found_total {self.vulns_found}",
            "",
            "# HELP madydorker_cards_found_total Payment cards extracted",
            "# TYPE madydorker_cards_found_total counter",
            f"madydorker_cards_found_total {self.cards_found}",
            "",
            "# HELP madydorker_credentials_found_total Credentials extracted",
            "# TYPE madydorker_credentials_found_total counter",
            f"madydorker_credentials_found_total {self.credentials_found}",
            "",
            "# HELP madydorker_secrets_found_total Secrets/keys extracted",
            "# TYPE madydorker_secrets_found_total counter",
            f"madydorker_secrets_found_total {self.secrets_found}",
            "",
            "# HELP madydorker_gateway_keys_found_total Gateway keys extracted",
            "# TYPE madydorker_gateway_keys_found_total counter",
            f"madydorker_gateway_keys_found_total {self.gateway_keys_found}",
            "",
            "# HELP madydorker_dumps_completed_total Successful SQL dumps",
            "# TYPE madydorker_dumps_completed_total counter",
            f"madydorker_dumps_completed_total {self.dumps_completed}",
            "",
            "# HELP madydorker_errors_total Total errors",
            "# TYPE madydorker_errors_total counter",
            f"madydorker_errors_total {self.errors_total}",
            "",
            "# HELP madydorker_telegram_messages_sent_total Telegram messages sent",
            "# TYPE madydorker_telegram_messages_sent_total counter",
            f"madydorker_telegram_messages_sent_total {self.telegram_messages_sent}",
            "",
            "# HELP madydorker_active_workers Current active async workers",
            "# TYPE madydorker_active_workers gauge",
            f"madydorker_active_workers {self.active_workers}",
            "",
            "# HELP madydorker_queue_size URLs waiting in queue",
            "# TYPE madydorker_queue_size gauge",
            f"madydorker_queue_size {self.queue_size}",
            "",
            "# HELP madydorker_rss_mb Resident memory in MB",
            "# TYPE madydorker_rss_mb gauge",
            f"madydorker_rss_mb {self.rss_mb:.1f}",
            "",
            "# HELP madydorker_cycle_number Current scan cycle",
            "# TYPE madydorker_cycle_number gauge",
            f"madydorker_cycle_number {self.cycle_number}",
            "",
            "# HELP madydorker_engines_alive Alive search engines",
            "# TYPE madydorker_engines_alive gauge",
            f"madydorker_engines_alive {self.engines_alive}",
            "",
        ]
        return "\n".join(lines) + "\n"


# ──────────────────── Metrics Server ────────────────────

class MetricsServer:
    """
    Lightweight HTTP server serving Prometheus metrics.

    Reads counters from the pipeline's reporter.stats and DB counts
    on each /metrics request.  Runs on a separate port so it never
    interferes with the main webapp.
    """

    def __init__(self, pipeline: Any = None, port: int = 9090):
        self.pipeline = pipeline
        self.port = port
        self.metrics = Metrics()
        self._app = web.Application()
        self._app.router.add_get("/metrics", self._handle_metrics)
        self._app.router.add_get("/health", self._handle_health)
        self._runner: Optional[web.AppRunner] = None

    async def start(self) -> None:
        """Start the metrics HTTP server."""
        self._runner = web.AppRunner(self._app, access_log=None)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "0.0.0.0", self.port)
        await site.start()
        logger.info(f"Prometheus metrics server listening on :{self.port}/metrics")

    async def stop(self) -> None:
        if self._runner:
            await self._runner.cleanup()

    def _sync_from_pipeline(self) -> None:
        """Pull current values from the pipeline (if available)."""
        p = self.pipeline
        if p is None:
            return
        try:
            if _HAS_PSUTIL:
                proc = psutil.Process()
                self.metrics.rss_mb = proc.memory_info().rss / 1048576
        except Exception:
            pass

        # Reporter stats
        if hasattr(p, "reporter") and p.reporter:
            stats = p.reporter.stats
            self.metrics.telegram_messages_sent = getattr(stats, "messages_sent", 0)
            self.metrics.cards_found = getattr(stats, "cards_reported", 0)
            self.metrics.secrets_found = getattr(stats, "secrets_reported", 0)
            self.metrics.credentials_found = getattr(stats, "credentials_reported", 0)
            self.metrics.gateway_keys_found = getattr(stats, "keys_reported", 0)
            self.metrics.vulns_found = getattr(stats, "vulns_reported", 0)
            self.metrics.errors_total = getattr(stats, "errors", 0)

        # Pipeline state
        self.metrics.cycle_number = getattr(p, "_cycle_count", 0)
        self.metrics.dorks_searched = getattr(p, "_total_dorks_searched", 0)
        self.metrics.urls_scanned = getattr(p, "_total_urls_processed", 0)

        # Queue size
        if hasattr(p, "_url_queue"):
            self.metrics.queue_size = p._url_queue.qsize()

    async def _handle_metrics(self, request: web.Request) -> web.Response:
        self._sync_from_pipeline()
        return web.Response(
            body=self.metrics.to_prometheus().encode("utf-8"),
            content_type="text/plain; version=0.0.4; charset=utf-8",
        )

    async def _handle_health(self, request: web.Request) -> web.Response:
        return web.json_response({"status": "ok", "service": "metrics"})


# ──────────────────── Standalone ────────────────────

if __name__ == "__main__":
    async def _main():
        server = MetricsServer(port=int(os.getenv("METRICS_PORT", "9090")))
        await server.start()
        print(f"Metrics server running on http://0.0.0.0:{server.port}/metrics")
        try:
            await asyncio.Event().wait()
        except (KeyboardInterrupt, asyncio.CancelledError):
            await server.stop()

    asyncio.run(_main())
