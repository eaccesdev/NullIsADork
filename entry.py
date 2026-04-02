"""entry.py — MadyDorker entry point & Telegram bot setup.

Keeps all bot wiring, handler registration, and startup/shutdown hooks
separate from the core pipeline logic in main_v3.py.

Usage:
    python entry.py          # same as python main_v3.py
    python -m entry          # module mode
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys
from typing import Optional

from loguru import logger

from config_v3 import DorkerConfig
from session_pool import cleanup_all_pools

# ---------------------------------------------------------------------------
# Lazy-import the pipeline class (avoids pulling the whole scanner graph at
# import time when only the entry point is needed, e.g. for testing).
# ---------------------------------------------------------------------------


def _get_pipeline_cls():
    from main_v3 import MadyDorkerPipeline
    return MadyDorkerPipeline


# ---------------------------------------------------------------------------
# Module-level singleton (shared with pipeline.reporting via seeding)
# ---------------------------------------------------------------------------

pipeline = None
pipeline_task: Optional[asyncio.Task] = None


def get_pipeline(config: DorkerConfig = None):
    """Get or create the global MadyDorkerPipeline singleton."""
    global pipeline
    if pipeline is None:
        PipelineCls = _get_pipeline_cls()
        pipeline = PipelineCls(config)
    return pipeline


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def main(config: DorkerConfig = None):
    """Boot MadyDorker — with or without a Telegram bot interface."""
    config = config or DorkerConfig()

    # Allow HEADLESS_MODE env var to skip Telegram requirement
    headless_override = os.getenv("HEADLESS_MODE", "").lower() in ("1", "true", "yes")
    
    if not config.telegram_bot_token and not headless_override:
        logger.error(
            "No bot token configured! Set DORKER_BOT_TOKEN or use HEADLESS_MODE=1"
        )
        sys.exit(1)

    # --- Headless mode (no python-telegram-bot) ---
    # Check if telegram module is available
    try:
        from telegram import Update  # noqa: F401
        from telegram.ext import (
            Application,
            CommandHandler,
            CallbackQueryHandler,
            MessageHandler,
            ContextTypes,
            filters,
        )
        HAS_PTB = True
    except ImportError:
        HAS_PTB = False
    
    run_headless = headless_override or not HAS_PTB
    
    if run_headless:
        if headless_override:
            logger.info("[HEADLESS] Running in headless mode (TELEGRAM disabled)")
        else:
            logger.warning(
                "python-telegram-bot not installed, running pipeline without bot interface"
            )
        p = get_pipeline(config)

        async def _headless_run():
            try:
                await p.start()
            finally:
                await cleanup_all_pools()

        asyncio.run(_headless_run())
        return

    # --- Telegram bot mode ---
    from main_v3 import VERSION

    logger.info(f"Starting MadyDorker v{VERSION} Telegram Bot...")

    # SIGHUP handler registered inside post_init for async loop compatibility
    def _sighup_reload():
        """SIGHUP callback — runs in the event loop thread (no signal frame)."""
        logger.info("[SIGHUP] Received — triggering hot reload...")
        try:
            p = get_pipeline()
            results = p.hot_reload()
            logger.info(f"[SIGHUP] Hot reload results: {results}")
        except Exception as e:
            logger.error(f"[SIGHUP] Hot reload failed: {e}")

    app = Application.builder().token(config.telegram_bot_token).build()

    # ── Handler registration ──────────────────────────────────────────
    chat_filter = (
        filters.ChatType.PRIVATE
        | filters.ChatType.GROUP
        | filters.ChatType.SUPERGROUP
    )

    import pipeline.reporting as _rep_module
    from pipeline.reporting import (
        cmd_start, menu_callback, reg_callback,
        cmd_masschk, _handle_feed_upload,
    )

    # Universal (no chat_filter)
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_start))
    app.add_handler(CallbackQueryHandler(menu_callback, pattern=r"^menu_"))
    app.add_handler(
        CallbackQueryHandler(reg_callback, pattern=r"^reg_(approve|deny)_")
    )

    # Phase 8b: Mass bulk file checker
    app.add_handler(
        MessageHandler(
            filters.Document.TXT | filters.Document.FileExtension("csv"),
            _handle_feed_upload,
        )
    )
    app.add_handler(CommandHandler("masschk", cmd_masschk, filters=chat_filter))

    # All Phase 1-8b command handlers from pipeline/reporting.py
    _rep_module.register_handlers(app, chat_filter)

    # Ensure owner is always registered & activated
    _owner_p = get_pipeline(config)
    _owner_p.db.ensure_owner(config.owner_user_id)
    logger.info(f"Owner user {config.owner_user_id} ensured in registered_users.")

    # Seed reporting.py's pipeline singleton
    _rep_module.pipeline = _owner_p

    # ── Auto-start pipeline ──────────────────────────────────────────
    if config.auto_start_pipeline:

        async def post_init(application: Application) -> None:  # type: ignore[name-defined]
            # Suppress known-harmless asyncio Future noise
            _IGNORED = (
                "TargetClosedError",
                "Target page, context or browser has been closed",
                "BaseSubprocessTransport",
            )

            def _asyncio_exc_handler(loop, ctx):
                exc = ctx.get("exception")
                msg = ctx.get("message", "")
                exc_str = repr(exc) if exc else ""
                if any(s in exc_str or s in msg for s in _IGNORED):
                    return
                loop.default_exception_handler(ctx)

            asyncio.get_event_loop().set_exception_handler(_asyncio_exc_handler)

            # H2 fix: Register SIGHUP via loop.add_signal_handler (async-safe)
            try:
                asyncio.get_event_loop().add_signal_handler(signal.SIGHUP, _sighup_reload)
            except (NotImplementedError, OSError, AttributeError):
                # Windows or restricted environment — fall back to signal.signal
                try:
                    signal.signal(signal.SIGHUP, lambda *_: _sighup_reload())
                except (AttributeError, OSError):
                    pass  # SIGHUP not available on this platform

            global pipeline_task
            p = get_pipeline(config)
            _auto_chat = int(config.telegram_group_id or config.telegram_chat_id)
            p.set_telegram_context(
                application.bot, _auto_chat, report_group_id=_auto_chat
            )
            logger.info("Auto-starting pipeline (auto_start_pipeline=True)...")
            pipeline_task = asyncio.create_task(p.start())

            # WebApp server
            try:
                from webapp_api import MadyWebApp

                if getattr(config, "webapp_enabled", True):
                    _wp = getattr(config, "webapp_port", 8443)
                    _wh = getattr(config, "webapp_host", "0.0.0.0")
                    _wk = getattr(config, "webapp_api_key", "")
                    p._webapp = MadyWebApp(p, host=_wh, port=_wp, api_key=_wk)
                    await p._webapp.start()
            except ImportError:
                pass
            except Exception as e:
                logger.error(f"WebApp server failed to start: {e}")

        app.post_init = post_init

    # ── Shutdown hook ────────────────────────────────────────────────
    async def post_shutdown(application: Application) -> None:  # type: ignore[name-defined]
        logger.info("[Shutdown] Cleaning up session pools...")
        await cleanup_all_pools()
        logger.info("[Shutdown] Session pools cleaned up")

    app.post_shutdown = post_shutdown

    # ── Global error handler ─────────────────────────────────────────
    async def _error_handler(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:  # type: ignore[name-defined]
        err_msg = str(context.error) if context.error else "unknown"
        if any(
            s in err_msg.lower()
            for s in ("bad gateway", "gateway timeout", "timed out", "connection reset")
        ):
            cmd = (
                getattr(getattr(update, "message", None), "text", "?")
                if update
                else "?"
            )
            logger.warning(f"Transient Telegram error for [{cmd}]: {err_msg}")
            return
        logger.error(f"Unhandled exception: {context.error}", exc_info=context.error)

    app.add_error_handler(_error_handler)

    logger.info("Bot handlers registered, starting polling...")
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
