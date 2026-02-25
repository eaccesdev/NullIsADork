#!/usr/bin/env python3
"""Post validated live keys to Telegram in batches, marking them posted.

Usage: python3 scripts/post_valid_keys.py --batch 5 --delay 1.5 --dry-run
"""
import argparse
import asyncio
import logging
import os
import sys
from math import ceil

# Ensure repo root is importable when invoked from venv
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from persistence import DorkerDB
from reporter import TelegramReporter
try:
    from config import config
except Exception:
    # Some deployments use config_v3.py which defines `DorkerConfig` dataclass
    try:
        import config_v3 as _cfg_mod
        if hasattr(_cfg_mod, "config"):
            config = _cfg_mod.config
        elif hasattr(_cfg_mod, "DorkerConfig"):
            # Instantiate with defaults so scripts can read values
            config = _cfg_mod.DorkerConfig()
        else:
            raise ImportError("config_v3 found but no `config` or `DorkerConfig` available")
    except Exception:
        raise

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("post_valid_keys")


def format_key_row(r: dict) -> str:
    # r contains id, key_type, key_hash, confidence, source_url, found_at
    kt = r.get("key_type") or r.get("type") or r.get("type")
    src = r.get("source_url") or r.get("source") or ""
    conf = r.get("confidence", 0.0)
    h = r.get("key_hash") or r.get("hash")
    return f"<b>{kt}</b> — <code>{h}</code> — {int(conf*100)}%\nSource: {src}"


async def post_batches(batch_size: int, delay: float, dry_run: bool):
    if not config.telegram_bot_token or not config.telegram_chat_id:
        logger.error("Telegram bot token or chat id not configured in `config`.")
        return

    db = DorkerDB()
    reporter = TelegramReporter(config.telegram_bot_token, config.telegram_chat_id, rate_limit=delay)

    live = db.get_live_keys(limit=1000)
    to_post = [r for r in live if not db.is_key_posted(r.get("key_hash"))]
    logger.info(f"Found {len(live)} live keys, {len(to_post)} unposted")
    if not to_post:
        return

    batches = [to_post[i:i+batch_size] for i in range(0, len(to_post), batch_size)]

    for i, batch in enumerate(batches, 1):
        parts = []
        for r in batch:
            parts.append(format_key_row(r))
        text = f"<b>Validated API Keys (batch {i}/{len(batches)})</b>\n\n" + "\n\n".join(parts)
        logger.info(f"Posting batch {i}/{len(batches)} ({len(batch)} keys)")
        if dry_run:
            print(text)
        else:
            try:
                await reporter.send_message(text)
                # mark posted
                for r in batch:
                    db.add_posted_key(r.get("key_hash"))
            except Exception as e:
                logger.exception(f"Failed to post batch {i}: {e}")
        await asyncio.sleep(delay)

    await reporter.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--batch", type=int, default=5)
    parser.add_argument("--delay", type=float, default=1.5)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    asyncio.run(post_batches(args.batch, args.delay, args.dry_run))


if __name__ == "__main__":
    main()
