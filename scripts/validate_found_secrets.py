#!/usr/bin/env python3
"""Batch-validate recent found_secrets using KeyValidator.

Usage: python3 scripts/validate_found_secrets.py --limit 200 --concurrency 5 --dry-run

This script will:
- Load recent secrets from the DB
- Attempt to detect key types in each secret value
- Validate detected keys with KeyValidator
- Persist live keys into key_validations (KeyValidator handles this)
- Delete secret rows that are determined to be dead/false-positives

Run this on the dorker host (where network access and the DB exist).
"""
import argparse
import asyncio
import logging
import os
import sys
from typing import List, Dict

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env"))
except ImportError:
    pass

from persistence import DorkerDB
from key_validator import KeyValidator
from reporter import TelegramReporter
from config_v3 import DorkerConfig

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("validate_secrets")


async def validate_loop(limit: int, concurrency: int, dry_run: bool):
    config = DorkerConfig()
    db = DorkerDB(config.sqlite_db_path)
    reporter = TelegramReporter(
        bot_token=config.telegram_bot_token,
        chat_id=config.telegram_group_id or config.telegram_chat_id,
    ) if not dry_run else None
    kv = KeyValidator(config=config, reporter=reporter, db=db)
    kv.concurrent = concurrency
    kv._sem = asyncio.Semaphore(concurrency)

    # Types that have proper validators and are worth checking
    VALIDATABLE_TYPES = set(kv._validators.keys())

    secrets = db.get_secrets(limit=limit)
    logger.info(f"Loaded {len(secrets)} secrets (limit={limit})")

    to_check = []
    for s in secrets:
        sid = s.get("id")
        val = s.get("value", "")
        url = s.get("url", "")
        # Use DB secret_type directly — do NOT use detect_keys() here because
        # vague regex patterns (pagerduty, datadog etc.) would accidentally
        # match noise values and cause false-positive deletions.
        st = s.get("secret_type", "")
        if not st or st not in VALIDATABLE_TYPES:
            # No validator for this type — skip (keep as-is)
            continue
        if not val or len(val.strip()) < 8:
            continue
        to_check.append({"id": sid, "type": st, "value": val, "url": url})

    logger.info(f"Prepared {len(to_check)} candidate key checks (validatable types only)")

    async def _check_item(item):
        sid = item["id"]
        ktype = item["type"]
        kvalue = item["value"]
        url = item.get("url", "")
        try:
            # Use validate_and_report directly — it validates, posts live keys
            # to Telegram, and persists. Single call avoids _checked dedup issue.
            res = await kv.validate_and_report(ktype, kvalue, url)
        except Exception as e:
            logger.exception(f"Validate exception for id={sid} type={ktype}: {e}")
            return {"id": sid, "live": False, "error": str(e)}

        if res.is_live:
            logger.info(f"LIVE: id={sid} type={ktype} (confidence={res.confidence})")
            return {"id": sid, "live": True, "result": res}
        elif res.is_live is False:
            logger.info(f"DEAD: id={sid} type={ktype}")
            if not dry_run:
                deleted = db.delete_secret_by_id(sid)
                if deleted:
                    logger.debug(f"Deleted secret id={sid} from DB")
            return {"id": sid, "live": False}
        else:
            logger.debug(f"NO VALIDATOR: id={sid} type={ktype} — keeping")
            return {"id": sid, "live": None}

    # Run checks with concurrency
    sem = asyncio.Semaphore(concurrency)

    async def worker(it):
        async with sem:
            return await _check_item(it)

    tasks = [worker(it) for it in to_check]
    results = await asyncio.gather(*tasks)

    # Summary
    live = [r for r in results if r.get("live") is True]
    dead = [r for r in results if r.get("live") is False]
    unknown = [r for r in results if r.get("live") is None]
    logger.info(
        f"Validation complete: {len(live)} live, {len(dead)} dead, "
        f"{len(unknown)} no-validator (of {len(results)})"
    )

    await kv.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=5)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    asyncio.run(validate_loop(args.limit, args.concurrency, args.dry_run))


if __name__ == "__main__":
    main()
