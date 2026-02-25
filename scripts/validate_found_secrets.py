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
from typing import List, Dict

from persistence import DorkerDB
from key_validator import KeyValidator

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("validate_secrets")


async def validate_loop(limit: int, concurrency: int, dry_run: bool):
    db = DorkerDB()
    kv = KeyValidator(config=None, reporter=None, db=db)
    kv.concurrent = concurrency
    kv._sem = asyncio.Semaphore(concurrency)

    secrets = db.get_secrets(limit=limit)
    logger.info(f"Loaded {len(secrets)} secrets (limit={limit})")

    to_check = []
    for s in secrets:
        sid = s.get("id")
        val = s.get("value", "")
        url = s.get("url", "")
        # Detect types from value
        detected = kv.detect_keys(val)
        if not detected:
            # Try using the DB secret_type as hint
            st = s.get("secret_type", "")
            if st:
                detected = [{"type": st, "value": val}]
        if not detected:
            logger.debug(f"No key patterns detected for id={sid} url={url}")
            # Consider these low-confidence; skip deletion unless user agrees
            continue
        for d in detected:
            ktype = d.get("type")
            kvalue = d.get("value")
            to_check.append({"id": sid, "type": ktype, "value": kvalue, "url": url})

    logger.info(f"Prepared {len(to_check)} candidate key checks")

    async def _check_item(item):
        sid = item["id"]
        ktype = item["type"]
        kvalue = item["value"]
        url = item.get("url", "")
        try:
            res = await kv.validate_key(ktype, kvalue, url)
        except Exception as e:
            logger.exception(f"Validate exception for id={sid} type={ktype}: {e}")
            return {"id": sid, "live": False, "error": str(e)}

        if res.is_live:
            logger.info(f"LIVE: id={sid} type={ktype} value={kvalue} (confidence={res.confidence})")
            # Persist via validate_and_report to ensure DB tables updated
            if not dry_run:
                try:
                    await kv.validate_and_report(ktype, kvalue, url)
                except Exception as e:
                    logger.debug(f"persist error: {e}")
            return {"id": sid, "live": True, "result": res}
        else:
            logger.info(f"DEAD: id={sid} type={ktype}")
            if not dry_run:
                deleted = db.delete_secret_by_id(sid)
                if deleted:
                    logger.debug(f"Deleted secret id={sid} from DB")
            return {"id": sid, "live": False}

    # Run checks with concurrency
    sem = asyncio.Semaphore(concurrency)

    async def worker(it):
        async with sem:
            return await _check_item(it)

    tasks = [worker(it) for it in to_check]
    results = await asyncio.gather(*tasks)

    # Summary
    live = [r for r in results if r.get("live")]
    dead = [r for r in results if not r.get("live")]
    logger.info(f"Validation complete: {len(live)} live, {len(dead)} dead (of {len(results)})")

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
