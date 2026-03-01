#!/usr/bin/env python3
"""
purge_dead_keys.py
Validates every key/secret currently in all DBs via the live validator.
Live keys → kept (already posted in prior runs).
Dead keys → deleted from DB.
Unvalidatable (no validator) → kept as-is.
"""

import asyncio
import sqlite3
import sys
import os
import re
import time

sys.path.insert(0, os.path.dirname(__file__))

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
except ImportError:
    pass

from key_validator import KeyValidator
from reporter import TelegramReporter
from config_v3 import DorkerConfig
from persistence import DorkerDB

DATABASES = [
    "dorker.db",
    "dorker_cards.db",
    "dorker_scanner.db",
    "scan_results.db",
]

# Small delay between validations to avoid hammering APIs
INTER_REQUEST_DELAY = 1.0

# Max keys per API type per run (rate-limit safety)
MAX_PER_TYPE = 50


async def _validate_and_maybe_delete(
    validator: KeyValidator,
    db_path: str,
    tbl: str,
    row_id: int,
    value: str,
    key_type: str,
    source_url: str,
    stats: dict,
) -> str:
    """Returns 'live', 'dead', or 'unknown' (no validator).
    Live keys → posted to Telegram via validate_and_report.
    Dead keys → deleted from DB.
    """
    detected = validator.detect_keys(value)
    if not detected:
        # Try direct match if key_type is in validators
        detected = [{"type": key_type, "value": value}] if key_type in validator._validators else []

    if not detected:
        stats["no_validator"] += 1
        return "unknown"

    try:
        # validate_and_report: validates, posts live keys to Telegram, persists
        result = await validator.validate_and_report(
            detected[0]["type"],
            detected[0]["value"],
            source_url=source_url,
        )
    except Exception as e:
        stats["errors"] += 1
        return "unknown"

    await asyncio.sleep(INTER_REQUEST_DELAY)

    if result.is_live is True:
        stats["live"] += 1
        return "live"
    elif result.is_live is False:
        # Delete from the source database
        try:
            db = sqlite3.connect(db_path)
            if tbl == "gateway_keys":
                db.execute("DELETE FROM gateway_keys WHERE id = ?", (row_id,))
            else:
                db.execute("DELETE FROM found_secrets WHERE id = ?", (row_id,))
            db.commit()
            db.close()
            stats["purged"] += 1
        except Exception as e:
            stats["errors"] += 1
        return "dead"
    else:
        # Undetermined / no validator
        stats["no_validator"] += 1
        return "unknown"


async def main():
    print("=" * 65)
    print("Dead Key Purge — validate every stored key, delete dead ones")
    print("=" * 65)

    config = DorkerConfig()
    main_db = DorkerDB(config.sqlite_db_path)

    reporter = TelegramReporter(
        bot_token=config.telegram_bot_token,
        chat_id=config.telegram_group_id or config.telegram_chat_id,
    )

    validator = KeyValidator(config=config, reporter=reporter, db=main_db)

    total_stats = {"live": 0, "purged": 0, "no_validator": 0, "errors": 0, "skipped": 0}
    type_counts: dict = {}

    for dbf in DATABASES:
        if not os.path.exists(dbf):
            continue

        print(f"\n{'─'*50}")
        print(f"DB: {dbf}")
        print(f"{'─'*50}")

        stats = {"live": 0, "purged": 0, "no_validator": 0, "errors": 0, "skipped": 0}

        db = sqlite3.connect(dbf)
        db.row_factory = sqlite3.Row

        # ── gateway_keys ───────────────────────────────────────────
        try:
            rows = db.execute(
                "SELECT id, url, key_type, key_value FROM gateway_keys ORDER BY id DESC"
            ).fetchall()
            print(f"  gateway_keys: {len(rows)} rows")
            for row in rows:
                kt = row["key_type"] or ""
                kv = row["key_value"] or ""
                if not kv or len(kv.strip()) < 8:
                    stats["skipped"] += 1
                    continue
                # Rate-cap per type
                if type_counts.get(kt, 0) >= MAX_PER_TYPE:
                    stats["skipped"] += 1
                    continue

                outcome = await _validate_and_maybe_delete(
                    validator, dbf, "gateway_keys", row["id"],
                    kv, kt, row["url"] or "", stats,
                )
                type_counts[kt] = type_counts.get(kt, 0) + 1
                sym = {"live": "✅", "dead": "🗑️ ", "unknown": "⏭️"}.get(outcome, "?")
                print(f"    {sym} [{outcome}] {kt}: {kv[:40]}")
        except Exception as e:
            print(f"  [gateway_keys error] {e}")

        # ── found_secrets ──────────────────────────────────────────
        try:
            rows = db.execute(
                "SELECT id, url, secret_type, value FROM found_secrets ORDER BY id DESC"
            ).fetchall()
            print(f"  found_secrets: {len(rows)} rows")

            # Only validate high-value types to avoid wasting API calls on noise
            VALIDATE_SECRET_TYPES = {
                "github_token", "github_pat", "github_oauth", "github_user",
                "github_server", "github_refresh",
                "stripe_sk", "stripe_sk_test", "stripe_rk",
                "openai_key", "anthropic_key",
                "sendgrid", "mailgun", "twilio_sid",
                "slack_bot", "slack_user",
                "discord_bot",
                "google_api",
                "shopify_token",
                "aws_access",
                "checkout_sk",
            }

            for row in rows:
                st = row["secret_type"] or ""
                sv = row["value"] or ""
                if st not in VALIDATE_SECRET_TYPES:
                    stats["skipped"] += 1
                    continue
                if not sv or len(sv.strip()) < 8:
                    stats["skipped"] += 1
                    continue
                if type_counts.get(st, 0) >= MAX_PER_TYPE:
                    stats["skipped"] += 1
                    continue

                outcome = await _validate_and_maybe_delete(
                    validator, dbf, "found_secrets", row["id"],
                    sv, st, row["url"] or "", stats,
                )
                type_counts[st] = type_counts.get(st, 0) + 1
                sym = {"live": "✅", "dead": "🗑️ ", "unknown": "⏭️"}.get(outcome, "?")
                print(f"    {sym} [{outcome}] {st}: {sv[:40]}")
        except Exception as e:
            print(f"  [found_secrets error] {e}")

        db.close()

        print(f"\n  Result: live={stats['live']} purged={stats['purged']} "
              f"no_validator={stats['no_validator']} skipped={stats['skipped']} errors={stats['errors']}")
        for k, v in stats.items():
            total_stats[k] = total_stats.get(k, 0) + v

    print()
    print("=" * 65)
    print(f"TOTAL — live={total_stats['live']}  purged={total_stats['purged']}  "
          f"no_validator={total_stats['no_validator']}  "
          f"skipped={total_stats['skipped']}  errors={total_stats['errors']}")
    print("=" * 65)

    # Send summary to Telegram
    if total_stats["live"] + total_stats["purged"] > 0:
        try:
            await reporter.send_message(
                f"🧹 <b>Dead Key Purge Complete</b>\n"
                f"✅ Live: {total_stats['live']}\n"
                f"🗑️ Purged: {total_stats['purged']}\n"
                f"⏭️ No validator: {total_stats['no_validator']}\n"
                f"⏭️ Skipped: {total_stats['skipped']}"
            )
        except Exception:
            pass

    await validator.close()


if __name__ == "__main__":
    asyncio.run(main())
