"""
MadyDorker — Cron-like Scan Scheduler with Delta Tracking

Provides recurring scans, cron-style scheduling, and delta finding tracking
("new since last scan").  Wraps the pipeline's existing run_single_cycle()
without modifying its logic.

Usage (from main pipeline or Telegram command):

    from scan_scheduler import ScanScheduler
    scheduler = ScanScheduler(pipeline=pipeline, db=pipeline.db)
    await scheduler.add_job("daily-scan", interval_hours=24)
    await scheduler.add_job("quick-check", cron="0 */6 * * *")
    await scheduler.start()
    ...
    await scheduler.stop()
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, List, Optional, Set

from loguru import logger

# ──────────────────── Cron Parser (minimal) ────────────────────

_CRON_FIELDS = ("minute", "hour", "day", "month", "weekday")


def _parse_cron_field(spec: str, min_val: int, max_val: int) -> Set[int]:
    """Parse a single cron field like '*/5' or '1,3,5' or '0-23'."""
    values: Set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if part == "*":
            values.update(range(min_val, max_val + 1))
        elif part.startswith("*/"):
            step = int(part[2:])
            values.update(range(min_val, max_val + 1, step))
        elif "-" in part:
            lo, hi = part.split("-", 1)
            values.update(range(int(lo), int(hi) + 1))
        else:
            values.add(int(part))
    return values


def _parse_cron(expr: str) -> Dict[str, Set[int]]:
    """Parse a 5-field cron expression.  Returns dict of field → set of valid values."""
    parts = expr.strip().split()
    if len(parts) != 5:
        raise ValueError(f"Cron expression must have 5 fields, got {len(parts)}: {expr!r}")
    ranges = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 6)]
    return {
        name: _parse_cron_field(part, lo, hi)
        for (name, part, (lo, hi)) in zip(_CRON_FIELDS, parts, ranges)
    }


def _next_cron_match(cron: Dict[str, Set[int]], after: datetime) -> datetime:
    """Find the next datetime matching the cron schedule after `after`."""
    dt = after.replace(second=0, microsecond=0)
    dt = dt.replace(minute=dt.minute + 1)  # Start from next minute
    # Brute-force search (max ~525,600 minutes = 1 year)
    for _ in range(525_600):
        if (dt.minute in cron["minute"] and
            dt.hour in cron["hour"] and
            dt.day in cron["day"] and
            dt.month in cron["month"] and
            dt.weekday() in cron["weekday"]):
            return dt
        dt = dt.replace(minute=dt.minute + 1) if dt.minute < 59 else \
             dt.replace(hour=dt.hour + 1, minute=0) if dt.hour < 23 else \
             dt.replace(day=dt.day + 1, hour=0, minute=0) if True else dt
        # Handle overflow properly
        try:
            dt = datetime(dt.year, dt.month, dt.day, dt.hour, dt.minute, tzinfo=timezone.utc)
        except ValueError:
            # Month overflow
            if dt.month < 12:
                dt = datetime(dt.year, dt.month + 1, 1, 0, 0, tzinfo=timezone.utc)
            else:
                dt = datetime(dt.year + 1, 1, 1, 0, 0, tzinfo=timezone.utc)
    raise RuntimeError("Could not find next cron match within 1 year")


# ──────────────────── Data Models ────────────────────

@dataclass
class ScheduledJob:
    """A scheduled scan job."""
    name: str
    interval_hours: float = 0          # 0 = cron-based
    cron_expr: str = ""                # Empty = interval-based
    last_run: float = 0                # Unix timestamp
    next_run: float = 0                # Unix timestamp
    run_count: int = 0
    enabled: bool = True
    # Delta tracking
    last_finding_counts: Dict[str, int] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "ScheduledJob":
        return ScheduledJob(**{k: v for k, v in d.items() if k in ScheduledJob.__dataclass_fields__})


@dataclass
class DeltaReport:
    """Tracks new findings since last scan."""
    new_vulns: int = 0
    new_cards: int = 0
    new_secrets: int = 0
    new_credentials: int = 0
    new_keys: int = 0
    scan_duration_s: float = 0
    timestamp: float = field(default_factory=time.time)

    def summary(self) -> str:
        parts = []
        if self.new_vulns:
            parts.append(f"🔴 {self.new_vulns} new vulns")
        if self.new_cards:
            parts.append(f"💳 {self.new_cards} new cards")
        if self.new_secrets:
            parts.append(f"🔑 {self.new_secrets} new secrets")
        if self.new_credentials:
            parts.append(f"👤 {self.new_credentials} new creds")
        if self.new_keys:
            parts.append(f"🏪 {self.new_keys} new keys")
        if not parts:
            parts.append("No new findings")
        mins = int(self.scan_duration_s / 60)
        return " | ".join(parts) + f" (scan: {mins}m)"


# ──────────────────── Scheduler ────────────────────

class ScanScheduler:
    """
    Manages scheduled/recurring scans with delta tracking.

    Does NOT modify any existing pipeline logic.  Simply calls
    pipeline.run_single_cycle() at the scheduled times and tracks
    what changed.
    """

    SAVE_FILE = "schedule_state.json"

    def __init__(self, pipeline: Any = None, db: Any = None,
                 reporter: Any = None, state_dir: str = ""):
        self.pipeline = pipeline
        self.db = db
        self.reporter = reporter
        self._jobs: Dict[str, ScheduledJob] = {}
        self._tasks: Dict[str, asyncio.Task] = {}
        self._running = False
        self._state_path = Path(state_dir or ".") / self.SAVE_FILE

    # ──── Job Management ────

    def add_job(self, name: str, interval_hours: float = 0,
                cron: str = "") -> ScheduledJob:
        """Add a scheduled scan job.  Either interval_hours or cron must be set."""
        if not interval_hours and not cron:
            raise ValueError("Either interval_hours or cron must be set")

        job = ScheduledJob(name=name, interval_hours=interval_hours, cron_expr=cron)

        if cron:
            parsed = _parse_cron(cron)
            nxt = _next_cron_match(parsed, datetime.now(timezone.utc))
            job.next_run = nxt.timestamp()
        else:
            job.next_run = time.time() + (interval_hours * 3600)

        self._jobs[name] = job
        self._save_state()
        logger.info(f"[Scheduler] Added job '{name}' — "
                     f"{'cron: ' + cron if cron else f'every {interval_hours}h'}")
        return job

    def remove_job(self, name: str) -> bool:
        if name in self._jobs:
            del self._jobs[name]
            if name in self._tasks:
                self._tasks[name].cancel()
                del self._tasks[name]
            self._save_state()
            return True
        return False

    def list_jobs(self) -> List[ScheduledJob]:
        return list(self._jobs.values())

    def get_job(self, name: str) -> Optional[ScheduledJob]:
        return self._jobs.get(name)

    # ──── Lifecycle ────

    async def start(self) -> None:
        """Start all scheduled jobs."""
        self._running = True
        self._load_state()
        for name, job in self._jobs.items():
            if job.enabled:
                self._tasks[name] = asyncio.create_task(
                    self._run_loop(job), name=f"sched-{name}"
                )
        logger.info(f"[Scheduler] Started with {len(self._tasks)} active job(s)")

    async def stop(self) -> None:
        """Stop all scheduled jobs."""
        self._running = False
        for task in self._tasks.values():
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        self._tasks.clear()
        self._save_state()
        logger.info("[Scheduler] Stopped")

    # ──── Execution Loop ────

    async def _run_loop(self, job: ScheduledJob) -> None:
        """Main loop for a single scheduled job."""
        try:
            while self._running and job.enabled:
                # Wait until next_run
                delay = max(0, job.next_run - time.time())
                if delay > 0:
                    logger.debug(f"[Scheduler] '{job.name}' sleeping {delay:.0f}s")
                    await asyncio.sleep(delay)

                if not self._running:
                    break

                # Snapshot current counts for delta
                before = self._snapshot_counts()

                # Execute scan
                t0 = time.time()
                logger.info(f"[Scheduler] '{job.name}' starting scan cycle #{job.run_count + 1}")

                try:
                    if self.reporter:
                        try:
                            await self.reporter.send_message(
                                f"⏰ <b>Scheduled scan starting:</b> {job.name}\n"
                                f"Run #{job.run_count + 1}"
                            )
                        except Exception:
                            pass

                    if self.pipeline:
                        await self.pipeline.run_single_cycle()

                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    logger.error(f"[Scheduler] '{job.name}' scan error: {e}")

                duration = time.time() - t0
                job.run_count += 1
                job.last_run = time.time()

                # Compute delta
                after = self._snapshot_counts()
                delta = DeltaReport(
                    new_vulns=after.get("vulns", 0) - before.get("vulns", 0),
                    new_cards=after.get("cards", 0) - before.get("cards", 0),
                    new_secrets=after.get("secrets", 0) - before.get("secrets", 0),
                    new_credentials=after.get("credentials", 0) - before.get("credentials", 0),
                    new_keys=after.get("keys", 0) - before.get("keys", 0),
                    scan_duration_s=duration,
                )
                job.last_finding_counts = after

                # Report delta
                if self.reporter:
                    try:
                        await self.reporter.send_message(
                            f"⏰ <b>Scheduled scan complete:</b> {job.name}\n"
                            f"{delta.summary()}"
                        )
                    except Exception:
                        pass

                logger.info(f"[Scheduler] '{job.name}' done: {delta.summary()}")

                # Calculate next run
                if job.cron_expr:
                    parsed = _parse_cron(job.cron_expr)
                    nxt = _next_cron_match(parsed, datetime.now(timezone.utc))
                    job.next_run = nxt.timestamp()
                else:
                    job.next_run = time.time() + (job.interval_hours * 3600)

                self._save_state()

        except asyncio.CancelledError:
            logger.debug(f"[Scheduler] '{job.name}' cancelled")

    # ──── Delta Tracking ────

    def _snapshot_counts(self) -> Dict[str, int]:
        """Take a snapshot of current finding counts from the database."""
        if not self.db:
            return {}
        try:
            return {
                "vulns": self.db.get_vuln_count() if hasattr(self.db, "get_vuln_count") else 0,
                "cards": self.db.get_card_count() if hasattr(self.db, "get_card_count") else 0,
                "secrets": self.db.get_secret_count() if hasattr(self.db, "get_secret_count") else 0,
                "credentials": self.db.get_credential_count() if hasattr(self.db, "get_credential_count") else 0,
                "keys": self.db.get_gateway_count() if hasattr(self.db, "get_gateway_count") else 0,
            }
        except Exception:
            return {}

    # ──── Persistence ────

    def _save_state(self) -> None:
        """Save scheduler state to disk."""
        try:
            data = {name: job.to_dict() for name, job in self._jobs.items()}
            self._state_path.write_text(json.dumps(data, indent=2))
        except Exception as e:
            logger.debug(f"[Scheduler] Failed to save state: {e}")

    def _load_state(self) -> None:
        """Load scheduler state from disk."""
        try:
            if self._state_path.exists():
                data = json.loads(self._state_path.read_text())
                for name, d in data.items():
                    if name not in self._jobs:
                        self._jobs[name] = ScheduledJob.from_dict(d)
                logger.debug(f"[Scheduler] Loaded {len(data)} job(s) from state file")
        except Exception as e:
            logger.debug(f"[Scheduler] Failed to load state: {e}")

    # ──── Telegram Helpers ────

    def status_text(self) -> str:
        """Return a formatted status string for Telegram."""
        if not self._jobs:
            return "⏰ No scheduled jobs configured."
        lines = ["⏰ <b>Scheduled Scans</b>\n"]
        for job in self._jobs.values():
            status = "✅" if job.enabled else "⏸"
            schedule = job.cron_expr or f"every {job.interval_hours}h"
            next_dt = datetime.fromtimestamp(job.next_run, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if job.next_run else "—"
            lines.append(
                f"{status} <b>{job.name}</b>\n"
                f"   Schedule: {schedule}\n"
                f"   Runs: {job.run_count} | Next: {next_dt}"
            )
            if job.last_finding_counts:
                counts = " | ".join(f"{k}: {v}" for k, v in job.last_finding_counts.items())
                lines.append(f"   Last totals: {counts}")
            lines.append("")
        return "\n".join(lines)
