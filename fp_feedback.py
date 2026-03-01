"""
MadyDorker — False-Positive Feedback Loop

Provides Telegram inline-button handlers for users to mark findings as
false-positive (FP) or true-positive (TP).  Persists labels to a local
JSON file and optionally feeds them back into the ML filter for retraining.

Purely additive — does NOT modify existing scan/dump/report logic.

Integration:
    # In pipeline/reporting.py register_handlers():
    from fp_feedback import fp_callback, build_fp_buttons
    app.add_handler(CallbackQueryHandler(fp_callback, pattern=r"^fp_"))
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from loguru import logger

try:
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
    from telegram.ext import ContextTypes
    HAS_TELEGRAM = True
except ImportError:
    HAS_TELEGRAM = False


# ──── Data Models ────

@dataclass
class FPLabel:
    """A single false-positive / true-positive label from a user."""
    finding_id: str           # Hash or unique ID of the finding
    finding_type: str         # sqli, xss, card, secret, etc.
    url: str                  # Target URL
    parameter: str = ""       # Affected parameter
    verdict: str = ""         # "fp" or "tp"
    user_id: int = 0          # Telegram user who labeled
    timestamp: float = 0.0    # When the label was applied
    notes: str = ""           # Optional free-text note

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = time.time()


class FPStore:
    """
    Persists FP/TP labels to a JSON file.

    Thread-safe for single-process use (no concurrent writers expected
    since Telegram handlers are sequential per-chat).
    """

    def __init__(self, filepath: str = "fp_labels.json"):
        self.filepath = Path(filepath)
        self._labels: Dict[str, FPLabel] = {}
        self._load()

    def _load(self):
        if self.filepath.exists():
            try:
                data = json.loads(self.filepath.read_text())
                for fid, entry in data.items():
                    self._labels[fid] = FPLabel(**entry)
                logger.debug(f"[FP] Loaded {len(self._labels)} labels from {self.filepath}")
            except Exception as e:
                logger.error(f"[FP] Failed to load labels: {e}")

    def _save(self):
        try:
            self.filepath.write_text(
                json.dumps(
                    {fid: asdict(lbl) for fid, lbl in self._labels.items()},
                    indent=2,
                )
            )
        except Exception as e:
            logger.error(f"[FP] Failed to save labels: {e}")

    def add_label(self, label: FPLabel) -> None:
        self._labels[label.finding_id] = label
        self._save()
        logger.info(
            f"[FP] {label.verdict.upper()} labeled: {label.finding_type} "
            f"id={label.finding_id[:12]} by user={label.user_id}"
        )

    def get_verdict(self, finding_id: str) -> Optional[str]:
        """Return 'fp' or 'tp' if labeled, else None."""
        lbl = self._labels.get(finding_id)
        return lbl.verdict if lbl else None

    def is_false_positive(self, finding_id: str) -> bool:
        return self.get_verdict(finding_id) == "fp"

    def stats(self) -> Dict[str, int]:
        fp = sum(1 for l in self._labels.values() if l.verdict == "fp")
        tp = sum(1 for l in self._labels.values() if l.verdict == "tp")
        return {"total": len(self._labels), "fp": fp, "tp": tp}

    def get_fps_by_type(self) -> Dict[str, int]:
        """Count FPs grouped by finding_type."""
        counts: Dict[str, int] = {}
        for lbl in self._labels.values():
            if lbl.verdict == "fp":
                counts[lbl.finding_type] = counts.get(lbl.finding_type, 0) + 1
        return counts

    def export_training_data(self) -> List[Dict[str, Any]]:
        """Export labeled data for ML retraining."""
        return [
            {
                "url": lbl.url,
                "parameter": lbl.parameter,
                "type": lbl.finding_type,
                "label": 0 if lbl.verdict == "fp" else 1,
            }
            for lbl in self._labels.values()
            if lbl.verdict in ("fp", "tp")
        ]

    def clear(self) -> int:
        count = len(self._labels)
        self._labels.clear()
        self._save()
        return count


# ──── Global store ────
_store: Optional[FPStore] = None


def get_fp_store() -> FPStore:
    global _store
    if _store is None:
        _store = FPStore()
    return _store


# ──── Telegram Integration ────

def make_finding_id(finding_type: str, url: str, parameter: str = "") -> str:
    """Generate a deterministic short ID for a finding."""
    import hashlib
    raw = f"{finding_type}:{url}:{parameter}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def build_fp_buttons(finding_id: str) -> "InlineKeyboardMarkup":
    """
    Build inline keyboard with FP/TP buttons for a finding message.

    Returns an InlineKeyboardMarkup that can be passed to _send_message's
    reply_markup parameter.
    """
    if not HAS_TELEGRAM:
        # Fallback for aiohttp path — return dict-like structure
        class _FakeMarkup:
            def __init__(self, kb):
                self.inline_keyboard = kb
        class _FakeButton:
            def __init__(self, text, callback_data="", url=""):
                self.text = text
                self.callback_data = callback_data
                self.url = url
        return _FakeMarkup([
            [
                _FakeButton("❌ False Positive", callback_data=f"fp_mark_fp_{finding_id}"),
                _FakeButton("✅ True Positive", callback_data=f"fp_mark_tp_{finding_id}"),
            ]
        ])

    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("❌ False Positive", callback_data=f"fp_mark_fp_{finding_id}"),
            InlineKeyboardButton("✅ True Positive", callback_data=f"fp_mark_tp_{finding_id}"),
        ]
    ])


async def fp_callback(update: "Update", context: "ContextTypes.DEFAULT_TYPE"):
    """
    Handle FP/TP button presses.

    Callback data format: fp_mark_{verdict}_{finding_id}
    """
    query = update.callback_query
    if not query or not query.data:
        return

    data = query.data  # e.g. "fp_mark_fp_abc123def456"
    parts = data.split("_", 3)  # ["fp", "mark", "fp", "abc123def456"]
    if len(parts) < 4 or parts[1] != "mark":
        await query.answer("⚠️ Invalid callback data")
        return

    verdict = parts[2]  # "fp" or "tp"
    finding_id = parts[3]

    if verdict not in ("fp", "tp"):
        await query.answer("⚠️ Unknown verdict")
        return

    store = get_fp_store()

    # Extract finding info from the message text (best-effort)
    msg_text = query.message.text or "" if query.message else ""
    finding_type = _guess_finding_type(msg_text)

    label = FPLabel(
        finding_id=finding_id,
        finding_type=finding_type,
        url=_extract_url(msg_text),
        verdict=verdict,
        user_id=query.from_user.id if query.from_user else 0,
    )
    store.add_label(label)

    # Update the message to show the verdict
    emoji = "❌" if verdict == "fp" else "✅"
    verdict_text = "FALSE POSITIVE" if verdict == "fp" else "TRUE POSITIVE"
    user_name = query.from_user.first_name if query.from_user else "Unknown"

    await query.answer(f"{emoji} Marked as {verdict_text}")

    # Edit the reply markup to show who labeled it
    try:
        if HAS_TELEGRAM:
            new_markup = InlineKeyboardMarkup([
                [InlineKeyboardButton(
                    f"{emoji} {verdict_text} — by {user_name}",
                    callback_data="fp_noop"
                )]
            ])
        else:
            new_markup = None

        if new_markup:
            await query.edit_message_reply_markup(reply_markup=new_markup)
    except Exception:
        pass  # Message may be too old to edit


def _guess_finding_type(text: str) -> str:
    """Best-effort extraction of finding type from message text."""
    text_lower = text.lower()
    for ftype in ("sqli", "xss", "ssti", "lfi", "ssrf", "rce", "idor",
                  "card", "secret", "credential", "key", "cors", "crlf",
                  "jwt", "redirect", "xxe", "cmdi", "nosql", "graphql"):
        if ftype in text_lower:
            return ftype
    return "unknown"


def _extract_url(text: str) -> str:
    """Best-effort URL extraction from message text."""
    import re
    m = re.search(r'https?://\S+', text)
    return m.group(0) if m else ""
