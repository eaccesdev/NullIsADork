"""
MadyDorker v9.5c — Shared LLM Client

Centralised async Ollama client used by all LLM-powered modules:
  - Secret FP classification
  - Executive summary generation
  - ML filter second opinion
  - Cross-finding attack chains
  - Dork batch pre-scoring
  - Dump column understanding
  - SQLi post-scan validation
  - URL param scoring
  - Adaptive WAF bypass

Reads OLLAMA_URL / OLLAMA_MODEL from env.  One global instance, one
aiohttp session, retry with exponential backoff, token-budget cap.
"""

import asyncio
import logging
import os
import time
from typing import Optional

import aiohttp

logger = logging.getLogger("llm_client")

# ═══════════════════════════════════════════════════════════════
#   CIRCUIT BREAKER
# ═══════════════════════════════════════════════════════════════

_cb_failures: int = 0          # consecutive timeout/error count
_cb_open_until: float = 0.0    # monotonic time until circuit re-closes
_CB_THRESHOLD: int = 5         # v10m: 3→5 — less trigger-happy with 16-core server
_CB_COOLDOWN: float = 60.0     # v10m: 90→60s — recover faster from transient LLM hiccups


def _cb_record_failure() -> None:
    global _cb_failures, _cb_open_until
    _cb_failures += 1
    if _cb_failures >= _CB_THRESHOLD:
        _cb_open_until = time.monotonic() + _CB_COOLDOWN
        logger.warning(
            f"[LLM] Circuit breaker OPEN — skipping LLM for {_CB_COOLDOWN:.0f}s "
            f"after {_cb_failures} consecutive failures"
        )


def _cb_record_success() -> None:
    global _cb_failures
    _cb_failures = 0


def _cb_is_open() -> bool:
    return time.monotonic() < _cb_open_until


# ═══════════════════════════════════════════════════════════════
#   CONFIG
# ═══════════════════════════════════════════════════════════════

OLLAMA_URL: str = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "dolphin-mixtral")  # v10l: uncensored MoE — no injection analysis censorship
MAX_RETRIES: int = 1
REQUEST_TIMEOUT: float = 25.0        # v10m: 30→25s — 16 cores, MoE model is fast
RATE_LIMIT_RPM: int = 60             # v10m: 30→60 RPM — 16 cores sustain ~10 req/s with dolphin-mixtral
DEFAULT_TEMPERATURE: float = 0.3     # low creativity for classification tasks
DEFAULT_MAX_TOKENS: int = 128        # v10k: 512→128 — most callers need yes/no or short verdicts only


# ═══════════════════════════════════════════════════════════════
#   RATE LIMITER
# ═══════════════════════════════════════════════════════════════

class _RateLimiter:
    """Simple sliding-window rate limiter."""

    def __init__(self, rpm: int):
        self._interval = 60.0 / rpm
        self._last = 0.0
        self._lock: Optional[asyncio.Lock] = None

    def _get_lock(self) -> asyncio.Lock:
        """Lazily create lock to avoid issues with no running event loop on Python <3.10."""
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def acquire(self):
        async with self._get_lock():
            now = time.monotonic()
            wait = self._interval - (now - self._last)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()


_limiter = _RateLimiter(RATE_LIMIT_RPM)


# ═══════════════════════════════════════════════════════════════
#   SESSION MANAGEMENT
# ═══════════════════════════════════════════════════════════════

_session: Optional[aiohttp.ClientSession] = None
_session_lock: Optional[asyncio.Lock] = None


def _get_session_lock() -> asyncio.Lock:
    """Lazily create session lock to avoid issues with no running event loop."""
    global _session_lock
    if _session_lock is None:
        _session_lock = asyncio.Lock()
    return _session_lock


async def _get_session() -> aiohttp.ClientSession:
    global _session
    if _session is None or _session.closed:
        async with _get_session_lock():
            if _session is None or _session.closed:
                timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT)
                _session = aiohttp.ClientSession(timeout=timeout)
    return _session


async def close():
    """Shut down the shared session (call on app exit)."""
    global _session
    if _session and not _session.closed:
        await _session.close()
        _session = None


# ═══════════════════════════════════════════════════════════════
#   CORE CALL
# ═══════════════════════════════════════════════════════════════

async def ask(
    prompt: str,
    *,
    system: str = "",
    temperature: float = DEFAULT_TEMPERATURE,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    timeout: float = REQUEST_TIMEOUT,
    model: str = "",
) -> str:
    """Send a prompt to the local Ollama instance and return the text response.

    Args:
        prompt:      User / task prompt.
        system:      Optional system-level instruction prefix.
        temperature: Sampling temperature (lower = more deterministic).
        max_tokens:  Max tokens to generate.
        timeout:     Per-request timeout override.
        model:       Model override (default: env OLLAMA_MODEL).

    Returns:
        Generated text, or empty string on failure.
    """
    # Circuit breaker — bail immediately if Ollama has been repeatedly timing out
    if _cb_is_open():
        remaining = _cb_open_until - time.monotonic()
        logger.debug(f"[LLM] Circuit breaker open, skipping ({remaining:.0f}s remaining)")
        return ""

    await _limiter.acquire()

    session = await _get_session()
    url = f"{OLLAMA_URL.rstrip('/')}/api/generate"
    full_prompt = f"{system}\n\n{prompt}" if system else prompt

    payload = {
        "model": model or OLLAMA_MODEL,
        "prompt": full_prompt,
        "stream": False,
        "options": {
            "temperature": temperature,
            "num_predict": max_tokens,
        },
    }

    for attempt in range(MAX_RETRIES + 1):
        try:
            req_timeout = aiohttp.ClientTimeout(total=timeout)
            async with session.post(url, json=payload, timeout=req_timeout) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    text = data.get("response", "").strip()
                    if text:
                        _cb_record_success()
                        logger.debug(
                            f"LLM OK ({len(text)} chars, "
                            f"{data.get('eval_count', '?')} tok, "
                            f"{data.get('eval_duration', 0) / 1e9:.1f}s)"
                        )
                    return text
                else:
                    error = await resp.text()
                    logger.warning(
                        f"LLM API error (attempt {attempt + 1}/{MAX_RETRIES + 1}): "
                        f"{resp.status} — {error[:200]}"
                    )
                    _cb_record_failure()
        except asyncio.TimeoutError:
            logger.warning(f"LLM timeout (attempt {attempt + 1}/{MAX_RETRIES + 1})")
            _cb_record_failure()
        except aiohttp.ClientError as e:
            logger.warning(f"LLM connection error (attempt {attempt + 1}/{MAX_RETRIES + 1}): {e}")
            _cb_record_failure()

        if attempt < MAX_RETRIES:
            await asyncio.sleep(2 ** attempt)

    logger.error("LLM call failed after all retries")
    return ""


# ═══════════════════════════════════════════════════════════════
#   CONVENIENCE HELPERS
# ═══════════════════════════════════════════════════════════════

async def classify(
    prompt: str,
    options: list[str],
    *,
    system: str = "",
    temperature: float = 0.1,
) -> str:
    """Ask the LLM to pick one of the given options.

    Returns the matched option string, or empty string if no match.
    """
    options_str = " | ".join(options)
    full_prompt = (
        f"{prompt}\n\n"
        f"Reply with ONLY one of: {options_str}\n"
        f"No explanation."
    )
    raw = await ask(full_prompt, system=system, temperature=temperature, max_tokens=32)
    raw_lower = raw.lower().strip().strip(".")

    # Exact / substring match
    for opt in options:
        if opt.lower() in raw_lower:
            return opt
    return ""


async def score(
    prompt: str,
    *,
    system: str = "",
    temperature: float = 0.2,
) -> Optional[float]:
    """Ask the LLM to return a numeric score 0.0–1.0.

    Returns float or None on parse failure.
    """
    full_prompt = (
        f"{prompt}\n\n"
        f"Reply with ONLY a decimal number between 0.0 and 1.0.\n"
        f"No explanation."
    )
    raw = await ask(full_prompt, system=system, temperature=temperature, max_tokens=16)
    try:
        val = float(raw.strip())
        return max(0.0, min(1.0, val))
    except (ValueError, TypeError):
        return None


async def is_available() -> bool:
    """Quick health check — can we reach Ollama?"""
    try:
        session = await _get_session()
        async with session.get(
            f"{OLLAMA_URL.rstrip('/')}/api/tags",
            timeout=aiohttp.ClientTimeout(total=5),
        ) as resp:
            return resp.status == 200
    except Exception:
        return False
