"""
Search Engines Module v2 — Health tracking, pagination, session reuse,
adaptive rate limiting, dork effectiveness scoring
"""

import re
import random
import asyncio
import time
from typing import List, Optional, Dict, Tuple
import base64
from urllib.parse import quote, urljoin, urlparse, parse_qs, unquote
from bs4 import BeautifulSoup
import aiohttp
from loguru import logger
from collections import defaultdict
from enum import Enum

# Captcha solver integration (Phase 1)
try:
    from captcha_solver import CaptchaSolver, SitekeyExtractor, CaptchaType
    _HAS_CAPTCHA_SOLVER = True
except ImportError:
    _HAS_CAPTCHA_SOLVER = False

# Proxy manager integration (Phase 2)
try:
    from proxy_manager import ProxyManager, ProxyInfo
    _HAS_PROXY_MANAGER = True
except ImportError:
    _HAS_PROXY_MANAGER = False

# Headless browser integration (Phase 3 — search resilience)
try:
    from browser_engine import BrowserManager, BrowserSearchEngine
    _HAS_BROWSER = True
except ImportError:
    _HAS_BROWSER = False


# ────────────────────────── ENGINE STATUS ENUM ──────────────────────────

class EngineStatus(Enum):
    """Per-engine operational status (from DVParser EngineManager pattern)."""
    ACTIVE = "active"          # Normal operation
    COOLDOWN = "cooldown"      # Temporary backoff after failures
    BLOCKED = "blocked"        # Detected IP/engine ban (403/captcha)
    THROTTLED = "throttled"    # Returning fewer results than expected


# ────────────────────────── ENGINE HEALTH TRACKER ──────────────────────────

class EngineHealth:
    """Tracks success/failure rate per engine with cooldown, per-engine
    adaptive delays, and fine-grained status tracking.

    Enhanced with DVParser EngineManager pattern:
    - EngineStatus enum (ACTIVE / COOLDOWN / BLOCKED / THROTTLED)
    - Per-engine adaptive delay based on individual failure rate
    - Blocked status on captcha / 403 detection
    - Throttled status when result count drops below threshold
    """

    def __init__(self, cooldown: float = 120, blocked_cooldown: float = 300):
        self.cooldown = cooldown
        self.blocked_cooldown = blocked_cooldown
        self._success: Dict[str, int] = defaultdict(int)
        self._failure: Dict[str, int] = defaultdict(int)
        self._consecutive_fail: Dict[str, int] = defaultdict(int)
        self._cooldown_until: Dict[str, float] = {}
        self._status: Dict[str, EngineStatus] = {}
        self._requests: Dict[str, int] = defaultdict(int)
        # Per-engine delay params (adaptive) — tuned for speed
        self._base_delay_min: float = 0.3
        self._base_delay_max: float = 1.0
        # Exponential backoff for persistently blocked engines
        self._block_count: Dict[str, int] = defaultdict(int)

    def record_success(self, engine: str, count: int = 1):
        self._success[engine] += 1
        self._requests[engine] += 1
        self._consecutive_fail[engine] = 0
        self._block_count[engine] = 0  # Reset exponential backoff on success
        # If engine was throttled and now returning well, restore ACTIVE
        if self._status.get(engine) == EngineStatus.THROTTLED and count >= 3:
            self._status[engine] = EngineStatus.ACTIVE
        elif self._status.get(engine) != EngineStatus.BLOCKED:
            self._status[engine] = EngineStatus.ACTIVE

    def record_failure(self, engine: str):
        self._failure[engine] += 1
        self._requests[engine] += 1
        self._consecutive_fail[engine] += 1
        if self._consecutive_fail[engine] >= 5:
            # Extended cooldown after 5 consecutive failures
            self._cooldown_until[engine] = time.time() + self.cooldown * 2
            self._status[engine] = EngineStatus.BLOCKED
            if self._consecutive_fail[engine] == 5:  # Log only once on transition
                logger.warning(f"Engine {engine} BLOCKED — {self.cooldown * 2:.0f}s cooldown")
        elif self._consecutive_fail[engine] >= 3:
            self._cooldown_until[engine] = time.time() + self.cooldown
            self._status[engine] = EngineStatus.COOLDOWN
            if self._consecutive_fail[engine] == 3:  # Log only once
                logger.warning(f"Engine {engine} cooled down for {self.cooldown}s")

    def record_blocked(self, engine: str):
        """Mark engine as blocked (captcha / 403 / hard ban).
        Uses exponential backoff — engines that keep getting blocked
        stay blocked longer (up to 1 hour).
        Idempotent: if already BLOCKED, concurrent tasks won't re-escalate."""
        if self._status.get(engine) == EngineStatus.BLOCKED:
            return  # Already blocked — don't re-escalate from concurrent requests
        self._failure[engine] += 1
        self._requests[engine] += 1
        self._consecutive_fail[engine] += 1
        self._block_count[engine] += 1
        # Exponential backoff: 300s, 600s, 900s, 900s, ... (v10f: capped at 3× / 300s base)
        backoff_multiplier = min(self._block_count[engine], 3)  # Cap at 3x
        effective_cooldown = self.blocked_cooldown * backoff_multiplier
        self._cooldown_until[engine] = time.time() + effective_cooldown
        self._status[engine] = EngineStatus.BLOCKED
        if self._block_count[engine] <= 2:
            logger.warning(f"Engine {engine} BLOCKED (captcha/ban) — {effective_cooldown:.0f}s cooldown")
        # After 2 blocks, stop spamming logs — it's clearly a persistent block

    def record_throttled(self, engine: str):
        """Mark engine as throttled (returning fewer results than expected)."""
        self._status[engine] = EngineStatus.THROTTLED

    def get_status(self, engine: str) -> EngineStatus:
        """Get current status of an engine."""
        if not self.is_available(engine):
            return self._status.get(engine, EngineStatus.COOLDOWN)
        return self._status.get(engine, EngineStatus.ACTIVE)

    def is_available(self, engine: str) -> bool:
        return time.time() >= self._cooldown_until.get(engine, 0)

    def reset_for_new_cycle(self):
        """Clear stale block states carried over from the previous search cycle.

        Engines whose cooldown has already expired get their failure/block counters
        reset so they start the new cycle fresh.  Engines still inside their active
        cooldown window are left untouched — they genuinely need the remaining time.
        """
        now = time.time()
        to_clear = [
            eng for eng, until in list(self._cooldown_until.items())
            if now >= until  # cooldown window already expired — state is stale
        ]
        for eng in to_clear:
            del self._cooldown_until[eng]
            self._status.pop(eng, None)
            self._consecutive_fail[eng] = 0
            self._block_count[eng] = 0
        if to_clear:
            logger.debug(
                f"[EngineHealth] Cleared stale block state for "
                f"{len(to_clear)} engines at cycle start: {to_clear}"
            )

    def success_rate(self, engine: str) -> float:
        total = self._success[engine] + self._failure[engine]
        return self._success[engine] / total if total else 1.0

    def get_delay_for_engine(self, engine: str) -> float:
        """Per-engine adaptive delay based on individual failure rate.
        Higher failure rate → longer delay. Blocked engines get max delay.
        From DVParser EngineManager pattern."""
        status = self.get_status(engine)
        if status == EngineStatus.BLOCKED:
            return 0.0  # Skip instantly — blocked engines are checked in is_available()
        if status == EngineStatus.THROTTLED:
            return random.uniform(1.0, 2.0)  # Brief delay for throttled

        fail_rate = 1.0 - self.success_rate(engine)
        # Scale delay: 0% fail = base, 50% fail = 1.5x base, 100% fail = 2x base
        multiplier = 1.0 + (fail_rate * 1.0)
        delay_min = self._base_delay_min * multiplier
        delay_max = self._base_delay_max * multiplier
        return random.uniform(delay_min, min(delay_max, 3.0))

    def sorted_engines(self, names: List[str]) -> List[str]:
        available = [n for n in names if self.is_available(n)]
        cooled = [n for n in names if not self.is_available(n)]
        # Sort available by: ACTIVE first, then THROTTLED, then by success rate
        def _sort_key(n):
            status = self.get_status(n)
            status_priority = {EngineStatus.ACTIVE: 0, EngineStatus.THROTTLED: 1,
                               EngineStatus.COOLDOWN: 2, EngineStatus.BLOCKED: 3}
            return (status_priority.get(status, 9), -self.success_rate(n))
        available.sort(key=_sort_key)
        return available + cooled

    def get_stats(self) -> Dict:
        engines = set(list(self._success.keys()) + list(self._failure.keys()))
        return {
            name: {
                "success": self._success[name],
                "fail": self._failure[name],
                "requests": self._requests[name],
                "rate": f"{self.success_rate(name):.0%}",
                "status": self.get_status(name).value,
                "available": self.is_available(name),
                "delay": f"{self.get_delay_for_engine(name):.1f}s",
            }
            for name in engines
        }


# ────────────────────────── DORK EFFECTIVENESS SCORER ──────────────────────────

class DorkScorer:
    """v7.0 Step 6: Outcome-aware dork scorer with DB warm-start.

    Scores dorks by a weighted formula:
        base  = hits / uses               (URL yield rate)
        bonus = vulns*10 + cards*50 + secrets*5 + creds*8
        penalty = max(0, uses - 20) * 0.5   (only when zero outcomes)
        score = base + bonus - penalty

    On startup, warm_start() loads historical scores from the DB so the
    scorer doesn't start cold every restart.
    """

    # Outcome multipliers (match persistence.py get_top_dorks weights)
    W_VULN = 10.0
    W_CARD = 50.0
    W_SECRET = 5.0
    W_CRED = 8.0
    DEAD_USES_THRESHOLD = 20
    DEAD_PENALTY_PER_USE = 0.5

    def __init__(self):
        self._hits: Dict[str, int] = defaultdict(int)
        self._uses: Dict[str, int] = defaultdict(int)
        self._vulns: Dict[str, int] = defaultdict(int)
        self._cards: Dict[str, int] = defaultdict(int)
        self._secrets: Dict[str, int] = defaultdict(int)
        self._creds: Dict[str, int] = defaultdict(int)

    # ── warm-start from DB ──────────────────────────────────────────────

    def warm_start(self, rows: List[Dict]):
        """Load historical dork scores from DB rows.

        Each row should have keys: dork, hits, uses, vulns_found,
        cards_found, secrets_found, creds_found.
        """
        loaded = 0
        for r in rows:
            dork = r.get("dork", "")
            if not dork:
                continue
            self._hits[dork] = r.get("hits", 0)
            self._uses[dork] = r.get("uses", 0)
            self._vulns[dork] = r.get("vulns_found", 0)
            self._cards[dork] = r.get("cards_found", 0)
            self._secrets[dork] = r.get("secrets_found", 0)
            self._creds[dork] = r.get("creds_found", 0)
            loaded += 1
        if loaded:
            logger.info(f"[DorkScorer] Warm-started with {loaded} dorks from DB")

    # ── recording ───────────────────────────────────────────────────────

    def record(self, dork: str, url_count: int):
        """Record URL yield for a dork search."""
        self._hits[dork] += url_count
        self._uses[dork] += 1

    def record_outcome(self, dork: str, vulns: int = 0, cards: int = 0,
                       secrets: int = 0, creds: int = 0):
        """Record scan outcomes (vulns/cards/secrets/creds) for a dork."""
        if vulns:
            self._vulns[dork] += vulns
        if cards:
            self._cards[dork] += cards
        if secrets:
            self._secrets[dork] += secrets
        if creds:
            self._creds[dork] += creds

    # ── scoring ─────────────────────────────────────────────────────────

    def score(self, dork: str) -> float:
        """Weighted score: URL yield + outcome bonuses - dead-dork penalty."""
        uses = self._uses.get(dork, 0)
        if not uses:
            return 0.5  # Untried — neutral priority

        base = self._hits[dork] / uses
        bonus = (
            self._vulns[dork] * self.W_VULN
            + self._cards[dork] * self.W_CARD
            + self._secrets[dork] * self.W_SECRET
            + self._creds[dork] * self.W_CRED
        )
        # Dead-dork penalty: many uses, zero outcomes
        total_outcomes = (self._vulns[dork] + self._cards[dork]
                          + self._secrets[dork] + self._creds[dork])
        penalty = 0.0
        if uses >= self.DEAD_USES_THRESHOLD and total_outcomes == 0:
            penalty = (uses - self.DEAD_USES_THRESHOLD) * self.DEAD_PENALTY_PER_USE
        return base + bonus - penalty

    def sort_dorks(self, dorks: List[str]) -> List[str]:
        """Sort dorks by weighted score, interleaving untried every 5th slot."""
        tried = [d for d in dorks if d in self._uses]
        untried = [d for d in dorks if d not in self._uses]
        tried.sort(key=lambda d: self.score(d), reverse=True)
        result = []
        untried_iter = iter(untried)
        for i, d in enumerate(tried):
            result.append(d)
            if (i + 1) % 5 == 0:
                try:
                    result.append(next(untried_iter))
                except StopIteration:
                    pass
        for d in untried_iter:
            result.append(d)
        return result

    def get_top(self, n: int = 20) -> List[Tuple[str, float]]:
        scored = [(d, self.score(d)) for d in self._uses]
        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:n]

    def get_outcome_summary(self) -> Dict:
        """Return aggregate outcome stats for logging."""
        return {
            "tracked_dorks": len(self._uses),
            "total_vulns": sum(self._vulns.values()),
            "total_cards": sum(self._cards.values()),
            "total_secrets": sum(self._secrets.values()),
            "total_creds": sum(self._creds.values()),
            "with_outcomes": sum(
                1 for d in self._uses
                if (self._vulns[d] + self._cards[d]
                    + self._secrets[d] + self._creds[d]) > 0
            ),
        }


# ────────────────────────── ADAPTIVE RATE LIMITER ──────────────────────────

class AdaptiveRateLimiter:
    """Exponential backoff on rate-limits, tighten delay when flowing."""

    def __init__(self, base_min: float = 3, base_max: float = 8, max_delay: float = 120):
        self.base_min = base_min
        self.base_max = base_max
        self.max_delay = max_delay
        self._current_min = base_min
        self._current_max = base_max
        self._last_escalation: float = 0.0  # Debounce concurrent hits

    def got_rate_limited(self):
        now = time.time()
        if now - self._last_escalation < 10.0:
            return  # Debounce: concurrent tasks hitting same block — don't stack
        self._last_escalation = now
        self._current_min = min(self._current_min * 2, self.max_delay)
        self._current_max = min(self._current_max * 2, self.max_delay)
        logger.info(f"Rate limited — delay now {self._current_min:.0f}-{self._current_max:.0f}s")

    def got_success(self):
        self._current_min = max(self._current_min * 0.9, self.base_min)
        self._current_max = max(self._current_max * 0.9, self.base_max)

    async def wait(self):
        await asyncio.sleep(random.uniform(self._current_min, self._current_max))

    @property
    def current_range(self) -> Tuple[float, float]:
        return (self._current_min, self._current_max)


# ────────────────────────── RATE LIMIT EXCEPTION ──────────────────────────

class RateLimitError(Exception):
    def __init__(self, engine: str, html: str = "", url: str = ""):
        self.engine = engine
        self.html = html      # Page body (for captcha detection)
        self.url = url        # Request URL (for captcha solving)
        super().__init__(f"{engine} rate-limited")


class CaptchaDetectedError(RateLimitError):
    """Raised when a solvable captcha is detected (subclass of RateLimitError)."""
    def __init__(self, engine: str, html: str = "", url: str = "",
                 captcha_info: Optional[Dict] = None):
        super().__init__(engine, html, url)
        self.captcha_info = captcha_info or {}


# ────────────────────────── SEARCH ENGINE BASE ──────────────────────────

class SearchEngine:
    name: str = "base"

    def __init__(self, proxy: Optional[str] = None, session: aiohttp.ClientSession = None):
        self.proxy = proxy
        self._session = session
        self._session_lock = asyncio.Lock()
        # Residential/CONNECT proxies need ssl=None (not False) for proper TLS tunneling
        self._ssl = self._detect_ssl_mode(proxy)
        self.headers = {
            "User-Agent": self._random_ua(),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "DNT": "1",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }

    def _random_ua(self) -> str:
        return random.choice([
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edge/122.0.0.0 Safari/537.36",
        ])

    @staticmethod
    def _detect_ssl_mode(proxy: Optional[str]):
        """Residential/CONNECT proxies (hostname-based or authenticated) need ssl=None
        for proper TLS tunneling. DC proxies (bare IP:port) use ssl=False."""
        if not proxy:
            return False
        try:
            from urllib.parse import urlparse as _up
            p = _up(proxy)
            host = p.hostname or ""
            # If the proxy host is a hostname (not bare IP) or has auth, it's likely
            # a residential/CONNECT proxy that needs proper SSL
            if p.username or (host and not host.replace(".", "").isdigit()):
                return None  # Allow SSL (don't verify certs)
        except Exception as _exc:
            logger.debug(f"Suppressed Exception: {_exc}")
            pass
        return False

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session and not self._session.closed:
            return self._session
        async with self._session_lock:
            # Double-check after acquiring lock
            if self._session and not self._session.closed:
                return self._session
            # Close old session if it exists but is broken
            if self._session:
                try:
                    await self._session.close()
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    pass
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=20),
                connector=aiohttp.TCPConnector(ssl=False, limit=50),
            )
            return self._session

    async def close(self):
        """Close the underlying HTTP session to prevent resource leaks."""
        if self._session and not self._session.closed:
            await self._session.close()

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        raise NotImplementedError

    def _is_rate_limited(self, status: int, body: str) -> bool:
        if status in (429, 403):
            return True
        for p in [r"too many requests", r"rate.?limit", r"captcha",
                  r"unusual traffic", r"please verify", r"robot"]:
            if re.search(p, body[:2000], re.I):
                return True
        return False

    def _detect_captcha_in_response(self, status: int, body: str, url: str):
        """Check if response contains a solvable captcha. Raises CaptchaDetectedError if so,
        RateLimitError if rate-limited but no solvable captcha, or does nothing if OK."""
        if not self._is_rate_limited(status, body):
            return  # Not rate limited, proceed normally

        # Check if we can detect a solvable captcha
        if _HAS_CAPTCHA_SOLVER:
            captcha_info = SitekeyExtractor.detect(body)
            if captcha_info and captcha_info.get("sitekey"):
                raise CaptchaDetectedError(
                    engine=self.name, html=body, url=url,
                    captcha_info=captcha_info
                )

        # Generic rate limit (no solvable captcha found)
        raise RateLimitError(self.name, html=body, url=url)


# ────────────────────────── ENGINE IMPLEMENTATIONS ──────────────────────────

class DuckDuckGoSearch(SearchEngine):
    name = "duckduckgo"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://html.duckduckgo.com/html/?q={quote(query)}"
        if page > 0:
            url += f"&s={page * 30}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for link in soup.find_all("a", class_="result__a"):
                        href = link.get("href", "")
                        if href and not href.startswith("/"):
                            if "uddg=" in href:
                                m = re.search(r'uddg=([^&]+)', href)
                                if m:
                                    from urllib.parse import unquote
                                    href = unquote(m.group(1))
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[DDG] Search error: {e}")
            return []


# ── DuckDuckGo regional factory (v9.7) ──
# DDG supports locale-biased result ranking via &kl= parameter.
# Different region codes shift result ranking toward local content while
# keeping the same crawler index — effectively 35 independent rate-limit slots.

class DDGRegionalSearch(DuckDuckGoSearch):
    """Base for DuckDuckGo regional variants."""
    kl: str = "wt-wt"  # neutral/worldwide

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://html.duckduckgo.com/html/?q={quote(query)}&kl={self.kl}"
        if page > 0:
            url += f"&s={page * 30}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for link in soup.find_all("a", class_="result__a"):
                        href = link.get("href", "")
                        if href and not href.startswith("/"):
                            if "uddg=" in href:
                                m = re.search(r'uddg=([^&]+)', href)
                                if m:
                                    from urllib.parse import unquote as _unquote
                                    href = _unquote(m.group(1))
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[{self.name}] Search error: {e}")
            return []


_DDG_REGIONS = {
    "de": ("Germany", "de-de"), "fr": ("France", "fr-fr"), "jp": ("Japan", "jp-jp"),
    "ru": ("Russia", "ru-ru"), "cn": ("China", "cn-zh"), "in": ("India", "in-en"),
    "br": ("Brazil", "br-pt"), "es": ("Spain", "es-es"), "it": ("Italy", "it-it"),
    "nl": ("Netherlands", "nl-nl"), "pl": ("Poland", "pl-pl"), "kr": ("South Korea", "kr-kr"),
    "au": ("Australia", "au-en"), "gb": ("United Kingdom", "uk-en"), "ca": ("Canada", "ca-en"),
    "se": ("Sweden", "se-sv"), "tr": ("Turkey", "tr-tr"), "ar": ("Argentina", "ar-es"),
    "mx": ("Mexico", "mx-es"), "ua": ("Ukraine", "ua-uk"), "th": ("Thailand", "th-th"),
    "vn": ("Vietnam", "vn-vi"), "id": ("Indonesia", "id-id"), "no": ("Norway", "no-no"),
    "fi": ("Finland", "fi-fi"), "dk": ("Denmark", "da-dk"), "pt": ("Portugal", "pt-pt"),
    "cz": ("Czech Republic", "cs-cz"), "ro": ("Romania", "ro-ro"), "hu": ("Hungary", "hu-hu"),
    "sk": ("Slovakia", "sk-sk"), "gr": ("Greece", "gr-el"), "bg": ("Bulgaria", "bg-bg"),
    "hr": ("Croatia", "hr-hr"), "sa": ("Saudi Arabia", "xa-ar"), "ae": ("UAE", "xa-ar"),
    "il": ("Israel", "il-he"),
}

_DDG_REGIONAL_CLASSES = {}
for _ddg_cc, (_ddg_country, _ddg_kl) in _DDG_REGIONS.items():
    _dcls_name = f"DDG{_ddg_cc.upper()}Search"
    _dengine_name = f"ddg_{_ddg_cc}"
    _dcls = type(_dcls_name, (DDGRegionalSearch,), {"name": _dengine_name, "kl": _ddg_kl})
    _dcls.__doc__ = f"DuckDuckGo — {_ddg_country} ({_ddg_cc.upper()})"
    _DDG_REGIONAL_CLASSES[_dengine_name] = _dcls
    globals()[_dcls_name] = _dcls


class BingSearch(SearchEngine):
    name = "bing"

    @staticmethod
    def _unwrap_bing_url(href: str) -> str:
        """Unwrap Bing /ck/a? redirect URLs to extract the real destination.
        Bing encodes the real URL in the 'u' parameter as base64url with 'a1' prefix."""
        if '/ck/a?' not in href and 'bing.com/ck/' not in href:
            return href
        try:
            parsed = urlparse(href)
            qs = parse_qs(parsed.query)
            if 'u' in qs:
                raw = qs['u'][0]
                if raw.startswith('a1'):
                    b64_part = raw[2:]
                    padded = b64_part + '=' * (4 - len(b64_part) % 4)
                    decoded = base64.urlsafe_b64decode(padded).decode('utf-8', errors='replace')
                    if decoded.startswith('http'):
                        return decoded
            # Fallback: try 'r' or direct URL params
            if 'r' in qs:
                return unquote(qs['r'][0])
        except Exception as _exc:
            logger.debug(f"Suppressed Exception: {_exc}")
            pass
        return href

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * num_results
        url = f"https://www.bing.com/search?q={quote(query)}&count={num_results}&first={offset + 1}&mkt=en-US"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for li in soup.find_all("li", class_="b_algo"):
                        link = li.find("a")
                        if link:
                            href = link.get("href", "")
                            if href and href.startswith("http"):
                                href = self._unwrap_bing_url(href)
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Bing] Search error: {e}")
            return []


class StartpageSearch(SearchEngine):
    name = "startpage"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get("https://www.startpage.com/", headers=self.headers,
                                       proxy=self.proxy, ssl=False):
                    pass
                data = {"query": query, "cat": "web", "language": "english"}
                if page > 0:
                    data["page"] = str(page + 1)
                async with session.post("https://www.startpage.com/sp/search", headers=self.headers,
                                        data=data, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, "https://www.startpage.com/sp/search")
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="w-gl__result"):
                        link = div.find("a", class_="w-gl__result-url")
                        if link:
                            href = link.get("href", "")
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", class_="result-link"):
                            href = a.get("href", "")
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Startpage] Search error: {e}")
            return []


class YahooSearch(SearchEngine):
    name = "yahoo"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * 10
        url = f"https://search.yahoo.com/search?p={quote(query)}&n={num_results}&b={offset + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="compTitle"):
                        link = div.find("a")
                        if link:
                            href = link.get("href", "")
                            if "RU=" in href:
                                m = re.search(r'RU=([^/]+)', href)
                                if m:
                                    from urllib.parse import unquote
                                    href = unquote(m.group(1))
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Yahoo] Search error: {e}")
            return []


class EcosiaSearch(SearchEngine):
    name = "ecosia"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.ecosia.org/search?method=index&q={quote(query)}&p={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_="result__link"):
                        href = a.get("href", "")
                        if href and href.startswith("http"):
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for div in soup.find_all("div", {"class": re.compile(r"result")}):
                            a = div.find("a")
                            if a:
                                href = a.get("href", "")
                                if href and href.startswith("http"):
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Ecosia] Search error: {e}")
            return []


class QwantSearch(SearchEngine):
    name = "qwant"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * num_results
        url = f"https://api.qwant.com/v3/search/web?q={quote(query)}&count={num_results}&locale=en_US&offset={offset}"
        try:
            headers = self.headers.copy()
            headers["Accept"] = "application/json"
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    data = await resp.json()
                    results = []
                    items = data.get("data", {}).get("result", {}).get("items", {}).get("mainline", [])
                    for group in items:
                        for item in group.get("items", []):
                            u = item.get("url", "")
                            if u and u.startswith("http"):
                                results.append(u)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Qwant] Search error: {e}")
            return []


# ── Qwant regional factory (v9.7) ──
# Qwant API supports locale= parameter, giving different regional result rankings.

class QwantRegionalSearch(QwantSearch):
    """Base for Qwant regional variants using locale= parameter."""
    locale: str = "en_US"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * num_results
        url = f"https://api.qwant.com/v3/search/web?q={quote(query)}&count={min(num_results, 10)}&locale={self.locale}&offset={offset}"
        try:
            headers = self.headers.copy()
            headers["Accept"] = "application/json"
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    data = await resp.json()
                    results = []
                    items = data.get("data", {}).get("result", {}).get("items", {}).get("mainline", [])
                    for group in items:
                        for item in group.get("items", []):
                            u = item.get("url", "")
                            if u and u.startswith("http"):
                                results.append(u)
                                if len(results) >= num_results:
                                    return results
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[{self.name}] Search error: {e}")
            return []


_QWANT_REGIONS = {
    "de": ("Germany", "de_DE"), "fr": ("France", "fr_FR"), "es": ("Spain", "es_ES"),
    "it": ("Italy", "it_IT"), "nl": ("Netherlands", "nl_NL"), "pt": ("Portugal", "pt_PT"),
    "pl": ("Poland", "pl_PL"), "jp": ("Japan", "ja_JP"), "ru": ("Russia", "ru_RU"),
    "br": ("Brazil", "pt_BR"), "kr": ("South Korea", "ko_KR"), "sa": ("Saudi Arabia", "ar_SA"),
    "tr": ("Turkey", "tr_TR"), "se": ("Sweden", "sv_SE"), "no": ("Norway", "nb_NO"),
    "fi": ("Finland", "fi_FI"), "dk": ("Denmark", "da_DK"), "cz": ("Czech Republic", "cs_CZ"),
    "ar": ("Argentina", "es_AR"), "mx": ("Mexico", "es_MX"), "cn": ("China", "zh_CN"),
    "in": ("India", "en_IN"), "id": ("Indonesia", "id_ID"), "vn": ("Vietnam", "vi_VN"),
}

_QWANT_REGIONAL_CLASSES = {}
for _qcc, (_qcountry, _qlocale) in _QWANT_REGIONS.items():
    _qcls_name = f"Qwant{_qcc.upper()}Search"
    _qengine_name = f"qwant_{_qcc}"
    _qcls = type(_qcls_name, (QwantRegionalSearch,), {"name": _qengine_name, "locale": _qlocale})
    _qcls.__doc__ = f"Qwant — {_qcountry} ({_qcc.upper()})"
    _QWANT_REGIONAL_CLASSES[_qengine_name] = _qcls
    globals()[_qcls_name] = _qcls


class BraveSearch(SearchEngine):
    name = "brave"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * 10
        url = f"https://search.brave.com/search?q={quote(query)}&source=web&offset={offset}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="snippet"):
                        a = div.find("a", class_="result-header")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", {"class": re.compile(r"heading")}):
                            href = a.get("href", "")
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Brave] Search error: {e}")
            return []


class AOLSearch(SearchEngine):
    name = "aol"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * 10
        url = f"https://search.aol.com/aol/search?q={quote(query)}&b={offset + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="algo-sr"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AOL] Search error: {e}")
            return []


# ────────────────────────── YANDEX ENGINE ──────────────────────────

class YandexSearch(SearchEngine):
    """Yandex — large independent index, good non-Western coverage."""
    name = "yandex"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.com/search/?text={quote(query)}&p={page}&lr=84"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en-US,en;q=0.9,ru;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    # Organic results: <li class="serp-item"> → <a> with href
                    for li in soup.find_all("li", class_="serp-item"):
                        a = li.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    # Fallback: data-cid organic blocks
                    if not results:
                        for div in soup.find_all("div", attrs={"data-cid": True}):
                            a = div.find("a", class_=re.compile(r"link|title|organic", re.I))
                            if not a:
                                a = div.find("a")
                            if a:
                                href = a.get("href", "")
                                if href and href.startswith("http") and "yandex" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    # Third pass: any link matching organic patterns
                    if not results:
                        for a in soup.find_all("a"):
                            href = a.get("href", "")
                            if (href and href.startswith("http")
                                    and "yandex" not in href
                                    and "yastatic" not in href
                                    and not href.endswith(".js")):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Yandex] Search error: {e}")
            return []


# ────────────────────────── ASK.COM ENGINE ──────────────────────────

class AskSearch(SearchEngine):
    """Ask.com — lightweight search engine."""
    name = "ask"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.ask.com/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    # Ask.com uses PartialSearchResults-item divs
                    for div in soup.find_all("div", class_=re.compile(r"PartialSearchResults-item|result", re.I)):
                        a = div.find("a", class_=re.compile(r"PartialSearchResults-item-title-link|result-link", re.I))
                        if not a:
                            a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "ask.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    # Fallback: generic anchor search
                    if not results:
                        for a in soup.find_all("a"):
                            href = a.get("href", "")
                            if (href and href.startswith("http")
                                    and "ask.com" not in href
                                    and "/web?" not in href):
                                text = a.get_text(strip=True)
                                if text and len(text) > 8:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Ask] Search error: {e}")
            return []


# ────────────────────────── DOGPILE ENGINE ──────────────────────────

class DogpileSearch(SearchEngine):
    """Dogpile — meta-search aggregator hitting multiple backends."""
    name = "dogpile"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        qsi = page * 10 + 1
        url = f"https://www.dogpile.com/serp?q={quote(query)}&qsi={qsi}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    # Dogpile organic results
                    for div in soup.find_all("div", class_=re.compile(r"web-bing__result|result", re.I)):
                        a = div.find("a", class_=re.compile(r"web-bing__title|result__a", re.I))
                        if not a:
                            a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "dogpile.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    # Fallback: look for any external links in result containers
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http")
                                    and "dogpile.com" not in href
                                    and "infospace.com" not in href):
                                text = a.get_text(strip=True)
                                if text and len(text) > 8:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Dogpile] Search error: {e}")
            return []


# ────────────────────────── SEARXNG ENGINE ──────────────────────────

# Pool of 28 verified public SearXNG instances (tested 2026-02-19)
# All instances confirmed alive (200 or 429=rate-limited-but-working)
SEARXNG_INSTANCES = [
    # Group 0 — confirmed 200
    "https://searx.nixnet.services",
    "https://search.inetol.net",
    "https://search.projectsegfau.lt",
    "https://searx.tiekoetter.com",
    # Group 1
    "https://search.ononoki.org",
    "https://etsi.me",
    "https://priv.au",
    "https://search.sapti.me",
    # Group 2
    "https://paulgo.io",
    "https://search.mdosch.de",
    "https://searx.namejeff.xyz",
    "https://search.hbubli.cc",
    # Group 3
    "https://sx.catgirl.cloud",
    "https://s.mble.dk",
    "https://opnxng.com",
    "https://baresearch.org",
    # Group 4
    "https://searx.ox2.fr",
    "https://searx.perennialte.ch",
    "https://searx.tuxcloud.net",
    "https://searx.mha.fi",
    # Group 5
    "https://search.indst.eu",
    "https://search.rhscz.eu",
    "https://searx.ankha.ac",
    "https://search.rowie.at",
    # Group 6
    "https://searx.dresden.network",
    "https://searx.lynnesbian.space",
    "https://searx.mastodontech.de",
    "https://search.disroot.org",
    # ── Wave 4: Additional instances for groups 7-13 (28 more) ──
    # Group 7 — Germany/EU
    "https://searxng.ch",
    "https://searx.info",
    "https://searx.envs.net",
    "https://search.neet.works",
    # Group 8 — Privacy-focused
    "https://northboot.xyz",
    "https://searx.gnu.style",
    "https://spot.ecloud.global",
    "https://search.us.to",
    # Group 9 — Community instances
    "https://searx.work",
    "https://dynabyte.ca",
    "https://searx.bar",
    "https://searx.thegpm.org",
    # Group 10 — European
    "https://searx.sethforprivacy.com",
    "https://searx.fmac.xyz",
    "https://searx.stuehieansen.de",
    "https://searx.hu",
    # Group 11 — Global
    "https://searx.prvcy.eu",
    "https://searxng.online",
    "https://search.privacyguides.net",
    "https://searx.divided-by-zero.eu",
    # Group 12 — Alternative
    "https://searx.webhuntinfo.com",
    "https://search.bus-hit.me",
    "https://searx.colbster937.dev",
    "https://searx.oakleycord.dev",
    # Group 13 — Federated
    "https://searx.techsaviours.org",
    "https://searx.catfluori.de",
    "https://searx.petitbe.st",
    "https://searx.lunar.icu",
    # ── Wave 5: Groups 14-27 (56 instances, v9.7 engine pool expansion) ──
    # Group 14 — Community EU
    "https://searxng.site",
    "https://search.smnz.de",
    "https://tok.sx",
    "https://search.citw.lgbt",
    # Group 15 — US/Global
    "https://search.unlocked.link",
    "https://nyc1.sx.ggtyler.dev",
    "https://search.0w0.ink",
    "https://searxng.net",
    # Group 16 — Privacy/Decentralized
    "https://search.datura.network",
    "https://xo.wtf",
    "https://search.nerdvpn.de",
    "https://searx.fube.link",
    # Group 17 — Community Dev
    "https://searx.coopcloud.tech",
    "https://sx.null.hackclub.app",
    "https://search.incogniweb.net",
    "https://search.lxuan.net",
    # Group 18 — EU Independent
    "https://www.gruble.de",
    "https://search.zzls.xyz",
    "https://searx.ninja",
    "https://search.decensored.net",
    # Group 19 — Hobby/Personal
    "https://search.blahaj.zone",
    "https://searx.frux.ovh",
    "https://searx.roflcopter.fr",
    "https://searx.ifthenelse.at",
    # Group 20 — Niche/Alternative
    "https://searx.haxxor.net",
    "https://searxng.soc.li",
    "https://searx.pofilo.fr",
    "https://search.openblaze.org",
    # Group 21 — Dev/Tech
    "https://searx.zackptg5.com",
    "https://searx.mxchange.org",
    "https://search.beehopper.net",
    "https://searxng.neshweb.net",
    # Group 22 — Nordic/Baltic
    "https://searx.seli.re",
    "https://searx.roboportal.eu",
    "https://searx.io.lol",
    "https://searx.cc.lv",
    # Group 23 — Misc Global
    "https://search.pablasso.com",
    "https://searx.beroal.pp.ua",
    "https://searx.rawrr.dev",
    "https://searxng.nohost.me",
    # Group 24 — EU Portal
    "https://searx1.eu",
    "https://searx.nz",
    "https://haku.lelux.fi",
    "https://searxng.de",
    # Group 25 — Asia/Pacific
    "https://search.pikonet.org",
    "https://searxng.hoon.li",
    "https://searxng.damienrobertson.de",
    "https://search.itforwhat.com",
    # Group 26 — Privacy EU
    "https://searx.totallyevilrobot.com",
    "https://searx.freiheit.social",
    "https://searx.wegeeks.eu",
    "https://searx.nakaya.fr",
    # Group 27 — Supplemental
    "https://searxng.myshows.eu",
    "https://search.gnosia.cz",
    "https://searx.notrack.de",
    "https://searx.xlez.de",
]

# Split instances into groups for parallel querying
# Each SearXNG variant uses a different group so the system queries
# multiple instances concurrently across different engine slots
SEARXNG_GROUPS = [
    SEARXNG_INSTANCES[0:4],    # Group 0
    SEARXNG_INSTANCES[4:8],    # Group 1
    SEARXNG_INSTANCES[8:12],   # Group 2
    SEARXNG_INSTANCES[12:16],  # Group 3
    SEARXNG_INSTANCES[16:20],  # Group 4
    SEARXNG_INSTANCES[20:24],  # Group 5
    SEARXNG_INSTANCES[24:28],  # Group 6
    SEARXNG_INSTANCES[28:32],  # Group 7
    SEARXNG_INSTANCES[32:36],  # Group 8
    SEARXNG_INSTANCES[36:40],  # Group 9
    SEARXNG_INSTANCES[40:44],  # Group 10
    SEARXNG_INSTANCES[44:48],  # Group 11
    SEARXNG_INSTANCES[48:52],  # Group 12
    SEARXNG_INSTANCES[52:56],  # Group 13
    # v9.7: Wave 5 — groups 14-27 (56 more instances)
    SEARXNG_INSTANCES[56:60],  # Group 14
    SEARXNG_INSTANCES[60:64],  # Group 15
    SEARXNG_INSTANCES[64:68],  # Group 16
    SEARXNG_INSTANCES[68:72],  # Group 17
    SEARXNG_INSTANCES[72:76],  # Group 18
    SEARXNG_INSTANCES[76:80],  # Group 19
    SEARXNG_INSTANCES[80:84],  # Group 20
    SEARXNG_INSTANCES[84:88],  # Group 21
    SEARXNG_INSTANCES[88:92],  # Group 22
    SEARXNG_INSTANCES[92:96],  # Group 23
    SEARXNG_INSTANCES[96:100], # Group 24
    SEARXNG_INSTANCES[100:104],# Group 25
    SEARXNG_INSTANCES[104:108],# Group 26
    SEARXNG_INSTANCES[108:112],# Group 27
]


class SearXNGSearch(SearchEngine):
    """SearXNG — open meta-search engine hitting multiple backends per query."""
    name = "searxng"

    def __init__(self, proxy: Optional[str] = None, session: aiohttp.ClientSession = None,
                 instance_url: Optional[str] = None):
        super().__init__(proxy=proxy, session=session)
        self._instances = list(SEARXNG_INSTANCES)
        random.shuffle(self._instances)
        self._instance_idx = 0
        self._custom_instance = instance_url

    def _next_instance(self) -> str:
        if self._custom_instance:
            return self._custom_instance.rstrip("/")
        inst = self._instances[self._instance_idx % len(self._instances)]
        self._instance_idx += 1
        return inst

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        # Try JSON API first, then HTML fallback
        for attempt in range(min(3, len(self._instances))):
            base = self._next_instance()
            # JSON API endpoint
            api_url = f"{base}/search?q={quote(query)}&format=json&pageno={page + 1}&language=en&safesearch=0"
            try:
                session = await self._get_session()
                own = session is not self._session
                try:
                    headers = self.headers.copy()
                    headers["Accept"] = "application/json, text/html"
                    async with session.get(api_url, headers=headers, proxy=self.proxy,
                                           ssl=False, allow_redirects=True) as resp:
                        if resp.status != 200:
                            continue
                        content_type = resp.headers.get("Content-Type", "")
                        if "json" in content_type:
                            data = await resp.json()
                            results = []
                            for item in data.get("results", []):
                                u = item.get("url", "")
                                if u and u.startswith("http"):
                                    results.append(u)
                                    if len(results) >= num_results:
                                        break
                            if results:
                                return results
                        else:
                            # HTML fallback
                            html = await resp.text()
                            self._detect_captcha_in_response(resp.status, html, api_url)
                            soup = BeautifulSoup(html, "html.parser")
                            results = []
                            for h3 in soup.find_all("h3"):
                                a = h3.find("a")
                                if a:
                                    href = a.get("href", "")
                                    if href and href.startswith("http"):
                                        results.append(href)
                                        if len(results) >= num_results:
                                            break
                            # Alt: result div pattern
                            if not results:
                                for div in soup.find_all("article", class_="result"):
                                    a = div.find("a")
                                    if a:
                                        href = a.get("href", "")
                                        if href and href.startswith("http"):
                                            results.append(href)
                                            if len(results) >= num_results:
                                                break
                            if results:
                                return results
                finally:
                    if own:
                        await session.close()
            except RateLimitError:
                raise
            except Exception as e:
                logger.debug(f"[SearXNG] Instance {base} failed: {e}")
                continue

        logger.debug("[SearXNG] All instances failed")
        return []


# ── SearXNG parallel variants (each uses a different instance group) ──

def _make_searxng_variant(group_idx: int, name_suffix: str):
    """Factory: create a SearXNG subclass pinned to a specific instance group."""
    class _Variant(SearXNGSearch):
        name = f"searxng_{name_suffix}"
        _group_idx = group_idx

        def __init__(self, proxy=None, session=None, instance_url=None):
            super().__init__(proxy=proxy, session=session, instance_url=instance_url)
            self._instances = list(SEARXNG_GROUPS[self._group_idx])
            random.shuffle(self._instances)

    _Variant.__name__ = f"SearXNG{name_suffix.upper()}Search"
    _Variant.__qualname__ = _Variant.__name__
    return _Variant

SearXNG2Search = _make_searxng_variant(1, "2")
SearXNG3Search = _make_searxng_variant(2, "3")
SearXNG4Search = _make_searxng_variant(3, "4")
SearXNG5Search = _make_searxng_variant(4, "5")
SearXNG6Search = _make_searxng_variant(5, "6")
SearXNG7Search = _make_searxng_variant(6, "7")
SearXNG8Search = _make_searxng_variant(7, "8")
SearXNG9Search = _make_searxng_variant(8, "9")
SearXNG10Search = _make_searxng_variant(9, "10")
SearXNG11Search = _make_searxng_variant(10, "11")
SearXNG12Search = _make_searxng_variant(11, "12")
SearXNG13Search = _make_searxng_variant(12, "13")
SearXNG14Search = _make_searxng_variant(13, "14")
# v9.7: Wave 5 — groups 14-27
SearXNG15Search = _make_searxng_variant(14, "15")
SearXNG16Search = _make_searxng_variant(15, "16")
SearXNG17Search = _make_searxng_variant(16, "17")
SearXNG18Search = _make_searxng_variant(17, "18")
SearXNG19Search = _make_searxng_variant(18, "19")
SearXNG20Search = _make_searxng_variant(19, "20")
SearXNG21Search = _make_searxng_variant(20, "21")
SearXNG22Search = _make_searxng_variant(21, "22")
SearXNG23Search = _make_searxng_variant(22, "23")
SearXNG24Search = _make_searxng_variant(23, "24")
SearXNG25Search = _make_searxng_variant(24, "25")
SearXNG26Search = _make_searxng_variant(25, "26")
SearXNG27Search = _make_searxng_variant(26, "27")
SearXNG28Search = _make_searxng_variant(27, "28")


# ────────────────────────── YOU.COM ENGINE ──────────────────────────

class YouSearch(SearchEngine):
    """You.com — modern search engine with good web coverage."""
    name = "you"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://you.com/search?q={quote(query)}&tbm=web"
        if page > 0:
            url += f"&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    results = []
                    # You.com embeds results in data attributes and JS payloads;
                    # extract URLs from the HTML using regex as primary approach
                    soup = BeautifulSoup(html, "html.parser")
                    # Method 1: <a> tags with data-testid or in result containers
                    for a in soup.find_all("a", attrs={"data-testid": re.compile(r"result", re.I)}):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "you.com" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    # Method 2: result card divs
                    if not results:
                        for div in soup.find_all("div", attrs={"data-testid": re.compile(r"web-result|snippet", re.I)}):
                            a = div.find("a", href=True)
                            if a:
                                href = a["href"]
                                if href.startswith("http") and "you.com" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    # Method 3: JSON-LD or embedded script data
                    if not results:
                        for script in soup.find_all("script"):
                            text = script.string or ""
                            urls = re.findall(r'"url"\s*:\s*"(https?://[^"]+)"', text)
                            for u in urls:
                                if "you.com" not in u and u not in results:
                                    results.append(u)
                                    if len(results) >= num_results:
                                        break
                            if len(results) >= num_results:
                                break
                    # Method 4: any external link with meaningful text
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http")
                                    and "you.com" not in href
                                    and not href.endswith((".js", ".css", ".png", ".jpg"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[You] Search error: {e}")
            return []


# ────────────────────────── MOJEEK ENGINE ──────────────────────────

class MojeekSearch(SearchEngine):
    """Mojeek — independent UK search engine with its own crawler. No JS needed."""
    name = "mojeek"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * num_results
        url = f"https://www.mojeek.com/search?q={quote(query)}&s={offset}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    # Primary: <ul class="results-standard"> → <li> → <a>
                    for li in soup.find_all("li", class_=re.compile(r"results-standard")):
                        a = li.find("a", href=True)
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "mojeek" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    # Fallback: any <a class="ob"> (Mojeek organic block links)
                    if not results:
                        for a in soup.find_all("a", class_="ob"):
                            href = a.get("href", "")
                            if href and href.startswith("http") and "mojeek" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    # Fallback 2: generic <li> with title links
                    if not results:
                        for li in soup.find_all("li"):
                            a = li.find("a", href=True)
                            if a:
                                href = a.get("href", "")
                                if (href and href.startswith("http")
                                        and "mojeek" not in href
                                        and not href.endswith((".css", ".js", ".png"))):
                                    text = a.get_text(strip=True)
                                    if text and len(text) > 8:
                                        results.append(href)
                                        if len(results) >= num_results:
                                            break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Mojeek] Search error: {e}")
            return []


# ────────────────────────── NAVER ENGINE ──────────────────────────

class NaverSearch(SearchEngine):
    """Naver — South Korea's largest search engine with its own web crawler.
    Supports inurl/site dorking. Excellent non-duplicate coverage."""
    name = "naver"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        start = page * 10 + 1
        url = f"https://search.naver.com/search.naver?where=webkr&query={quote(query)}&start={start}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en-US,en;q=0.9,ko;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    seen = set()
                    # Naver web results: <a class="link_tit" or class="total_tit"> or <a> in <div class="total_wrap">
                    for div in soup.find_all("div", class_=re.compile(r"total_wrap|api_txt_lines|web_detail")):
                        a = div.find("a", href=True)
                        if a:
                            href = a.get("href", "")
                            if (href and href.startswith("http")
                                    and "naver.com" not in href
                                    and "naver.net" not in href
                                    and href not in seen):
                                seen.add(href)
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    # Fallback: any external link with meaningful text
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http")
                                    and "naver.com" not in href
                                    and "naver.net" not in href
                                    and href not in seen):
                                text = a.get_text(strip=True)
                                if text and len(text) > 5:
                                    seen.add(href)
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Naver] Search error: {e}")
            return []


# ────────────────────────── FIRECRAWL ENGINE ──────────────────────────

class FirecrawlSearch(SearchEngine):
    """Firecrawl-powered search — no captchas, no rate limits, JS rendering built-in."""
    name = "firecrawl"

    def __init__(self, api_key: str = "", search_limit: int = 20,
                 proxy: Optional[str] = None, session: aiohttp.ClientSession = None,
                 as_fallback: bool = False):
        super().__init__(proxy=proxy, session=session)
        self.api_key = api_key
        self.search_limit = search_limit
        self.as_fallback = as_fallback
        self._fc = None

    def _get_firecrawl(self):
        if self._fc is None:
            try:
                from firecrawl import FirecrawlApp
                self._fc = FirecrawlApp(api_key=self.api_key)
            except ImportError:
                logger.error("[Firecrawl] firecrawl-py not installed: pip install firecrawl-py")
                return None
            except Exception as e:
                logger.error(f"[Firecrawl] Init error: {e}")
                return None
        return self._fc

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        """Search via Firecrawl API. Page param ignored — FC handles internally."""
        if page > 0:
            return []  # Firecrawl doesn't paginate like HTTP engines

        fc = self._get_firecrawl()
        if not fc:
            return []

        try:
            limit = min(num_results, self.search_limit)
            result = await asyncio.get_running_loop().run_in_executor(
                None,
                lambda: fc.search(query=query, limit=limit)
            )

            urls = []
            # v2 API: result.web is a list of SearchResultWeb objects
            web_results = []
            if result and hasattr(result, 'web') and result.web:
                web_results = result.web
            elif result and hasattr(result, 'data') and result.data:
                # Fallback for potential older API
                web_results = result.data

            for item in web_results:
                url = None
                if hasattr(item, 'url'):
                    url = item.url
                elif isinstance(item, dict):
                    url = item.get("url", "")
                if url and url.startswith("http"):
                    urls.append(url)
                    if len(urls) >= num_results:
                        break

            logger.info(f"[Firecrawl] Search returned {len(urls)} URLs for: {query[:60]}")
            return urls

        except Exception as e:
            logger.error(f"[Firecrawl] Search error: {e}")
            return []

    async def scrape(self, url: str, formats: List[str] = None) -> Optional[Dict]:
        """Scrape a page via Firecrawl — returns markdown, HTML, links."""
        fc = self._get_firecrawl()
        if not fc:
            return None

        try:
            result = await asyncio.get_running_loop().run_in_executor(
                None,
                lambda: fc.scrape(url, formats=formats or ["markdown", "html", "links"])
            )
            if result:
                # v2 API: result is a Document (pydantic model)
                doc = {}
                if hasattr(result, 'model_dump'):
                    doc = result.model_dump()
                elif hasattr(result, '__dict__'):
                    doc = vars(result)
                elif isinstance(result, dict):
                    doc = result
                # Flatten metadata.url into top-level
                meta = doc.get("metadata")
                if meta:
                    if hasattr(meta, 'url'):
                        doc["url"] = meta.url
                    elif isinstance(meta, dict):
                        doc["url"] = meta.get("url", "") or meta.get("source_url", "")
                return doc
        except Exception as e:
            logger.error(f"[Firecrawl] Scrape error for {url}: {e}")
        return None

    async def crawl(self, url: str, limit: int = 100) -> List[Dict]:
        """Crawl a domain via Firecrawl — returns all pages with content."""
        fc = self._get_firecrawl()
        if not fc:
            return []

        try:
            result = await asyncio.get_running_loop().run_in_executor(
                None,
                lambda: fc.crawl(url=url, limit=limit)
            )
            pages = []
            if result and hasattr(result, 'data') and result.data:
                for pg in result.data:
                    page_dict = {}
                    if hasattr(pg, 'model_dump'):
                        page_dict = pg.model_dump()
                    elif hasattr(pg, '__dict__'):
                        page_dict = vars(pg)
                    elif isinstance(pg, dict):
                        page_dict = pg
                    if page_dict:
                        # Normalize metadata for consumer code
                        meta = page_dict.get("metadata")
                        if meta:
                            if hasattr(meta, 'model_dump'):
                                page_dict["metadata"] = meta.model_dump()
                            elif hasattr(meta, '__dict__') and not isinstance(meta, dict):
                                page_dict["metadata"] = vars(meta)
                        pages.append(page_dict)

            logger.info(f"[Firecrawl] Crawl returned {len(pages)} pages for: {url}")
            return pages

        except Exception as e:
            logger.error(f"[Firecrawl] Crawl error for {url}: {e}")
        return []

    async def map_urls(self, url: str, limit: int = 500) -> List[str]:
        """Map a domain — discover all URLs without scraping content."""
        fc = self._get_firecrawl()
        if not fc:
            return []

        try:
            result = await asyncio.get_running_loop().run_in_executor(
                None,
                lambda: fc.map(url=url, limit=limit)
            )
            urls = []
            if result and hasattr(result, 'links') and result.links:
                # v2 API: result.links is list of LinkResult(url, title, description)
                for item in result.links:
                    u = None
                    if hasattr(item, 'url'):
                        u = item.url
                    elif isinstance(item, str):
                        u = item
                    elif isinstance(item, dict):
                        u = item.get("url", "")
                    if u and u.startswith("http"):
                        urls.append(u)

            logger.info(f"[Firecrawl] Map found {len(urls)} URLs for: {url}")
            return urls

        except Exception as e:
            logger.error(f"[Firecrawl] Map error for {url}: {e}")
        return []


# ────────────────────────── INTERNATIONAL / REGIONAL ENGINES ──────────────────────────


class BingRegionalSearch(SearchEngine):
    """Bing with a country code parameter (?cc=XX) for regional results."""
    name = "bing_regional"  # Overridden by subclasses
    cc = "us"               # Country code, overridden by subclass

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * num_results
        url = (
            f"https://www.bing.com/search?q={quote(query)}"
            f"&count={num_results}&first={offset + 1}&cc={self.cc}"
        )
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en-US,en;q=0.5"
                # v8.1: try proxy first, fall back to direct on 503/connect failure
                proxy_to_use = self.proxy
                for attempt in range(2):
                    try:
                        async with session.get(url, headers=headers, proxy=proxy_to_use, ssl=False) as resp:
                            if resp.status == 503 and proxy_to_use:
                                proxy_to_use = None  # retry direct
                                continue
                            if resp.status != 200:
                                logger.debug(f"[{self.name}] HTTP {resp.status}")
                                return []
                            html = await resp.text()
                            self._detect_captcha_in_response(resp.status, html, url)
                            soup = BeautifulSoup(html, "html.parser")
                            results = []
                            for li in soup.find_all("li", class_="b_algo"):
                                link = li.find("a")
                                if link:
                                    href = link.get("href", "")
                                    if href and href.startswith("http"):
                                        href = BingSearch._unwrap_bing_url(href)
                                        results.append(href)
                                        if len(results) >= num_results:
                                            break
                            return results
                    except (aiohttp.ClientConnectorError, aiohttp.ClientOSError):
                        if proxy_to_use:
                            proxy_to_use = None  # retry direct
                            continue
                        raise
                return []
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[{self.name}] Search error: {e}")
            return []


# Factory: create Bing regional subclasses for many countries
_BING_REGIONS = {
    "ar": "Argentina", "au": "Australia", "at": "Austria", "be": "Belgium",
    "br": "Brazil", "ca": "Canada", "cl": "Chile", "dk": "Denmark",
    "fi": "Finland", "fr": "France", "de": "Germany", "in": "India",
    "id": "Indonesia", "it": "Italy", "jp": "Japan", "kr": "South Korea",
    "my": "Malaysia", "mx": "Mexico", "nl": "Netherlands", "nz": "New Zealand",
    "no": "Norway", "pl": "Poland", "pt": "Portugal", "ru": "Russia",
    "sa": "Saudi Arabia", "za": "South Africa", "es": "Spain", "se": "Sweden",
    "ch": "Switzerland", "tw": "Taiwan", "th": "Thailand", "tr": "Turkey",
    "gb": "United Kingdom", "us": "United States", "ph": "Philippines",
    "vn": "Vietnam", "eg": "Egypt", "ng": "Nigeria", "ke": "Kenya",
    "co": "Colombia", "pe": "Peru", "ua": "Ukraine", "ro": "Romania",
    "cz": "Czech Republic", "hu": "Hungary", "il": "Israel", "ae": "UAE",
    "sg": "Singapore", "hk": "Hong Kong", "pk": "Pakistan", "bd": "Bangladesh",
    # v9.7: Additional EU + Central/South Asia
    "gr": "Greece", "sk": "Slovakia", "hr": "Croatia", "bg": "Bulgaria",
    "ie": "Ireland", "lu": "Luxembourg", "is": "Iceland", "lt": "Lithuania",
    "lv": "Latvia", "ee": "Estonia", "mt": "Malta", "cy": "Cyprus",
    "kz": "Kazakhstan", "np": "Nepal", "lk": "Sri Lanka", "ma": "Morocco",
    "dz": "Algeria", "tn": "Tunisia", "qa": "Qatar", "kw": "Kuwait",
    "bh": "Bahrain", "om": "Oman", "jo": "Jordan", "tz": "Tanzania",
    "gh": "Ghana", "et": "Ethiopia", "ug": "Uganda", "ci": "Ivory Coast",
}

_BING_REGIONAL_CLASSES = {}
for _cc, _country in _BING_REGIONS.items():
    _cls_name = f"Bing{_cc.upper()}Search"
    _engine_name = f"bing_{_cc}"
    _cls = type(_cls_name, (BingRegionalSearch,), {"name": _engine_name, "cc": _cc})
    _cls.__doc__ = f"Bing — {_country} ({_cc.upper()})"
    _BING_REGIONAL_CLASSES[_engine_name] = _cls
    globals()[_cls_name] = _cls  # Make them importable


class YahooJPSearch(SearchEngine):
    """Yahoo Japan — separate index from US Yahoo, huge in Japan."""
    name = "yahoo_jp"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * 10
        url = f"https://search.yahoo.co.jp/search?p={quote(query)}&b={offset + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ja,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"Sr|algo")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "yahoo.co.jp" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YahooJP] Search error: {e}")
            return []


class BaiduSearch(SearchEngine):
    """Baidu — China's dominant search engine, massive independent index."""
    name = "baidu"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.baidu.com/s?wd={quote(query)}&pn={page * 10}&rn={num_results}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "zh-CN,zh;q=0.9,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|c-container")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "baidu.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    # Baidu uses redirect links — if results are baidu.com/link?url=...
                    # they'll still work when followed; collect them
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if href.startswith("http://www.baidu.com/link"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Baidu] Search error: {e}")
            return []


class SogouSearch(SearchEngine):
    """Sogou — China's #2 search engine, independent crawler, Tencent-backed."""
    name = "sogou"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.sogou.com/web?query={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "zh-CN,zh;q=0.9,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"vrwrap|rb")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "sogou.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Sogou] Search error: {e}")
            return []


class SeznamSearch(SearchEngine):
    """Seznam — Czech Republic's native search engine with its own index."""
    name = "seznam"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.seznam.cz/?q={quote(query)}&from={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "cs,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"Result|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "seznam.cz" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Seznam] Search error: {e}")
            return []


class CocCocSearch(SearchEngine):
    """Coc Coc — Vietnam's most popular browser/search engine."""
    name = "coccoc"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://coccoc.com/search#query={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "vi,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"result-link|title")):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "coccoc.com" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[CocCoc] Search error: {e}")
            return []


class YandexRUSearch(SearchEngine):
    """Yandex.ru — Russian domestic Yandex domain, different rate limits."""
    name = "yandex_ru"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.ru/search/?text={quote(query)}&p={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ru,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for li in soup.find_all("li", class_="serp-item"):
                        a = li.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for div in soup.find_all("div", attrs={"data-cid": True}):
                            a = div.find("a")
                            if a:
                                href = a.get("href", "")
                                if href and href.startswith("http") and "yandex" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexRU] Search error: {e}")
            return []


class YandexTRSearch(SearchEngine):
    """Yandex Turkey — yandex.com.tr, popular in Turkey."""
    name = "yandex_tr"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.com.tr/search/?text={quote(query)}&p={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "tr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for li in soup.find_all("li", class_="serp-item"):
                        a = li.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexTR] Search error: {e}")
            return []


class GooSearch(SearchEngine):
    """Goo.ne.jp — Japan's search engine powered by NTT, independent index."""
    name = "goo_jp"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.goo.ne.jp/web.jsp?MT={quote(query)}&from={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ja,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|organic")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "goo.ne.jp" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[GooJP] Search error: {e}")
            return []


class DaumSearch(SearchEngine):
    """Daum — South Korea's #2 search engine (Kakao-owned), independent index."""
    name = "daum"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.daum.net/search?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ko,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"f_link_url|link_favico|tit")):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "daum.net" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for div in soup.find_all("div", class_=re.compile(r"wrap_tit")):
                            a = div.find("a", href=True)
                            if a:
                                href = a["href"]
                                if href.startswith("http") and "daum.net" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Daum] Search error: {e}")
            return []


class QwantLiteSearch(SearchEngine):
    """Qwant Lite — lightweight HTML version of Qwant, good for scraping."""
    name = "qwant_lite"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://lite.qwant.com/?q={quote(query)}&t=web&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"result|url")):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "qwant" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "qwant" not in href
                                    and not href.endswith((".css", ".js", ".png"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[QwantLite] Search error: {e}")
            return []


class SwisscowsSearch(SearchEngine):
    """Swisscows — Swiss privacy search engine with its own index."""
    name = "swisscows"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://swisscows.com/en/web?query={quote(query)}&offset={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en,de;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("article", class_=re.compile(r"web-results")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "swisscows" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "swisscows" not in href
                                    and not href.endswith((".css", ".js"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Swisscows] Search error: {e}")
            return []


class ExalidSearch(SearchEngine):
    """Exalead — French search engine by Dassault Systemes, European index."""
    name = "exalead"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.exalead.com/search/web/results/?q={quote(query)}&elements_per_page={num_results}&start_index={page * num_results}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "fr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"title|result-link")):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "exalead" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Exalead] Search error: {e}")
            return []


class GibiruSearch(SearchEngine):
    """Gibiru — uncensored/unfiltered search engine."""
    name = "gibiru"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://gibiru.com/results.html?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if (href.startswith("http") and "gibiru.com" not in href
                                and not href.endswith((".js", ".css"))):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Gibiru] Search error: {e}")
            return []


class MetagerSearch(SearchEngine):
    """MetaGer — German privacy meta-search engine (non-profit)."""
    name = "metager"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://metager.org/meta/meta.ger3?eingabe={quote(query)}&page={page + 1}&lang=all"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "de,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "metager" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[MetaGer] Search error: {e}")
            return []


class PresearchSearch(SearchEngine):
    """Presearch — decentralized search engine with its own index."""
    name = "presearch"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://presearch.com/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"result-link|title")):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "presearch" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "presearch" not in href
                                    and not href.endswith((".css", ".js"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Presearch] Search error: {e}")
            return []


class YepSearch(SearchEngine):
    """Yep.com — privacy search engine by Ahrefs with its own web crawler."""
    name = "yep"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yep.com/web?q={quote(query)}&no={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if (href.startswith("http") and "yep.com" not in href
                                and not href.endswith((".css", ".js"))):
                            text = a.get_text(strip=True)
                            if text and len(text) > 10:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Yep] Search error: {e}")
            return []


class AlexandriaNLSearch(SearchEngine):
    """Alexandria.nl — European open search engine with independent index."""
    name = "alexandria"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.alexandria.nl/?q={quote(query)}&start={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"result|link")):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "alexandria" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Alexandria] Search error: {e}")
            return []


# ────────────────────────── INDEPENDENT COUNTRY ENGINES (WAVE 2) ──────────────────────────


class MailRuSearch(SearchEngine):
    """Mail.ru — Russia's major portal with independent search (go.mail.ru)."""
    name = "mailru"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://go.mail.ru/search?q={quote(query)}&sf={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ru,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"result__title|ResultTitle")):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "mail.ru" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for li in soup.find_all("li", class_=re.compile(r"result")):
                            a = li.find("a", href=True)
                            if a:
                                href = a["href"]
                                if href.startswith("http") and "mail.ru" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[MailRu] Search error: {e}")
            return []


class RamblerSearch(SearchEngine):
    """Rambler — one of Russia's oldest web portals with search."""
    name = "rambler"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://nova.rambler.ru/search?query={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ru,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"serp-item__title|link")):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "rambler.ru" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for div in soup.find_all("div", class_=re.compile(r"serp-item|result")):
                            a = div.find("a", href=True)
                            if a:
                                href = a["href"]
                                if href.startswith("http") and "rambler.ru" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Rambler] Search error: {e}")
            return []


class HaosouSearch(SearchEngine):
    """360 Search (Haosou/so.com) — China's #3 search engine by Qihoo 360."""
    name = "haosou"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.so.com/s?q={quote(query)}&pn={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "zh-CN,zh;q=0.9,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for li in soup.find_all("li", class_=re.compile(r"res-list")):
                        a = li.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "so.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if href.startswith("http") and "so.com" not in href and "360.cn" not in href:
                                text = a.get_text(strip=True)
                                if text and len(text) > 8:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Haosou] Search error: {e}")
            return []


class ShenmaSearch(SearchEngine):
    """Shenma (sm.cn) — Alibaba/UCWeb mobile-first Chinese search engine."""
    name = "shenma"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://m.sm.cn/s?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "zh-CN,zh;q=0.9,en;q=0.5"
                headers["User-Agent"] = "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "sm.cn" not in href and "ucweb" not in href:
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Shenma] Search error: {e}")
            return []


class PetalSearch(SearchEngine):
    """Petal Search — Huawei's own search engine, large mobile index."""
    name = "petal"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://petalsearch.com/search?query={quote(query)}&pn={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en,zh;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "petalsearch" not in href and "huawei" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Petal] Search error: {e}")
            return []


class ZumSearch(SearchEngine):
    """Zum — South Korea's #3 search portal."""
    name = "zum"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.zum.com/search.zum?query={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ko,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"item|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "zum.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Zum] Search error: {e}")
            return []


class NateSearch(SearchEngine):
    """Nate — South Korean portal by SK Communications."""
    name = "nate"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.daum.net/nate?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ko,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"f_link|tit|link_url")):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "nate.com" not in href and "daum.net" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for div in soup.find_all("div", class_=re.compile(r"wrap_tit|result")):
                            a = div.find("a", href=True)
                            if a:
                                href = a["href"]
                                if href.startswith("http") and "nate.com" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Nate] Search error: {e}")
            return []


class ParsijooSearch(SearchEngine):
    """Parsijoo — Iran's native Persian-language search engine."""
    name = "parsijoo"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://parsijoo.ir/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "fa,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "parsijoo" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Parsijoo] Search error: {e}")
            return []


class NajdiSearch(SearchEngine):
    """Najdi.si — Slovenia's main search engine with independent tech."""
    name = "najdi"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.najdi.si/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "sl,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "najdi.si" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Najdi] Search error: {e}")
            return []


class SearchChSearch(SearchEngine):
    """Search.ch — Switzerland's local search engine."""
    name = "search_ch"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.ch/web/?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "de,fr;q=0.8,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|SearchResult")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "search.ch" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[SearchCH] Search error: {e}")
            return []


class SapoSearch(SearchEngine):
    """Sapo — Portugal's oldest and largest native web portal with search."""
    name = "sapo"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.sapo.pt/pesquisa/web/results?q={quote(query)}&bk={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "pt,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"searchResult|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "sapo.pt" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Sapo] Search error: {e}")
            return []


class VirgilioSearch(SearchEngine):
    """Virgilio — Italy's first web portal (1996), native Italian search."""
    name = "virgilio"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://ricerca.virgilio.it/ricerca?qs={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "it,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|atom")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "virgilio.it" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Virgilio] Search error: {e}")
            return []


class FireballSearch(SearchEngine):
    """Fireball — Germany's native search engine (since 1996)."""
    name = "fireball"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.fireball.de/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "de,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "fireball.de" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Fireball] Search error: {e}")
            return []


class WallaSearch(SearchEngine):
    """Walla — Israel's leading Hebrew-language web portal and search."""
    name = "walla"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.walla.co.il/?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "he,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "walla.co.il" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Walla] Search error: {e}")
            return []


class KvasirSearch(SearchEngine):
    """Kvasir — Norway's native search portal."""
    name = "kvasir"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.kvasir.no/alle?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "no,nb;q=0.9,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "kvasir.no" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Kvasir] Search error: {e}")
            return []


class LeitSearch(SearchEngine):
    """Leit.is — Iceland's native search engine for Icelandic content."""
    name = "leit"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.leit.is/leit?q={quote(query)}&start={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "is,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "leit.is" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Leit] Search error: {e}")
            return []


class OnetSearch(SearchEngine):
    """Onet — Poland's most popular web portal with native search."""
    name = "onet"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://szukaj.onet.pl/wyniki?q={quote(query)}&pg={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "pl,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|webResult")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "onet.pl" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Onet] Search error: {e}")
            return []


class InteriaSearch(SearchEngine):
    """Interia — major Polish web portal with search."""
    name = "interia"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.interia.pl/szukaj?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "pl,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|search-item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "interia.pl" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Interia] Search error: {e}")
            return []


class CentrumSearch(SearchEngine):
    """Centrum.cz — Czech web portal with search."""
    name = "centrum"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.centrum.cz/?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "cs,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "centrum.cz" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Centrum] Search error: {e}")
            return []


class MetaUaSearch(SearchEngine):
    """Meta.ua — Ukrainian search engine with Ukrainian/Russian morphology."""
    name = "meta_ua"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://meta.ua/search/?q={quote(query)}&pg={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "uk,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "meta.ua" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[MetaUA] Search error: {e}")
            return []


class SanookSearch(SearchEngine):
    """Sanook — Thailand's major web portal and search engine."""
    name = "sanook"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.sanook.com/web/?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "th,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "sanook.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Sanook] Search error: {e}")
            return []


class CariSearch(SearchEngine):
    """Cari — Malaysia's first search engine (1996), local content portal."""
    name = "cari"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.cari.com.my/search/?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ms,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|contentRow")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "cari.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Cari] Search error: {e}")
            return []


class RediffSearch(SearchEngine):
    """Rediff — India's major native web portal with search."""
    name = "rediff"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.rediff.com/search?query={quote(query)}&start={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en-IN,en;q=0.9,hi;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|listing")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "rediff.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Rediff] Search error: {e}")
            return []


class UolBuscaSearch(SearchEngine):
    """UOL Busca — Brazil's largest content company/portal search."""
    name = "uol"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://busca.uol.com.br/web/?q={quote(query)}&start={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "pt-BR,pt;q=0.9,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|web-result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "uol.com.br" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[UOL] Search error: {e}")
            return []


class AnanziSearch(SearchEngine):
    """Ananzi — South Africa's first native search engine (1996)."""
    name = "ananzi"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.ananzi.co.za/web/?q={quote(query)}&start={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en-ZA,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|listing")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "ananzi.co.za" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Ananzi] Search error: {e}")
            return []


class MarginaliaSearch(SearchEngine):
    """Marginalia — Swedish independent search engine, DIY crawler/index."""
    name = "marginalia"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.marginalia.nu/search?query={quote(query)}&profile=default&js=default&adtech=default"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"search-result|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "marginalia" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Marginalia] Search error: {e}")
            return []


class WibySearch(SearchEngine):
    """Wiby — Canadian search engine for the classic/non-commercial web."""
    name = "wiby"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://wiby.me/?q={quote(query)}&p={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "wiby.me" not in href:
                            text = a.get_text(strip=True)
                            if text and len(text) > 3:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Wiby] Search error: {e}")
            return []


class EgerinSearch(SearchEngine):
    """Egerin — Kurdish-language search engine (Sweden-based)."""
    name = "egerin"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.egerin.com/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ku,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "egerin.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Egerin] Search error: {e}")
            return []


class YongzinSearch(SearchEngine):
    """Yongzin — Tibetan-language search engine (China)."""
    name = "yongzin"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.yongzin.com/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "bo,zh;q=0.5,en;q=0.3"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "yongzin" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Yongzin] Search error: {e}")
            return []


# ────────────────────────── YAHOO REGIONAL VARIANTS ──────────────────────────

class YahooRegionalSearch(SearchEngine):
    """Yahoo with a country subdomain for regional results.
    Uses {cc}.search.yahoo.com pattern (from DVParser engine list)."""
    name = "yahoo_regional"  # Overridden by subclasses
    cc = "us"                # Country code subdomain
    domain = "search.yahoo.com"  # Override for special domains

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * 10
        url = f"https://{self.domain}/search?p={quote(query)}&n={num_results}&b={offset + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en-US,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="compTitle"):
                        link = div.find("a")
                        if link:
                            href = link.get("href", "")
                            if "RU=" in href:
                                m = re.search(r'RU=([^/]+)', href)
                                if m:
                                    from urllib.parse import unquote
                                    href = unquote(m.group(1))
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    # Fallback: dd algo results
                    if not results:
                        for div in soup.find_all("div", class_="dd"):
                            a = div.find("a", href=True)
                            if a:
                                href = a["href"]
                                if "RU=" in href:
                                    m = re.search(r'RU=([^/]+)', href)
                                    if m:
                                        from urllib.parse import unquote
                                        href = unquote(m.group(1))
                                if href.startswith("http") and "yahoo.com" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[{self.name}] Search error: {e}")
            return []


# Factory: create Yahoo regional subclasses for 20 countries (from DVParser)
_YAHOO_REGIONS = {
    "uk": ("uk.search.yahoo.com", "United Kingdom"),
    "ca": ("ca.search.yahoo.com", "Canada"),
    "au": ("au.search.yahoo.com", "Australia"),
    "in": ("in.search.yahoo.com", "India"),
    "de": ("de.search.yahoo.com", "Germany"),
    "fr": ("fr.search.yahoo.com", "France"),
    "es": ("es.search.yahoo.com", "Spain"),
    "it": ("it.search.yahoo.com", "Italy"),
    "br": ("br.search.yahoo.com", "Brazil"),
    "mx": ("mx.search.yahoo.com", "Mexico"),
    "ar": ("ar.search.yahoo.com", "Argentina"),
    "tw": ("tw.search.yahoo.com", "Taiwan"),
    "hk": ("hk.search.yahoo.com", "Hong Kong"),
    "sg": ("sg.search.yahoo.com", "Singapore"),
    "ph": ("ph.search.yahoo.com", "Philippines"),
    "th": ("th.search.yahoo.com", "Thailand"),
    "id": ("id.search.yahoo.com", "Indonesia"),
    "my": ("malaysia.search.yahoo.com", "Malaysia"),
    "vn": ("vn.search.yahoo.com", "Vietnam"),
    "nz": ("nz.search.yahoo.com", "New Zealand"),
}

_YAHOO_REGIONAL_CLASSES = {}
for _ycc, (_ydomain, _ycountry) in _YAHOO_REGIONS.items():
    _ycls_name = f"Yahoo{_ycc.upper()}Search"
    _yengine_name = f"yahoo_{_ycc}"
    _ycls = type(_ycls_name, (YahooRegionalSearch,),
                 {"name": _yengine_name, "cc": _ycc, "domain": _ydomain})
    _ycls.__doc__ = f"Yahoo — {_ycountry} ({_ycc.upper()})"
    _YAHOO_REGIONAL_CLASSES[_yengine_name] = _ycls
    globals()[_ycls_name] = _ycls


# ────────────────────────── YANDEX REGIONAL VARIANTS (DVParser) ──────────────────────────

class YandexUASearch(SearchEngine):
    """Yandex Ukraine — yandex.ua, Ukrainian domestic domain."""
    name = "yandex_ua"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.ua/search/?text={quote(query)}&p={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "uk,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for li in soup.find_all("li", class_="serp-item"):
                        a = li.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for div in soup.find_all("div", attrs={"data-cid": True}):
                            a = div.find("a")
                            if a:
                                href = a.get("href", "")
                                if href and href.startswith("http") and "yandex" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexUA] Search error: {e}")
            return []


class YandexKZSearch(SearchEngine):
    """Yandex Kazakhstan — yandex.kz, popular in Central Asia."""
    name = "yandex_kz"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.kz/search/?text={quote(query)}&p={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "kk,ru;q=0.8,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for li in soup.find_all("li", class_="serp-item"):
                        a = li.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for div in soup.find_all("div", attrs={"data-cid": True}):
                            a = div.find("a")
                            if a:
                                href = a.get("href", "")
                                if href and href.startswith("http") and "yandex" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexKZ] Search error: {e}")
            return []


class YandexBYSearch(SearchEngine):
    """Yandex Belarus — yandex.by, Belarusian domestic domain."""
    name = "yandex_by"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.by/search/?text={quote(query)}&p={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "be,ru;q=0.8,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for li in soup.find_all("li", class_="serp-item"):
                        a = li.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for div in soup.find_all("div", attrs={"data-cid": True}):
                            a = div.find("a")
                            if a:
                                href = a.get("href", "")
                                if href and href.startswith("http") and "yandex" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexBY] Search error: {e}")
            return []


# ────────────────────────── ADDITIONAL ENGINES (DVParser) ──────────────────────────

class ExciteJPSearch(SearchEngine):
    """Excite Japan — excite.co.jp, Japanese search portal."""
    name = "excite_jp"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.excite.co.jp/search.gw?search={quote(query)}&start={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ja,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"result|title", re.I)):
                        href = a.get("href", "")
                        if href and href.startswith("http") and "excite.co.jp" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for div in soup.find_all("div", class_=re.compile(r"result|item")):
                            a = div.find("a", href=True)
                            if a:
                                href = a["href"]
                                if href.startswith("http") and "excite.co.jp" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[ExciteJP] Search error: {e}")
            return []


class GigablastSearch(SearchEngine):
    """Gigablast — independent US search engine with its own index."""
    name = "gigablast"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.gigablast.com/search?q={quote(query)}&s={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|gbres")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "gigablast.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            text = a.get_text(strip=True)
                            if (href.startswith("http") and "gigablast.com" not in href
                                    and text and len(text) > 10):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Gigablast] Search error: {e}")
            return []


class LukolSearch(SearchEngine):
    """Lukol — anonymous search proxy, strips tracking."""
    name = "lukol"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.lukol.com/s.php?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|web-result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "lukol.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Lukol] Search error: {e}")
            return []


class OscoboSearch(SearchEngine):
    """Oscobo — UK-based privacy search engine."""
    name = "oscobo"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.oscobo.com/search.php?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|web-result|line")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "oscobo.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Oscobo] Search error: {e}")
            return []


class InfinitySearch(SearchEngine):
    """Infinity Search — privacy-focused meta search engine."""
    name = "infinity"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://infinitysearch.co/search?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        logger.debug(f"[{self.name}] HTTP {resp.status}")
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|search-result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "infinitysearch" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Infinity] Search error: {e}")
            return []


# ────────────────────────── v7.0: GOOGLE PSE API ENGINE ──────────────────────────

class GooglePSESearch(SearchEngine):
    """Google Programmable Search Engine (Custom Search JSON API).

    100 free queries/day per API key. Full operator support (inurl:, intitle:, etc.).
    Multiple keys can be rotated via the pipeline. Get keys at:
      https://developers.google.com/custom-search/v1/introduction
    CX (Search Engine ID) should be configured for "Search the entire web".
    """
    name = "google_pse"

    def __init__(self, api_key: str = "", cx: str = "",
                 proxy: Optional[str] = None, session: aiohttp.ClientSession = None):
        super().__init__(proxy=proxy, session=session)
        self._api_keys = [k.strip() for k in api_key.split(",") if k.strip()] if api_key else []
        self._cx_ids = [c.strip() for c in cx.split(",") if c.strip()] if cx else []
        self._key_idx = 0

    def _next_key(self) -> Tuple[str, str]:
        """Rotate through available API keys and CX IDs."""
        if not self._api_keys:
            return "", ""
        key = self._api_keys[self._key_idx % len(self._api_keys)]
        cx = self._cx_ids[self._key_idx % len(self._cx_ids)] if self._cx_ids else ""
        self._key_idx += 1
        return key, cx

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        key, cx = self._next_key()
        if not key or not cx:
            return []

        start = page * 10 + 1  # Google PSE uses 1-indexed start
        url = (
            f"https://www.googleapis.com/customsearch/v1"
            f"?key={key}&cx={cx}&q={quote(query)}"
            f"&num={min(num_results, 10)}&start={start}"
        )

        try:
            session = await self._get_session()
            # v8.1: bypass proxy for authenticated API calls — proxies return 503
            async with session.get(
                url, proxy=None, ssl=True,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                if resp.status == 429:
                    raise RateLimitError("Google PSE quota exceeded")
                if resp.status == 403:
                    # Try to get the actual error message
                    try:
                        err_data = await resp.json(content_type=None)
                        err_msg = err_data.get("error", {}).get("message", "unknown")
                        logger.warning(f"[GooglePSE] 403 error: {err_msg} (key: ...{key[-8:]})")
                        if "not have access" in err_msg or "has not been used" in err_msg:
                            # API not enabled on this project — don't cooldown, just skip this key
                            logger.error(f"[GooglePSE] API NOT ENABLED for key ...{key[-8:]}. Enable at: https://console.cloud.google.com/apis/library/customsearch.googleapis.com")
                            return []
                    except Exception as _exc:
                        logger.debug(f"Suppressed Exception: {_exc}")
                        pass
                    raise RateLimitError("Google PSE API key invalid or quota exceeded")
                if resp.status != 200:
                    logger.debug(f"[{self.name}] HTTP {resp.status}")
                    return []
                data = await resp.json(content_type=None)
                results = []
                for item in data.get("items", []):
                    link = item.get("link", "")
                    if link and link.startswith("http"):
                        results.append(link)
                        if len(results) >= num_results:
                            break
                return results
        except (RateLimitError, CaptchaDetectedError):
            raise
        except Exception as e:
            logger.error(f"[GooglePSE] Search error: {e}")
            return []


# ────────────────────────── v7.0: BING WEB SEARCH API ENGINE ──────────────────────────

class BingAPISearch(SearchEngine):
    """Bing Web Search API v7 — Free tier: 1,000 calls/month.

    Unlike the HTML scraper, the API preserves full inurl: support.
    Get key at: https://www.microsoft.com/en-us/bing/apis/bing-web-search-api
    """
    name = "bing_api"

    def __init__(self, api_key: str = "",
                 proxy: Optional[str] = None, session: aiohttp.ClientSession = None):
        super().__init__(proxy=proxy, session=session)
        self._api_keys = [k.strip() for k in api_key.split(",") if k.strip()] if api_key else []
        self._key_idx = 0

    def _next_key(self) -> str:
        if not self._api_keys:
            return ""
        key = self._api_keys[self._key_idx % len(self._api_keys)]
        self._key_idx += 1
        return key

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        key = self._next_key()
        if not key:
            return []

        offset = page * num_results
        url = (
            f"https://api.bing.microsoft.com/v7.0/search"
            f"?q={quote(query)}&count={min(num_results, 50)}&offset={offset}"
            f"&responseFilter=Webpages&textDecorations=false"
        )

        try:
            session = await self._get_session()
            headers = {**self.headers, "Ocp-Apim-Subscription-Key": key}
            # v8.1: bypass proxy for authenticated API calls — proxies return 503
            async with session.get(
                url, headers=headers, proxy=None,
                ssl=True,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                if resp.status == 429:
                    raise RateLimitError("Bing API rate limited")
                if resp.status in (401, 403):
                    raise RateLimitError("Bing API key invalid or quota exceeded")
                if resp.status != 200:
                    logger.debug(f"[{self.name}] HTTP {resp.status}")
                    return []
                data = await resp.json(content_type=None)
                results = []
                pages = data.get("webPages", {}).get("value", [])
                for item in pages:
                    link = item.get("url", "")
                    if link and link.startswith("http"):
                        results.append(link)
                        if len(results) >= num_results:
                            break
                return results
        except (RateLimitError, CaptchaDetectedError):
            raise
        except Exception as e:
            logger.error(f"[BingAPI] Search error: {e}")
            return []


# ────────────────────────── v7.0: YOU.COM WEB SEARCH API ENGINE ──────────────────────────

class YouAPISearch(SearchEngine):
    """You.com Web Search API — up to 100 results per query.

    Supports search operators (inurl:, intitle:, etc.).
    Multiple API keys can be rotated via comma-separated values.
    Get keys at: https://you.com/business/api
    Endpoint: https://ydc-index.io/v1/search
    Auth: X-API-Key header
    """
    name = "you_api"

    def __init__(self, api_key: str = "",
                 proxy: Optional[str] = None, session: aiohttp.ClientSession = None):
        super().__init__(proxy=proxy, session=session)
        self._api_keys = [k.strip() for k in api_key.split(",") if k.strip()] if api_key else []
        self._key_idx = 0

    def _next_key(self) -> str:
        """Rotate through available API keys."""
        if not self._api_keys:
            return ""
        key = self._api_keys[self._key_idx % len(self._api_keys)]
        self._key_idx += 1
        return key

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        key = self._next_key()
        if not key:
            return []

        # You.com API: count 1-100, offset 0-9 (offset = page number in multiples of count)
        count = min(num_results, 100)
        params = {
            "query": query,
            "count": str(count),
        }
        if page > 0:
            params["offset"] = str(min(page, 9))

        url = "https://ydc-index.io/v1/search"

        try:
            session = await self._get_session()
            headers = {**self.headers, "X-API-Key": key}
            # v8.1: bypass proxy for authenticated API calls — proxies return 503
            async with session.get(
                url, params=params, headers=headers, proxy=None,
                ssl=True,
                timeout=aiohttp.ClientTimeout(total=20),
            ) as resp:
                if resp.status == 429:
                    raise RateLimitError("You.com API rate limited")
                if resp.status in (401, 402, 403):
                    raise RateLimitError("You.com API key invalid / credits exhausted / quota exceeded")
                if resp.status != 200:
                    logger.warning(f"[YouAPI] HTTP {resp.status}")
                    return []
                data = await resp.json(content_type=None)
                results = []
                # Extract URLs from web results
                web_results = (data.get("results") or {}).get("web") or []
                for item in web_results:
                    link = item.get("url", "")
                    if link and link.startswith("http"):
                        results.append(link)
                        if len(results) >= num_results:
                            break
                # Also grab news URLs if we need more
                if len(results) < num_results:
                    news_results = (data.get("results") or {}).get("news") or []
                    for item in news_results:
                        link = item.get("url", "")
                        if link and link.startswith("http") and link not in results:
                            results.append(link)
                            if len(results) >= num_results:
                                break
                return results
        except (RateLimitError, CaptchaDetectedError):
            raise
        except Exception as e:
            logger.error(f"[YouAPI] Search error: {e}")
            return []


# ────────────────────────── v7.0: GOOGLE STEALTH (PLAYWRIGHT) ENGINE ──────────────────────────

class GoogleStealthSearch(SearchEngine):
    """Google search via Playwright stealth browser + residential proxy.

    This is the only way to get true Google results with full operator support
    without the API. Uses stealth-mode Playwright to avoid bot detection.
    Requires: playwright, playwright-stealth (pip install playwright playwright-stealth)
    """
    name = "google_stealth"

    def __init__(self, proxy: Optional[str] = None, session: aiohttp.ClientSession = None):
        super().__init__(proxy=proxy, session=session)
        self._playwright = None
        self._browser = None

    async def _ensure_browser(self):
        """Lazily start Playwright browser on first use."""
        if self._browser:
            return
        try:
            from playwright.async_api import async_playwright
            self._playwright = await async_playwright().start()
            launch_args = {
                "headless": True,
                "args": [
                    "--no-sandbox",
                    "--disable-blink-features=AutomationControlled",
                    "--disable-dev-shm-usage",
                    "--js-flags=--max-old-space-size=128",
                    "--disable-gpu",
                    "--renderer-process-limit=2",
                ],
            }
            if self.proxy:
                from urllib.parse import urlparse as _pup
                pp = _pup(self.proxy)
                proxy_server = f"{pp.scheme}://{pp.hostname}:{pp.port}"
                launch_args["proxy"] = {"server": proxy_server}
                if pp.username:
                    launch_args["proxy"]["username"] = pp.username
                if pp.password:
                    launch_args["proxy"]["password"] = pp.password
            self._browser = await self._playwright.chromium.launch(**launch_args)
        except ImportError:
            logger.error("[GoogleStealth] playwright not installed: pip install playwright && playwright install chromium")
            return
        except Exception as e:
            logger.error(f"[GoogleStealth] Browser launch error: {e}")
            raise
        except Exception as e:
            logger.error(f"[GoogleStealth] Browser launch error: {e}")
            raise

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        try:
            await self._ensure_browser()
        except Exception:
            return []

        if not self._browser:
            return []

        start = page * 10
        url = f"https://www.google.com/search?q={quote(query)}&start={start}&num={min(num_results, 20)}"

        context = None
        try:
            context = await self._browser.new_context(
                user_agent=self._random_ua(),
                viewport={"width": 1366, "height": 768},
                locale="en-US",
                timezone_id="America/New_York",
            )
            # Apply stealth patches (v2 API: Stealth().apply_stealth_async)
            pg = await context.new_page()
            try:
                from playwright_stealth import Stealth
                _stealth = Stealth()
                await _stealth.apply_stealth_async(pg)
            except (ImportError, Exception) as _se:
                logger.debug(f"[GoogleStealth] stealth patches skipped: {_se}")

            await pg.goto(url, wait_until="domcontentloaded", timeout=20000)
            await asyncio.sleep(random.uniform(1.0, 2.5))  # Human-like delay

            # Check for captcha
            content = await pg.content()
            if "captcha" in content.lower() or "unusual traffic" in content.lower():
                raise CaptchaDetectedError(f"Google captcha on stealth search")

            # Extract result links
            links = await pg.eval_on_selector_all(
                "div#search a[href]",
                """els => els.map(a => a.href).filter(h =>
                    h.startsWith('http') &&
                    !h.includes('google.com') &&
                    !h.includes('webcache') &&
                    !h.includes('translate.google')
                )"""
            )
            results = []
            seen = set()
            for link in links:
                if link not in seen and link.startswith("http"):
                    seen.add(link)
                    results.append(link)
                    if len(results) >= num_results:
                        break
            return results
        except CaptchaDetectedError:
            raise
        except Exception as e:
            if "captcha" in str(e).lower():
                raise CaptchaDetectedError(str(e))
            logger.error(f"[GoogleStealth] Search error: {e}")
            return []
        finally:
            if context:
                try:
                    await context.close()
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    pass

    async def close(self):
        """Clean up browser resources."""
        try:
            if self._browser:
                await self._browser.close()
            if self._playwright:
                await self._playwright.stop()
        except Exception as _exc:
            logger.debug(f"Suppressed Exception: {_exc}")
            pass
        await super().close()


# ────────────────── v9.5: WAVE 3 — NEW REGIONAL ENGINES ──────────────────


class YaCySearch(SearchEngine):
    """YaCy — decentralized peer-to-peer search engine (Germany)."""
    name = "yacy"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yacy.searchlab.eu/yacysearch.html?query={quote(query)}&startRecord={page * 10}&maximumRecords={num_results}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"searchresult|result")):
                        href = a.get("href", "")
                        if href.startswith("http") and "yacy." not in href and "searchlab.eu" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for div in soup.find_all("div", class_=re.compile(r"searchresults|result")):
                            a = div.find("a", href=True)
                            if a:
                                href = a["href"]
                                if href.startswith("http") and "yacy." not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YaCy] Search error: {e}")
            return []


class RightDaoSearch(SearchEngine):
    """Right Dao — independent search engine with own index (China/Global)."""
    name = "rightdao"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://rightdao.com/search?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "rightdao.com" not in href and not href.endswith((".js", ".css")):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[RightDao] Search error: {e}")
            return []


class StractSearch(SearchEngine):
    """Stract — open-source independent search with own index (Denmark/EU)."""
    name = "stract"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://stract.com/search?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "stract.com" not in href and not href.endswith((".js", ".css", ".png")):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Stract] Search error: {e}")
            return []


class FreeSpokenSearch(SearchEngine):
    """Freespoke — US independent search focused on unbiased results."""
    name = "freespoke"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://freespoke.com/search/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True, class_=re.compile(r"result|title|link")):
                        href = a["href"]
                        if href.startswith("http") and "freespoke.com" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if href.startswith("http") and "freespoke.com" not in href and not href.endswith((".js", ".css")):
                                text = a.get_text(strip=True)
                                if text and len(text) > 8:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Freespoke] Search error: {e}")
            return []


class AhrefsSearch(SearchEngine):
    """Yep/Ahrefs Web Search — independent index by Ahrefs (Singapore)."""
    name = "ahrefs_ws"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yep.com/web?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "yep.com" not in href and not href.endswith((".js", ".css")):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AhrefsWS] Search error: {e}")
            return []


class GabSearch(SearchEngine):
    """Gab Search — independent search (US), free speech focused."""
    name = "gab"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.gab.com/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item|search-result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "gab.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Gab] Search error: {e}")
            return []


class SearXSearch(SearchEngine):
    """SearX — open-source meta-search (public instances)."""
    name = "searx_be"

    _INSTANCES = [
        "https://searx.be",
        "https://search.sapti.me",
        "https://searx.tiekoetter.com",
        "https://searx.fmac.xyz",
    ]

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        import random
        base = random.choice(self._INSTANCES)
        url = f"{base}/search?q={quote(query)}&pageno={page + 1}&format=json"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept"] = "application/json"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status != 200:
                        return []
                    data = await resp.json(content_type=None)
                    results = []
                    for r in data.get("results", []):
                        href = r.get("url", "")
                        if href.startswith("http"):
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[SearX.be] Search error: {e}")
            return []


class Goo123Search(SearchEngine):
    """123goo — Dutch search engine (Netherlands)."""
    name = "goo123"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.123goo.com/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "nl,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "123goo.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[123goo] Search error: {e}")
            return []


class YahooTWSearch(SearchEngine):
    """Yahoo Taiwan — separate Yahoo instance with own index."""
    name = "yahoo_tw2"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://tw.search.yahoo.com/search?p={quote(query)}&b={page * 10 + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "zh-TW,zh;q=0.9,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"algo|result|compTitle")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "yahoo.com" not in href and "yahoo.co" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YahooTW2] Search error: {e}")
            return []


class MuVicoSearch(SearchEngine):
    """MuVico/Tìm kiếm — Vietnamese alternative search."""
    name = "muvico"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://timkiem.vnexpress.net/?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "vi,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"title|result")):
                        href = a.get("href", "")
                        if href.startswith("http") and "vnexpress.net" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if href.startswith("http") and "vnexpress.net" not in href and not href.endswith((".js", ".css")):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[MuVico] Search error: {e}")
            return []


class NineTailSearch(SearchEngine):
    """9Tail — Cambodian search portal."""
    name = "ninetail"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.khmer.bz/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "km,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "khmer.bz" not in href and not href.endswith((".js", ".css")):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[9Tail] Search error: {e}")
            return []


class PhindSearch(SearchEngine):
    """Phind — developer-focused search with own index."""
    name = "phind"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.phind.com/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "phind.com" not in href and not href.endswith((".js", ".css")):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Phind] Search error: {e}")
            return []


class TurkceSearch(SearchEngine):
    """Yaani — Turkish national search engine by Turkcell."""
    name = "yaani"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://tr.yaani.com.tr/#q={quote(query)}&p={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "tr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item|search")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "yaani.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Yaani] Search error: {e}")
            return []


class YepNewSearch(SearchEngine):
    """Yep News — news-focused search from Ahrefs (different index)."""
    name = "yep_news"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yep.com/news?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "yep.com" not in href and not href.endswith((".js", ".css")):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YepNews] Search error: {e}")
            return []


class NaverAcademicSearch(SearchEngine):
    """Naver Academic — scholarly search from Naver (Korea)."""
    name = "naver_academic"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://academic.naver.com/search.naver?query={quote(query)}&start={page * 10 + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ko,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True, class_=re.compile(r"title|link")):
                        href = a.get("href", "")
                        if href.startswith("http") and "naver.com" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[NaverAcademic] Search error: {e}")
            return []


class NaverShopSearch(SearchEngine):
    """Naver Shopping — product search from Naver (Korea)."""
    name = "naver_shop"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.shopping.naver.com/search/all?query={quote(query)}&pagingIndex={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ko,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "naver.com" not in href and "naver.me" not in href and not href.endswith((".js", ".css")):
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[NaverShop] Search error: {e}")
            return []


class DaumShopSearch(SearchEngine):
    """Daum Shopping — Kakao commerce search (Korea)."""
    name = "daum_shop"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.daum.net/search?w=shop&q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ko,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True, class_=re.compile(r"f_link|tit|link_url|itemname")):
                        href = a.get("href", "")
                        if href.startswith("http") and "daum.net" not in href and "kakao.com" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for div in soup.find_all("div", class_=re.compile(r"wrap_tit|item|product")):
                            a = div.find("a", href=True)
                            if a:
                                href = a["href"]
                                if href.startswith("http") and "daum.net" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[DaumShop] Search error: {e}")
            return []


class NaverCafeSearch(SearchEngine):
    """Naver Cafe Search — community/forum search (Korea, great for leaked data)."""
    name = "naver_cafe"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.naver.com/search.naver?where=article&query={quote(query)}&start={page * 10 + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ko,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"total_tit|tit|link_tit")):
                        href = a.get("href", "")
                        if href.startswith("http") and "naver.com" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if href.startswith("http") and "naver.com" not in href and "naver.me" not in href and not href.endswith((".js", ".css")):
                                text = a.get_text(strip=True)
                                if text and len(text) > 5:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[NaverCafe] Search error: {e}")
            return []


class BaiduZhidaoSearch(SearchEngine):
    """Baidu Zhidao — Baidu Q&A search (China, finds config leaks)."""
    name = "baidu_zhidao"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://zhidao.baidu.com/search?word={quote(query)}&pn={page * 10}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "zh-CN,zh;q=0.9,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_=re.compile(r"ti|title")):
                        href = a.get("href", "")
                        if href.startswith("http") and "baidu.com" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[BaiduZhidao] Search error: {e}")
            return []


class SogouWeixinSearch(SearchEngine):
    """Sogou Weixin — WeChat article search (China, finds leaked creds in posts)."""
    name = "sogou_wx"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://weixin.sogou.com/weixin?type=2&query={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "zh-CN,zh;q=0.9,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"txt-box|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "sogou.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[SogouWX] Search error: {e}")
            return []


class ArabySearch(SearchEngine):
    """Araby — Arabic search engine (Middle East/North Africa)."""
    name = "araby"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.araby.com/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ar,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item|search")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "araby.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Araby] Search error: {e}")
            return []


class LablabSearch(SearchEngine):
    """Lablab — Arabic tech-focused search engine."""
    name = "lablab"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.lablab.ai/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ar,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "lablab.ai" not in href and not href.endswith((".js", ".css")):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Lablab] Search error: {e}")
            return []


class YahooKRSearch(SearchEngine):
    """Yahoo Korea — Yahoo with Korean localization."""
    name = "yahoo_kr"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://kr.search.yahoo.com/search?p={quote(query)}&b={page * 10 + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ko,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"algo|compTitle|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "yahoo.com" not in href and "yahoo.co" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YahooKR] Search error: {e}")
            return []


class ZureSearch(SearchEngine):
    """Zure — Basque Country search engine (Spain)."""
    name = "zure"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.zure.eus/bilaketa?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "eu,es;q=0.8,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "zure.eus" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Zure] Search error: {e}")
            return []


class InfoTigerSearch(SearchEngine):
    """InfoTiger — Indian meta-search engine."""
    name = "infotiger"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://infotiger.com/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en-IN,en;q=0.9,hi;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if href.startswith("http") and "infotiger.com" not in href and not href.endswith((".js", ".css")):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[InfoTiger] Search error: {e}")
            return []


class BoardReaderSearch(SearchEngine):
    """BoardReader — forum/message board search (finds leaked data in forums)."""
    name = "boardreader"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://boardreader.com/s/{quote(query)}.html?page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True, class_=re.compile(r"title|result")):
                        href = a["href"]
                        if href.startswith("http") and "boardreader.com" not in href:
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if href.startswith("http") and "boardreader.com" not in href and not href.endswith((".js", ".css")):
                                text = a.get_text(strip=True)
                                if text and len(text) > 5:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[BoardReader] Search error: {e}")
            return []


class ExciteSearch(SearchEngine):
    """Excite — US meta-search engine (different from Excite JP)."""
    name = "excite_us"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://results.excite.com/serp?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|algo|web-result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "excite.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[ExciteUS] Search error: {e}")
            return []


class LycosSearch(SearchEngine):
    """Lycos — veteran search engine (multilingual, still live)."""
    name = "lycos"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.lycos.com/web/?q={quote(query)}&pn={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item|web-result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "lycos.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Lycos] Search error: {e}")
            return []


class InfoSpaceSearch(SearchEngine):
    """InfoSpace — meta-search aggregator (multi-backend)."""
    name = "infospace"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.infospace.com/serp?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|algo|web-result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "infospace.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[InfoSpace] Search error: {e}")
            return []


class ZapMetaSearch(SearchEngine):
    """ZapMeta — European meta-search aggregator (NL-based)."""
    name = "zapmeta"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.zapmeta.com/ws?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en,nl;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "zapmeta.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[ZapMeta] Search error: {e}")
            return []


class IzItoSearch(SearchEngine):
    """iZito — Danish meta-search engine."""
    name = "izito"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.izito.com/ws?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "da,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "izito.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[iZito] Search error: {e}")
            return []


class ZabaSearch(SearchEngine):
    """Zaba — Croatian search engine."""
    name = "zaba"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.search.com.hr/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "hr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "search.com.hr" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Zaba] Search error: {e}")
            return []


class AllTheInternetSearch(SearchEngine):
    """AllTheInternet — Norwegian privacy meta-search."""
    name = "alltheinternet"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.alltheinternet.com/?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "no,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|web-result|algo")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "alltheinternet.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AllTheInternet] Search error: {e}")
            return []


class EntireWebSearch(SearchEngine):
    """EntireWeb — Swedish independent search with own crawler."""
    name = "entireweb"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.entireweb.com/search?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "entireweb.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[EntireWeb] Search error: {e}")
            return []


class MojeekFRSearch(SearchEngine):
    """Mojeek France — Mojeek with French localization/results."""
    name = "mojeek_fr"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.mojeek.com/search?q={quote(query)}&s={page * 10}&lang=fr&reg=fr"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "fr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for li in soup.find_all("li", class_=re.compile(r"results-standard|result")):
                        a = li.find("a", href=True, class_=re.compile(r"ob|title"))
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "mojeek.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[MojeekFR] Search error: {e}")
            return []


class MojeekDESearch(SearchEngine):
    """Mojeek Germany — Mojeek with German localization/results."""
    name = "mojeek_de"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.mojeek.com/search?q={quote(query)}&s={page * 10}&lang=de&reg=de"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "de,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for li in soup.find_all("li", class_=re.compile(r"results-standard|result")):
                        a = li.find("a", href=True, class_=re.compile(r"ob|title"))
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "mojeek.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[MojeekDE] Search error: {e}")
            return []


# ══════════════════════════════════════════════════════════════════════
# WAVE 4: INTERNATIONAL ENGINE EXPANSION (v9.6)
# ══════════════════════════════════════════════════════════════════════

# ── Meta-search aggregators (InfoSpace / System1 family) ──
# Different endpoints → different rate-limit pools, all return web results

class MetacrawlerSearch(SearchEngine):
    """Metacrawler — classic meta-search (System1/InfoSpace)."""
    name = "metacrawler"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.metacrawler.com/serp?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"web-bing__result|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "metacrawler.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "metacrawler" not in href
                                    and not href.endswith((".css", ".js", ".png"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Metacrawler] Search error: {e}")
            return []


class WebCrawlerSearch(SearchEngine):
    """WebCrawler — long-running meta-search aggregator."""
    name = "webcrawler"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.webcrawler.com/serp?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"web-bing__result|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "webcrawler.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "webcrawler" not in href
                                    and not href.endswith((".css", ".js", ".png"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[WebCrawler] Search error: {e}")
            return []


class InfoComSearch(SearchEngine):
    """Info.com — meta-search aggregator (System1)."""
    name = "info_com"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.info.com/serp?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"web-bing__result|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "info.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "info.com" not in href
                                    and not href.endswith((".css", ".js", ".png"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Info.com] Search error: {e}")
            return []


class SearchComSearch(SearchEngine):
    """Search.com — CBS Interactive meta-search."""
    name = "search_com"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.search.com/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|algo")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "search.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Search.com] Search error: {e}")
            return []


class WowComSearch(SearchEngine):
    """Wow.com — AOL alternative brand meta-search."""
    name = "wow_com"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * 10
        url = f"https://www.wow.com/search?q={quote(query)}&b={offset + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"algo|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "wow.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Wow.com] Search error: {e}")
            return []


# ── Brave regional factory (v9.6) ──
# Brave search supports country parameter — each regional variant is a separate rate-limit bucket

class BraveRegionalSearch(BraveSearch):
    """Base for Brave regional variants."""
    cc: str = "us"
    lang: str = "en"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * 10
        url = f"https://search.brave.com/search?q={quote(query)}&source=web&offset={offset}&country={self.cc}&search_lang={self.lang}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = f"{self.lang},en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="snippet"):
                        a = div.find("a", class_="result-header")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", {"class": re.compile(r"heading")}):
                            href = a.get("href", "")
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[{self.name}] Search error: {e}")
            return []


_BRAVE_REGIONS = {
    "de": ("Germany", "de"), "fr": ("France", "fr"), "jp": ("Japan", "ja"),
    "es": ("Spain", "es"), "it": ("Italy", "it"), "br": ("Brazil", "pt"),
    "kr": ("South Korea", "ko"), "in": ("India", "hi"), "ru": ("Russia", "ru"),
    "nl": ("Netherlands", "nl"), "pl": ("Poland", "pl"), "se": ("Sweden", "sv"),
    "au": ("Australia", "en"), "ca": ("Canada", "en"), "gb": ("United Kingdom", "en"),
    "mx": ("Mexico", "es"), "ar": ("Argentina", "es"), "id": ("Indonesia", "id"),
    "th": ("Thailand", "th"), "vn": ("Vietnam", "vi"), "tr": ("Turkey", "tr"),
    "tw": ("Taiwan", "zh"), "za": ("South Africa", "en"), "ng": ("Nigeria", "en"),
    # v9.7: More national coverage
    "no": ("Norway", "no"), "fi": ("Finland", "fi"), "pt": ("Portugal", "pt"),
    "cz": ("Czech Republic", "cs"), "hu": ("Hungary", "hu"), "ro": ("Romania", "ro"),
    "gr": ("Greece", "el"), "ua": ("Ukraine", "uk"), "sg": ("Singapore", "en"),
    "hk": ("Hong Kong", "zh"), "sa": ("Saudi Arabia", "ar"), "ae": ("UAE", "ar"),
    "il": ("Israel", "he"), "dk": ("Denmark", "da"), "at": ("Austria", "de"),
    "ch": ("Switzerland", "de"), "be": ("Belgium", "fr"), "cl": ("Chile", "es"),
    "co": ("Colombia", "es"), "ph": ("Philippines", "en"), "my": ("Malaysia", "ms"),
    "sk": ("Slovakia", "sk"), "bg": ("Bulgaria", "bg"), "hr": ("Croatia", "hr"),
    "lt": ("Lithuania", "lt"), "lv": ("Latvia", "lv"), "ee": ("Estonia", "et"),
    "pk": ("Pakistan", "ur"), "bd": ("Bangladesh", "bn"), "np": ("Nepal", "ne"),
    "ke": ("Kenya", "sw"), "eg": ("Egypt", "ar"), "ma": ("Morocco", "ar"),
    "nz": ("New Zealand", "en"), "kz": ("Kazakhstan", "ru"), "pe": ("Peru", "es"),
}

_BRAVE_REGIONAL_CLASSES = {}
for _cc, (_country, _lang) in _BRAVE_REGIONS.items():
    _cls_name = f"Brave{_cc.upper()}Search"
    _engine_name = f"brave_{_cc}"
    _cls = type(_cls_name, (BraveRegionalSearch,), {"name": _engine_name, "cc": _cc, "lang": _lang})
    _cls.__doc__ = f"Brave — {_country} ({_cc.upper()})"
    _BRAVE_REGIONAL_CLASSES[_engine_name] = _cls
    globals()[_cls_name] = _cls


# ── Ecosia regional factory (v9.6) ──
# Ecosia supports language/market parameter

class EcosiaRegionalSearch(EcosiaSearch):
    """Base for Ecosia regional variants."""
    cc: str = "us"
    lang: str = "en"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.ecosia.org/search?method=index&q={quote(query)}&p={page}&c={self.cc}&addon=opensearch&language={self.lang}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = f"{self.lang},en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", class_="result__link"):
                        href = a.get("href", "")
                        if href and href.startswith("http"):
                            results.append(href)
                            if len(results) >= num_results:
                                break
                    if not results:
                        for div in soup.find_all("div", {"class": re.compile(r"result")}):
                            a = div.find("a")
                            if a:
                                href = a.get("href", "")
                                if href and href.startswith("http"):
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[{self.name}] Search error: {e}")
            return []


_ECOSIA_REGIONS = {
    "de": ("Germany", "de"), "fr": ("France", "fr"), "es": ("Spain", "es"),
    "it": ("Italy", "it"), "nl": ("Netherlands", "nl"), "pt": ("Portugal", "pt"),
    "br": ("Brazil", "pt"), "at": ("Austria", "de"), "ch": ("Switzerland", "de"),
    "se": ("Sweden", "sv"), "no": ("Norway", "no"), "dk": ("Denmark", "da"),
    "fi": ("Finland", "fi"), "pl": ("Poland", "pl"), "cz": ("Czech Republic", "cs"),
    "jp": ("Japan", "ja"), "kr": ("South Korea", "ko"), "in": ("India", "en"),
    "au": ("Australia", "en"), "gb": ("United Kingdom", "en"),
    "ca": ("Canada", "en"), "mx": ("Mexico", "es"),
    # v9.7: More regions
    "tr": ("Turkey", "tr"), "ar": ("Argentina", "es"), "id": ("Indonesia", "id"),
    "vn": ("Vietnam", "vi"), "th": ("Thailand", "th"), "sg": ("Singapore", "en"),
    "hk": ("Hong Kong", "zh"), "tw": ("Taiwan", "zh"), "my": ("Malaysia", "ms"),
    "ph": ("Philippines", "en"), "ua": ("Ukraine", "uk"), "ro": ("Romania", "ro"),
    "hu": ("Hungary", "hu"), "gr": ("Greece", "el"), "be": ("Belgium", "fr"),
    "za": ("South Africa", "en"), "ng": ("Nigeria", "en"), "sa": ("Saudi Arabia", "ar"),
    "ae": ("UAE", "ar"), "nz": ("New Zealand", "en"), "cl": ("Chile", "es"),
    "co": ("Colombia", "es"), "ru": ("Russia", "ru"), "il": ("Israel", "he"),
    "sk": ("Slovakia", "sk"), "bg": ("Bulgaria", "bg"), "hr": ("Croatia", "hr"),
}

_ECOSIA_REGIONAL_CLASSES = {}
for _cc, (_country, _lang) in _ECOSIA_REGIONS.items():
    _cls_name = f"Ecosia{_cc.upper()}Search"
    _engine_name = f"ecosia_{_cc}"
    _cls = type(_cls_name, (EcosiaRegionalSearch,), {"name": _engine_name, "cc": _cc, "lang": _lang})
    _cls.__doc__ = f"Ecosia — {_country} ({_cc.upper()})"
    _ECOSIA_REGIONAL_CLASSES[_engine_name] = _cls
    globals()[_cls_name] = _cls


# ── More Yandex regional factories (v9.6) ──

class YandexUZSearch(SearchEngine):
    """Yandex Uzbekistan — yandex.uz."""
    name = "yandex_uz"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.uz/search/?text={quote(query)}&p={page}&lr=10335"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "uz,ru;q=0.8,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="organic"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "yandex" not in href
                                    and not href.endswith((".css", ".js"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexUZ] Search error: {e}")
            return []


class YandexGESearch(SearchEngine):
    """Yandex Georgia — yandex.com.ge."""
    name = "yandex_ge"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.com.ge/search/?text={quote(query)}&p={page}&lr=10277"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ka,ru;q=0.8,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="organic"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "yandex" not in href
                                    and not href.endswith((".css", ".js"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexGE] Search error: {e}")
            return []


class YandexAMSearch(SearchEngine):
    """Yandex Armenia — yandex.am."""
    name = "yandex_am"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.com/search/?text={quote(query)}&p={page}&lr=10262"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "hy,ru;q=0.8,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="organic"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexAM] Search error: {e}")
            return []


class YandexAZSearch(SearchEngine):
    """Yandex Azerbaijan — yandex.com.az."""
    name = "yandex_az"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.com/search/?text={quote(query)}&p={page}&lr=10253"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "az,ru;q=0.8,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="organic"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexAZ] Search error: {e}")
            return []


class YandexEESearch(SearchEngine):
    """Yandex Estonia — yandex.ee."""
    name = "yandex_ee"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.com/search/?text={quote(query)}&p={page}&lr=10270"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "et,en;q=0.8,ru;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="organic"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexEE] Search error: {e}")
            return []


class YandexLVSearch(SearchEngine):
    """Yandex Latvia — yandex.lv."""
    name = "yandex_lv"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.com/search/?text={quote(query)}&p={page}&lr=10313"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "lv,en;q=0.8,ru;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="organic"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexLV] Search error: {e}")
            return []


class YandexLTSearch(SearchEngine):
    """Yandex Lithuania — yandex.lt."""
    name = "yandex_lt"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://yandex.com/search/?text={quote(query)}&p={page}&lr=10316"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "lt,en;q=0.8,ru;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="organic"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href.startswith("http") and "yandex" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YandexLT] Search error: {e}")
            return []


# ── AOL regional variants (v9.6) ──

class AOLUKSearch(SearchEngine):
    """AOL UK — search.aol.co.uk."""
    name = "aol_uk"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * 10
        url = f"https://search.aol.co.uk/aol/search?q={quote(query)}&b={offset + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en-GB,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="algo-sr"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AOL_UK] Search error: {e}")
            return []


class AOLDESearch(SearchEngine):
    """AOL Germany — search.aol.de."""
    name = "aol_de"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * 10
        url = f"https://search.aol.de/aol/search?q={quote(query)}&b={offset + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "de,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_="algo-sr"):
                        a = div.find("a")
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AOL_DE] Search error: {e}")
            return []


# ── Ask regional variants (v9.6) ──

class AskUKSearch(SearchEngine):
    """Ask UK — uk.ask.com."""
    name = "ask_uk"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://uk.ask.com/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en-GB,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"PartialSearchResults-item|result")):
                        a = div.find("a", class_=re.compile(r"PartialSearchResults-item-title-link|result-link"))
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "ask.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AskUK] Search error: {e}")
            return []


class AskDESearch(SearchEngine):
    """Ask Germany — de.ask.com."""
    name = "ask_de"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://de.ask.com/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "de,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"PartialSearchResults-item|result")):
                        a = div.find("a", class_=re.compile(r"PartialSearchResults-item-title-link|result-link"))
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "ask.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AskDE] Search error: {e}")
            return []


class AskESSearch(SearchEngine):
    """Ask Spain — es.ask.com."""
    name = "ask_es"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://es.ask.com/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "es,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"PartialSearchResults-item|result")):
                        a = div.find("a", class_=re.compile(r"PartialSearchResults-item-title-link|result-link"))
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "ask.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AskES] Search error: {e}")
            return []


class AskITSearch(SearchEngine):
    """Ask Italy — it.ask.com."""
    name = "ask_it"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://it.ask.com/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "it,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"PartialSearchResults-item|result")):
                        a = div.find("a", class_=re.compile(r"PartialSearchResults-item-title-link|result-link"))
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "ask.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AskIT] Search error: {e}")
            return []


class AskFRSearch(SearchEngine):
    """Ask France — fr.ask.com."""
    name = "ask_fr"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://fr.ask.com/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "fr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"PartialSearchResults-item|result")):
                        a = div.find("a", class_=re.compile(r"PartialSearchResults-item-title-link|result-link"))
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "ask.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AskFR] Search error: {e}")
            return []


class AskJPSearch(SearchEngine):
    """Ask Japan — jp.ask.com."""
    name = "ask_jp"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://jp.ask.com/web?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "ja,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"PartialSearchResults-item|result")):
                        a = div.find("a", class_=re.compile(r"PartialSearchResults-item-title-link|result-link"))
                        if a:
                            href = a.get("href", "")
                            if href and href.startswith("http") and "ask.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[AskJP] Search error: {e}")
            return []


# ── New country-specific engines (v9.6) ──

class EniroSearch(SearchEngine):
    """Eniro — Nordic search/directory (Sweden, Norway, Denmark, Finland)."""
    name = "eniro"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.eniro.se/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "sv,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for a in soup.find_all("a", href=True):
                        href = a["href"]
                        if (href.startswith("http") and "eniro" not in href
                                and not href.endswith((".css", ".js", ".png"))):
                            text = a.get_text(strip=True)
                            if text and len(text) > 5:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Eniro] Search error: {e}")
            return []


class NajdiSISearch(SearchEngine):
    """Najdi.si variant 2 — Slovenian web search."""
    name = "najdi_web"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.najdi.si/search.jsp?q={quote(query)}&pg={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "sl,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "najdi.si" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[NajdiWeb] Search error: {e}")
            return []


class SearchEncryptSearch(SearchEngine):
    """SearchEncrypt — privacy-focused meta-search engine."""
    name = "searchencrypt"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.searchencrypt.com/search?q={quote(query)}&page={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"search-result|result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "searchencrypt" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[SearchEncrypt] Search error: {e}")
            return []


class MillionShortSearch(SearchEngine):
    """MillionShort — removes top sites, finds deep web content."""
    name = "millionshort"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://millionshort.com/search?keywords={quote(query)}&remove=0&p={page}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|serp")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "millionshort" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "millionshort" not in href
                                    and not href.endswith((".css", ".js", ".png"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[MillionShort] Search error: {e}")
            return []


class EtoolsSearch(SearchEngine):
    """eTools.ch — Swiss multi-engine meta-search aggregator."""
    name = "etools"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.etools.ch/searchSubmit.do?query={quote(query)}&pageResults={num_results}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "en,de;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|record")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "etools.ch" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    if not results:
                        for a in soup.find_all("a", href=True):
                            href = a["href"]
                            if (href.startswith("http") and "etools.ch" not in href
                                    and not href.endswith((".css", ".js"))):
                                text = a.get_text(strip=True)
                                if text and len(text) > 10:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[eTools] Search error: {e}")
            return []


class PrivadoSearch(SearchEngine):
    """Privado — privacy search engine (Netherlands-based)."""
    name = "privado"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.privado.com/search?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "privado.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Privado] Search error: {e}")
            return []


class YouCareSearch(SearchEngine):
    """YouCare — French ethical search engine (donates to charities)."""
    name = "youcare"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://youcare.world/all?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "fr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|algo")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "youcare" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[YouCare] Search error: {e}")
            return []


class LiloSearch(SearchEngine):
    """Lilo — French solidarity search engine."""
    name = "lilo"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.lilo.org/?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "fr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|web-result")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "lilo.org" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Lilo] Search error: {e}")
            return []


class GiveWaterSearch(SearchEngine):
    """GiveWater — German charity search engine."""
    name = "givewater"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://search.givewater.com/serp?q={quote(query)}&page={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "de,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "givewater" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[GiveWater] Search error: {e}")
            return []


class RightDaoV2Search(SearchEngine):
    """RightDao v2 — independent search engine (own index)."""
    name = "rightdao_v2"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://rightdao.com/search?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                async with session.get(url, headers=self.headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "rightdao" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[RightDao] Search error: {e}")
            return []


# ── ZapMeta / iZito regional variants (v9.6) ──
# Same engine, different European country TLDs — separate rate limit pools

class ZapMetaDESearch(SearchEngine):
    """ZapMeta Germany."""
    name = "zapmeta_de"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.zapmeta.de/ws?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "de,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "zapmeta" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[ZapMetaDE] Search error: {e}")
            return []


class ZapMetaFRSearch(SearchEngine):
    """ZapMeta France."""
    name = "zapmeta_fr"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.zapmeta.fr/ws?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "fr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "zapmeta" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[ZapMetaFR] Search error: {e}")
            return []


class ZapMetaESSearch(SearchEngine):
    """ZapMeta Spain."""
    name = "zapmeta_es"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.zapmeta.es/ws?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "es,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "zapmeta" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[ZapMetaES] Search error: {e}")
            return []


class ZapMetaITSearch(SearchEngine):
    """ZapMeta Italy."""
    name = "zapmeta_it"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.zapmeta.it/ws?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "it,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "zapmeta" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[ZapMetaIT] Search error: {e}")
            return []


class IzItoDESearch(SearchEngine):
    """iZito Germany."""
    name = "izito_de"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.izito.de/ws?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "de,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "izito" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[iZitoDE] Search error: {e}")
            return []


class IzItoFRSearch(SearchEngine):
    """iZito France."""
    name = "izito_fr"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.izito.fr/ws?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "fr,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "izito" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[iZitoFR] Search error: {e}")
            return []


class IzItoESSearch(SearchEngine):
    """iZito Spain."""
    name = "izito_es"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.izito.es/ws?q={quote(query)}&p={page + 1}"
        try:
            session = await self._get_session()
            own = session is not self._session
            try:
                headers = self.headers.copy()
                headers["Accept-Language"] = "es,en;q=0.5"
                async with session.get(url, headers=headers, proxy=self.proxy, ssl=False) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "izito" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[iZitoES] Search error: {e}")
            return []


# ── v9.8: New unique search engines ──────────────────────────────────

class BingCNSearch(SearchEngine):
    """cn.bing.com — China Bing with localized Chinese index."""
    name = "bing_cn"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        offset = page * num_results
        url = (
            f"https://cn.bing.com/search?q={quote(query)}"
            f"&count={num_results}&first={offset + 1}&cc=CN&setlang=ZH"
        )
        headers = {**self._get_headers(), "Accept-Language": "zh-CN,zh;q=0.9"}
        session, own = await self._get_or_create_session()
        try:
            try:
                async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results: List[str] = []
                    for li in soup.find_all("li", class_="b_algo"):
                        a = li.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http"):
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[BingCN] Search error: {e}")
            return []


class SputnikSearch(SearchEngine):
    """Sputnik.ru — Rostelecom's independent Russian search engine."""
    name = "sputnik"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://www.sputnik.ru/search/web?query={quote(query)}&page={page + 1}"
        headers = {**self._get_headers(), "Accept-Language": "ru-RU,ru;q=0.9"}
        session, own = await self._get_or_create_session()
        try:
            try:
                async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results: List[str] = []
                    for div in soup.find_all("div", class_=re.compile(r"search-result|result|item")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "sputnik.ru" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Sputnik] Search error: {e}")
            return []


class MwmblSearch(SearchEngine):
    """Mwmbl — open-source non-profit community search index."""
    name = "mwmbl"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://mwmbl.org/api/v1/search/?query={quote(query)}"
        headers = {**self._get_headers(), "Accept": "application/json"}
        session, own = await self._get_or_create_session()
        try:
            try:
                async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status != 200:
                        return []
                    data = await resp.json(content_type=None)
                    results: List[str] = []
                    if isinstance(data, list):
                        items = data
                    elif isinstance(data, dict):
                        items = data.get("results", data.get("items", []))
                    else:
                        items = []
                    for item in items:
                        if isinstance(item, dict):
                            href = item.get("url") or item.get("link", "")
                            if href.startswith("http"):
                                results.append(href)
                        if len(results) >= num_results:
                            break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Mwmbl] Search error: {e}")
            return []


class PeekierSearch(SearchEngine):
    """Peekier — privacy-focused search engine with visual previews."""
    name = "peekier"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://peekier.com/#!{quote(query)}"
        # Peekier loads results via JS; fall back to their API endpoint
        api_url = f"https://peekier.com/api/search?q={quote(query)}&page={page + 1}"
        headers = {**self._get_headers(), "Accept": "application/json, text/html;q=0.9"}
        session, own = await self._get_or_create_session()
        try:
            try:
                async with session.get(api_url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, api_url)
                    results: List[str] = []
                    # Try JSON parse first
                    try:
                        data = json.loads(html)
                        for item in (data if isinstance(data, list) else data.get("results", [])):
                            href = (item.get("url") or item.get("link", "")) if isinstance(item, dict) else ""
                            if href.startswith("http"):
                                results.append(href)
                            if len(results) >= num_results:
                                break
                    except (json.JSONDecodeError, ValueError):
                        soup = BeautifulSoup(html, "html.parser")
                        for div in soup.find_all("div", class_=re.compile(r"result|card|item|site")):
                            a = div.find("a", href=True)
                            if a:
                                href = a["href"]
                                if href.startswith("http") and "peekier.com" not in href:
                                    results.append(href)
                                    if len(results) >= num_results:
                                        break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Peekier] Search error: {e}")
            return []


class StractSearch(SearchEngine):
    """Stract — independent open-source search engine with its own index."""
    name = "stract"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        api_url = f"https://stract.com/beta/api/search?q={quote(query)}&page={page}"
        headers = {**self._get_headers(), "Accept": "application/json"}
        session, own = await self._get_or_create_session()
        try:
            try:
                async with session.get(api_url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    text = await resp.text()
                    self._detect_captcha_in_response(resp.status, text, api_url)
                    results: List[str] = []
                    try:
                        data = json.loads(text)
                        pages = data.get("webpages") or data.get("results") or data.get("hits") or []
                        for item in pages:
                            href = (item.get("url") or item.get("link", "")) if isinstance(item, dict) else ""
                            if href.startswith("http"):
                                results.append(href)
                            if len(results) >= num_results:
                                break
                    except (json.JSONDecodeError, ValueError):
                        # Fall back to HTML scrape
                        html_url = f"https://stract.com/search?q={quote(query)}&p={page}"
                        async with session.get(html_url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as r2:
                            html = await r2.text()
                            soup = BeautifulSoup(html, "html.parser")
                            for div in soup.find_all("div", class_=re.compile(r"result|item|webpage")):
                                a = div.find("a", href=True)
                                if a:
                                    href = a["href"]
                                    if href.startswith("http") and "stract.com" not in href:
                                        results.append(href)
                                        if len(results) >= num_results:
                                            break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Stract] Search error: {e}")
            return []


class FreespokeSearch(SearchEngine):
    """Freespoke — US privacy-focused search with its own index."""
    name = "freespoke"

    async def search(self, query: str, num_results: int = 10, page: int = 0) -> List[str]:
        url = f"https://freespoke.com/search/web?q={quote(query)}&p={page + 1}"
        headers = {**self._get_headers(), "Accept-Language": "en-US,en;q=0.9"}
        session, own = await self._get_or_create_session()
        try:
            try:
                async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                    if resp.status != 200:
                        return []
                    html = await resp.text()
                    self._detect_captcha_in_response(resp.status, html, url)
                    soup = BeautifulSoup(html, "html.parser")
                    results: List[str] = []
                    for div in soup.find_all("div", class_=re.compile(r"result|item|search|card")):
                        a = div.find("a", href=True)
                        if a:
                            href = a["href"]
                            if href.startswith("http") and "freespoke.com" not in href:
                                results.append(href)
                                if len(results) >= num_results:
                                    break
                    return results
            finally:
                if own:
                    await session.close()
        except RateLimitError:
            raise
        except Exception as e:
            logger.error(f"[Freespoke] Search error: {e}")
            return []


# ────────────────────────── ENGINE REGISTRY ──────────────────────────

ENGINE_REGISTRY = {
    # ── Core engines (US / global) ──
    "firecrawl": FirecrawlSearch,
    "duckduckgo": DuckDuckGoSearch,
    "bing": BingSearch,
    "startpage": StartpageSearch,
    "yahoo": YahooSearch,
    "ecosia": EcosiaSearch,
    "qwant": QwantSearch,
    "brave": BraveSearch,
    "aol": AOLSearch,
    "yandex": YandexSearch,
    "ask": AskSearch,
    "dogpile": DogpileSearch,
    "searxng": SearXNGSearch,
    "searxng_2": SearXNG2Search,
    "searxng_3": SearXNG3Search,
    "searxng_4": SearXNG4Search,
    "searxng_5": SearXNG5Search,
    "searxng_6": SearXNG6Search,
    "searxng_7": SearXNG7Search,
    "you": YouSearch,
    "mojeek": MojeekSearch,
    "naver": NaverSearch,
    # ── Independent international engines (Wave 1) ──
    "baidu": BaiduSearch,           # China #1
    "sogou": SogouSearch,           # China #2
    "yahoo_jp": YahooJPSearch,      # Japan
    "goo_jp": GooSearch,            # Japan (NTT)
    "daum": DaumSearch,             # South Korea #2
    "seznam": SeznamSearch,         # Czech Republic
    "coccoc": CocCocSearch,         # Vietnam
    "yandex_ru": YandexRUSearch,    # Russia domestic
    "yandex_tr": YandexTRSearch,    # Turkey
    "qwant_lite": QwantLiteSearch,  # France (HTML version)
    "swisscows": SwisscowsSearch,   # Switzerland
    "exalead": ExalidSearch,        # France (Dassault)
    "gibiru": GibiruSearch,         # Uncensored
    "metager": MetagerSearch,       # Germany (non-profit)
    "presearch": PresearchSearch,   # Decentralized
    "yep": YepSearch,               # Ahrefs (own index)
    "alexandria": AlexandriaNLSearch,  # Netherlands/EU
    # ── Independent country engines (Wave 2) ──
    "mailru": MailRuSearch,         # Russia — go.mail.ru
    "rambler": RamblerSearch,       # Russia — oldest portal
    "haosou": HaosouSearch,         # China #3 — 360/so.com
    "shenma": ShenmaSearch,         # China — Alibaba mobile
    "petal": PetalSearch,           # China — Huawei
    "zum": ZumSearch,               # South Korea #3
    "nate": NateSearch,             # South Korea — SK Communications
    "parsijoo": ParsijooSearch,     # Iran — Persian search
    "najdi": NajdiSearch,           # Slovenia — najdi.si
    "search_ch": SearchChSearch,    # Switzerland — search.ch
    "sapo": SapoSearch,             # Portugal — oldest portal
    "virgilio": VirgilioSearch,     # Italy — first portal (1996)
    "fireball": FireballSearch,     # Germany — native (1996)
    "walla": WallaSearch,           # Israel — Hebrew search
    "kvasir": KvasirSearch,         # Norway — native portal
    "leit": LeitSearch,             # Iceland — leit.is
    "onet": OnetSearch,             # Poland #1 — portal
    "interia": InteriaSearch,       # Poland #2 — portal
    "centrum": CentrumSearch,       # Czech Republic #2
    "meta_ua": MetaUaSearch,        # Ukraine — morphology
    "sanook": SanookSearch,         # Thailand — major portal
    "cari": CariSearch,             # Malaysia — first engine (1996)
    "rediff": RediffSearch,         # India — native portal
    "uol": UolBuscaSearch,          # Brazil — largest portal
    "ananzi": AnanziSearch,         # South Africa — first engine
    "marginalia": MarginaliaSearch, # Sweden — indie DIY
    "wiby": WibySearch,             # Canada — classic web
    "egerin": EgerinSearch,         # Kurdistan — Kurdish language
    "yongzin": YongzinSearch,       # Tibet — Tibetan language
    # ── Yandex regional variants (DVParser) ──
    "yandex_ua": YandexUASearch,    # Ukraine
    "yandex_kz": YandexKZSearch,    # Kazakhstan
    "yandex_by": YandexBYSearch,    # Belarus
    # ── Additional engines (DVParser) ──
    "excite_jp": ExciteJPSearch,    # Japan — Excite portal
    "gigablast": GigablastSearch,   # US — independent index
    "lukol": LukolSearch,           # Anonymous proxy search
    "oscobo": OscoboSearch,         # UK — privacy search
    "infinity": InfinitySearch,     # Privacy meta-search
    # ── v7.0: API-backed engines (full operator support) ──
    "google_pse": GooglePSESearch,   # Google Custom Search JSON API
    "bing_api": BingAPISearch,       # Bing Web Search API v7
    "you_api": YouAPISearch,         # You.com Web Search API
    "google_stealth": GoogleStealthSearch,  # Google via Playwright stealth
    # ── Bing regional variants (48 countries) ──
    **_BING_REGIONAL_CLASSES,
    # ── Yahoo regional variants (20 countries, from DVParser) ──
    **_YAHOO_REGIONAL_CLASSES,
    # ── v9.5: Wave 3 — New Regional & Niche engines ──
    "yacy": YaCySearch,                 # Germany — P2P decentralized
    "muvico": MuVicoSearch,             # Vietnam — VNExpress search
    "zapmeta": ZapMetaSearch,           # Netherlands — EU meta-search
    "izito": IzItoSearch,               # Denmark — meta-search
    "naver_cafe": NaverCafeSearch,      # Korea — community/forums (72-174/batch PROVEN)
    # ── v9.5: SearXNG parallel groups (7 groups × 4 instances each) ──
    "searxng_2": SearXNG2Search,
    "searxng_3": SearXNG3Search,
    "searxng_4": SearXNG4Search,
    "searxng_5": SearXNG5Search,
    "searxng_6": SearXNG6Search,
    "searxng_7": SearXNG7Search,
    # ── v9.6: SearXNG extended groups (7 more groups × 4 instances each) ──
    "searxng_8": SearXNG8Search,
    "searxng_9": SearXNG9Search,
    "searxng_10": SearXNG10Search,
    "searxng_11": SearXNG11Search,
    "searxng_12": SearXNG12Search,
    "searxng_13": SearXNG13Search,
    "searxng_14": SearXNG14Search,
    # ── v9.7: SearXNG Wave 5 — groups 14-27 (56 new instances) ──
    "searxng_15": SearXNG15Search,
    "searxng_16": SearXNG16Search,
    "searxng_17": SearXNG17Search,
    "searxng_18": SearXNG18Search,
    "searxng_19": SearXNG19Search,
    "searxng_20": SearXNG20Search,
    "searxng_21": SearXNG21Search,
    "searxng_22": SearXNG22Search,
    "searxng_23": SearXNG23Search,
    "searxng_24": SearXNG24Search,
    "searxng_25": SearXNG25Search,
    "searxng_26": SearXNG26Search,
    "searxng_27": SearXNG27Search,
    "searxng_28": SearXNG28Search,
    # ── v9.6: Meta-search aggregators (different endpoints, different rate limits) ──
    "metacrawler": MetacrawlerSearch,       # US — System1/InfoSpace meta-search
    "webcrawler": WebCrawlerSearch,         # US — System1/InfoSpace meta-search
    "info_com": InfoComSearch,              # US — System1 meta-search aggregator
    "search_com": SearchComSearch,          # US — CBS Interactive meta-search
    "wow_com": WowComSearch,               # US — AOL brand meta-search
    "etools": EtoolsSearch,                # Switzerland — multi-engine meta-search
    "searchencrypt": SearchEncryptSearch,   # US — privacy meta-search
    "millionshort": MillionShortSearch,     # Canada — deep web finder
    # ── v9.6: Brave regional variants (24 countries) ──
    **_BRAVE_REGIONAL_CLASSES,
    # ── v9.6: Ecosia regional variants (22 countries) ──
    **_ECOSIA_REGIONAL_CLASSES,
    # ── v9.6: Yandex additional regional (6 countries) ──
    "yandex_uz": YandexUZSearch,            # Uzbekistan
    "yandex_ge": YandexGESearch,            # Georgia
    "yandex_am": YandexAMSearch,            # Armenia
    "yandex_az": YandexAZSearch,            # Azerbaijan
    "yandex_ee": YandexEESearch,            # Estonia
    "yandex_lv": YandexLVSearch,            # Latvia
    "yandex_lt": YandexLTSearch,            # Lithuania
    # ── v9.6: AOL regional (2 countries) ──
    "aol_uk": AOLUKSearch,                  # United Kingdom
    "aol_de": AOLDESearch,                  # Germany
    # ── v9.6: Ask regional (6 countries) ──
    "ask_uk": AskUKSearch,                  # United Kingdom
    "ask_de": AskDESearch,                  # Germany
    "ask_es": AskESSearch,                  # Spain
    "ask_it": AskITSearch,                  # Italy
    "ask_fr": AskFRSearch,                  # France
    "ask_jp": AskJPSearch,                  # Japan
    # ── v9.6: ZapMeta/iZito regional (7 more EU countries) ──
    "zapmeta_de": ZapMetaDESearch,          # Germany
    "zapmeta_fr": ZapMetaFRSearch,          # France
    "zapmeta_es": ZapMetaESSearch,          # Spain
    "zapmeta_it": ZapMetaITSearch,          # Italy
    "izito_de": IzItoDESearch,              # Germany
    "izito_fr": IzItoFRSearch,              # France
    "izito_es": IzItoESSearch,              # Spain
    # ── v9.6: New international engines ──
    "eniro": EniroSearch,                   # Sweden — Nordic directory/search
    "najdi_web": NajdiSISearch,             # Slovenia — web variant
    "privado": PrivadoSearch,               # Netherlands — privacy search
    "youcare": YouCareSearch,               # France — ethical search
    "lilo": LiloSearch,                     # France — solidarity search
    "givewater": GiveWaterSearch,           # Germany — charity search
    "rightdao_v2": RightDaoV2Search,        # US — independent index (retry)
    # ── v9.5: Dead/broken engines kept as classes but removed from registry ──
    # rightdao (503), ahrefs_ws (auth), gab (DNS), searx_be (DNS instance),
    # goo123 (disconnect), yahoo_tw2 (500), yaani (DNS), yep_news (403),
    # naver_academic (JS), naver_shop (JS), daum_shop (JS), naver_cafe (JS),
    # baidu_zhidao (JS), sogou_wx (JS), araby (JS), lablab (DNS),
    # yahoo_kr (500), zure (DNS), infotiger (timeout), boardreader (JS),
    # excite_us (dead), lycos (JS), infospace (403), zaba (DNS),
    # alltheinternet (redirect), entireweb (403), mojeek_fr (403), mojeek_de (403)
    # ── v9.7: New unique engines ──
    "bing_cn": BingCNSearch,                # China Bing (cn.bing.com) — different index
    "sputnik": SputnikSearch,               # Russia #3 — Rostelecom independent SE
    "mwmbl": MwmblSearch,                   # Open-source community index
    "peekier": PeekierSearch,               # Privacy SE with own crawler
    "stract": StractSearch,                 # Independent index, hacker/dev search
    "freespoke": FreespokeSearch,           # US privacy SE — fresh attempt
    # ── v9.7: DDG regional variants (37 countries) ──
    **_DDG_REGIONAL_CLASSES,
    # ── v9.7: Qwant regional variants (24 locales) ──
    **_QWANT_REGIONAL_CLASSES,
}


# ────────────────────────── MULTI-SEARCH ORCHESTRATOR ──────────────────────────

class MultiSearch:
    """Search with health tracking, pagination, session reuse, adaptive rate limiting."""

    def __init__(self, proxies: Optional[List[str]] = None,
                 engines: Optional[List[str]] = None,
                 max_pages: int = 3):
        self.proxies = proxies or []
        self.proxy_index = 0
        self.search_count = 0
        self.engine_names = engines or list(ENGINE_REGISTRY.keys())
        self.max_pages = max_pages
        self.health = EngineHealth(cooldown=120)
        self.rate_limiter = AdaptiveRateLimiter(base_min=0.1, base_max=0.5)
        self.dork_scorer = DorkScorer()
        self._session: Optional[aiohttp.ClientSession] = None
        self._session_lock = asyncio.Lock()  # C2 fix: protect lazy session creation
        
        # Firecrawl config (set by pipeline after init)
        self.firecrawl_api_key: str = ""
        self.firecrawl_search_limit: int = 20
        self.firecrawl_as_fallback: bool = False
        
        # Captcha solver (set by pipeline after init)
        self.captcha_solver = None  # CaptchaSolver instance
        
        # Proxy manager (Phase 2 — set by pipeline after init)
        self.proxy_manager: Optional['ProxyManager'] = None  # Smart proxy rotation
        
        # Headless browser (Phase 3 — search resilience, set by pipeline after init)
        self.browser_manager: Optional['BrowserManager'] = None
        self.browser_fallback_enabled: bool = False
        self.browser_engines: List[str] = ["google", "bing", "duckduckgo", "startpage"]
        self.browser_as_primary: bool = True   # v8.2: run browser alongside HTTP, not just fallback
        self.browser_parallel: bool = True      # v8.2: fire all browser engines simultaneously

        # v7.0: API-backed engine keys (set by pipeline after init)
        self.google_pse_api_key: str = ""  # Comma-separated for rotation
        self.google_pse_cx: str = ""        # Comma-separated CX IDs
        self.bing_api_key: str = ""          # Comma-separated for rotation
        self.you_api_key: str = ""           # Comma-separated for rotation

    async def _get_session(self) -> aiohttp.ClientSession:
        # C2 fix: fast path without lock
        if self._session is not None and not self._session.closed:
            return self._session
        async with self._session_lock:
            # Double-check after acquiring lock
            if self._session is not None and not self._session.closed:
                return self._session
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=20),
                connector=aiohttp.TCPConnector(
                    ssl=False,
                    limit=300,           # 300 concurrent connections (was 20)
                    limit_per_host=30,   # 30 per host to avoid single-host flooding
                    ttl_dns_cache=600,
                    enable_cleanup_closed=True,
                ),
            )
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()
        if self.browser_manager:
            await self.browser_manager.stop()

    def _get_proxy(self) -> Optional[str]:
        if not self.proxies:
            return None
        return self.proxies[self.proxy_index % len(self.proxies)]

    def _rotate_proxy(self):
        if self.proxies:
            self.proxy_index = (self.proxy_index + 1) % len(self.proxies)

    async def _get_smart_proxy(self, domain: str = "") -> Tuple[Optional[str], Optional['ProxyInfo']]:
        """Get proxy URL from ProxyManager if available, else fallback to legacy list.
        Returns (proxy_url_string, proxy_info_object)."""
        if self.proxy_manager and self.proxy_manager.has_proxies:
            proxy_info = await self.proxy_manager.get_proxy(domain)
            if proxy_info:
                return proxy_info.url, proxy_info
        # Fallback to legacy proxy list
        url = self._get_proxy()
        return url, None

    # Premium engines: most useful but strictest rate limiting — use residential/premium proxies
    _PREMIUM_ENGINES = frozenset({
        "google", "google_pse", "google_stealth", "bing", "bing_api",
        "you_api", "duckduckgo", "startpage", "brave", "ecosia",
        "yahoo", "aol", "searxng", "dogpile",
    })

    # v7.0: Engines with FULL operator support (inurl:, intitle:, filetype:)
    # Operator-heavy dorks are routed ONLY to these engines.
    _OPERATOR_ENGINES = frozenset({
        "google_pse", "google_stealth", "you_api", "searxng", "dogpile",
        "duckduckgo", "startpage", "brave", "qwant", "qwant_lite",
        "mojeek", "ask", "gigablast", "metager", "swisscows",
        "firecrawl",
    })

    # Engines that DON'T support `inurl:` operator — strip it from query
    _NO_INURL_ENGINES = frozenset({
        "bing", "yahoo", "aol", "ecosia", "dogpile", "oscobo",
        "naver", "daum", "nate", "rambler", "presearch", "sogou",
        "baidu", "seznam", "yandex", "zum", "yep", "you",
        # v8.2: Regional portals (no operator support)
        "haosou", "shenma", "petal", "goo_jp", "yahoo_jp",
        "sapo", "virgilio", "onet", "interia", "centrum", "walla",
        "kvasir", "rediff", "sanook", "cari", "uol", "ananzi",
        "parsijoo", "fireball", "leit", "search_ch", "meta_ua", "najdi",
        "mailru", "coccoc", "marginalia", "wiby", "alexandria",
        "gibiru", "exalead",
        # Bing regional
        "bing_ae", "bing_ar", "bing_at", "bing_au", "bing_bd", "bing_be",
        "bing_br", "bing_ca", "bing_ch", "bing_cl", "bing_co", "bing_cz",
        "bing_de", "bing_dk", "bing_eg", "bing_es", "bing_fi", "bing_fr",
        "bing_gb", "bing_hk", "bing_hu", "bing_id", "bing_il", "bing_in",
        "bing_it", "bing_jp", "bing_ke", "bing_kr", "bing_mx", "bing_my",
        "bing_ng", "bing_nl", "bing_no", "bing_nz", "bing_pe", "bing_ph",
        "bing_pk", "bing_pl", "bing_pt", "bing_ro", "bing_ru", "bing_sa",
        "bing_se", "bing_sg", "bing_th", "bing_tr", "bing_tw", "bing_ua",
        "bing_us", "bing_vn", "bing_za",
        # Yahoo regional
        "yahoo_ar", "yahoo_au", "yahoo_br", "yahoo_ca", "yahoo_de",
        "yahoo_es", "yahoo_fr", "yahoo_hk", "yahoo_id", "yahoo_in",
        "yahoo_it", "yahoo_jp", "yahoo_mx", "yahoo_my", "yahoo_nz",
        "yahoo_ph", "yahoo_sg", "yahoo_th", "yahoo_tw", "yahoo_uk",
        "yahoo_vn",
        # Yandex regional
        "yandex_by", "yandex_kz", "yandex_ru", "yandex_tr", "yandex_ua",
        # v9.5: Cleaned — keep only working engines + SearXNG variants
        "yacy", "muvico", "zapmeta", "izito", "naver_cafe",
        "searxng_2", "searxng_3", "searxng_4", "searxng_5",
        "searxng_6", "searxng_7",
        # v9.6: New SearXNG groups
        "searxng_8", "searxng_9", "searxng_10", "searxng_11",
        "searxng_12", "searxng_13", "searxng_14",
        # v9.6: Meta-search aggregators (no operator support)
        "metacrawler", "webcrawler", "info_com", "search_com", "wow_com",
        "etools", "searchencrypt", "millionshort",
        # v9.6: Brave regional
        "brave_de", "brave_fr", "brave_jp", "brave_es", "brave_it",
        "brave_br", "brave_kr", "brave_in", "brave_ru", "brave_nl",
        "brave_pl", "brave_se", "brave_au", "brave_ca", "brave_gb",
        "brave_mx", "brave_ar", "brave_id", "brave_th", "brave_vn",
        "brave_tr", "brave_tw", "brave_za", "brave_ng",
        # v9.6: Ecosia regional
        "ecosia_de", "ecosia_fr", "ecosia_es", "ecosia_it", "ecosia_nl",
        "ecosia_pt", "ecosia_br", "ecosia_at", "ecosia_ch", "ecosia_se",
        "ecosia_no", "ecosia_dk", "ecosia_fi", "ecosia_pl", "ecosia_cz",
        "ecosia_jp", "ecosia_kr", "ecosia_in", "ecosia_au", "ecosia_gb",
        "ecosia_ca", "ecosia_mx",
        # v9.6: Yandex additional regional
        "yandex_uz", "yandex_ge", "yandex_am", "yandex_az",
        "yandex_ee", "yandex_lv", "yandex_lt",
        # v9.6: AOL/Ask regional
        "aol_uk", "aol_de",
        "ask_uk", "ask_de", "ask_es", "ask_it", "ask_fr", "ask_jp",
        # v9.6: ZapMeta/iZito regional
        "zapmeta_de", "zapmeta_fr", "zapmeta_es", "zapmeta_it",
        "izito_de", "izito_fr", "izito_es",
        # v9.6: New international engines
        "eniro", "najdi_web", "privado", "youcare", "lilo",
        "givewater", "rightdao_v2",
    })

    @staticmethod
    def _query_has_operators(query: str) -> bool:
        """v7.0: Check if a dork query uses search operators that require
        engine support (inurl:, intitle:, filetype:, ext:, intext:, site:).
        
        Returns True if ANY meaningful search operator is present.
        Previously required 2+ operators — but even a single inurl: is
        meaningless on engines that strip it, wasting the query.
        """
        import re
        operator_pattern = re.compile(r'\b(?:inurl|intitle|intext|filetype|ext|allintitle|allinurl|allintext|site):', re.I)
        matches = operator_pattern.findall(query)
        if not matches:
            return False
        return True  # v7.0: ANY operator presence = needs operator support

    @staticmethod
    def _engine_supports_operators(engine_name: str) -> bool:
        """v7.0: Check if an engine supports dork operators.
        
        Uses the positive _OPERATOR_ENGINES set instead of negative _NO_INURL_ENGINES.
        """
        return engine_name in MultiSearch._OPERATOR_ENGINES

    @staticmethod
    def _sanitize_query_for_engine(query: str, engine_name: str) -> str:
        """Strip unsupported search operators for engines that don't handle them.
        
        Bing, Yahoo, Naver, etc. don't support `inurl:` — they treat it as literal
        text, returning pages ABOUT dork syntax instead of actual matching URLs.
        
        For these engines, we strip ALL dork operators and keep just the quoted
        content phrases, which makes the engine search for actual page content.
        
        Returns empty string if sanitization leaves nothing useful (caller should skip).
        """
        if engine_name not in MultiSearch._NO_INURL_ENGINES:
            return query
        
        import re
        # Strip ALL dork operators — inurl, intitle, intext, filetype, ext, allin*
        sanitized = re.sub(r'\b(?:inurl|intitle|intext|allintitle|allinurl|allintext):"[^"]*"', '', query)
        sanitized = re.sub(r"\b(?:inurl|intitle|intext|allintitle|allinurl|allintext):'[^']*'", '', sanitized)
        sanitized = re.sub(r'\b(?:inurl|intitle|intext|allintitle|allinurl|allintext):\S+', '', sanitized)
        
        # Strip site: operator (unsupported on most engines, causes garbage results)
        sanitized = re.sub(r'\bsite:\S+', '', sanitized)
        
        # Strip ext: / filetype: operators
        sanitized = re.sub(r'\b(?:ext|filetype):\S+', '', sanitized)
        
        # Strip after:/before: date operators (not supported by most engines)
        sanitized = re.sub(r'\b(?:after|before):\S+', '', sanitized)
        
        # Clean up extra whitespace
        sanitized = ' '.join(sanitized.split())
        
        # If stripping left us with almost nothing, return empty (caller should skip)
        # v9.5c: Lowered from 10→2 — old threshold killed valid short dorks like
        # "inurl:wp-json" (→"wp-json" 7 chars), "intitle:login" (→"login" 5 chars)
        if len(sanitized.strip()) < 2:
            return ''
        
        return sanitized.strip()

    async def _get_engine_proxy(self, engine_name: str) -> Tuple[Optional[str], Optional['ProxyInfo']]:
        """Get proxy tiered by engine value.
        
        Premium engines (Google/Bing/DDG/Startpage) get residential/hostname-based
        proxies (harder to detect, less likely to be range-banned).
        
        Other engines (Naver/Daum/Presearch/Rambler) get regular datacenter proxies
        from the pool (cheaper, these engines don't care about IP quality).
        """
        if not (self.proxy_manager and self.proxy_manager.has_proxies):
            url = self._get_proxy()
            return url, None
        
        pool = self.proxy_manager.pool
        
        if engine_name in self._PREMIUM_ENGINES:
            # Try to get a premium (hostname-based or authenticated) proxy
            async with pool._lock:
                avail = pool._get_filtered()
                premium = [p for p in avail if not p.host.replace('.', '').isdigit() or p.username]
                if premium:
                    proxy = pool._select_subnet_diverse(premium) if len(pool._subnet_index) > 1 else random.choice(premium)
                    if proxy:
                        proxy.last_used = time.time()
                        return proxy.url, proxy
            # Fall through to regular proxy if no premium available
        
        # Regular proxy for non-premium engines (subnet-diverse)
        proxy_info = await self.proxy_manager.get_proxy(engine_name)
        if proxy_info:
            return proxy_info.url, proxy_info
        url = self._get_proxy()
        return url, None

    async def search(self, query: str, num_results: int = 10,
                     parallel_engines: int = 12,
                     randomize_page: bool = False) -> List[str]:
        self.search_count += 1
        
        # Smart proxy selection (ProxyManager → legacy fallback → None)
        proxy_url, proxy_info = await self._get_smart_proxy()
        if not proxy_url:
            # Legacy fallback
            proxy_url = self._get_proxy()
            if self.search_count % 5 == 0:
                self._rotate_proxy()

        session = await self._get_session()

        for attempt, use_proxy in enumerate([proxy_url, None] if proxy_url else [None]):
            if attempt > 0:
                logger.info("SEARCH | Retrying without proxy...")

            ordered = self.health.sorted_engines(self.engine_names)
            available = [n for n in ordered if self.health.is_available(n)]
            if not available:
                # v9.5c: Instead of immediately hammering blocked engines,
                # wait for the nearest cooldown to expire (up to 60s)
                _cooldowns = {n: self.health._cooldown_until.get(n, 0) for n in ordered}
                _now = time.time()
                _waits = [cd - _now for cd in _cooldowns.values() if cd > _now]
                if _waits:
                    _min_wait = min(_waits)
                    if 0 < _min_wait <= 60:
                        logger.info(f"SEARCH | All engines cooling down — waiting {_min_wait:.0f}s for nearest recovery")
                        await asyncio.sleep(_min_wait)
                        available = [n for n in ordered if self.health.is_available(n)]
                if not available:
                    logger.warning(f"SEARCH | ENGINE STARVATION: No available engines for '{query[:40]}' — using blocked engines as last resort")
                    available = ordered

            all_results = []
            engine_results = {}
            all_errored = True
            
            # v5.0: Pre-check if query is operator-heavy
            _query_needs_operators = self._query_has_operators(query)

            # v6.2: Randomize start page to get deeper/different results
            _start_page = 0
            if randomize_page:
                _start_page = random.randint(0, 4)

            # v8.3: Query ALL engines — operator engines first, then non-operator
            # with sanitized queries. Previous versions gated out non-operator engines
            # entirely for operator-heavy dorks, but since ALL Western operator engines
            # are dead/blocked, this starved the pipeline. Now we use a two-phase
            # approach: operator engines run first, then non-operator engines with
            # sanitized (operator-stripped) queries fill the gap.
            _operator_eligible = []
            _nonop_eligible = []
            for name in available:
                if not self.health.is_available(name):
                    continue
                if name == "firecrawl":
                    if not self.firecrawl_api_key or self.firecrawl_as_fallback:
                        continue
                # v7.0: Skip API-backed engines if no API key configured
                if name == "google_pse" and (not self.google_pse_api_key or not self.google_pse_cx):
                    continue
                if name == "bing_api" and not self.bing_api_key:
                    continue
                if name == "you_api" and not self.you_api_key:
                    continue
                # v8.3: Split into operator vs non-operator pools
                if _query_needs_operators and not self._engine_supports_operators(name):
                    # Non-operator engine — only include if sanitization keeps something useful
                    sanitized = self._sanitize_query_for_engine(query, name)
                    if sanitized:  # Non-empty = enough content phrases survived
                        _nonop_eligible.append(name)
                else:
                    _operator_eligible.append(name)
            # Operator engines first, then non-operator engines as supplemental
            _eligible = _operator_eligible + _nonop_eligible

            # v9.7: Starvation rescue — pure-operator dorks (e.g. site:X filetype:env) strip
            # to empty for ALL non-operator engines, leaving 0 eligible. Extract a keyword
            # from the operators themselves so non-operator engines still run something useful.
            _starvation_fallback_query = None
            if not _eligible and available:
                import re as _re
                _fallback = _re.sub(r'\b\w+:\S+', '', query).strip()
                if not _fallback:
                    _parts = []
                    for _pat, _grp in [
                        (r'\bsite:(\S+)', 1),
                        (r'\binurl:"?([^"\s]+)"?', 1),
                        (r'\bintitle:"([^"]+)"', 1),
                        (r'\bintext:"([^"]+)"', 1),
                    ]:
                        _m = _re.search(_pat, query, _re.I)
                        if _m:
                            _parts.append(_m.group(_grp)[:40])
                    _fallback = ' '.join(_parts[:2]).strip()
                if _fallback:
                    _starvation_fallback_query = _fallback
                    for _sname in available:
                        if _sname not in ("firecrawl", "google_pse", "bing_api", "you_api") \
                                and _sname not in _nonop_eligible:
                            _nonop_eligible.append(_sname)
                    _eligible = list(dict.fromkeys(_nonop_eligible))
                    logger.info(
                        f"SEARCH | Starvation rescue: keyword '{_fallback[:40]}' "
                        f"→ {len(_eligible)} non-op engines"
                    )

            # v9.5c/9.7: Warn on engine starvation — even rescue failed
            if not _eligible:
                logger.warning(
                    f"SEARCH | ENGINE STARVATION: 0 eligible engines for '{query[:40]}' — "
                    f"{len(_operator_eligible)} operator + {len(_nonop_eligible)} non-operator "
                    f"(available pool: {len(available)})"
                )

            # v8.2: Browser as PRIMARY — fire browser search in parallel with first HTTP batch
            _browser_task = None
            if (self.browser_as_primary and self.browser_fallback_enabled
                    and self.browser_manager and _HAS_BROWSER
                    and self.browser_manager.available):
                async def _browser_search():
                    try:
                        browser_se = BrowserSearchEngine(
                            browser_manager=self.browser_manager,
                            captcha_solver=self.captcha_solver if _HAS_CAPTCHA_SOLVER else None,
                            engines=self.browser_engines,
                            parallel=self.browser_parallel,
                        )
                        return await browser_se.search(query, num_results)
                    except Exception as e:
                        logger.debug(f"[Browser] primary search error: {e}")
                        return []
                _browser_task = asyncio.create_task(_browser_search())

            # Process engines in parallel batches
            for batch_start in range(0, len(_eligible), parallel_engines):
                if len(all_results) >= num_results:
                    break
                engine_batch = _eligible[batch_start:batch_start + parallel_engines]

                async def _query_engine(name, _use_proxy=use_proxy, _proxy_info=proxy_info):
                    """Query a single engine (all pages). Returns (name, results_list, error_info)."""
                    # Rotate proxy per engine
                    ep = _use_proxy
                    pi = _proxy_info
                    if self.proxy_manager and self.proxy_manager.has_proxies:
                        _ep, _pi = await self._get_engine_proxy(name)
                        if _ep:
                            ep = _ep
                            pi = _pi
                    elif self.proxies and len(self.proxies) > 1:
                        self._rotate_proxy()
                        ep = self._get_proxy()

                    engine_cls = ENGINE_REGISTRY.get(name)
                    if not engine_cls:
                        return (name, [], None)

                    if name == "firecrawl":
                        engine = engine_cls(
                            api_key=self.firecrawl_api_key,
                            search_limit=self.firecrawl_search_limit,
                            proxy=ep, session=session,
                        )
                    elif name == "google_pse":
                        engine = engine_cls(
                            api_key=self.google_pse_api_key,
                            cx=self.google_pse_cx,
                            proxy=ep, session=session,
                        )
                    elif name == "bing_api":
                        engine = engine_cls(
                            api_key=self.bing_api_key,
                            proxy=ep, session=session,
                        )
                    elif name == "you_api":
                        engine = engine_cls(
                            api_key=self.you_api_key,
                            proxy=ep, session=session,
                        )
                    else:
                        engine = engine_cls(proxy=ep, session=session)

                    engine_query = self._sanitize_query_for_engine(query, name)
                    if not engine_query:
                        # v9.7: Use starvation fallback keyword if rescue computed one
                        if _starvation_fallback_query:
                            engine_query = _starvation_fallback_query
                        else:
                            # v8.3: Sanitization stripped everything — skip this engine
                            return (name, [], None)
                    results = []
                    for pg in range(_start_page, _start_page + self.max_pages):
                        try:
                            _req_start = time.time()
                            page_results = await engine.search(engine_query, num_results, page=pg)
                            if page_results:
                                self.health.record_success(name, len(page_results))
                                self.rate_limiter.got_success()
                                results.extend(page_results)
                                if pi and self.proxy_manager:
                                    latency = (time.time() - _req_start) * 1000
                                    await self.proxy_manager.report_success(pi, latency)
                                if len(results) >= num_results:
                                    break
                                await asyncio.sleep(random.uniform(0.2, 0.5))
                            else:
                                # v9.5c: Track 0-result pages as soft failure so engines
                                # that consistently return nothing eventually enter cooldown
                                if pg == _start_page and not results:
                                    self.health.record_failure(name)
                                break
                        except CaptchaDetectedError:
                            self.health.record_failure(name)
                            self.rate_limiter.got_rate_limited()
                            return (name, results, "CAPTCHA")
                        except RateLimitError:
                            self.health.record_blocked(name)
                            self.rate_limiter.got_rate_limited()
                            if pi and self.proxy_manager:
                                await self.proxy_manager.report_rate_limited(pi)
                            return (name, results, "RATE_LIMITED")
                        except Exception as e:
                            self.health.record_failure(name)
                            if pi and self.proxy_manager:
                                await self.proxy_manager.report_failure(pi)
                            return (name, results, f"ERROR: {str(e)[:50]}")
                    return (name, results, None)

                # Fire all engines in this batch simultaneously
                batch_tasks = [_query_engine(n) for n in engine_batch]
                batch_results = await asyncio.gather(*batch_tasks, return_exceptions=True)

                for res in batch_results:
                    if isinstance(res, Exception):
                        continue
                    name, results, error = res
                    if results:
                        all_errored = False
                        all_results.extend(results)
                        engine_results[name] = len(results)
                    elif error:
                        engine_results[name] = error
                    else:
                        engine_results[name] = 0
                        all_errored = False

            # Firecrawl fallback: if all engines returned 0 and FC is fallback-only
            if not all_results and self.firecrawl_as_fallback and self.firecrawl_api_key:
                if "firecrawl" not in engine_results:
                    fc_engine = FirecrawlSearch(
                        api_key=self.firecrawl_api_key,
                        search_limit=self.firecrawl_search_limit,
                        session=session,
                    )
                    try:
                        fc_results = await fc_engine.search(query, num_results)
                        if fc_results:
                            all_results.extend(fc_results)
                            engine_results["firecrawl"] = len(fc_results)
                            self.health.record_success("firecrawl", len(fc_results))
                            all_errored = False
                    except Exception as e:
                        engine_results["firecrawl"] = f"ERROR: {str(e)[:50]}"
                        self.health.record_failure("firecrawl")

            # v8.2: Collect browser primary results (was launched in parallel with HTTP engines)
            if _browser_task is not None:
                try:
                    br_results = await _browser_task
                    if br_results:
                        all_results.extend(br_results)
                        engine_results["browser"] = len(br_results)
                        all_errored = False
                    else:
                        engine_results["browser"] = 0
                except Exception as e:
                    engine_results["browser"] = f"ERROR: {str(e)[:50]}"

            # Browser fallback: if browser was NOT primary and all HTTP engines returned 0
            if (_browser_task is None and not all_results
                    and self.browser_fallback_enabled
                    and self.browser_manager and _HAS_BROWSER
                    and self.browser_manager.available):
                try:
                    browser_se = BrowserSearchEngine(
                        browser_manager=self.browser_manager,
                        captcha_solver=self.captcha_solver if _HAS_CAPTCHA_SOLVER else None,
                        engines=self.browser_engines,
                    )
                    br_results = await browser_se.search(query, num_results)
                    if br_results:
                        all_results.extend(br_results)
                        engine_results["browser"] = len(br_results)
                        all_errored = False
                    else:
                        engine_results["browser"] = 0
                except Exception as e:
                    engine_results["browser"] = f"ERROR: {str(e)[:50]}"

            summary = " | ".join([f"{k}: {v}" for k, v in engine_results.items()])
            logger.info(f"SEARCH | {summary}")

            if all_errored and use_proxy and not all_results:
                continue
            break

        seen = set()
        unique = []
        for u in all_results:
            # Unwrap any remaining search engine redirect URLs
            u = self._unwrap_search_redirect(u)
            if u and u not in seen:
                seen.add(u)
                unique.append(u)

        self.dork_scorer.record(query, len(unique))
        logger.info(f"SEARCH | {len(unique)} unique URLs (from {len(all_results)} total)")
        return unique[:num_results]

    @staticmethod
    def _unwrap_search_redirect(url: str) -> str:
        """Unwrap common search engine redirect/tracking URLs to get the real destination."""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            # Bing /ck/a? redirects
            if 'bing.com' in domain and '/ck/' in parsed.path:
                return BingSearch._unwrap_bing_url(url)
            # Google redirects
            if 'google.com' in domain and '/url' in parsed.path:
                qs = parse_qs(parsed.query)
                if 'q' in qs:
                    return qs['q'][0]
                if 'url' in qs:
                    return qs['url'][0]
            # Yahoo RU= redirects
            if 'yahoo.com' in domain and 'RU=' in url:
                m = re.search(r'RU=([^/]+)', url)
                if m:
                    return unquote(m.group(1))
            # DuckDuckGo redirects
            if 'duckduckgo.com' in domain and '/l/' in parsed.path:
                qs = parse_qs(parsed.query)
                if 'uddg' in qs:
                    return unquote(qs['uddg'][0])
            # Generic: skip any search engine domain URLs entirely
            _se_domains = ('bing.com', 'google.com', 'yahoo.com', 'duckduckgo.com',
                           'yandex.', 'naver.com', 'brave.com')
            if any(se in domain for se in _se_domains):
                return ''  # Drop unresolvable search engine URLs
        except Exception as _exc:
            logger.debug(f"Suppressed Exception: {_exc}")
            pass
        return url

    def get_engine_stats(self) -> Dict:
        return self.health.get_stats()

    def get_top_dorks(self, n: int = 20) -> List[Tuple[str, float]]:
        return self.dork_scorer.get_top(n)
