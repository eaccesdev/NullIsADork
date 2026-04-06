"""
MadyDorker v7.1 — Master Configuration

Full-pipeline config: Dorker → Scanner → Exploiter → Dumper → Reporter
"""

import os
import json
import logging
from dataclasses import dataclass, field, fields
from typing import List, Dict, Optional
from pathlib import Path

logger = logging.getLogger("madydorker.config")

# Auto-load .env file if python-dotenv is installed
try:
    from dotenv import load_dotenv
    # Load from script directory, not current working directory
    load_dotenv(Path(__file__).parent / ".env")
except ImportError:
    pass


def _safe_int(env_key: str, default: int) -> int:
    """M2 fix: Parse env var as int, falling back to default on non-numeric values."""
    val = os.getenv(env_key, str(default))
    try:
        return int(val)
    except (ValueError, TypeError):
        logger.warning(f"Non-numeric value for {env_key}={val!r}, using default {default}")
        return default


@dataclass
class DorkerConfig:
    """Configuration for MadyDorker v7.1."""

    # =============== TELEGRAM ===============
    # SECURITY: All credentials MUST be set via environment variables.
    # No hardcoded tokens/IDs — source code exposure = bot compromise.
    telegram_bot_token: str = os.getenv("DORKER_BOT_TOKEN", "")
    telegram_chat_id: str = os.getenv("DORKER_CHAT_ID", "")
    telegram_group_id: str = os.getenv("DORKER_GROUP_ID", "")  # Channel for ALL findings
    owner_user_id: int = _safe_int("DORKER_OWNER_ID", 0)

    # =============== WEBAPP PANEL (v8.4.2) ===============
    webapp_enabled: bool = os.getenv("DORKER_WEBAPP_ENABLED", "1") == "1"
    webapp_port: int = _safe_int("DORKER_WEBAPP_PORT", 8443)
    webapp_host: str = os.getenv("DORKER_WEBAPP_HOST", "0.0.0.0")
    webapp_api_key: str = os.getenv("DORKER_WEBAPP_KEY", "")  # Static API key for non-TG auth
    webapp_public_url: str = os.getenv("DORKER_WEBAPP_URL", "")  # Public URL for /panel command

    # =============== DORK GENERATOR ===============
    params_dir: str = os.path.join(os.path.dirname(__file__), "params")
    custom_dork_file: str = os.path.join(
        os.path.dirname(__file__), "params", "custom_dorks.txt"
    )
    priority_dork_file: str = os.path.join(
        os.path.dirname(__file__), "params", "sqli_card_dorks.txt"
    )  # High-priority dorks served first every cycle
    extra_priority_dork_files: List[str] = field(default_factory=lambda: [
        os.path.join(os.path.dirname(__file__), "params", "natural_language_dorks.txt"),
        os.path.join(os.path.dirname(__file__), "params", "gateway_priority_dorks.txt"),
        os.path.join(os.path.dirname(__file__), "params", "ecommerce_priority_dorks.txt"),
        os.path.join(os.path.dirname(__file__), "params", "store_inject_dorks.txt"),
        os.path.join(os.path.dirname(__file__), "params", "payment_discovery_dorks.txt"),
    ])  # v9.4: Natural language dorks FIRST, then operator dorks, then store injection dorks
    max_dorks: int = 30000  # v10m: 30k — 41GB free RAM, double dork pool for more domain coverage
    max_per_pattern: int = 50  # v9.4: Tighter pattern expansion
    dork_shuffle: bool = True
    priority_dork_ratio: float = 0.80  # v9.4: 80% priority dorks — card/gateway/ecommerce first

    # =============== SEARCH ENGINE ===============
    search_delay_min: float = 2.0  # v9.4: Human-like delay — avoid IP bans
    search_delay_max: float = 6.0  # v9.4: Realistic spacing between searches
    results_per_dork: int = 100  # BEAST MODE: grab more results per dork
    engines: List[str] = field(
        default_factory=lambda: [
            # v9.5b: Pruned 32 broken engines, expanded SearXNG to 7 parallel groups
            # DEAD/removed: dogpile, qwant, qwant_lite, ask, swisscows, exalead (always 0)
            # BROKEN/removed: rightdao(503), stract(JS), freespoke(403), ahrefs_ws(auth),
            #   gab(DNS), searx_be(DNS), goo123(DC), yahoo_tw2(500), ninetail(DNS),
            #   phind(403), yaani(DNS), yep_news(403), naver_academic(JS), naver_shop(JS),
            #   daum_shop(JS), naver_cafe(JS), baidu_zhidao(JS), sogou_wx(JS), araby(JS),
            #   lablab(DNS), yahoo_kr(500), zure(DNS), infotiger(timeout), boardreader(JS),
            #   excite_us(dead), lycos(JS), infospace(403), zaba(DNS),
            #   alltheinternet(redirect), entireweb(403), mojeek_fr(403), mojeek_de(403)
            #
            # ── TIER 0: SearXNG parallel groups (7 groups × 4 instances each = 28 instances) ──
            "searxng",          # Group 0: nixnet, inetol, projectsegfau.lt, tiekoetter
            "searxng_2",        # Group 1: ononoki, etsi.me, priv.au, sapti.me
            "searxng_3",        # Group 2: paulgo, mdosch, namejeff, hbubli
            "searxng_4",        # Group 3: catgirl, mble.dk, opnxng, baresearch
            "searxng_5",        # Group 4: ox2.fr, perennialte.ch, tuxcloud, mha.fi
            "searxng_6",        # Group 5: indst.eu, rhscz.eu, ankha.ac, rowie.at
            "searxng_7",        # Group 6: dresden, lynnesbian, mastodontech, disroot
            #
            # ── TIER 1: PROVEN PRODUCERS (consistently returning results) ──
            "naver",            # South Korea #1 — OUR BEST ENGINE (96-128/batch)
            "daum",             # South Korea — Kakao-powered (24/batch)
            "nate",             # South Korea — Nate.com (24/batch)
            "presearch",        # Decentralized — independent (8/batch)
            "rambler",          # Russia — independent (8/batch)
            "naver_cafe",       # South Korea — community/forums (72-174/batch! TOP PRODUCER)
            #
            # ── TIER 2: Independent indexes (worth trying, may rate-limit) ──
            "yandex_tr",        # Yandex Turkey
            "sogou",            # China — independent index
            "baidu",            # China — largest Chinese engine
            "aol",              # Bing-powered, different rate limits
            "mojeek",           # UK independent index — own crawler
            "yep",              # Ahrefs-backed independent index
            "marginalia",       # Indie search, finds obscure pages
            "wiby",             # Indie search, classic web
            "alexandria",       # Dutch independent index
            "brave",            # Brave Search — own index (rate-limited but valuable)
            "ecosia",           # Bing-powered, different rate limits
            "duckduckgo",       # DDG HTML lite mode (rate-limited but keep trying)
            "startpage",        # Google proxy (rate-limited but valuable)
            "metager",          # German meta-search (rate-limited)
            "gibiru",           # Uncensored private search
            "you",              # You.com web search
            #
            # ── TIER 3: v9.5 NEW — Verified working engines ──
            "yacy",             # v9.5: P2P decentralized (Germany) — VERIFIED
            "muvico",           # v9.5: Vietnam — VNExpress search — VERIFIED
            "zapmeta",          # v9.5: Netherlands EU meta-search — VERIFIED
            "izito",            # v9.5: Denmark meta-search — VERIFIED
            #
            # ── TIER 4: Existing regional independent (own indexes) ──
            "seznam",           # Czech Republic #1 — own crawler
            "coccoc",           # Vietnam #1 — own crawler
            "yandex_ru",        # Yandex Russia
            "yandex_kz",        # Yandex Kazakhstan
            "yandex_by",        # Yandex Belarus
            "yandex_ua",        # Yandex Ukraine
            "mailru",           # Mail.ru — Russia
            "haosou",           # 360 Search — China
            "shenma",           # Shenma — Alibaba mobile search
            "petal",            # Huawei Petal Search
            "zum",              # ZUM — South Korea
            "goo_jp",           # goo.ne.jp — Japan (NTT)
            "yahoo_jp",         # Yahoo Japan — separate index
            #
            # ── TIER 5: Existing country-specific portals ──
            "sapo",             # Portugal portal search
            "virgilio",         # Italy portal search
            "onet",             # Poland #1 portal
            "interia",          # Poland portal
            "centrum",          # Czech portal
            "walla",            # Israel portal
            "kvasir",           # Norway portal
            "rediff",           # India portal
            "sanook",           # Thailand portal
            "cari",             # Malaysia portal
            "uol",              # Brazil portal
            "ananzi",           # South Africa portal
            "parsijoo",         # Iran search
            "fireball",         # Germany search
            "leit",             # Iceland search
            "search_ch",        # Switzerland search
            "meta_ua",          # Ukraine meta-search
            "najdi",            # Slovenia search
            #
            # ── TIER 6: Bing main + regional (54 countries) ──
            "bing",
            "bing_br", "bing_in", "bing_id", "bing_ph", "bing_za",
            "bing_ro", "bing_ua", "bing_eg", "bing_co", "bing_pl",
            "bing_cz", "bing_hu", "bing_ru", "bing_tw", "bing_il",
            "bing_au", "bing_at", "bing_be", "bing_dk", "bing_fr",
            "bing_it", "bing_nl", "bing_nz", "bing_pt", "bing_se",
            "bing_ar", "bing_ca", "bing_cl", "bing_de", "bing_es",
            "bing_fi", "bing_gb", "bing_hk", "bing_jp", "bing_kr",
            "bing_mx", "bing_my", "bing_ng", "bing_no", "bing_pe",
            "bing_sa", "bing_sg", "bing_th", "bing_tr", "bing_vn",
            "bing_ae", "bing_ke", "bing_pk", "bing_bd",
            #
            # ── TIER 7: Yahoo regional ──
            "yahoo",
            "yahoo_br", "yahoo_in", "yahoo_id", "yahoo_ph", "yahoo_fr",
            "yahoo_es", "yahoo_hk", "yahoo_tw", "yahoo_ca", "yahoo_au",
            "yahoo_mx", "yahoo_my", "yahoo_nz", "yahoo_sg", "yahoo_vn",
            "yahoo_uk", "yahoo_de", "yahoo_it", "yahoo_ar", "yahoo_th",
        ]
    )
    engine_shuffle: bool = True
    engine_fallback: bool = True

    # =============== PROXY (Enabled — server IP blocked by all search engines) ===============
    use_proxies: bool = True  # v16: Re-enabled — server IP flagged by all search engines
    # Premium proxy via env var (host:port:user:pass) — never hardcode credentials
    proxy_url: str = os.getenv("PROXY_URL", "")
    # Residential proxy for premium engines (DDG/Bing/Google/Brave/Startpage)
    proxy_urls: List[str] = field(
        default_factory=lambda: [
            os.getenv("RESIDENTIAL_PROXY_URL", ""),
        ]
    )
    proxy_files: List[str] = field(
        default_factory=lambda: [
            "/home/nulladmin/NullIsADork/live_proxies.txt",  # v16: Authenticated residential proxies
        ]
    )
    proxy_file: str = "live_proxies.txt"  # Legacy fallback
    proxy_rotation_strategy: str = (
        "weighted"  # round_robin, random, least_recently_used, weighted
    )
    proxy_ban_threshold: int = 5  # Consecutive failures before auto-ban
    proxy_ban_duration: int = 600  # Seconds to ban a failing proxy
    proxy_health_check: bool = False  # v16: Disabled on startup — test lazily to speed up boot
    proxy_health_interval: int = 60  # Seconds between background health checks
    proxy_health_timeout: int = 5  # Timeout per proxy health check
    proxy_country_filter: List[str] = field(default_factory=list)  # e.g. ["US", "CA"]
    proxy_sticky_per_domain: int = 3  # Use same proxy for N requests to same domain
    proxy_protocol: str = "http"  # http, https, socks5
    proxy_timeout: int = 15
    rotate_proxy_every: int = 5  # Legacy (unused with new manager)

    # =============== PROXY ROTATION v2.0 (NEW — Currently Disabled) ===============
    enable_proxy_rotation: bool = False  # v15: Set True to activate advanced proxy rotation
    proxy_rotation_strategy: str = "performance_weighted"  # geographic_diversity, latency_optimized, sticky_per_domain, failover_chain
    proxy_rotation_sticky_threshold: int = 3  # Requests per domain before rotating
    proxy_rotation_failover_chain: int = 3  # Proxies to try on failure
    
    # =============== PHASE 1 INTEGRATION (Playwright + Google Search + Async Queue) ===============
    # v15.0: Phase 1 architecture — async rendering, intelligent search, non-blocking operations
    # Optimized for 20-core Xeon server with 94GB RAM
    phase1_enabled: bool = True  # Enable Playwright browser engine
    phase1_browser_workers: int = 16  # 20-core: Use 16 concurrent browser workers
    phase1_google_search_enabled: bool = True  # Enable stealthy Google dork searching
    phase1_google_search_delay_min: float = 0.5  # Minimum delay between searches (seconds)
    phase1_google_search_delay_max: float = 1.5  # Maximum delay between searches (seconds)
    phase1_async_queue_enabled: bool = True  # Enable async task queue
    phase1_async_queue_workers: int = 8  # Reduced from 20 to free up resources
    phase1_async_queue_priority_support: bool = True  # Support HIGH/NORMAL/LOW priority
    phase1_output_handler_enabled: bool = True  # Enable smart output formatting
    phase1_access_control_enabled: bool = True  # Enable RBAC and user tracking
    phase1_access_control_rate_limit: bool = True  # Enable per-user rate limiting
    phase1_access_control_rate_limit_per_user: int = 500  # 20-core: Higher limit for power user
    
    # =============== PHASE 2 INTEGRATION (Celery + Redis - Distributed Task Queue) ===============
    # v15.1: Phase 2 architecture — distributed task execution across multiple worker nodes
    # Optimized for 20-core Xeon server with 94GB RAM
    phase2_enabled: bool = True  # Enable Celery distributed queue on this server
    phase2_use_celery: bool = True  # Use Celery for task distribution (vs local asyncio)
    
    # Redis Configuration (message broker + result backend)
    # Local Redis on same server: localhost:6379, ~4GB allocated
    redis_host: str = os.getenv("REDIS_HOST", "localhost")
    redis_port: int = _safe_int("REDIS_PORT", 6379)
    redis_db: int = _safe_int("REDIS_DB", 0)
    redis_password: str = os.getenv("REDIS_PASSWORD", "")
    redis_connection_pool_size: int = _safe_int("REDIS_POOL_SIZE", 64)  # 20-core: 64 connection pool
    redis_connection_pool_timeout: int = _safe_int("REDIS_POOL_TIMEOUT", 5)
    
    # Celery Configuration
    # 20-core optimal: 16 worker processes (leave 4 cores for Redis, OS, overhead)
    celery_worker_processes: int = _safe_int("CELERY_WORKER_PROCESSES", 16)
    celery_worker_concurrency: int = _safe_int("CELERY_WORKER_CONCURRENCY", 4)  # 16 × 4 = 64 total concurrency
    celery_prefetch_multiplier: int = _safe_int("CELERY_PREFETCH_MULTIPLIER", 4)  # Pre-fetch 4 tasks per worker
    celery_max_tasks_per_child: int = _safe_int("CELERY_MAX_TASKS_PER_CHILD", 5000)  # Increase for long-running operations
    
    # Task Configuration
    celery_task_serializer: str = "json"  # json, pickle, msgpack
    celery_result_expires: int = _safe_int("CELERY_RESULT_EXPIRES", 3600)  # 1 hour retention in Redis
    celery_task_max_retries: int = _safe_int("CELERY_MAX_RETRIES", 3)
    celery_task_default_retry_delay: int = _safe_int("CELERY_RETRY_DELAY", 60)  # seconds
    
    # Time Limits
    celery_task_soft_limit: int = _safe_int("CELERY_SOFT_LIMIT", 300)  # 5 minutes soft timeout
    celery_task_hard_limit: int = _safe_int("CELERY_HARD_LIMIT", 600)  # 10 minutes hard timeout
    
    # Queue Routing (priority-based task distribution)
    celery_default_queue: str = "default"
    celery_priority_queues: List[str] = field(
        default_factory=lambda: ["priority", "scanning", "dumps", "default"]
    )
    
    # Worker Pool Management
    celery_worker_pool_size: int = _safe_int("CELERY_POOL_SIZE", 16)  # 20-core: 16 worker processes
    celery_worker_autoscale: Optional[str] = os.getenv("CELERY_AUTOSCALE", "20,10")  # Scale 10-20 workers dynamically
    
    # Monitoring & Metrics
    celery_monitor_enabled: bool = os.getenv("CELERY_MONITOR_ENABLED", "1") == "1"
    celery_monitor_interval: int = _safe_int("CELERY_MONITOR_INTERVAL", 10)  # seconds
    celery_track_started: bool = True  # Track task start events
    
    # =============== FIRECRAWL ===============
    firecrawl_api_key: str = os.getenv("FIRECRAWL_API_KEY", "")
    firecrawl_enabled: bool = True
    firecrawl_search_limit: int = 50  # v8.9: 50 (was 150) — API quota + memory
    firecrawl_scrape_enabled: bool = True  # Use FC to scrape target pages
    firecrawl_crawl_enabled: bool = True  # Use FC for /scan domain crawls
    firecrawl_crawl_limit: int = 600  # v10m: 300→600 — double pages per crawl, RAM is abundant
    firecrawl_as_fallback: bool = False  # If True, only use when other engines fail
    firecrawl_scrape_formats: List[str] = field(
        default_factory=lambda: ["markdown", "html", "links"]
    )
    firecrawl_timeout: int = 30000  # 30s in milliseconds
    firecrawl_proxy_mode: str = "auto"  # "basic", "enhanced", "auto"

    # =============== v7.0: GOOGLE PSE API ===============
    google_pse_api_key: str = os.getenv("GOOGLE_PSE_API_KEY", "")  # Comma-separated for key rotation
    google_pse_cx: str = os.getenv("GOOGLE_PSE_CX", "")  # Custom Search Engine ID(s)

    # =============== v7.0: BING WEB SEARCH API ===============
    bing_api_key: str = os.getenv("BING_API_KEY", "")  # Comma-separated for key rotation

    # =============== v7.0: YOU.COM WEB SEARCH API ===============
    you_api_key: str = os.getenv("YOU_API_KEY", "")  # Comma-separated for key rotation ($100 credits/key)

    # =============== HEADLESS BROWSER (search resilience) ===============
    # v10l: RE-ENABLED — 62GB RAM server eliminates OOM risk from Playwright leaks
    # Browser fallback provides CAPTCHA bypass + JS-rendered search results
    browser_enabled: bool = True  # v10l: re-enabled — 62GB RAM absorbs Playwright leaks
    browser_headless: bool = True  # Run headless (no visible window)
    browser_max_concurrent: int = 25  # v10m: 15→25 — each chrome ~500MB, 25×500MB=12.5GB, 41GB free
    browser_page_timeout: int = 10000  # v15: 20s→10s — Faster browser timeout to prevent hang cascade
    browser_parallel: bool = True  # v8.2: run browser engines in parallel, not sequentially
    browser_as_primary: bool = False  # v8.9: fallback-only — saves memory, HTTP handles most engines fine
    browser_engines: List[str] = field(
        default_factory=lambda: [
            "google",        # Main engine — CAPTCHA'd often, browser helps
            "bing",          # Reliable with browser
            "duckduckgo",    # Solid secondary
            "startpage",     # Privacy engine, works well
            "brave",         # Own index, good diversity
        ]
    )  # v8.9: Trimmed to 5 — fewer Playwright processes, less memory

    # v7.0: Camoufox / BrowserForge evasion
    use_camoufox: bool = True   # v10l: re-enabled — browser anti-detect, RAM is no longer a constraint
    browserforge_rotate: bool = os.getenv("BROWSERFORGE_ROTATE", "true").lower() in ("true", "1", "yes")
    camoufox_geoip: bool = os.getenv("CAMOUFOX_GEOIP", "false").lower() in ("true", "1", "yes")

    # =============== CREDENTIAL TESTING ===============
    credential_testing_enabled: bool = True
    hibp_api_key: str = os.getenv("HIBP_API_KEY", "")  # HaveIBeenPwned API key
    credential_test_concurrent: int = 10  # v10m: 3→10 — was absurdly conservative
    credential_test_timeout: float = 15.0

    # =============== CAPTCHA SOLVER ===============
    captcha_enabled: bool = True
    captcha_twocaptcha_key: str = os.getenv("TWOCAPTCHA_API_KEY", "")
    captcha_nopecha_key: str = os.getenv("NOPECHA_API_KEY", "")
    captcha_anticaptcha_key: str = os.getenv("ANTICAPTCHA_API_KEY", "")
    captcha_provider_order: List[str] = field(
        default_factory=lambda: ["nopecha", "2captcha", "anticaptcha"]
    )
    captcha_max_solve_time: int = 180  # Max seconds per solve attempt
    captcha_auto_solve_search: bool = True  # Solve captchas blocking search engines
    captcha_auto_solve_target: bool = True  # Solve captchas on scanned target sites
    captcha_budget_limit: float = 0.0  # Max $ to spend per session (0=unlimited)
    captcha_max_per_domain: int = 3  # Max solve attempts per domain

    # =============== WAF DETECTION ===============
    waf_detection_enabled: bool = True
    waf_skip_extreme: bool = True  # Skip targets with extreme protection
    waf_skip_high: bool = False  # v9.4: Allow scanning through high WAFs — real stores use Cloudflare
    waf_timeout: int = 10
    waf_max_concurrent: int = 1500  # v10m: 700→1500 — trivial HEAD requests, 16 cores barely notice

    # =============== SECRET EXTRACTION ===============
    secret_extraction_enabled: bool = True   # v3.6.3: enabled — report ALL secrets
    secret_timeout: int = 10
    secret_max_concurrent: int = 1500  # v10m: 600→1500 — regex matching is CPU-light, 41GB free
    # Secret types to suppress from Telegram reporting (truly worthless noise only)
    suppressed_secret_types: List[str] = field(
        default_factory=lambda: [
            "wp_nonce",         # WordPress nonces — per-session, useless
            "wp_ajax_url",      # Just a URL, not a secret
            "wc_ajax_url",      # WooCommerce AJAX endpoint, not a secret
            "wc_checkout_nonce", # WooCommerce nonces, ephemeral like WP nonces
            "mapbox_token",     # Public mapbox tokens (pk.*) are not secrets
            "env_var",          # ENV var references, not actual values
            "stripe_pmc",       # PaymentMethodConfiguration IDs, not secrets
            "stripe_pi",        # Payment Intent IDs — public-facing order refs, NOT secrets
            "stripe_acct",      # Connect Account IDs — public identifiers, NOT secrets
        ]
    )

    # =============== SQL INJECTION SCANNER ===============
    sqli_enabled: bool = True
    sqli_timeout: int = 12
    sqli_max_concurrent: int = 800  # v14: 500→800 — 20-core Xeon, network + conntrack buffer
    sqli_delay: int = 3  # For time-based injection (3s sufficient to distinguish from jitter)
    sqli_techniques: List[str] = field(
        default_factory=lambda: ["error", "union", "boolean", "time"]
    )
    sqli_dbms: List[str] = field(
        default_factory=lambda: ["mysql", "mssql", "postgresql", "oracle", "sqlite"]
    )

    # =============== DATA DUMPER ===============
    dumper_enabled: bool = True
    dumper_max_rows: int = 25000  # v10m: 10k→25k — more extraction per vulnerable target
    dumper_timeout: int = 30  # BEAST MODE: more time for larger dumps
    dumper_output_dir: str = os.path.join(os.path.dirname(__file__), "dumps")
    dumper_targeted: bool = True  # Focus on card data tables
    dumper_dios: bool = True  # Try DIOS technique

    # Full database dump (v4.1 — download entire DB as text file)
    dumper_full_db: bool = True              # Enable full-DB dump after targeted dump
    dumper_full_db_max_tables: int = 100     # v8.9: 100 tables (was 200)
    dumper_full_db_max_rows: int = 150000    # v14: 100k→150k — 92GB available, extract larger databases
    dumper_full_db_page_size: int = 500      # v8.9: smaller chunks = less peak memory
    dumper_full_db_timeout: int = 900        # BEAST MODE: 15 min budget
    dumper_full_db_skip_junk: bool = True    # Skip log/session/cache tables

    # Blind dumper (boolean + time-based extraction)
    dumper_blind_enabled: bool = True
    dumper_blind_delay: float = 3.0  # Sleep delay for time-based (seconds)
    dumper_blind_max_rows: int = 500  # BEAST MODE: more blind rows
    dumper_blind_max_tables: int = 30  # BEAST MODE: more tables
    dumper_blind_max_string: int = 512  # BEAST MODE: longer field extraction
    blind_dump_timeout: float = 180.0  # BEAST MODE: 3 min per blind dump

    # =============== DEEP CRAWLER (v3.9 — Recursive BFS) ===============
    deep_crawl_enabled: bool = True
    deep_crawl_max_pages: int = (
        300  # v8.9: 300 — still thorough, 62% less memory from queued pages
    )
    deep_crawl_max_depth: int = 5  # v8.9: 5 clicks deep (was 7)
    deep_crawl_timeout: int = 8  # BEAST MODE: faster timeout
    deep_crawl_concurrent: int = 2500  # v14: 1500→2500 — HTTP requests lightweight, network can scale
    deep_crawl_delay: float = 0.0  # BEAST MODE: zero delay
    deep_crawl_robots: bool = False  # Respect robots.txt Disallow rules
    deep_crawl_sqli_limit: int = 250  # v10m: 100→250 — restore full SQLi candidate extraction

    # =============== PORT SCANNER (v3.10) ===============
    port_scan_enabled: bool = True
    port_scan_timeout: float = 1.5  # BEAST MODE: faster timeout
    port_scan_concurrent: int = 2500  # v14: 1500→2500 — socket scans minimal CPU/RAM, scale with network
    port_scan_banner_timeout: float = 3.0  # Timeout for banner grabbing
    port_scan_banners: bool = True  # Enable banner grabbing
    port_scan_ports: str = (
        "quick"  # "quick" (31 ports), "extended" (~80), or comma-separated
    )

    # =============== OOB SQLi (v3.11) ===============
    oob_sqli_enabled: bool = True
    oob_callback_host: str = ""  # Public IP/domain for HTTP callback server
    oob_callback_port: int = 0  # 0 = ephemeral random port
    oob_callback_timeout: float = 15.0  # Seconds to wait for callback
    oob_use_interactsh: bool = True  # Use interact.sh for DNS exfil
    oob_max_extractions: int = 10  # Max data items to extract per target

    # =============== MULTI-DBMS UNION DUMPER (v3.12) ===============
    union_dump_enabled: bool = True
    union_dump_max_tables: int = 100  # BEAST MODE: dump all tables
    union_dump_max_rows: int = 20000  # v14: 15k→20k — extract entire tables with more throughput
    union_dump_timeout: float = 15.0  # BEAST MODE: more time for big dumps
    union_dump_max_columns_per_table: int = 100  # BEAST MODE: wider tables

    # =============== API KEY VALIDATION (v3.13) ===============
    key_validation_enabled: bool = True
    key_validation_timeout: float = 10.0  # Timeout per API validation call
    key_validation_concurrent: int = 200  # v14: 100→200 — 20 cores, 2x parallelism per core
    key_validation_report_dead: bool = True  # v3.6.3: report ALL keys (dead = intel)

    # =============== ML FALSE POSITIVE FILTER (v3.14) ===============
    ml_filter_enabled: bool = True
    ml_filter_threshold: float = 0.5  # Score below this → filtered as FP
    ml_filter_model_path: str = ""  # Path to saved model (empty = fresh)
    ml_filter_min_training_samples: int = 50  # Min samples before training ML model
    ml_filter_auto_train: bool = True  # Auto-train when enough data

    # =============== REPORTER ===============
    reporter_rate_limit: float = 0.1  # BEAST MODE: faster Telegram reporting
    reporter_batch_size: int = 160  # v14: 80→160 — faster Telegram batching
    reporter_status_interval: int = 3600  # Status update every N seconds
    report_gateways: bool = True
    report_cards: bool = True
    report_sqli: bool = True
    report_dumps: bool = True
    report_secrets: bool = True
    # v7.0 F.4: Optional Discord/Slack webhooks (leave empty to disable)
    discord_webhook: str = ""
    slack_webhook: str = ""

    # =============== SKYBIN DASHBOARD (DISABLED) ===============
    skybin_feed: bool = False  # v14.1: Disabled — user no longer maintains skybin setup
    skybin_api_url: str = "http://127.0.0.1:8082"  # Internal API (unused when skybin_feed=False)

    # =============== RATE-LIMITING & ANTI-DETECTION ===============
    enable_rate_limiting: bool = True
    rate_limit_delay_base: float = 2.0  # Base delay between requests (seconds)
    rate_limit_backoff_multiplier: float = 1.5  # Exponential backoff multiplier on 429/503
    rate_limit_max_delay: float = 60.0  # Max delay (prevents infinite backoff)
    enable_user_agent_rotation: bool = True  # Rotate user-agents to avoid detection

    # =============== DOMAIN REVISIT & URL DEDUP ===============
    domain_revisit_hours: int = (
        0  # BEAST MODE: revisit immediately (0 = never skip)
    )
    url_dedup_enabled: bool = True  # Skip exact-same URLs permanently
    dedup_ttl_days: int = 30  # v7.1: URL dedup TTL (was 3 — too aggressive, caused rescanning)
    dedup_cleanup_every_n_cycles: int = 50  # v7.1: Run cleanup every N cycles (was 1 — too frequent)
    seen_domains_max_age_hours: int = 168  # v7.1: 7 days (was 72h — domains forgotten too quickly)
    failed_urls_max_age_hours: int = 48  # Auto-prune stale failure records
    smart_domain_cooldown: bool = True  # v6.2: Scale cooldown by scan result
    domain_cooldown_clean_hours: float = 1.0  # v6.2: Clean domain = longer cooldown
    domain_cooldown_error_hours: float = 6.0  # v6.2: Error domain = longest cooldown
    domain_cooldown_finding_hours: float = 0.0  # v6.2: Found vuln = immediate revisit
    wayback_urls_per_batch: int = 50  # v8.9: 50 (was 100) — less memory per batch
    parallel_engine_count: int = 64  # v14: 48→64 — 20 cores × 3.2, I/O-bound engines oversubscription
    search_page_randomize: bool = True  # v6.2: Randomize start page for dork searches

    # =============== JS ANALYSIS & API BRUTEFORCE (autonomous pipeline) ===============
    js_analysis_enabled: bool = True  # JS bundle analysis in process_url()
    api_bruteforce_enabled: bool = True  # API endpoint bruteforce in process_url()
    subdomain_enum_enabled: bool = True  # Subdomain discovery via crt.sh + DNS brute
    dir_fuzz_enabled: bool = True  # Directory/file fuzzing for sensitive paths

    # =============== v7.4: SCANNER EXPLOITATION CHAIN CONFIG ===============
    dir_fuzz_wordlist_path: str = ""  # External wordlist for dir fuzzer (empty = built-in)
    dir_fuzz_recursive: bool = True   # Recursive directory discovery
    dir_fuzz_max_depth: int = 3       # Max recursion depth for dir fuzzer
    lfi_auto_read: bool = True        # Auto-read high-value files on confirmed LFI
    ssrf_auto_chain: bool = True      # Auto-chain SSRF (credential theft, port scan)
    ssti_auto_exploit: bool = True    # Auto-exploit chain on confirmed SSTI+RCE
    xss_polyglot_mode: bool = True    # Enable polyglot/mXSS generation
    xss_csp_analysis: bool = True     # Analyze CSP headers for bypass opportunities
    xss_mutation_fuzz: bool = True    # Mutation-based XSS fuzzing for WAF bypass

    # =============== PER-STAGE TIMEOUTS (v4.2.1 — speed tuning) ===============
    # Each pipeline stage gets a hard asyncio timeout so no single step can
    # blow the entire url_process_timeout budget.  Values in seconds.
    stage_timeout_waf: float = 4.0  # BEAST MODE: tighter non-critical timeouts
    stage_timeout_port_scan: float = 4.0
    stage_timeout_subenum: float = 5.0
    stage_timeout_cookies: float = 3.0
    stage_timeout_cookie_hunter: float = 4.0
    stage_timeout_ecommerce: float = 3.0
    stage_timeout_checkout: float = 20.0  # v8.8: checkout page analysis (extended)
    stage_timeout_crawl: float = 25.0  # v8.8: deep crawl needs time to reach payment pages
    stage_timeout_js_analysis: float = 8.0  # BEAST MODE: more JS analysis time
    stage_timeout_api_brute: float = 8.0  # BEAST MODE: more API brute time
    stage_timeout_dir_fuzz: float = 6.0
    stage_timeout_sqli: float = 90.0   # v12: 90s — direct-testing bypasses heuristic, needs time for error+union+boolean+time
    stage_timeout_dump: float = 90.0   # v10g: 90s — releases slots 2x faster

    # =============== MADY BOT INTEGRATION ===============
    mady_bot_feed: bool = True  # Auto-feed found gateways to Mady bot
    mady_bot_path: str = os.getenv(
        "MADY_BOT_PATH", "/home/null/Desktop/Mady7.0.2/Mady_Version7.0.0"
    )
    mady_bot_chat_id: str = os.getenv(
        "MADY_BOT_CHAT_ID", "8385066318"
    )  # DM Mady Bot directly
    mady_feed_channel_id: str = os.getenv(
        "MADY_FEED_CHANNEL_ID", "-1003720958643"
    )  # Dedicated findings channel
    mady_feed_show_full_key: bool = True  # Show full key values in Telegram messages

    # =============== DAEMON MODE ===============
    continuous: bool = True
    cycle_delay: int = 10  # BEAST MODE: minimum 10s (Pydantic validator floor) — no rest for the wicked
    max_cycles: int = 0  # 0 = infinite
    auto_start_pipeline: bool = (
        True  # Auto-start dorking on bot startup (no /dorkon needed)
    )
    dorks_per_cycle: int = 500  # Reduced from 1500 for web panel responsiveness
    cycle_max_time: int = 14400  # 4 hours per cycle (was 2 hours) - spread workload
    cycle_max_urls: int = 40000  # Reduced from 120k to balance scanning vs responsiveness
    pool_refresh_cycles: int = 10  # v7.9: Rebuild master dork pool every N cycles
    url_process_timeout: int = 300  # v16: 60→300 — SQLi(90s)+Dump(90s)+checkout+crawl need room; stage timeouts cap each step
    recon_time_budget: float = 15.0  # v15: 30→15 — Detect slow sites faster, skip to SQLi earlier

    # v10f: Max retries per URL before giving up (was unset, defaulted to 3)
    max_url_retries: int = 2
    # v15: Hard timeout on the parallel vuln scanner gather block (was 60s)
    scanner_gather_timeout: float = 30.0
    # v14: 94GB RAM server — raise memory ceiling to 75GB to let all subsystems breathe
    # 75GB is only 80% of available, safe headroom for OS/kernel buffers.
    max_memory_mb: int = 75000  # v14: 64000→75000 — 94GB available, increased memory budget

    # =============== STORAGE ===============
    found_sites_file: str = "found_sites.json"
    seen_domains_file: str = "seen_domains.txt"
    vulnerable_urls_file: str = os.path.join(
        os.path.dirname(__file__), "vulnerable_urls.json"
    )
    gateway_keys_file: str = os.path.join(
        os.path.dirname(__file__), "gateway_keys.json"
    )
    sqlite_db_path: str = os.path.join(os.path.dirname(__file__), "dorker.db")
    use_sqlite: bool = True  # Use SQLite instead of JSON files

    # =============== SEARCH PAGINATION ===============
    search_max_pages: int = 8  # v8.9: 8 pages deep (was 15) — diminishing returns past page 5
    engine_health_cooldown: int = 120  # BEAST MODE: faster engine recovery

    # =============== CONCURRENT PROCESSING ===============
    concurrent_url_limit: int = 300  # Reduced from 1500 for panel responsiveness (was causing 70%+ CPU)
    dork_batch_size: int = 280  # v14: 160→280 — 64 parallel engines can consume larger batches
    flaresolverr_fallback: bool = True  # Use FlareSolverr when aiohttp gets few pages

    # =============== PAYMENT SITE SCANNER (v11) ===============
    pay_scan_interval: int = 1200     # 20 min — how often the dedicated scanner loop runs
    pay_scan_batch: int = 500         # Sites per batch from DB (59K+ backlog)
    pay_scan_concurrent: int = 40     # v14: 20→40 — 20 cores, 2x parallelism per core
    pay_rescan_hours: int = 48        # Hours before a scanned site becomes eligible again

    # =============== CIRCUIT BREAKER ===============
    circuit_breaker_threshold: int = 3  # Failures before blocking domain
    circuit_breaker_timeout: int = 1800  # 30 minutes block

    # =============== EXTENDED VULNERABILITY SCANNERS (v3.17) ===============
    xss_enabled: bool = True
    ssti_enabled: bool = True
    nosql_enabled: bool = True
    lfi_enabled: bool = True
    ssrf_enabled: bool = True
    cors_enabled: bool = False  # v8.4: disabled — low-value noise, wastes time
    redirect_enabled: bool = True  # v9.11: re-enabled with confidence gate in pipeline
    crlf_enabled: bool = False  # v8.4: disabled — low-value noise
    prototype_enabled: bool = False  # v8.4: disabled — low-value, wastes time

    # =============== EXTENDED SCANNER ENABLES (v9.11) ===============
    xxe_enabled: bool = True
    jwt_enabled: bool = True
    graphql_enabled: bool = True
    # GraphQL abuse/misconfiguration checks (non-invasive detection layer)
    graphql_check_mutation_rate_limit: bool = True
    graphql_check_email_enumeration: bool = True
    graphql_check_auth_bruteforce: bool = True
    graphql_check_unauth_creation: bool = True
    graphql_check_mutation_flood: bool = True
    # Probe tuning knobs (keep modest defaults to reduce noisy traffic)
    graphql_probe_burst_rate_limit: int = 8
    graphql_probe_burst_auth: int = 8
    graphql_probe_burst_flood: int = 6
    deser_enabled: bool = True
    smuggling_enabled: bool = True
    checkout_enabled: bool = True
    cmdi_enabled: bool = True           # Command injection scanner
    upload_scan_enabled: bool = True    # File upload vulnerability scanner
    idor_enabled: bool = True           # Insecure Direct Object Reference scanner
    subtakeover_enabled: bool = True    # Subdomain takeover detection
    cloud_misconfig_enabled: bool = True  # Cloud misconfiguration scanner
    credential_test_enabled: bool = True  # Auto-test dumped creds against login forms

    # =============== PIPELINE AUTOMATION (v9.11) ===============
    ratelimit_bypass_auto: bool = True    # Auto-run ratelimit bypass after WAF detection
    api_fuzzer_auto: bool = True          # Auto-fuzz discovered API endpoints
    wayback_enabled: bool = True          # Wayback Machine URL mining
    domain_intel_enabled: bool = True     # Domain intelligence profiling
    scheduled_scan_enabled: bool = False  # Scheduled/recurring scans (off by default)
    scheduled_scan_interval: int = 86400  # Recurring scan interval in seconds (default: 24h)

    # =============== AUTO DUMPER (v3.18) ===============
    auto_dump_enabled: bool = True  # Unified dump orchestrator
    auto_dump_deeper_tables: bool = (
        True  # Re-dump when interesting tables found in schema
    )
    auto_dump_nosql: bool = True
    auto_dump_combo_gen: bool = True  # Generate user:pass / email:pass combos
    auto_dump_send_files: bool = True  # Upload dump files as Telegram documents
    auto_dump_validate_keys: bool = True  # Live-validate keys found in dumps
    auto_dump_hash_analysis: bool = True  # Identify password hash types

    # =============== COOKIE EXTRACTION ===============
    cookie_extraction_enabled: bool = False  # v8.4: disabled — cookie noise removed
    cookie_injection_enabled: bool = True  # Test cookies for SQLi
    header_injection_enabled: bool = True  # Test headers for SQLi
    post_discovery_enabled: bool = True  # Discover & test POST forms
    b3_extraction_enabled: bool = False  # v8.4: disabled — B3 tracing not actionable

    # =============== COOKIE HUNTER (v3.5) ===============
    cookie_hunter_enabled: bool = False  # v8.4: disabled — cookie noise removed
    cookie_hunt_probe_checkout: bool = False  # v8.4: disabled
    cookie_hunt_max_probes: int = 100  # BEAST MODE: doubled checkout probes
    cookie_hunt_report_commerce: bool = False  # v8.4: disabled — not actionable
    cookie_hunt_report_b3: bool = False  # v8.4: disabled — not actionable
    cookie_hunt_report_html_gateways: bool = (
        False  # v8.4: disabled — not actionable
    )

    # =============== E-COMMERCE CHECKER (v3.8) ===============
    ecom_checker_enabled: bool = (
        False  # v8.4: disabled — saves time, not yielding card data
    )
    ecom_max_probes: int = 150  # BEAST MODE: nearly doubled e-commerce probes
    ecom_probe_timeout: int = 10  # Timeout per probe request (seconds)
    ecom_platforms: List[str] = field(
        default_factory=lambda: [
            "shopify",
            "woocommerce",
            "magento",
            "prestashop",
            "opencart",
            # v7.1.3: Additional store platforms
            "bigcommerce",
            "squarespace",
            "wix",
            "volusion",
            "shift4shop",
        ]
    )

    # =============== SOFT-404 DETECTION ===============
    soft404_detection: bool = True
    soft404_similarity_threshold: float = (
        0.85  # Pages >85% similar to 404 are soft-404s
    )

    # =============== SKIP DOMAINS ===============
    skip_domains: List[str] = field(
        default_factory=lambda: [
            # Search engine redirect/tracking URLs (waste time, not real targets)
            "search.aol.com",
            "search.yahoo.com",
            "r.search.yahoo.com",
            "cc.bingj.com",
            "duckduckgo.com",
            "search.brave.com",
            "www.startpage.com",
            "search.qwant.com",
            "www.ecosia.org",
            "search.naver.com",
            "yandex.com",
            "yandex.ru",
            "search.dogpile.com",
            "www.ask.com",
            "www.mojeek.com",
            "you.com",
            "searx.org",
            "searxng.org",
            "www.google.com",
            "www.bing.com",
            # Code hosting / documentation
            "github.com",
            "github.io",
            "githubusercontent.com",
            "stackoverflow.com",
            "stackexchange.com",
            "stripe.com",
            "stripe.dev",
            "npmjs.com",
            "npmjs.org",
            "pypi.org",
            "pypi.python.org",
            "docs.google.com",
            "drive.google.com",
            "youtube.com",
            "youtu.be",
            "twitter.com",
            "x.com",
            "facebook.com",
            "fb.com",
            "linkedin.com",
            "reddit.com",
            "wikipedia.org",
            "wikimedia.org",
            "medium.com",
            "wordpress.org",
            "wordpress.com",
            "w3schools.com",
            "developer.mozilla.org",
            "mozilla.org",
            "apache.org",
            "docker.com",
            "heroku.com",
            "vercel.app",
            "netlify.app",
            "replit.com",
            "codepen.io",
            "jsfiddle.net",
            "pastebin.com",
            "archive.org",
            "web.archive.org",
            "amazon.com",
            "amazonaws.com",
            "microsoft.com",
            "apple.com",
            "google.com",
            "cloudflare.com",
            "akamai.com",
            "fastly.com",
            "bitbucket.org",
            "gitlab.com",
            "sourceforge.net",
            "example.com",
            "localhost",
            # Government / education / major corps (never vuln targets, waste time)
            "sec.gov",
            "irs.gov",
            "fbi.gov",
            "cia.gov",
            "nasa.gov",
            ".gov.uk",
            ".edu",
            "cam.ac.uk",
            "ox.ac.uk",
            "mit.edu",
            "harvard.edu",
            "stanford.edu",
            "icann.org",
            "ietf.org",
            "w3.org",
            "owasp.org",
            # Big platforms that waste scan time with no vuln exposure
            "upwork.com",
            "fiverr.com",
            "indeed.com",
            "glassdoor.com",
            # Crypto / financial data sites (huge source of numeric false positives)
            "coinmarketcap.com",
            "coingecko.com",
            "coinbase.com",
            "binance.com",
            "cryptocompare.com",
            "tradingview.com",
            "investing.com",
            "finance.yahoo.com",
            "bloomberg.com",
            "lbank.com",
            "awesomefintech.com",
            "umatechnology.org",
            # Social / content sites (never payment targets)
            "kwai.com",
            "tiktok.com",
            "instagram.com",
            "pinterest.com",
            "tumblr.com",
            "quora.com",
            "meetup.com",
            "eventbrite.com",
            "yelp.com",
            "foodbloggerpro.com",
            "florafoodgroup.com",
            "dev.to",
            "navercorp.com",
            "naver.com",
            "baidu.com",
            "alibabacloud.com",
            "alibaba.com",
            "tencent.com",
            "oracle.com",
            "salesforce.com",
            "ibm.com",
            "cisco.com",
            "adobe.com",
            "atlassian.com",
            "zendesk.com",
            "hubspot.com",
            # Documentation / reference sites
            "docs.python.org",
            "docs.djangoproject.com",
            "reactjs.org",
            "vuejs.org",
            "angular.io",
            "developer.android.com",
            "developer.apple.com",
            "learn.microsoft.com",
            "support.google.com",
            "help.yahoo.com",
            "fintechwrapup.com",
            # Payment gateway documentation sites (huge FP source)
            "api-reference.checkout.com",
            "docs.checkout.com",
            "checkout.com",
            "docs.stripe.com",
            "dashboard.stripe.com",
            "api.stripe.com",
            "developer.paypal.com",
            "docs.adyen.com",
            "adyen.com",
            "developer.squareup.com",
            "docs.square.com",
            "squareup.com",
            "braintree.com",
            "braintreepayments.com",
            "developer.authorize.net",
            "authorize.net",
            "docs.razorpay.com",
            "razorpay.com",
            "flutterwave.com",
            "developer.flutterwave.com",
            "paystack.com",
            "developers.paystack.co",
            "docs.mollie.com",
            "mollie.com",
            "recurly.com",
            "docs.recurly.com",
            "developer.worldpay.com",
            "worldpay.com",
            "developer.2checkout.com",
            "2checkout.com",
            "docs.klarna.com",
            "klarna.com",
            "developer.afterpay.com",
            "afterpay.com",
            # SDK / API reference sites (always contain example keys)
            "platform.openai.com",
            "docs.anthropic.com",
            "console.anthropic.com",
            "docs.aws.amazon.com",
            "console.aws.amazon.com",
            "cloud.google.com",
            "console.cloud.google.com",
            "docs.github.com",
            "api.github.com",
            "docs.gitlab.com",
            "api.twilio.com",
            "twilio.com",
            "sendgrid.com",
            "docs.sendgrid.com",
            "mailgun.com",
            "documentation.mailgun.com",
            "slack.com",
            "api.slack.com",
            "discord.com",
            "docs.shopify.com",
            "shopify.dev",
            # Fintech blogs / comparison sites
            "fintechwrapup.com",
            "fintechfutures.com",
            "hackernoon.com",
            "dev.to",
            "freecodecamp.org",
            "css-tricks.com",
            "smashingmagazine.com",
            "tutorialspoint.com",
            "geeksforgeeks.org",
            "baeldung.com",
            "digitalocean.com",
            # v3.6.4: Additional waste-of-time domains found in scan logs
            "adp.com",
            "danawa.com",
            "bricklink.com",
            "naver.com",
            "daum.net",
            "coupang.com",
            "tistory.com",
            "ebay.com",
            "walmart.com",
            "target.com",
            "bestbuy.com",
            "homedepot.com",
            "lowes.com",
            "costco.com",
            "etsy.com",
            "aliexpress.com",
            "wish.com",
            "rakuten.com",
            "lazada.com",
            "shopee.com",
            "flipkart.com",
            "snapdeal.com",
            "mercadolibre.com",
            "mercadolivre.com",
            "tokopedia.com",
            "bukalapak.com",
            "zillow.com",
            "realtor.com",
            "trulia.com",
            "booking.com",
            "expedia.com",
            "tripadvisor.com",
            "yelp.com",
            "trustpilot.com",
            "glassdoor.com",
            "craigslist.org",
            "quora.com",
            "pinterest.com",
            "instagram.com",
            "tiktok.com",
            "spotify.com",
            "netflix.com",
            "twitch.tv",
            "imdb.com",
            # v4.2.2: Additional noise domains found in benchmarks
            # SEO/tutorial/dork-list sites
            "scribd.com",
            "paste2.org",
            "pdfcoffee.com",
            "quickcreator.io",
            "russianblogs.com",
            "arimetrics.com",
            "freelancer.com",
            "navercorp.com",
            "widelynext.co.th",
            "techvomit.net",
            "acunetix.com",
            "invicti.com",
            "portswigger.net",
            "pentestmonkey.net",
            "exploit-db.com",
            "packetstormsecurity.com",
            "rapid7.com",
            "tenable.com",
            "securityfocus.com",
            "cvedetails.com",
            "vulnweb.com",
            "testphp.vulnweb.com",
            "php.net",
            "python.org",
            "rubyonrails.org",
            "java.com",
            "oracle.com",
            "mongodb.com",
            "postgresql.org",
            "mysql.com",
            "mariadb.org",
            "elastic.co",
            "datadoghq.com",
            "sentry.io",
            "newrelic.com",
            "splunk.com",
            "sumologic.com",
            # SEO/marketing/comparison sites
            "g2.com",
            "capterra.com",
            "trustradius.com",
            "alternativeto.net",
            "producthunt.com",
            "similarweb.com",
            "semrush.com",
            "ahrefs.com",
            "moz.com",
            "searchenginejournal.com",
            "searchengineland.com",
            "backlinko.com",
            "neilpatel.com",
            # v4.2.2e: Dictionary/reference/definition sites (match "product" etc.)
            "merriam-webster.com",
            "thefreedictionary.com",
            "dictionary.com",
            "thesaurus.com",
            "wiktionary.org",
            "dictionary.cambridge.org",
            "oxfordlearnersdictionaries.com",
            "collinsdictionary.com",
            "macmillandictionary.com",
            "longman.com",
            "urbandictionary.com",
            # Analytics/BI/SaaS (matched by SQL-related content)
            "sisense.com",
            "tableau.com",
            "looker.com",
            "metabase.com",
            "powerbi.microsoft.com",
            "mode.com",
            "chartio.com",
            "sqlshack.com",
            "sqlservertutorial.net",
            "sqltutorial.org",
            "sql-tutorial.com",
            "sqlzoo.net",
            "sqlbolt.com",
            "learnsql.com",
            "pgexercises.com",
            # v4.2.2e: SEO/dork aggregator sites
            "google-dorking.com",
            "intelx.io",
            "rbcafe.com",
            "blog.inurl.com.br",
            "googleguide.com",
            "link-assistant.com",
            "seo-kompaniya.ru",
            "gist.github.com",
            "raw.githubusercontent.com",
            # v4.2.2e: Chinese Q&A/social (matched by Bing default locale)
            "zhihu.com",
            "weibo.com",
            "csdn.net",
            "jianshu.com",
            "cnblogs.com",
            "bilibili.com",
            "douyin.com",
            "xiaohongshu.com",
            # v4.2.2f: CMS homepages / hosting providers / commodity sites
            "abantecart.com",
            "oilprice.com",
            "interserver.net",
            "hostpapa.com",
            "bluehost.com",
            "godaddy.com",
            "siteground.com",
            "dreamhost.com",
            "a2hosting.com",
            "hostgator.com",
            "inmotionhosting.com",
            # ═══════════════════════════════════════════════════════
            # v6.1: MASSIVE EXPANSION — moved from run_cards.py so BOTH bots get it
            # Plus new domains found in v6.0 scan logs
            # ═══════════════════════════════════════════════════════
            # ── News / finance / reference ──
            "investing.com", "finviz.com", "marketscreener.com", "seekingalpha.com",
            "fool.com", "motleyfool.com", "morningstar.com", "barrons.com", "wsj.com",
            "cnbc.com", "bloomberg.com", "reuters.com", "ft.com", "usatoday.com",
            "forbes.com", "businessinsider.com", "cnn.com", "bbc.com", "bbc.co.uk",
            "nytimes.com", "theguardian.com", "washingtonpost.com", "finance.yahoo.com",
            "mordorintelligence.com", "statista.com", "vizologi.com",
            "businessmodelanalyst.com", "electronicpaymentsinternational.com",
            "cardpaymentoptions.com", "creditdonkey.com", "nerdwallet.com",
            "creditkarma.com", "bankrate.com", "thebalancemoney.com",
            "fintechfutures.com", "pymnts.com", "thepaypers.com",
            "paymentsjournal.com", "paymentsdive.com", "financialit.net",
            "freemalaysiatoday.com", "skai.gr", "parapolitika.gr", "antenna.gr",
            "athensmagazine.gr", "en.tempo.co", "techcrunch.com",
            # ── Payment processor corporate/docs ──
            "payoneer.com", "helcim.com", "fiserv.com", "firstdata.com",
            "softwareexpress.com.br", "fiserv.com.br", "dbs.com.sg", "wise.com",
            "dsgpay.com", "allianz-trade.com", "piraeusbank.gr", "nbg.gr",
            "chaniabank.gr", "anytime.gr", "eett.gr",
            "spreedly.com", "ixopay.com", "plaid.com", "moneris.com",
            "cybersource.com", "visaacceptance.com", "paymentplugins.com",
            # ── Job / career sites ──
            "myworkdayjobs.com", "workday.com", "greenhouse.io", "lever.co",
            "careers.com", "monster.com", "ziprecruiter.com", "careerbuilder.com",
            # ── Document / file hosting / academic ──
            "slideshare.net", "issuu.com", "academia.edu",
            "researchgate.net", "arxiv.org", "sciencedirect.com",
            "pdfagile.com", "pubchem.ncbi.nlm.nih.gov",
            # ── Software / dev tools ──
            "openoffice.org", "itch.io", "spacy.io",
            "postman.com", "servicenow.com", "forge.puppet.com",
            "devexpress.com", "arubanetworking.hpe.com", "slurm.schedmd.com",
            "codecanyon.net", "xdaforums.com",
            # ── Wikipedia clones / review / knowledge bases ──
            "investopedia.com", "crunchbase.com", "pitchbook.com",
            # ── Social / forums / community ──
            "ycombinator.com", "lobste.rs",
            "slashdot.org", "deviantart.com", "support.patreon.com",
            # ── Crypto / wallet ──
            "metamask.io", "trustwallet.com", "bitcoin.com", "coindoo.com",
            "plisio.net", "privatekeyfinder.io", "wallet.google", "coinbase.com",
            "binance.com", "kraken.com", "crypto.com", "blockchain.com", "etherscan.io",
            "bitcointalk.org",
            # ── Developer tutorial / blog sites ──
            "c-sharpcorner.com", "cloudways.com", "oauth.com", "luxequality.com",
            "laravel.com", "jsoneditoronline.org", "medevel.com", "codeproject.com",
            "dzone.com", "towardsdatascience.com", "analyticsvidhya.com", "kaggle.com",
            "colab.research.google.com", "codingninjas.com", "programiz.com",
            "javatpoint.com", "guru99.com", "simplilearn.com", "educative.io",
            "codecademy.com", "udemy.com", "coursera.org", "edx.org", "pluralsight.com",
            "phpgurukul.com", "campcodes.com", "sourcecodester.com", "easyschema.com",
            # ── Market data / stock sites ──
            "marketbeat.com", "stockanalysis.com", "tradingview.com", "zacks.com",
            "macrotrends.net", "simplywall.st", "tipranks.com", "gurufocus.com",
            # ── Government / NGO / org ──
            "icpcacademy.gov.ng", "undp.org", "humanitarianoutcomes.org",
            "sanctionscanner.com", "cisa.gov", "afdc.energy.gov", "energy.gov",
            "climatetrace.org", "worldbank.org", "judiciary.gov.ph",
            "usa.gov", "sam.gov", "research.gov", "phmsa.dot.gov",
            "icp.gov.ae", "dubailand.gov.ae", "etihadbureau.ae",
            "gov.ph", "gov.au", "tamisemi.go.tz", "forestsclearance.nic.in",
            "nsf-gov-resources.nsf.gov", "nsfas.org.za", "trumpcard.gov", "myfss.us.af.mil",
            # ── General tech / irrelevant ──
            "help.ivanti.com", "petpooja.com", "filings.ae", "nationalbonds.ae",
            "safexpay.ae", "brandcrunch.com.ng",
            "essentials.availity.com",
            # ── Marketplace / ecommerce docs ──
            "taobao.com",
            # ── Press releases / logos / media ──
            "prnewswire.com", "seekvectorlogo.com", "craft.co", "unsplash.com",
            "reshot.com", "vectormine.com",
            # ── Gas station / energy ──
            "shell.com", "petron.com", "nayaraenergy.com", "nnpcgroup.com",
            "nn-group.com", "torrentgas.com", "cefcostores.com", "oldgas.com",
            "checkpetrolprice.com", "mahanagargas.com",
            # ── Insurance / utilities ──
            "allstate.com", "searshomeservices.com", "mlgw.com", "spglobal.com",
            # ── Travel / maps / classifieds ──
            "gocity.com", "numbeo.com", "ziplocal.com", "philkotse.com",
            # ── Misc junk from timeout logs ──
            "fairobserver.com", "globalriskcommunity.com", "upskills-finance.com",
            "simworkflow.com", "gbhackers.com", "motorola.com", "vevor.com",
            "upela.com", "skroutz.gr", "visiontop.fr", "sec2payindia.in",
            "inurl.com.br", "chaosads-australia.com", "chaosads-singapore.com",
            "mex.tl", "etsi.org", "cambridge.ca", "docs.confluent.io",
            "fileinfo.com", "bullydog.com",
            # ── Banking docs ──
            "lumbeeguarantybank.com", "icicidirect.com",
            # ── Education / quiz / learning ──
            "quizlet.com", "lumenlearning.com", "studenta.com",
            # ── CDN / website builders ──
            "cdn.website-editor.net", "cdn.jamanetwork.com",
            # ── Big corp sites (too protected, always timeout) ──
            "paypal.com", "mastercard.com", "visa.com", "americanexpress.com",
            "capitalone.com", "wellsfargo.com", "netflix.net",
            "dropbox.com",
            # ── Donation / nonprofit ──
            "donorperfect.com", "donorbox.org", "commitchange.com",
            "snowballfundraising.com", "neonone.com", "goodwillnj.org",
            "getfullyfunded.com", "worldoutreach.org", "charitynavigator.org",
            # ── Accounting / business tools ──
            "quickbooks.intuit.com", "saasant.com", "deluxe.com",
            "checkwriter.net", "routingtool.com",
            # ── Tech / support ──
            "ptc.com", "cnet.com", "auth0.com", "azure.com",
            "opster.com", "dunkinbrands.com",
            "shopgate.com", "aquaapi.io",
            # ── Finance blogs / tools ──
            "loanscanada.ca", "piggybank.ca", "lendedu.com",
            "financefacts101.com", "thestockdork.com", "upflow.io",
            "tradingcharts.com", "wikiaccounting.com",
            # ── Misc ──
            "codepal.ai", "mage2.pro", "karuppiah.dev", "packagist.org",
            "t2t.org", "npifund.com", "aicpa-cima.com", "samaritan.org",
            "aa.com", "jrds.org", "karger.silverchair-cdn.com",
            "datatas.com", "datacalculus.com", "tokenizationserviceprovider.com",
            "weixin.qq.com", "yaguor.com",
            # ── Chinese domains ──
            "chinadaily.com.cn", "dxy.cn", "i21st.cn", "graigar.cn",
            "editage.cn", "dict.cn", "sciencenet.cn", "epsq.cn", "humanrights.cn",
            "china-embassy.gov.cn", "sogou.com",
            # ── Social / review / listing sites (DataDome/Cloudflare) ──
            "yelp.com", "yelp.ca", "yelp.co.uk", "yelp.ie", "yelp.com.au",
            "tripadvisor.ca", "tripadvisor.co.uk", "tripadvisor.ie",
            "alltrails.com", "opentable.com", "opentable.co.uk",
            "ra.co", "mixkit.co", "alignable.com",
            # ── Big protected sites (Shape Security / heavy WAF) ──
            "icloud.com", "about.google", "google.co.nz", "google.de",
            "translate.google.com", "translate.google.de", "images.google.co.nz",
            "msn.com", "foxsports.com", "waze.com", "n8n.io",
            "amazon.ie", "amazon.jobs", "amazon.co.uk", "amazon.com.au",
            "pcgamer.com", "techradar.com", "makeuseof.com", "southernliving.com",
            "jmbullion.com", "thisgengaming.com", "grid.gg",
            # ── Real estate / classifieds ──
            "realestate.com.au", "allhomes.com.au", "onxmaps.com",
            # ── Food / restaurant / travel ──
            "foodinjapan.org", "culturalattache.co", "campendium.com",
            "countryboysbbq.net", "bourkesports.ie",
            # ── Ad / media / creative ──
            "adforum.com", "zadarma.com", "kbhgames.com", "kbh.games",
            "kbhgame.gitlab.io", "flightsim.to", "flightslogic.com",
            "airnavradar.com", "automationforum.co",
            # ── Irish / regional sites ──
            "hostingireland.ie", "alturacu.ie", "vhi.ie", "weare.ie",
            # ── Tech / SaaS docs ──
            "docusign.com", "support.docusign.com", "help.tableau.com",
            "scikit-learn.org", "dotnetspider.com", "toolsforyou.org",
            "herramientas-online.com",
            # ── NZ/AU academic ──
            "auckland.ac.nz",
            # ── Sleep / health / NGO ──
            "ncsleep.org", "rosewoodrhc.com", "psyche.co",
            "diariodepernambuco.com.br", "zambianmusicblog.co", "thetrek.co",
            # ── Financial services ──
            "remita.net", "avenza.com", "wintrustmortgage.com", "weldzone.org",
            # ── News/Yahoo variants ──
            "news.yahoo.com", "mail.yahoo.com", "yahoo.com",
            # ── Login portals ──
            "login.remita.net", "store.avenza.com",
            # ── Timeout/junk domains ──
            "pixabay.com", "pinterest.co.uk",
            "steamcommunity.com", "steam.com", "steampowered.com",
            "realpython.com", "wiley.com", "onlinelibrary.wiley.com",
            "wordplays.com", "tokyoway.jp", "gamer.com.tw",
            "tuxpaint.org", "transportgeography.org", "math.libretexts.org",
            "biorender.com", "desmos.com", "cuemath.com",
            "calculatorsoup.com", "calculator.net",
            "billboard.com", "espn.com", "espn.co.uk",
            "bbb.org", "zoominfo.com", "datanyze.com", "whitepages.com",
            "alaskaair.com", "elledecor.com", "evernote.com",
            "dokumen.pub", "alchetron.com", "cisdem.com", "chosic.com",
            "accuradio.com", "audiocleaner.ai",
            "blog.google", "b-europe.com",
            # ── Stock photo / media CDN ──
            "shutterstock.com", "gettyimages.com", "istockphoto.com", "pexels.com",
            # ── Porn ──
            "eporner.com", "pornhub.com", "xvideos.com", "xhamster.com",
            # ── Educational / reference ──
            "libretexts.org", "khanacademy.org", "britannica.com",
            "answers.com", "quizizz.com",
            # ── Gaming / entertainment ──
            "ign.com", "gamespot.com", "kotaku.com", "polygon.com",
            "roblox.com", "minecraft.net",
            # ── Map / location ──
            "maps.google.com", "openstreetmap.org",
            # ── Linguee / translation ──
            "linguee.fr", "linguee.com", "linguee.de", "linguee.es",
            "deepl.com", "dict.cc",
            # ── Visa/payment info pages ──
            "visaeurope.at", "visaeurope.com",
            # ── More junk ──
            "wikihow.com", "allrecipes.com", "citizensbank.com",
            "thinkcalculator.com", "omnicalculator.com", "symbolab.com",
            "surveymonkey.com", "socrative.com", "codevscolor.com",
            "forms.office.com", "office.com",
            "newvision.co.ug", "independent.co.ug",
            "phppot.com", "developercommunity.visualstudio.com",
            "xe.com", "worldanimalprotection.us", "w3resource.com",
            "vocabulary.com", "thewindowsclub.com",
            "visualstudio.com", "visualstudio.microsoft.com",
            # ── v10b: Top timeout domains ──
            "wallethub.com", "thepointsguy.com", "financebuzz.com",
            "upgradedpoints.com", "awardwallet.com", "cardplayer.com",
            "finder.com", "sillyrobotcards.com", "brandcrowd.com",
            "lovepik.com", "tecnobits.com", "ongoody.com",
            "poweredtemplate.com", "tradersunion.com", "clark.com",
            "cdphp.com", "phpzag.com", "webdevtrick.com", "boxpiper.com",
            "freepik.com", "postermywall.com", "anglophone-direct.com",
            "duo.com", "angular.dev", "docs.angular.lat",
            "walgreens.com", "cvs.com", "nordstrom.com",
            "att.com", "wireless.att.com", "nsf.gov",
            "sage.com", "gb-kb.sage.com", "webmd.com",
            "template.net", "java-samples.com", "ibps.in",
            "charitywatch.org", "granicus.com", "propublica.org",
            "pnp.co.za", "pa.gov", "olevelexam.com", "liveagent.com",
            "lifewire.com", "ip-tracker.org", "haier.com", "grocerycard.com",
            "everettofficefurniture.com", "fastercapital.com",
            "phoenixnap.com", "nextcloud.com", "apps.nextcloud.com",
            # ── v10c: More timeout domains ──
            "nsf.org", "rcbc.com", "bpi.com.ph", "bdo.com.ph",
            "leagueoflegends.com", "riotgames.com", "developer.riotgames.com",
            "aspose.app", "products.aspose.app", "deepwiki.com",
            "signnow.com", "sitepoint.com", "textverified.com",
            "tax-id-bureau.com", "w3docs.com", "webslesson.info",
            "pacer.psc.uscourts.gov", "tceq.texas.gov", "grants.ca.gov",
            "doh.wa.gov", "readthedocs.io",
            # ═══════════════════════════════════════════════════════
            # v6.1: NEW — popular/hardened domains found in v6.0 scan logs
            # ═══════════════════════════════════════════════════════
            # ── Korean portals / mega-sites (Naver dorks return these constantly) ──
            "kakao.com", "melon.com", "map.kakao.com", "shoppinghow.kakao.com",
            "daum.net", "nate.com", "zum.com", "11st.co.kr", "gmarket.co.kr",
            "auction.co.kr", "interpark.com", "wemakeprice.com", "tmon.co.kr",
            "lpoint.com", "bccard.com", "shinhancard.com", "kbcard.com",
            "wooricard.com", "lottecard.co.kr", "hyundaicard.com",
            "hanacard.co.kr", "samsung.com", "developer.samsung.com",
            "samsungcard.com", "lgcard.com", "coupang.com",
            # ── Korean government (.go.kr) ──
            "ksp.go.kr", "safe182.go.kr", "moleg.go.kr", "world.moleg.go.kr",
            # ── Shopify — ALL of it (managed SaaS, zero SQLi surface) ──
            "shopify.com", "myshopify.com", "shopify.dev",
            "apps.shopify.com", "help.shopify.com",
            "community.shopify.com", "docs.shopify.com",
            "themes.shopify.com", "partners.shopify.com",
            "accounts.shopify.com", "admin.shopify.com",
            "checkout.shopify.com", "cdn.shopify.com",
            # ── Major retail / consumer brands (heavy WAF, never injectable) ──
            "underarmour.com", "underarmour.com.au", "kohls.com",
            "hollandandbarrett.com", "notonthehighstreet.com",
            "lakeland.co.uk", "grenade.com",
            # ── SaaS / tech platforms (hardened, waste of time) ──
            "zapier.com", "zoho.com", "dataiku.com", "sendpulse.com",
            "huggingface.co", "hidglobal.com", "woocommerce.com",
            "aftership.com", "saasworthy.com",
            # ── Popular content / media / blogs (not injectable) ──
            "popsugar.com", "catster.com", "rte.ie", "yumpu.com",
            "consumerreports.org", "gallup.com", "apartments.com",
            # ── Bug bounty / security platforms ──
            "hackerone.com", "bugcrowd.com", "synack.com",
            "intigriti.com", "yeswehack.com",
            # ── DJI / gaming / hardware (always protected) ──
            "store.dji.com", "dji.com", "store.steampowered.com",
            # ── Forums / community (non-injectable) ──
            "forum.arduino.cc", "askubuntu.com", "superuser.com",
            "serverfault.com", "mathoverflow.net",
            # ── Korean academic / news ──
            "scienceon.kisti.re.kr", "koreatimes.co.kr", "epnc.co.kr",
            # ── Payment processors / fintech (hardened) ──
            "sbpayment.jp", "payu.in", "netsuite.com", "netsuite.com.hk",
            # ── URL shorteners / link services ──
            "linktr.ee", "bit.ly", "t.co", "tinyurl.com",
            "rb.gy", "ow.ly", "is.gd", "v.gd",
            # ── Music / streaming ──
            "deezer.com", "soundcloud.com", "bandcamp.com",
            "pandora.com", "tidal.com",
            # ── AI/ML platforms ──
            "openai.com", "chat.openai.com", "anthropic.com",
            "cohere.com", "replicate.com",
            # ── Email / productivity ──
            "mail.google.com", "outlook.com", "outlook.live.com",
            "protonmail.com", "proton.me", "zoho.com",
            # ── Major banks (always hardened) ──
            "chase.com", "bankofamerica.com", "usbank.com",
            "tdbank.com", "td.com", "citibank.com", "hsbc.com",
            "barclays.com", "ing.com", "deutschebank.com",
            "standardbank.co.za", "westpac.com.au", "commbank.com.au",
            "anz.com.au", "nab.com.au",
            # ── Cloud / infrastructure ──
            "aws.amazon.com", "azure.microsoft.com", "cloud.google.com",
            "linode.com", "vultr.com", "hetzner.com", "ovh.com",
            # ── Misc popular sites from logs ──
            "mdpi.com", "built.com", "sendowl.com", "oilpriceapi.com",
            "ip2whois.com", "onlinehashcrack.com", "snippet.host",
            "dl.acm.org", "acm.org", "ieee.org",
            "velog.io", "kde.org",
            # ═══════════════════════════════════════════════════════
            # v9.0: Domains from 2026-02-19 scan logs — docs/CMS/news/content noise
            # ═══════════════════════════════════════════════════════
            # ── Payment/cart platform homepages & docs (NOT stores using them) ──
            "rapyd.net", "docs.rapyd.net",
            "ghost.org",  # CMS homepage, not a ghost-powered store
            "snipcart.com", "docs.snipcart.com",
            "ecwid.com",  # ecwid platform homepage
            "paddle.com", "developer.paddle.com",
            "chargebee.com",  # subscription billing docs
            "btcpayserver.org", "docs.btcpayserver.org",
            "e-junkie.com",  # digital delivery platform
            "squarespace.com",  # website builder homepage
            "routable.com",  # B2B payment platform
            "appdrag.com", "community.appdrag.com",
            # ── News / content / blog sites (articles ABOUT payments, not stores) ──
            "coinreaders.com",  # crypto news Korea
            "dailynews.co.tz",  # Tanzanian news
            "pptiso.com",  # Korean blog
            "techpowerup.com",  # hardware review
            "venturesquare.net",  # Korean tech blog
            "businesstoday.com.tw",  # Taiwanese business news
            "milemoa.com",  # Korean miles/points forum
            "shoppingkim.com",  # Korean shopping blog/aggregator
            # ── Industrial / hardened B2B (never injectable, waste time) ──
            "mcmaster.com",  # industrial supplies, heavy WAF
            "jwwinco.com",  # industrial components
            "centurytools.com",  # tool supplier
            "scopetechnology.com",  # tech B2B
            # ── Reference / library / academic ──
            "gutenberg.org",  # Project Gutenberg ebooks
            "fullbooks.com",  # free ebooks
            "city-data.com",  # city statistics/forums
            "fourmilab.ch",  # Swiss tech reference
            "retrotechnology.com",  # vintage tech
            "lup.lub.lu.se",  # Swedish university
            "koreanlii.or.kr",  # Korean legal info
            # ── Crypto / token / defi sites (no card surface) ──
            "suipad.xyz", "itojisan.xyz", "zeusx.com",
            # ── Taiwanese info/comparison sites (not shops) ──
            "cardu.com.tw",  # card comparison/review (not a store)
            "money101.com.tw",  # financial product comparison
            "dcard.tw",  # social platform
            "ithome.com.tw",  # IT news
            # ── News portal ──
            "tradestation.com",  # trading platform, hardened
            "kplctv.com",  # TV station news
            # ── Meeting / agenda / gov portals ──
            "novusagenda.com", "riviera.novusagenda.com",
            "greenwoodvillage.com",
            # ── Misc noise from scan logs ──
            "lokalise.com",  # localization SaaS
            "flying-in-cyprus.com",  # tourism
            "luna-art.com",  # art site
            "thegremlin.com",  # hobby site
            "reremind.com",  # reminder app
            "paydo.com",  # payment docs
            "freebookers.com",  # booking site (no cards)
            "soatanzania.or.tz",  # Tanzanian org
            # v9.0 wave 2: caught from early scan errors
            "instrumart.com",  # instrumentation vendor (hardened, FAQ pages)
            "masto.host",  # Mastodon hosting (SaaS, no vuln surface)
            "21sci-tech.com",  # science magazine
            "thebest3d.com",  # 3D software site
            "oiseyer.com",  # tiny hobby site
            "healthaffairs.org",  # health policy journal
            "constructionenquirer.com",  # UK construction news
            "complyadvantage.com",  # compliance SaaS (Cloudflare)
            "nofraud.com",  # fraud prevention SaaS (Cloudflare)
            "df-alliance.com",  # alliance org (Cloudflare)
            "pimone.com",  # small site (proxy errors)
            "letsencrypt.org",  # certificate authority blog
            "starmakerstudios.com",  # karaoke app (dead gateway keys)
            "fool.ca",  # Motley Fool Canada (financial news)
            "fool.com",  # Motley Fool (financial news)
            "euronews.com",  # EU news network
            "statcan.gc.ca",  # Statistics Canada (government)
            "money.co.uk",  # UK financial comparison (not a store)
            "worldnomads.com",  # travel insurance (SaaS)
            "eventbee.com",  # event platform docs
            "nicholasstixuncensored.blogspot.com",  # blog
            # ═══════════════════════════════════════════════════════
            # v10h.3: Major consumer/delivery/rideshare/real-estate platforms
            # Hardened enterprise apps with WAFs — zero injectable surface
            # ═══════════════════════════════════════════════════════
            # ── Food delivery / rideshare (enterprise, heavy WAF) ──
            "doordash.com", "www.doordash.com", "driver.doordash.com",
            "ubereats.com", "uber.com", "drivers.uber.com",
            "grubhub.com", "postmates.com", "instacart.com",
            "seamless.com", "caviar.com", "deliveroo.com",
            "deliveroo.co.uk", "just-eat.com", "just-eat.co.uk",
            "justeat.com", "foodpanda.com", "swiggy.com", "zomato.com",
            "lyft.com", "grab.com", "bolt.eu", "gojek.com",
            # ── Real estate (mega-portals, never injectable) ──
            "homes.com", "www.homes.com",
            "zillow.com", "www.zillow.com", "trulia.com",
            "realtor.com", "www.realtor.com", "redfin.com",
            "compass.com", "coldwellbanker.com", "century21.com",
            "kw.com", "sothebysrealty.com", "loopnet.com",
            "apartments.com", "rent.com", "hotpads.com",
            "rightmove.co.uk", "zoopla.co.uk", "domain.com.au",
            # ── Major e-commerce / marketplaces (enterprise WAF) ──
            "amazon.com", "www.amazon.com", "amazon.co.uk", "amazon.de",
            "amazon.ca", "amazon.com.au", "amazon.co.jp",
            "ebay.com", "www.ebay.com", "ebay.co.uk",
            "walmart.com", "www.walmart.com", "target.com",
            "bestbuy.com", "costco.com", "homedepot.com",
            "lowes.com", "wayfair.com", "ikea.com",
            "etsy.com", "www.etsy.com", "aliexpress.com",
            "alibaba.com", "wish.com", "temu.com", "shein.com",
            # ── Social media / big tech (zero vuln surface) ──
            "facebook.com", "www.facebook.com", "instagram.com",
            "twitter.com", "x.com", "linkedin.com", "tiktok.com",
            "reddit.com", "www.reddit.com", "pinterest.com",
            "snapchat.com", "discord.com", "whatsapp.com",
            "telegram.org", "signal.org",
            "google.com", "www.google.com", "youtube.com",
            "microsoft.com", "www.microsoft.com", "apple.com",
            "netflix.com", "spotify.com", "twitch.tv",
            # ── Travel / booking (enterprise, heavy Cloudflare) ──
            "booking.com", "www.booking.com", "expedia.com",
            "airbnb.com", "www.airbnb.com", "tripadvisor.com",
            "kayak.com", "hotels.com", "vrbo.com",
            "southwest.com", "united.com", "delta.com",
            "aa.com", "jetblue.com", "ryanair.com",
            # ── News / media mega-sites (content only) ──
            "cnn.com", "bbc.com", "bbc.co.uk", "reuters.com",
            "nytimes.com", "washingtonpost.com", "theguardian.com",
            "forbes.com", "bloomberg.com", "cnbc.com",
            "foxnews.com", "nbcnews.com", "abcnews.go.com",
            "huffpost.com", "buzzfeed.com", "vice.com",
            "techcrunch.com", "wired.com", "theverge.com",
            "arstechnica.com", "mashable.com", "engadget.com",
            # ── Health / pharma (HIPAA-hardened) ──
            "webmd.com", "mayoclinic.org", "healthline.com",
            "cvs.com", "walgreens.com",
        ]
    )

    # =============== VALIDATION ===============
    validation_timeout: int = 8  # Initial HTTP check (was 15s)
    max_concurrent_validations: int = 50  # v8.9: 50 — was 120, each holds a response body
    min_content_length: int = 500  # Skip pages with less content

    # =============== PRIORITY CATEGORIES ===============
    # (used by generator for weighted selection)
    primary_categories: List[str] = field(
        default_factory=lambda: [
            "cards",
            "gateways",
        ]
    )
    secondary_categories: List[str] = field(
        default_factory=lambda: [
            "secrets",
            "sqli",
            "databases",
            "cloud",
        ]
    )

    # =============== URL PATH FILTERING ===============
    # Skip URLs whose path contains clearly non-card content patterns
    skip_url_path_patterns: List[str] = field(default_factory=lambda: [
        # v9.0: Skip blog/article/docs/news paths — these NEVER have injectable params
        "/blog/", "/article/", "/articles/", "/news/", "/post/", "/posts/",
        "/docs/", "/documentation/", "/guide/", "/guides/", "/tutorial/",
        "/tutorials/", "/journal/", "/archive/", "/archives/",
        "/forum/", "/topic/", "/thread/", "/discussion/",
        "/wiki/", "/faq/", "/help/", "/support/",
        "/about/", "/about-us", "/contact/", "/terms", "/privacy",
        "/press/", "/media/", "/press-release",
        "/whitepaper", "/ebook/", "/webinar/",
        "/video/", "/podcast/", "/episode/",
        "/category/", "/tag/", "/author/",
        "/changelog", "/release-notes", "/what-is-",
        "/how-to-", "/understanding-", "/introduction-to-",
        "/epub/", "/cache/epub/",  # Project Gutenberg etc.
        "/testimonials", "/reviews/", "/case-study",
        "/api-reference", "/api-docs", "/developer/",
        "/lp/",  # Landing pages (marketing, no params)
        "/comparison/", "/vs-", "/versus/",
    ])

    # =============== FAST PRE-CHECK ===============
    # When enabled, does a 2s HEAD request before entering the full pipeline.
    # Sites that don't respond in 2s are skipped immediately.
    fast_precheck: bool = True  # v3.6.4: Skip unresponsive sites fast (2s HEAD)

    # =============== SKIP CRAWL IF URL HAS PARAMS ===============
    # When True, skip deep crawl for URLs that already have query parameters.
    # These URLs can go straight to SQLi testing, saving 3-5s per URL.
    skip_crawl_if_has_params: bool = False

    # =============== CARDS-ONLY REPORTING ===============
    # When True, only report findings with actual card-relevant data:
    # gateway keys, B3 cookies, gateway cookies, ecommerce, dumps with cards.
    # Bare crawl completions and generic cookies are NOT reported.
    cards_only_reporting: bool = True
    # v7.2 C3: Load additional skip_domains from an external file (one domain per line)
    skip_domains_file: str = ""

    def __post_init__(self):
        """Build optimized data structures after init."""
        # v7.2 C3: Merge skip_domains from external file if specified
        if self.skip_domains_file:
            _ext_path = Path(self.skip_domains_file)
            if _ext_path.exists():
                try:
                    with open(_ext_path, 'r', encoding='utf-8') as f:
                        _ext_domains = [
                            line.strip() for line in f
                            if line.strip() and not line.strip().startswith('#')
                        ]
                    self.skip_domains = list(set(self.skip_domains + _ext_domains))
                    logger.info(f"Loaded {len(_ext_domains)} domains from {self.skip_domains_file}")
                except Exception as e:
                    logger.warning(f"Failed to load skip_domains_file '{self.skip_domains_file}': {e}")
            else:
                logger.warning(f"skip_domains_file '{self.skip_domains_file}' not found")
        
        # Deduplicate skip_domains and build frozenset for O(1) suffix lookup.
        self._skip_domains_set: frozenset = frozenset(
            d.lower().strip() for d in self.skip_domains if d.strip()
        )

    def should_skip_domain(self, domain: str) -> bool:
        """O(k) domain skip check where k = domain depth (usually 2-4).

        Instead of iterating 700+ entries (O(n)), we decompose the domain
        into all suffix forms and check each against a frozenset.
        E.g. 'api.github.com' → check 'api.github.com', 'github.com', 'com'.
        """
        domain = domain.lower()
        # Check exact match first
        if domain in self._skip_domains_set:
            return True
        # Check all suffix forms: a.b.c.d → b.c.d, c.d, d
        parts = domain.split('.')
        for i in range(1, len(parts)):
            suffix = '.'.join(parts[i:])
            if suffix in self._skip_domains_set:
                return True
        return False

    @classmethod
    def from_json(cls, path: str) -> "DorkerConfig":
        """Load config from a JSON file, merging with defaults.

        Unknown keys in the JSON are logged as warnings and ignored.
        Environment variables still take precedence for secrets (tokens/IDs).
        """
        config_path = Path(path)
        if not config_path.exists():
            raise FileNotFoundError(f"Config file not found: {path}")

        with open(config_path, 'r', encoding='utf-8') as f:
            data = json.load(f)

        # Only keep keys that are actual dataclass fields
        valid_fields = {fld.name for fld in fields(cls)}
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        
        # v7.2 C5: Log unknown config keys so typos don't go unnoticed
        unknown_keys = set(data.keys()) - valid_fields
        if unknown_keys:
            logger.warning(f"Unknown config keys (ignored): {', '.join(sorted(unknown_keys))}")

        # Environment variables override JSON for sensitive credentials
        env_overrides = {
            "telegram_bot_token": os.getenv("DORKER_BOT_TOKEN"),
            "telegram_chat_id": os.getenv("DORKER_CHAT_ID"),
            "telegram_group_id": os.getenv("DORKER_GROUP_ID"),
            "owner_user_id": os.getenv("DORKER_OWNER_ID"),
        }
        for key, env_val in env_overrides.items():
            if env_val:
                if key == "owner_user_id":
                    filtered[key] = int(env_val)
                else:
                    filtered[key] = env_val

        instance = cls(**filtered)
        return instance

    def validate(self) -> List[str]:
        """Validate config values and return list of warnings/errors.

        Returns empty list if config is valid.
        """
        issues: List[str] = []

        # Critical: Telegram credentials
        if not self.telegram_bot_token:
            issues.append("[CRITICAL] telegram_bot_token is empty — set DORKER_BOT_TOKEN env var or config")
        elif not self.telegram_bot_token.count(':') == 1:
            issues.append("[WARN] telegram_bot_token format looks wrong (expected 'id:hash')")

        if not self.telegram_chat_id:
            issues.append("[CRITICAL] telegram_chat_id is empty — set DORKER_CHAT_ID env var or config")

        # Timing constraints
        if self.search_delay_min > self.search_delay_max:
            issues.append(f"[ERROR] search_delay_min ({self.search_delay_min}) > search_delay_max ({self.search_delay_max})")
        if self.search_delay_min < 1:
            issues.append(f"[WARN] search_delay_min ({self.search_delay_min}) is very low — risk of IP bans")

        # Concurrency limits
        if self.max_concurrent_validations > 50:
            issues.append(f"[WARN] max_concurrent_validations ({self.max_concurrent_validations}) is very high — may cause rate limiting")
        if self.max_concurrent_validations < 1:
            issues.append(f"[ERROR] max_concurrent_validations must be >= 1")
        if self.browser_max_concurrent > 30:
            issues.append(f"[WARN] browser_max_concurrent ({self.browser_max_concurrent}) is very high")
        if self.browser_max_concurrent < 1:
            issues.append(f"[ERROR] browser_max_concurrent must be >= 1")

        # Timeouts
        if self.validation_timeout < 5:
            issues.append(f"[WARN] validation_timeout ({self.validation_timeout}s) is very low")
        if self.validation_timeout > 120:
            issues.append(f"[WARN] validation_timeout ({self.validation_timeout}s) is very high")

        # File paths
        if self.use_proxies and self.proxy_file and not Path(self.proxy_file).exists():
            issues.append(f"[WARN] proxy_file '{self.proxy_file}' not found — proxies won't load")

        if self.custom_dork_file and not Path(self.custom_dork_file).exists():
            issues.append(f"[INFO] custom_dork_file '{self.custom_dork_file}' not found — generator will use defaults")

        # Cycle delay
        if self.continuous and self.cycle_delay < 30:
            issues.append(f"[WARN] cycle_delay ({self.cycle_delay}s) is very low for continuous mode")

        # v7.2 C1: Cross-field validation
        # Stage timeouts should not exceed overall URL timeout
        _stage_fields = [
            f for f in fields(self) if f.name.startswith('stage_timeout_')
        ]
        for sf in _stage_fields:
            val = getattr(self, sf.name)
            if isinstance(val, (int, float)) and val > self.url_process_timeout:
                issues.append(
                    f"[WARN] {sf.name} ({val}s) exceeds url_process_timeout ({self.url_process_timeout}s)"
                )

        # Blind dump timeout should be <= full DB dump timeout
        if self.blind_dump_timeout > self.dumper_full_db_timeout:
            issues.append(
                f"[WARN] blind_dump_timeout ({self.blind_dump_timeout}s) > "
                f"dumper_full_db_timeout ({self.dumper_full_db_timeout}s)"
            )

        return issues

    def to_json(self, path: str) -> None:
        """Save current config to a JSON file."""
        data = {}
        for fld in fields(self):
            val = getattr(self, fld.name)
            # Skip private/computed fields
            if fld.name.startswith('_'):
                continue
            # Convert non-serializable types
            if isinstance(val, (list, dict, str, int, float, bool, type(None))):
                data[fld.name] = val
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
