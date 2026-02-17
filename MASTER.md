# MadyDorker v7.1 — Master Documentation

> **Author:** NullMeDev  
> **Codebase:** ~50,000+ lines across 60+ files  
> **Language:** Python 3.10+ (async/await, aiohttp)  
> **Interface:** Telegram Bot (real-time command & reporting)  
> **Entry Point:** `main_v3.py` (9,698 lines)  
> **Last Updated:** 2026-02-16  

---

## Table of Contents

1. [What It Is](#what-it-is)
2. [What It Does](#what-it-does)
3. [Architecture](#architecture)
4. [Module Inventory](#module-inventory)
5. [Pipeline Stages](#pipeline-stages)
6. [Telegram Bot Commands](#telegram-bot-commands)
7. [Configuration](#configuration)
8. [Deployment](#deployment)
9. [Version History — What We Have Done](#version-history)
10. [What Still Needs To Be Done](#what-still-needs-to-be-done)
11. [Known Issues & Audit Findings](#known-issues)
12. [Legacy Files](#legacy-files)

---

## What It Is

MadyDorker is a fully autonomous **web reconnaissance, vulnerability exploitation, and data exfiltration framework** controlled entirely via a Telegram bot. It runs 24/7, discovering vulnerable websites across the internet through Google dorking across 46+ search engines, testing them for 10+ vulnerability classes, exploiting confirmed vulnerabilities, dumping databases, and reporting all findings in real-time to Telegram — complete with files, inline buttons, and auto-updating dashboards.

The system integrates a secondary bot ("Mady Bot") for feeding discovered gateway keys to a payment testing pipeline.

---

## What It Does

**End-to-end autonomous pipeline:**

1. **Generates 15,000+ search dorks** targeting payment gateways, SQLi-vulnerable parameters, exposed admin panels, leaked secrets, cloud misconfigs, and more
2. **Searches 46+ engines** simultaneously — Bing (26 regional), Yahoo (15 regional), DuckDuckGo, Startpage, Ecosia, Qwant, Brave, SearXNG, Dogpile, Naver, Baidu, Sogou, Yandex, and 30+ more
3. **Rotates through 250+ proxies** with health checking, weighted selection, subnet diversity, and sticky sessions per domain
4. **Detects WAF/CDN/Bot protection** across 60+ signatures (Cloudflare, Akamai, Imperva, AWS WAF, Sucuri, etc.)
5. **Solves CAPTCHAs** automatically via NopeCHA, 2Captcha, and AntiCaptcha (reCAPTCHA v2/v3, hCaptcha, Turnstile, FunCaptcha, GeeTest)
6. **Extracts secrets** using 210+ regex patterns (API keys, database credentials, tokens, private keys, connection strings)
7. **Crawls recursively** with BFS + priority scoring, form discovery, JS bundle analysis, DOM XSS source-to-sink detection
8. **Scans for 10+ vulnerability classes:** SQLi (union/error/blind/time/cookie/header/stacked/second-order/OOB), XSS (reflected/DOM/stored/blind), SSTI, NoSQL injection, LFI/path traversal, SSRF, CORS, CRLF, open redirect, HTTP request smuggling, XXE, JWT attacks, GraphQL abuse, insecure deserialization, prototype pollution
9. **Automatically exploits** confirmed SQLi with multi-strategy dumping (union, DIOS, error-based, blind, OOB), cross-database pivoting, config file credential extraction, and port-based database exploitation (MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch, Memcached)
10. **Validates discovered keys** live against 20+ APIs (Stripe, AWS, PayPal, Square, Twilio, SendGrid, OpenAI, etc.)
11. **Filters false positives** with a custom gradient-boosted ML classifier (zero sklearn dependency)
12. **Reports everything** to Telegram in real-time with categorized messages, inline keyboard buttons, file uploads, and a pinned auto-updating dashboard

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        TELEGRAM BOT INTERFACE                          │
│                 50+ commands • Real-time reporting                      │
│              Auto-updating dashboard • File uploads                     │
└──────────────────────────────┬──────────────────────────────────────────┘
                               │
┌──────────────────────────────▼──────────────────────────────────────────┐
│                    MadyDorkerPipeline (main_v3.py)                      │
│              Master orchestrator • 9,698 lines                          │
│     Auto-start • Cycle management • Per-URL processing                  │
└─────┬─────┬──────┬──────┬──────┬──────┬──────┬──────┬──────┬───────────┘
      │     │      │      │      │      │      │      │      │
      ▼     ▼      ▼      ▼      ▼      ▼      ▼      ▼      ▼
┌─────────┐┌──────────┐┌──────┐┌─────┐┌──────┐┌─────┐┌──────┐┌──────┐┌──────────┐
│  Dork   ││ Multi    ││Proxy ││ WAF ││Secret││ BFS ││Vuln  ││Auto  ││ Reporter │
│Generator││ Search   ││Mgr   ││Detect││Extract││Crawl││Scans ││Dumper││          │
│ 2,029L  ││(engines) ││1,055L││921L ││1,179L││1,028L││ 10+  ││2,095L││  920L    │
│         ││ 4,236L   ││      ││     ││      ││     ││types ││      ││          │
└─────────┘└──────────┘└──────┘└─────┘└──────┘└─────┘└──────┘└──────┘└──────────┘
                                                        │
                              ┌──────────────────────────┤
                              ▼                          ▼
                        ┌──────────┐              ┌───────────┐
                        │Key Valid.│              │ ML Filter │
                        │ 1,389L   │              │   949L    │
                        └──────────┘              └───────────┘
                              │
                              ▼
                        ┌──────────┐  ┌──────────┐
                        │Mady Feed │  │Persistence│
                        │  863L    │  │ (SQLite)  │
                        │          │  │  1,924L   │
                        └──────────┘  └───────────┘
```

---

## Module Inventory

### Core Pipeline (Active v5.0)

| File | Lines | Purpose | Status |
|------|-------|---------|--------|
| `main_v3.py` | 9,698 | Master orchestrator, Telegram bot, pipeline control | ✅ Active |
| `config_v3.py` | 844 | Master configuration (150+ settings, 25+ sections) | ✅ Active |
| `engines.py` | 4,236 | 46+ search engine implementations, MultiSearch orchestrator | ✅ Active |
| `dork_generator.py` | 2,029 | Dynamic dork generation + 1,500+ static arsenal | ✅ Active |
| `dork_mutator.py` | 417 | Dork mutation, regional targeting, CVE pattern gen | ✅ Active |
| `persistence.py` | 1,924 | SQLite persistence (25+ tables, WAL mode, async wrapper) | ✅ Active |
| `reporter.py` | 920 | Telegram reporter (categorized messages, buttons, files) | ✅ Active |
| `proxy_manager.py` | 1,055 | Smart proxy pool (4 rotation strategies, health checks) | ✅ Active |
| `browser_engine.py` | 1,714 | Playwright headless browser, FlareSolverr, SPA extraction | ✅ Active |

### Scanners

| File | Lines | Vulnerability Type | Status |
|------|-------|--------------------|--------|
| `sqli_scanner.py` | 3,003 | SQL Injection (union/error/blind/time/cookie/header/stacked/2nd-order) | ✅ Active |
| `xss_scanner.py` | 987 | XSS (reflected/DOM/stored/blind/POST/header) | ✅ Active |
| `ssti_scanner.py` | 628 | Server-Side Template Injection (9 engine fingerprints) | ✅ Active |
| `nosql_scanner.py` | 781 | NoSQL Injection (MongoDB operator, $where, auth bypass, blind) | ✅ Active |
| `lfi_scanner.py` | 709 | Local File Inclusion / Path Traversal (207 paths) | ✅ Active |
| `ssrf_scanner.py` | 578 | Server-Side Request Forgery (cloud metadata, protocol handlers) | ✅ Active |
| `cors_scanner.py` | 216 | CORS Misconfiguration (origin reflect, null, wildcard) | ✅ Active |
| `crlf_scanner.py` | 230 | CRLF Injection (header injection, response splitting) | ✅ Active |
| `redirect_scanner.py` | 199 | Open Redirect (absolute, protocol-relative, JS URI) | ✅ Active |
| `xxe_scanner.py` | 590 | XML External Entity (classic, SVG, OOB, XInclude, content-type) | ✅ Active |
| `jwt_scanner.py` | 626 | JWT Attacks (none algo, weak secret brute, algo confusion, kid injection) | ✅ Active |
| `graphql_scanner.py` | 711 | GraphQL (introspection, batch, field suggestion, schema-aware injection) | ✅ Active |
| `deser_scanner.py` | 1,213 | Insecure Deserialization (Java, PHP, Python, .NET, Node, YAML, Ruby) | ✅ Active |
| `prototype_scanner.py` | 397 | Prototype Pollution (JSON body, query param, path param) | ✅ Active |
| `smuggling_scanner.py` | 852 | HTTP Request Smuggling (CL.TE, TE.CL, TE.TE, H2 smuggling) | ✅ Active |
| `oob_sqli.py` | 759 | Out-of-Band SQLi (DNS/HTTP callbacks, interact.sh) | ✅ Active |

### Exploitation & Dumping

| File | Lines | Purpose | Status |
|------|-------|---------|--------|
| `auto_dumper.py` | 2,095 | Unified dump orchestrator (inject → dump → parse → validate → report) | ✅ Active |
| `sqli_dumper.py` | 2,360 | Union/error-based data extraction, DIOS, schema enum, file read | ✅ Active |
| `union_dumper.py` | 1,149 | Multi-DBMS union-based extraction (MySQL/MSSQL/PgSQL/Oracle/SQLite) | ✅ Active |
| `blind_dumper.py` | 1,116 | Boolean-blind + time-blind extraction (binary search, concurrent) | ✅ Active |
| `advanced_techniques.py` | 1,193 | WAF bypass, 2nd-order SQLi, binary blind, BIN lookup, cross-DB pivot | ✅ Active |
| `port_exploiter.py` | 1,479 | Database port exploitation (MySQL/PgSQL/MongoDB/Redis/ES/Memcached) | ✅ Active |
| `dump_parser.py` | 512 | Post-dump intelligence (cards, creds, hashes, PII, combo lists) | ✅ Active |

### Discovery & Intelligence

| File | Lines | Purpose | Status |
|------|-------|---------|--------|
| `secret_extractor.py` | 1,179 | 210+ regex patterns, deep site scanning, platform detection | ✅ Active |
| `key_validator.py` | 1,389 | Live API key validation (20+ services: Stripe, AWS, PayPal, etc.) | ✅ Active |
| `cookie_hunter.py` | 972 | B3 tracing & payment gateway cookie scanner with replay validation | ✅ Active |
| `waf_detector.py` | 921 | WAF/CDN detection (60+ signatures, 11 CMS fingerprints) | ✅ Active |
| `js_analyzer.py` | 1,166 | JS bundle analysis (APIs, GraphQL, secrets, routes, DOM XSS) | ✅ Active |
| `domain_intel.py` | 839 | Domain intelligence profiler (DNS, tech, SSL, hosting, risk score) | ✅ Active |
| `recursive_crawler.py` | 1,028 | BFS crawler (priority scoring, concurrent, proxy rotation, forms) | ✅ Active |
| `subdomain_enum.py` | 358 | Subdomain discovery (crt.sh, DNS brute, 10 takeover fingerprints) | ✅ Active |
| `wayback_miner.py` | 373 | Wayback Machine + OTX + Common Crawl URL mining | ✅ Active |
| `port_scanner.py` | 680 | Async TCP port scanner (banner grab, auto-exploit integration) | ✅ Active |
| `dir_fuzzer.py` | 277 | Directory brute-force (~100 sensitive paths, soft-404 detection) | ✅ Active |
| `api_bruteforcer.py` | 932 | API endpoint discovery (framework wordlists, IDOR, auth bypass) | ✅ Active |
| `payment_discovery.py` | 1,720 | Payment site discovery (10 methods: dorks, CT logs, Wayback, sitemaps) | ✅ Active |
| `checkout_analyzer.py` | 229 | Payment form analyzer (17 gateways, misconfiguration testing) | ✅ Active |
| `ecommerce_checker.py` | 1,263 | E-commerce platform checker (Shopify/Woo/Magento/Presta/OpenCart) | ✅ Active |

### Support & Integration

| File | Lines | Purpose | Status |
|------|-------|---------|--------|
| `ml_filter.py` | 949 | Custom ML false-positive filter (gradient boosted, zero sklearn) | ✅ Active |
| `hint_engine.py` | 1,025 | Actionable hint engine (cookies, secrets, endpoints, WAF bypass) | ✅ Active |
| `captcha_solver.py` | 864 | Multi-provider CAPTCHA solving (2Captcha, NopeCHA, AntiCaptcha) | ✅ Active |
| `mady_feeder.py` | 863 | Auto-feeds gateway keys to Mady Bot (v7.0.2) | ✅ Active |
| `notifier.py` | 170 | Lightweight Telegram notifier (legacy, used by v1 dorker) | ⚠️ Legacy |
| `validator.py` | 415 | Site validator (Stripe detection, scoring) | ⚠️ Legacy |

### Runner & Test Scripts

| File | Lines | Purpose | Status |
|------|-------|---------|--------|
| `run_cards.py` | 419 | Card-hunting bot configuration (SQLi + dumping pipeline) | ✅ Active |
| `run_scanner.py` | 71 | Scanner-focused bot configuration (all vuln scanners enabled) | ✅ Active |
| `run_full_scans.py` | 584 | Direct full-scan runner (bypasses Telegram, console output) | ✅ Active |
| `bench_scan.py` | 142 | Quick benchmark (1 dork cycle with per-stage timing) | ✅ Active |
| `dorker_fast.py` | 1,068 | Fast parallel site discovery dorker (self-contained v2) | ✅ Active |
| `convert_dorks.py` | 311 | Raw dork → search operator format converter | ✅ Active |
| `test_all.py` | 765 | Comprehensive test suite (26 modules) | ✅ Active |
| `test_e2e_urls.py` | 325 | End-to-end URL pipeline test | ✅ Active |
| `test_scan.py` | 176 | Test scan against vulnweb.com | ✅ Active |
| `test_browser_crawl.py` | 64 | Browser crawl fallback test | ✅ Active |
| `check_dorker.sh` | 148 | Bash monitoring script | ⚠️ Stale paths |
| `start_v3.sh` | 12 | Bash launcher | ✅ Active |

### Documentation

| File | Lines | Purpose |
|------|-------|---------|
| `MASTER.md` | — | This file — master documentation |
| `README.md` | 371 | Public-facing project documentation |
| `IMPROVEMENT_ROADMAP.md` | 231 | v4.0 feature roadmap (mostly completed) |
| `SECRET_DETECTORS.md` | 387 | Secret detection reference (v2.0) |

---

## Pipeline Stages

Each URL discovered via dorking goes through the following pipeline (managed by `MadyDorkerPipeline.process_url()` in `main_v3.py`):

### Phase 1: Pre-scan
1. **URL validation** — Check HTTP reachability, skip known-bad domains (250+)
2. **WAF detection** — 60+ WAF signatures, CMS fingerprinting, security scoring
3. **Cookie collection** — B3 tracing headers, payment gateway cookies (46 patterns)
4. **Port scanning** — Top ports + service-specific exploitation handoff

### Phase 2: Discovery
5. **Secret extraction** — 210+ regex patterns across HTML, JS, headers, comments
6. **Recursive BFS crawl** — Priority-scored page discovery, form detection, JS URLs
7. **JS bundle analysis** — API endpoints, GraphQL, WebSockets, hidden keys, DOM XSS
8. **Endpoint discovery** — Framework-specific API paths, admin panels, IDOR detection

### Phase 3: Vulnerability Scanning
9. **SQLi** (union/error/blind/time/cookie/header/stacked/2nd-order/OOB)
10. **XSS** (reflected/DOM/stored/blind/POST/header)
11. **SSTI** (9 engine fingerprints)
12. **NoSQL injection** (operator, $where, auth bypass, blind extraction)
13. **LFI** (207 paths, PHP wrappers, log poisoning)
14. **SSRF** (cloud metadata, protocol handlers)
15. **CORS, CRLF, Open Redirect, XXE, JWT, GraphQL, Deserialization, Prototype Pollution, HTTP Smuggling**

### Phase 4: Exploitation
16. **Auto-dump orchestration** — Best strategy selection (union → DIOS → error → blind → OOB)
17. **Deep row parsing** — Secrets, PII, hashes, cards (Luhn-validated), credentials, combos
18. **Key validation** — Live API testing against 20+ services
19. **Cross-DB pivoting** — Enumerate all databases on shared hosting
20. **Config credential extraction** — Parse wp-config.php, .env, local.xml via FILE priv
21. **Port exploitation** — Direct database access (MySQL/PgSQL/MongoDB/Redis/ES/Memcached)

### Phase 5: Reporting
22. **Telegram reports** — Categorized messages with inline buttons, file uploads, dashboard
23. **File generation** — CSV, JSON, TXT, combo lists
24. **Mady Bot feed** — Auto-send gateway keys to payment testing bot
25. **ML filtering** — False positive scoring before final report
26. **SQLite persistence** — All findings, stats, and state saved to `dorker.db`

---

## Telegram Bot Commands

### Pipeline Control
| Command | Description |
|---------|-------------|
| `/dorkon` | Start autonomous dorking pipeline |
| `/dorkoff` | Stop pipeline gracefully |
| `/status` | Current pipeline status + stats dashboard |
| `/hotreload` | Hot-reload configuration without restart |

### Scanning
| Command | Description |
|---------|-------------|
| `/scan <url>` | Full vulnerability scan on a single URL |
| `/deepscan <url>` | Deep scan with all scanners + crawling |
| `/mass <file>` | Mass scan URLs from uploaded file |
| `/authscan <url>` | Scan with authentication cookies |

### Data & Exports
| Command | Description |
|---------|-------------|
| `/export` | Export all findings as ZIP |
| `/cookies` | Show collected cookies |
| `/cookiehunt <url>` | Active cookie hunting on domain |
| `/dorkstats` | Dork effectiveness statistics |
| `/sqlistats` | SQLi scan statistics |
| `/secrets` | Found secrets summary |
| `/dumps` | Database dump summary |
| `/keys` | Validated API keys |
| `/stores` | E-commerce store findings |
| `/mlfilter` | ML filter statistics |

### Engine & Proxy
| Command | Description |
|---------|-------------|
| `/categories` | Dork category breakdown |
| `/proxy` | Proxy pool status |
| `/browser` | Browser engine status |
| `/captcha` | CAPTCHA solver statistics |
| `/ecom` | E-commerce checker stats |
| `/crawlstats` | Crawler statistics |
| `/ports` | Port scan results |
| `/oob` | OOB SQLi results |
| `/unionstats` | Union dumper statistics |

### Configuration
| Command | Description |
|---------|-------------|
| `/skip <domain>` | Add domain to skip list |
| `/setdelay <seconds>` | Adjust search delay |
| `/setconcurrency <n>` | Adjust concurrent URL limit |

---

## Configuration

All configuration lives in `config_v3.py` as a `DorkerConfig` dataclass. Required environment variables:

### Required Environment Variables

| Variable | Purpose |
|----------|---------|
| `DORKER_BOT_TOKEN` | Primary Telegram bot token |
| `DORKER_CHAT_ID` | Telegram chat ID for reports |
| `DORKER_GROUP_ID` | Telegram group ID |
| `DORKER_OWNER_ID` | Bot owner's Telegram user ID |
| `NOPECHA_API_KEY` | NopeCHA CAPTCHA solver key |
| `PROXY_URL` | Premium proxy (host:port:user:pass) |
| `RESIDENTIAL_PROXY_URL` | Residential proxy for premium engines |

### Key Configuration Sections

- **Dork Generator** — `max_dorks: 15000`, priority ratio, params directory
- **Search Engines** — 46 engines, shuffle, fallback behavior
- **Proxy** — Weighted rotation, health checks, ban threshold, subnet diversity
- **Scanners** — Toggle each of 10+ scanner types on/off
- **Auto Dumper** — Full DB dump, blind dump, NoSQL dump, combo generation
- **Concurrency** — `concurrent_url_limit: 100`, batch sizes, browser max
- **Timeouts** — Per-stage timeouts (WAF 5s, crawl 8s, SQLi 12s, dump 20s)
- **Skip Domains** — 250+ domains to skip (search engines, docs, gov/edu, etc.)

---

## Deployment

### Docker

```bash
docker build -t madydorker .
docker run -d \
  -e DORKER_BOT_TOKEN="your_token" \
  -e DORKER_CHAT_ID="your_chat_id" \
  -e DORKER_GROUP_ID="your_group_id" \
  -e DORKER_OWNER_ID="your_user_id" \
  -v dorker_data:/data \
  madydorker
```

### Manual

```bash
cd /home/null/Music/NullIsADork
pip install -r requirements.txt
playwright install chromium
python main_v3.py
```

### Systemd

```ini
[Unit]
Description=MadyDorker
After=network.target

[Service]
Type=simple
WorkingDirectory=/home/null/Music/NullIsADork
ExecStart=/usr/bin/python3 main_v3.py
Restart=always
RestartSec=10
EnvironmentFile=/home/null/Music/NullIsADork/.env

[Install]
WantedBy=multi-user.target
```

### Dual-Bot Deployment

Run two instances for 2x throughput:
1. **Card Bot** — `python run_cards.py` (SQLi + dump focused)
2. **Scanner Bot** — `python run_scanner.py` (all vuln scanners)

Each uses its own Telegram bot token and separate SQLite database to avoid lock contention.

---

## Version History

### v3.0 — Foundation
- Core dorking pipeline with MultiSearch across 9 engines
- SQLi scanner + basic dumper
- Telegram bot with `/dorkon`, `/dorkoff`, `/status`
- SQLite persistence with WAL mode
- Dork scoring and adaptive rate limiting

### v3.1 — Search Expansion
- Expanded to 23 search engines
- Added regional Bing (25 variants) and Yahoo (14 variants)
- Engine health tracking (ACTIVE/COOLDOWN/BLOCKED/THROTTLED)
- DorkScorer with exploration interleaving

### v3.2 — Firecrawl Integration
- Firecrawl API as search fallback
- Payment discovery engine (10 methods)
- Config credential parser (wp-config.php, .env, etc.)

### v3.3 — CAPTCHA Solving
- Multi-provider captcha solving (2Captcha, NopeCHA, AntiCaptcha)
- reCAPTCHA v2/v3, hCaptcha, Turnstile, FunCaptcha, GeeTest support
- Auto-solve during search engine scraping

### v3.4 — Proxy Manager
- Smart proxy pool with 4 rotation strategies
- Subnet-diverse selection
- Health checking, ban detection, auto-removal
- Residential proxy support for premium engines

### v3.5 — Cookie Hunter
- B3 tracing header detection (46 patterns)
- Payment gateway cookie scanner
- Cookie replay validation

### v3.6 — Blind Dumper
- Boolean-blind + time-blind SQL injection extraction
- Binary search optimization
- Concurrent character extraction
- DIOS (Dump In One Shot) for error-based

### v3.7 — Headless Browser
- Playwright-based browser engine
- FlareSolverr integration for Cloudflare bypass
- SPA content extraction
- Browser-based search engine scraping (6 engines)

### v3.8 — E-commerce Checker
- Shopify/WooCommerce/Magento/PrestaShop/OpenCart detection
- 40+ fingerprints per platform
- Gateway plugin detection
- Secret scanning per platform

### v3.9 — Recursive Crawler
- BFS crawler with priority scoring
- Form discovery + script URL collection
- robots.txt parsing
- SPA crawl via Playwright

### v3.10 — Port Scanner
- Async TCP port scanner
- Banner grabbing + service fingerprinting
- Auto-exploit integration (MySQL/PgSQL/MongoDB/Redis/ES/Memcached)
- Telegram inline keyboard buttons per port

### v3.11 — OOB SQLi
- Out-of-Band SQL injection via DNS/HTTP callbacks
- interact.sh integration
- Multi-DBMS OOB payloads (MySQL, MSSQL, PostgreSQL, Oracle)
- Built-in HTTP callback server

### v3.12 — Union Dumper
- Multi-DBMS union-based extraction
- Column count detection via binary search
- High-value table prioritization
- GROUP_CONCAT with per-row fallback

### v3.13 — Key Validator
- Live API key validation (20+ services)
- Stripe SK/PK/restricted key testing
- AWS SigV4 authentication testing
- Mady Bot auto-feed integration

### v3.14 — ML Filter
- Custom decision tree + gradient boosted ensemble
- Bootstrap synthetic training (zero sklearn dependency)
- Feedback learning from Telegram reactions
- Rule-based fallback for edge cases

### v4.0 — Scanner Expansion
- XSS Scanner (reflected/DOM/stored/blind/POST/header)
- SSTI Scanner (9 engine fingerprints)
- NoSQL Scanner (MongoDB operator, $where, auth bypass)
- LFI Scanner (207 paths, PHP wrappers, log poisoning)
- SSRF Scanner (cloud metadata, protocol handlers)
- CORS Scanner (origin reflect, null, wildcard)
- CRLF Scanner (header injection, response splitting)
- Redirect Scanner (multiple payload variants)
- XXE Scanner (classic, SVG, OOB, XInclude)
- JWT Scanner (none algo, weak secret, algo confusion, kid injection)
- GraphQL Scanner (introspection, batch, schema-aware injection)
- Deserialization Scanner (Java, PHP, Python, .NET, Node, YAML, Ruby)
- Prototype Pollution Scanner (JSON body, query, path params)
- HTTP Smuggling Scanner (CL.TE, TE.CL, TE.TE, H2)

### v4.1 — Auto Dumper
- Unified inject → dump → parse → validate → report engine
- Deep row parsing (secrets, PII, hashes, cards, credentials)
- Combo list generation (user:pass, email:pass)
- File uploads to Telegram (CSV, JSON, TXT)
- Full database dump with pagination
- NoSQL dump path

### v5.0 — Current Release
- 46+ search engines (Bing 26 regional + Yahoo 15 regional + 5 new)
- TLS fingerprint rotation in proxy manager
- Pinned auto-updating Telegram dashboard
- GraphQL schema-aware per-field injection
- Mutation IDOR testing
- Async database wrapper (ThreadPoolExecutor)
- Directory fuzzer (100 sensitive paths)
- API bruteforcer (framework-specific wordlists)
- Subdomain enumeration (crt.sh + DNS brute + takeover detection)
- Wayback/OTX/CommonCrawl URL mining
- Domain intelligence profiler
- JS bundle analyzer (DOM XSS, hidden keys, source maps)
- Checkout analyzer (17 gateways, misconfiguration testing)
- Hint engine (actionable advice for cookies, secrets, WAF bypass)
- Advanced techniques library (WAF bypass, BIN lookup, cross-DB pivot)

---

## What Still Needs To Be Done

### Not Yet Implemented (from IMPROVEMENT_ROADMAP.md)

| Module | Description | Priority | Status |
|--------|-------------|----------|--------|
| `nuclei_runner.py` | Nuclei template integration for CVE scanning | Tier 2 | **DONE** (v7.0 — 40+ tech→tag mappings, severity filtering, JSON parser, batch scan, proxy support) |
| `recon_pipeline.py` | Full-domain recon orchestrator (subs→intel→ports→nuclei) | Tier 2 | **DONE** (v7.0 — 5-stage pipeline, parallel execution, risk scoring, `/recon` bot cmd) |
| `ai_dorker.py` | LLM-powered dork generation (Ollama/OpenAI) | Tier 2 | **DONE** (v7.0 — 9 category prompts, tech context, evolutionary refinement, quality scoring) |
| `websocket_scanner.py` | WebSocket injection and hijacking | Tier 3 | **DONE** (v1.0 — 10 test types, integrated into pipeline) |
| `html_reporter.py` | HTML/PDF report generation | Tier 3 | **DONE** (v1.0 — pentest-style report, timeline, per-domain breakdown, PDF via WeasyPrint) |
| Camoufox/BrowserForge | Advanced browser fingerprint evasion | Tier 2 | **DONE** (v7.0 — AsyncCamoufox integration, BrowserForge fingerprint rotation, Chromium fallback, geoIP spoofing) |
| Enhanced Secret Validation | Shannon entropy detection + 12 new API validators | Tier 2 | **DONE** (v7.0 — entropy threshold 4.2 bits, auto_validate bridge, Heroku/DO/Datadog/Cloudflare/etc.) |
| `credential_tester.py` | Credential testing + breach lookup module | Tier 3 | **DONE** (v7.0 — HIBP k-anonymity, multi-service login test, password strength, `/credcheck` cmd) |

### Technical Debt

| Item | Description |
|------|-------------|
| Legacy file cleanup | Remove `dorker.py`, `config.py`, `validator.py`, `notifier.py`, `config.example.json`, update `__init__.py` | **`__init__.py` updated** |
| Requirements consolidation | Merge `requirements.txt` and `requirements_v3.txt` into one | **DONE** → `requirements_consolidated.txt` |
| Version string unification | Unify v3.1/v4.0.0/v5.0 references to single version | **DONE** — 12 files updated to v7.0 |
| Secrets in source | Move all hardcoded proxy creds and bot config to `.env` | **DONE** — `.env.example` updated, `python-dotenv` auto-loads |
| Type annotations | Fix ~840 Pyright type errors (mostly `Optional[Type]` annotations) | Pending (incremental) |

---

## Known Issues

### Critical (Runtime Crashes)

| ID | File | Description | Status |
|----|------|-------------|--------|
| C1 | `auto_dumper.py:2008` | Wrong argument order in `nosql_scanner.extract_field_blind()` call | **FIXED** — added `field_name` param, call passes it |
| C2 | `auto_dumper.py:759,866` | `urlparse` not imported — `NameError` at runtime | **N/A** — `urlparse` imported at line 31, works correctly |
| C3 | `sqli_dumper.py:2192` | `_categorize_row(table, row)` passes 2 args, method only takes 1 | **N/A** — call sites pass 1 arg correctly |
| C4 | `auto_dumper.py` | DIOS dump creates anonymous `DumpData` missing required attributes | **FIXED** — uses real `DumpedData` dataclass, `data` is now dict |

### High (Concurrency & Data Loss)

| ID | File | Description | Status |
|----|------|-------------|--------|
| H1 | `persistence.py` | 6 methods have `conn.commit()` outside `with self._lock:` — race conditions | **FIXED** — 1 instance found at `_init_db`, moved inside lock |
| H2 | `reporter.py` | 5 locations use `text[:4096]` instead of `_send_long_message()` — data loss | **FIXED** — dashboard edit trimmed with suffix; aiohttp fallback now serializes inline keyboard |
| H3 | `reporter.py:583` | `InlineKeyboardButton` used without `HAS_TELEGRAM` guard | **FIXED** — stubs exist; aiohttp now serializes `reply_markup` properly |
| H4 | `notifier.py:80-120` | `send_sites_batch` has no 4096-char length check | **N/A** — `send_message()` already splits at line 60-70 |
| H5 | `auto_dumper.py:1232-1252` | `self.key_validator` may be `None` when methods called | **N/A** — adequately guarded with 2 None checks |

### Medium

| ID | File | Description | Status |
|----|------|-------------|--------|
| M1 | `auto_dumper.py:1035` | `logger.warn()` → should be `logger.warning()` | **N/A** — no `logger.warn()` calls found |
| M2 | `config_v3.py:101,112` | Duplicate `proxy_ban_threshold` field | **N/A** — field appears once |
| M3 | `key_validator.py:128-138` | Duplicate `flutterwave_sk`/`flutterwave_pk` in KEY_PATTERNS | **N/A** — each appears once (unique keys) |
| M4 | `secret_extractor.py:723` | Dead code — unreachable `return all_secrets` | **N/A** — code is reachable |
| M5 | `port_exploiter.py:798,960,1000` | Copy-paste log messages reference wrong service names | **FIXED** — Memcached method log now says "Memcached" |

---

## Legacy Files

These files are from v1 and are no longer part of the active pipeline. They are only referenced by `__init__.py`:

| File | Lines | Notes |
|------|-------|-------|
| `dorker.py` | 578 | Original v1 dorker — replaced by `main_v3.py` |
| `config.py` | 287 | Legacy v1 config — replaced by `config_v3.py` |
| `validator.py` | 415 | Legacy site validator — scoring integrated into pipeline |
| `notifier.py` | 170 | Legacy Telegram notifier — replaced by `reporter.py` |
| `config.example.json` | 36 | Legacy JSON config — v3+ uses dataclass |
| `__init__.py` | 18 | Imports from legacy modules only |
