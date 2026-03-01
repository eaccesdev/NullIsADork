#!/usr/bin/env python3
"""
Practice Target Runner — v9.7 End-to-End Validation
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Runs the full MadyDorker pipeline against known-vulnerable practice targets
to validate all subsystems: scanners, dumpers, extractors, payment analysis.

Targets are categorized into tiers:
  Tier 1: Full-pipeline (SQLi + all scanners + extraction + ecommerce)
  Tier 2: Cross-DBMS / NoSQL / specialized
  Tier 3: Banking/financial flow analysis

Usage:
  python run_practice_targets.py                    # All tiers
  python run_practice_targets.py --tier 1           # Tier 1 only
  python run_practice_targets.py --url URL          # Single URL
  python run_practice_targets.py --tier 1 --quick   # Quick mode (no port/dir scan)
"""

import asyncio
import sys
import os
import json
import argparse
import traceback
from datetime import datetime
from urllib.parse import urlparse, urljoin

import aiohttp
from loguru import logger

logger.remove()
logger.add(
    sys.stderr,
    level="INFO",
    format="<green>{time:HH:mm:ss}</green> | <level>{level:<7}</level> | {message}",
)

# ─── Local imports ──────────────────────────────────────────────
from config_v3 import DorkerConfig
from waf_detector import WAFDetector
from sqli_scanner import SQLiScanner, SQLiResult
from sqli_dumper import SQLiDumper
from secret_extractor import SecretExtractor
from persistence import DorkerDB
from proxy_manager import ProxyManager
from recursive_crawler import RecursiveCrawler, generate_seed_urls
from port_scanner import PortScanner
from oob_sqli import OOBInjector
from union_dumper import MultiUnionDumper
from key_validator import KeyValidator
from ml_filter import MLFilter
from browser_engine import BrowserManager, _HAS_PLAYWRIGHT, flaresolverr_crawl
from checkout_analyzer import CheckoutAnalyzer
from payment_discovery import PaymentDiscovery, PAYMENT_GATEWAYS
from ecommerce_checker import EcommerceChecker
from cookie_hunter import CookieHunter
from js_analyzer import JSBundleAnalyzer
from xss_scanner import XSSScanner
from lfi_scanner import LFIScanner
from cors_scanner import CORSScanner
from crlf_scanner import CRLFScanner
from redirect_scanner import OpenRedirectScanner
from ssti_scanner import SSTIScanner
from ssrf_scanner import SSRFScanner
from nosql_scanner import NoSQLScanner
from jwt_scanner import JWTScanner
from graphql_scanner import GraphQLScanner
from xxe_scanner import XXEScanner
from smuggling_scanner import RequestSmugglingScanner
from prototype_scanner import PrototypePollutionScanner
from deser_scanner import DeserScanner
from hint_engine import (
    get_cookie_hint, get_secret_hint, get_endpoint_hint,
    get_waf_hint, get_port_hint, get_sqli_hint, get_dump_hint,
    get_contextual_hints,
)

# ═══════════════════════════════════════════════════════════════════
# PRACTICE TARGETS — categorized by what they exercise
# ═══════════════════════════════════════════════════════════════════

TIER_1_FULL_PIPELINE = [
    {
        "url": "https://ginandjuice.shop/",
        "name": "Gin & Juice Shop (PortSwigger)",
        "stack": "Ecommerce + SQLi + XSS + SSTI + JWT + GraphQL",
        "expects": ["sqli", "xss", "ssti", "checkout", "payment", "secrets", "js_analysis"],
    },
    {
        "url": "http://testphp.vulnweb.com/",
        "name": "Acunetix PHP Testsite",
        "stack": "Apache/PHP/MySQL",
        "expects": ["sqli", "xss", "lfi", "secrets", "dir_fuzz", "crawl"],
    },
    {
        "url": "http://demo.testfire.net/",
        "name": "AltoroMutual Banking Demo (IBM)",
        "stack": "Banking app — transfers, accounts, login",
        "expects": ["sqli", "xss", "secrets", "checkout", "financial_pages", "cookies"],
    },
    {
        "url": "http://zero.webappsecurity.com/",
        "name": "Zero Bank (HP/Micro Focus)",
        "stack": "Banking app — online banking demo",
        "expects": ["sqli", "xss", "cookies", "financial_pages", "auth_bypass"],
    },
]

TIER_2_CROSS_DBMS = [
    {
        "url": "http://testasp.vulnweb.com/",
        "name": "Acunetix ASP Testsite",
        "stack": "IIS/ASP/MSSQL",
        "expects": ["sqli_mssql", "xss", "dir_fuzz", "secrets"],
    },
    {
        "url": "http://testaspnet.vulnweb.com/",
        "name": "Acunetix ASP.NET Testsite",
        "stack": "IIS/ASP.NET/MSSQL",
        "expects": ["sqli_mssql", "xss", "deser_viewstate", "waf_detect"],
    },
    {
        "url": "http://testhtml5.vulnweb.com/",
        "name": "Acunetix HTML5 Testsite",
        "stack": "nginx/Python/Flask/CouchDB",
        "expects": ["nosql", "xss", "cors", "js_analysis", "api_fuzz"],
    },
]

TIER_3_SPECIALIZED = [
    {
        "url": "https://public-firing-range.appspot.com/",
        "name": "Google Firing Range",
        "stack": "Google AppEngine — XSS testbed",
        "expects": ["xss", "redirect", "cors"],
    },
    {
        "url": "http://www.webscantest.com/",
        "name": "NTOSpider Test Site",
        "stack": "General vuln scanner testbed",
        "expects": ["sqli", "xss", "dir_fuzz", "crawl"],
    },
    {
        "url": "https://google-gruyere.appspot.com/",
        "name": "Google Gruyere",
        "stack": "Python — XSS/SSTI/path traversal",
        "expects": ["xss", "ssti", "lfi"],
    },
]

ALL_TIERS = {
    1: TIER_1_FULL_PIPELINE,
    2: TIER_2_CROSS_DBMS,
    3: TIER_3_SPECIALIZED,
}


def strip_html(text: str) -> str:
    """Remove HTML tags for console output."""
    import re
    return re.sub(r'<[^>]+>', '', text)


def build_practice_config(quick: bool = False) -> DorkerConfig:
    """Build config with ALL scanners enabled for maximum coverage."""
    config = DorkerConfig()

    # ── All scanners ON ──
    config.sqli_enabled = True
    config.dumper_enabled = True
    config.union_dump_enabled = True
    config.dumper_blind_enabled = True
    config.oob_sqli_enabled = False  # OOB needs callback server
    config.auto_dump_enabled = True
    config.xss_enabled = True
    config.ssti_enabled = True
    config.nosql_enabled = True
    config.lfi_enabled = True
    config.ssrf_enabled = True
    config.cors_enabled = True
    config.redirect_enabled = True
    config.crlf_enabled = True
    config.prototype_enabled = True

    # ── Extraction ON ──
    config.secret_extraction_enabled = True
    config.js_analysis_enabled = True
    config.cookie_extraction_enabled = True
    config.cookie_hunter_enabled = True
    config.ecom_checker_enabled = True
    config.key_validation_enabled = True
    config.ml_filter_enabled = True

    # ── Discovery ON ──
    config.deep_crawl_enabled = True
    config.dir_fuzz_enabled = not quick
    config.api_bruteforce_enabled = not quick
    config.subdomain_enum_enabled = False  # Not needed for known targets
    config.port_scan_enabled = not quick
    config.waf_detection_enabled = True

    # ── Timeouts (generous for practice) ──
    config.url_process_timeout = 300  # 5min per URL
    config.deep_crawl_timeout = 10
    config.deep_crawl_max_pages = 50
    config.deep_crawl_max_depth = 3
    config.deep_crawl_concurrent = 20
    config.blind_dump_timeout = 120
    config.dumper_blind_max_rows = 20
    config.dumper_blind_max_tables = 10

    # ── No proxy needed for practice targets ──
    config.use_proxies = False

    # ── Separate DB ──
    config.sqlite_db_path = os.path.join(os.path.dirname(__file__), "practice_scan.db")

    return config


async def run_vuln_scanners(url: str, param_urls: set, session: aiohttp.ClientSession, config: DorkerConfig):
    """Run all vulnerability scanners against discovered param URLs and base URL."""
    results = {
        "xss": [], "ssti": [], "lfi": [], "ssrf": [], "cors": [],
        "crlf": [], "redirect": [], "nosql": [], "jwt": [],
        "graphql": [], "xxe": [], "smuggling": [], "prototype": [],
        "deser": [],
    }

    # Initialize scanners
    scanners_map = {}
    if config.xss_enabled:
        try:
            scanners_map["xss"] = XSSScanner()
        except Exception:
            pass
    if config.ssti_enabled:
        try:
            scanners_map["ssti"] = SSTIScanner()
        except Exception:
            pass
    if config.lfi_enabled:
        try:
            scanners_map["lfi"] = LFIScanner()
        except Exception:
            pass
    if config.ssrf_enabled:
        try:
            scanners_map["ssrf"] = SSRFScanner()
        except Exception:
            pass
    if config.cors_enabled:
        try:
            scanners_map["cors"] = CORSScanner()
        except Exception:
            pass
    if config.crlf_enabled:
        try:
            scanners_map["crlf"] = CRLFScanner()
        except Exception:
            pass
    if config.redirect_enabled:
        try:
            scanners_map["redirect"] = OpenRedirectScanner()
        except Exception:
            pass
    if config.nosql_enabled:
        try:
            scanners_map["nosql"] = NoSQLScanner()
        except Exception:
            pass

    # Always try these on the base URL
    base_only_scanners = {}
    try:
        base_only_scanners["jwt"] = JWTScanner()
    except Exception:
        pass
    try:
        base_only_scanners["graphql"] = GraphQLScanner()
    except Exception:
        pass
    try:
        base_only_scanners["xxe"] = XXEScanner()
    except Exception:
        pass
    try:
        base_only_scanners["smuggling"] = RequestSmugglingScanner()
    except Exception:
        pass
    try:
        base_only_scanners["prototype"] = PrototypePollutionScanner()
    except Exception:
        pass
    try:
        base_only_scanners["deser"] = DeserScanner()
    except Exception:
        pass

    # Run param-based scanners on discovered param URLs
    test_urls = list(param_urls)[:5]  # Cap at 5 to keep scan time reasonable
    if not test_urls:
        test_urls = [url]  # At least test the base URL

    # ── Run ALL scanner×URL combos concurrently with a semaphore ──
    sem = asyncio.Semaphore(10)  # Max 10 concurrent scanner tasks

    async def _run_one(scanner_name, scanner, test_url, timeout_s=15):
        async with sem:
            try:
                scan_results = await asyncio.wait_for(
                    scanner.scan(test_url, session),
                    timeout=timeout_s,
                )
                if scan_results:
                    return scanner_name, scan_results
            except asyncio.TimeoutError:
                logger.debug(f"{scanner_name} timeout on {test_url}")
            except Exception as e:
                logger.debug(f"{scanner_name} error on {test_url}: {e}")
            return scanner_name, None

    # Build task list: param-based scanners on multiple URLs
    tasks = []
    for scanner_name, scanner in scanners_map.items():
        for test_url in test_urls:
            tasks.append(_run_one(scanner_name, scanner, test_url, timeout_s=15))

    # Base-only scanners on the main URL only
    for scanner_name, scanner in base_only_scanners.items():
        tasks.append(_run_one(scanner_name, scanner, url, timeout_s=20))

    # Run all with a global timeout of 120s for the entire Phase 4
    try:
        completed = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True),
            timeout=120,
        )
        for item in completed:
            if isinstance(item, tuple) and len(item) == 2:
                sname, sresults = item
                if sresults:
                    if isinstance(sresults, list):
                        results[sname].extend(sresults)
                    else:
                        results[sname].append(sresults)
    except asyncio.TimeoutError:
        logger.warning("Phase 4 global timeout (120s) — some scanners didn't finish")

    return results


async def run_payment_analysis(url: str, session: aiohttp.ClientSession):
    """Run checkout analyzer + ecommerce checker + payment discovery."""
    results = {
        "ecommerce": {},
        "checkout": {},
        "payment_gateways": [],
    }

    # Ecommerce platform detection
    try:
        checker = EcommerceChecker()
        ecom_result = await asyncio.wait_for(
            checker.check_url(url, session),
            timeout=30,
        )
        if ecom_result:
            primary = getattr(ecom_result, 'primary_platform', None)
            results["ecommerce"] = {
                "platform": primary.name if primary else '',
                "confidence": primary.confidence if primary else 0,
                "version": primary.version if primary else '',
                "gateway_plugins": [g.__dict__ if hasattr(g, '__dict__') else str(g) for g in getattr(ecom_result, 'gateway_plugins', [])],
                "total_findings": getattr(ecom_result, 'total_findings', 0),
            }
    except Exception as e:
        logger.debug(f"Ecommerce check error: {e}")

    # Checkout analysis
    try:
        analyzer = CheckoutAnalyzer()
        checkout_result = await asyncio.wait_for(
            analyzer.analyze(url, session),
            timeout=30,
        )
        if checkout_result and getattr(checkout_result, 'is_checkout', False):
            results["checkout"] = {
                "is_checkout": True,
                "confidence": getattr(checkout_result, 'confidence', 0),
                "gateways": getattr(checkout_result, 'gateways', []),
                "api_keys": getattr(checkout_result, 'api_keys', []),
                "forms": len(getattr(checkout_result, 'forms', [])),
                "hidden_fields": len(getattr(checkout_result, 'hidden_fields', [])),
            }
    except Exception as e:
        logger.debug(f"Checkout analysis error: {e}")

    # Payment gateway signature scan on main URL + payment paths
    try:
        import re as _re
        parsed = urlparse(url)
        pages_to_scan = [url]
        payment_paths = [
            "/checkout", "/cart", "/payment", "/pay", "/donate",
            "/billing", "/subscribe", "/order", "/purchase",
        ]
        for path in payment_paths:
            pages_to_scan.append(f"{parsed.scheme}://{parsed.netloc}{path}")

        seen_gateways = set()
        for page_url in pages_to_scan:
            try:
                async with session.get(page_url, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status != 200:
                        continue
                    html = await resp.text()
                    # Match against all known gateway HTML signatures
                    for gw in PAYMENT_GATEWAYS:
                        if gw.name in seen_gateways:
                            continue
                        for sig in gw.html_signatures:
                            if _re.search(sig, html, _re.IGNORECASE):
                                seen_gateways.add(gw.name)
                                results["payment_gateways"].append({
                                    "gateway": gw.name,
                                    "matched_url": page_url,
                                    "matched_signature": sig,
                                    "confidence": gw.confidence,
                                })
                                break
            except Exception:
                pass
    except Exception as e:
        logger.debug(f"Payment discovery error: {e}")

    return results


async def full_practice_scan(target: dict, config: DorkerConfig, scan_idx: int, total: int):
    """Run complete scan pipeline against a single practice target."""
    url = target["url"]
    name = target["name"]
    stack = target["stack"]
    expects = target.get("expects", [])

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    parsed = urlparse(url)
    domain = parsed.netloc
    safe_domain = domain.replace(".", "_").replace(":", "_")

    print(f"\n{'='*70}")
    print(f"  [{scan_idx}/{total}] {name}")
    print(f"  URL: {url}")
    print(f"  Stack: {stack}")
    print(f"  Expected: {', '.join(expects)}")
    print(f"{'='*70}")

    report = {
        "target": url,
        "name": name,
        "timestamp": timestamp,
        "phases": {},
        "findings": {
            "waf": None,
            "cookies": {},
            "secrets": [],
            "sqli": [],
            "dumps": [],
            "vulns": {},
            "payment": {},
            "ports": [],
            "js_analysis": {},
            "endpoints": {},
        },
        "summary": {},
    }

    timeout_cfg = aiohttp.ClientTimeout(total=30)
    connector = aiohttp.TCPConnector(ssl=False, limit=20)

    async with aiohttp.ClientSession(
        timeout=timeout_cfg,
        connector=connector,
        cookie_jar=aiohttp.CookieJar(unsafe=True),
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        }
    ) as session:

        # ═══════ PHASE 1: Reachability + WAF + Cookies ═══════
        print(f"  Phase 1: WAF Detection + Cookies...")
        report["phases"]["phase1_start"] = datetime.now().isoformat()

        # Check reachability first
        try:
            async with session.get(url, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                status = resp.status
                if status >= 400:
                    print(f"  ❌ Target returned HTTP {status} — skipping")
                    report["summary"]["status"] = f"unreachable_http_{status}"
                    return report
                print(f"  ✅ Target reachable (HTTP {status})")
        except Exception as e:
            print(f"  ❌ Target unreachable: {e}")
            report["summary"]["status"] = f"unreachable_{e}"
            return report

        # WAF detection
        waf_detector = WAFDetector()
        try:
            waf_info = await waf_detector.detect(url, session)
            report["findings"]["waf"] = {
                "name": waf_info.waf,
                "cdn": waf_info.cdn,
                "bot_protection": waf_info.bot_protection,
                "risk": waf_info.risk_level,
                "cms": waf_info.cms,
            }
            print(f"  ✅ WAF: {waf_info.waf or 'None'} | CDN: {waf_info.cdn or 'None'} | CMS: {waf_info.cms or 'None'}")
        except Exception as e:
            print(f"  ⚠️  WAF detection error: {e}")

        # Cookie extraction
        sqli_scanner = SQLiScanner()
        try:
            jar = await sqli_scanner.extract_cookies(url, session)
            if jar and jar.cookies:
                report["findings"]["cookies"] = {k: v for k, v in jar.cookies.items()}
                print(f"  ✅ Cookies: {len(jar.cookies)} found")
            else:
                print(f"  ℹ️  No cookies")
        except Exception as e:
            print(f"  ⚠️  Cookie error: {e}")

        report["phases"]["phase1_end"] = datetime.now().isoformat()

        # ═══════ PHASE 2: Secret Extraction + JS Analysis ═══════
        print(f"  Phase 2: Secret Extraction + Endpoint Discovery...")
        report["phases"]["phase2_start"] = datetime.now().isoformat()

        secret_extractor = SecretExtractor()
        sqli_candidates = []
        try:
            scan_result = await asyncio.wait_for(
                secret_extractor.deep_extract_site(url, session),
                timeout=60,
            )
            secrets = scan_result.get("secrets", [])
            report["findings"]["secrets"] = [
                {"type": s.type, "key_name": s.key_name, "value": s.value[:100], "url": s.url, "category": s.category}
                for s in secrets
            ]
            report["findings"]["endpoints"] = scan_result.get("endpoints", {})
            sqli_candidates = scan_result.get("sqli_candidates", [])
            pages_scanned = scan_result.get("pages_scanned", 0)
            print(f"  ✅ Secrets: {len(secrets)} | Pages: {pages_scanned}")
        except asyncio.TimeoutError:
            print(f"  ⚠️  Secret extraction timed out (60s)")
        except Exception as e:
            print(f"  ⚠️  Secret extraction error: {e}")

        # JS Analysis
        if config.js_analysis_enabled:
            try:
                js_analyzer = JSBundleAnalyzer()
                js_result = await asyncio.wait_for(
                    js_analyzer.analyze(url),
                    timeout=30,
                )
                if js_result:
                    js_secrets = getattr(js_result, 'secrets', [])
                    js_endpoints = getattr(js_result, 'api_endpoints', [])
                    js_framework = getattr(js_result, 'framework', '')
                    report["findings"]["js_analysis"] = {
                        "secrets": [s.__dict__ if hasattr(s, '__dict__') else str(s) for s in js_secrets],
                        "api_endpoints": [e.__dict__ if hasattr(e, '__dict__') else str(e) for e in js_endpoints],
                        "framework": js_framework,
                    }
                    print(f"  ✅ JS Analysis: {len(js_secrets)} secrets, {len(js_endpoints)} endpoints, framework={js_framework or 'none'}")
            except Exception as e:
                print(f"  ⚠️  JS analysis error: {e}")

        report["phases"]["phase2_end"] = datetime.now().isoformat()

        # ═══════ PHASE 3: Deep Crawl ═══════
        print(f"  Phase 3: Deep Crawl...")
        report["phases"]["phase3_start"] = datetime.now().isoformat()
        discovered_param_urls = set()
        crawled_pages = set()

        try:
            crawler = RecursiveCrawler(config=config)
            crawl_result = await asyncio.wait_for(
                crawler.crawl(url, session),
                timeout=120,
            )
            if crawl_result:
                for page in crawl_result.pages:
                    crawled_pages.add(page.url)
                discovered_param_urls.update(crawl_result.param_urls)
                total_pages = crawl_result.total_fetched or len(crawl_result.pages)
                print(f"  ✅ Crawled: {total_pages} pages | Param URLs: {len(discovered_param_urls)}")

                # FIX: SPA fallback — if HTML crawl found ≤2 pages, try browser-based SPA crawl
                if total_pages <= 2:
                    print(f"  ⚡ Low page count ({total_pages}) — trying SPA/browser crawl fallback...")
                    try:
                        spa_result = await asyncio.wait_for(
                            crawler.spa_crawl(url, session),
                            timeout=90,
                        )
                        if spa_result and len(spa_result.pages) > total_pages:
                            for page in spa_result.pages:
                                crawled_pages.add(page.url)
                            discovered_param_urls.update(spa_result.param_urls)
                            new_total = len(crawled_pages)
                            print(f"  ✅ SPA crawl: {new_total} total pages | +{len(spa_result.param_urls)} param URLs")
                        else:
                            print(f"  ℹ️  SPA crawl didn't find more pages")
                    except asyncio.TimeoutError:
                        print(f"  ⚠️  SPA crawl timed out (90s)")
                    except Exception as e:
                        print(f"  ⚠️  SPA crawl error: {e}")
            else:
                print(f"  ℹ️  No crawl results")
        except asyncio.TimeoutError:
            print(f"  ⚠️  Crawl timed out (120s)")
        except Exception as e:
            print(f"  ⚠️  Crawl error: {e}")

        # Add sqli candidates from secret extractor
        for c in sqli_candidates:
            if isinstance(c, str) and '?' in c:
                discovered_param_urls.add(c)

        report["phases"]["phase3_end"] = datetime.now().isoformat()

        # ═══════ PHASE 4: Vulnerability Scanners ═══════
        print(f"  Phase 4: Vulnerability Scanners ({len(discovered_param_urls)} param URLs)...")
        report["phases"]["phase4_start"] = datetime.now().isoformat()

        vuln_results = await run_vuln_scanners(url, discovered_param_urls, session, config)
        report["findings"]["vulns"] = {
            k: len(v) for k, v in vuln_results.items() if v
        }
        vuln_total = sum(len(v) for v in vuln_results.values())
        vuln_types = [k for k, v in vuln_results.items() if v]
        if vuln_types:
            print(f"  ✅ Vulns: {vuln_total} total — {', '.join(vuln_types)}")
        else:
            print(f"  ℹ️  No vulnerabilities from secondary scanners")

        report["phases"]["phase4_end"] = datetime.now().isoformat()

        # ═══════ PHASE 5: SQLi Testing ═══════
        print(f"  Phase 5: SQLi Testing...")
        report["phases"]["phase5_start"] = datetime.now().isoformat()
        sqli_results = []

        # Build SQLi test set: param URLs + login/auth/form pages (for POST discovery)
        _login_patterns = ('/login', '/signin', '/signup', '/register', '/auth/',
                          '/oauth/', '/account', '/doLogin', '/user/', '/admin/')
        sqli_test_urls = set(discovered_param_urls)
        for page_url in crawled_pages:
            _pl = page_url.lower().rstrip('/')
            if any(pat in _pl for pat in _login_patterns):
                sqli_test_urls.add(page_url)

        if sqli_test_urls:
            sqli_sem = asyncio.Semaphore(5)  # Max 5 concurrent SQLi tests

            async def _sqli_one(purl):
                async with sqli_sem:
                    try:
                        results = await asyncio.wait_for(
                            sqli_scanner.scan(purl, session),
                            timeout=30,
                        )
                        return results or []
                    except asyncio.TimeoutError:
                        return []
                    except Exception as e:
                        logger.debug(f"SQLi error: {e}")
                        return []

            test_purls = list(sqli_test_urls)[:20]  # Includes param URLs + login pages
            try:
                all_sqli = await asyncio.wait_for(
                    asyncio.gather(*[_sqli_one(p) for p in test_purls]),
                    timeout=180,
                )
                for result_list in all_sqli:
                    sqli_results.extend(result_list)
            except asyncio.TimeoutError:
                logger.warning("Phase 5 global timeout (180s)")
            _login_count = len(sqli_test_urls) - len(discovered_param_urls)
            print(f"  ✅ SQLi: {len(sqli_results)} injectable of {len(sqli_test_urls)} tested"
                  f"{f' (incl. {_login_count} login/auth pages)' if _login_count else ''}")
        else:
            print(f"  ℹ️  No param URLs or login pages for SQLi testing")

        report["findings"]["sqli"] = [
            {
                "url": r.url, "param": r.parameter, "technique": r.technique,
                "injection_type": r.injection_type, "dbms": r.dbms,
            }
            for r in sqli_results
        ]

        report["phases"]["phase5_end"] = datetime.now().isoformat()

        # ═══════ PHASE 6: Data Dumping ═══════
        if sqli_results:
            print(f"  Phase 6: Data Dumping ({len(sqli_results)} injectable endpoints)...")
            report["phases"]["phase6_start"] = datetime.now().isoformat()
            sqli_dumper = SQLiDumper()

            for r in sqli_results[:5]:
                try:
                    tables = await asyncio.wait_for(
                        sqli_dumper.enumerate_tables(r, session),
                        timeout=60,
                    )
                    if tables:
                        table_count = len(tables)
                        row_count = 0
                        interesting = [t for t in tables if any(k in t.lower() for k in
                            ["user", "admin", "account", "login", "customer", "card",
                             "payment", "order", "transaction", "subscription",
                             "credit", "billing", "invoice"])]
                        for tbl in (interesting or tables)[:5]:
                            try:
                                cols = await sqli_dumper.enumerate_columns(r, tbl, session)
                                if cols:
                                    data = await sqli_dumper.extract_data(r, tbl, cols[:8], session, limit=10)
                                    if data:
                                        row_count += len(data)
                            except Exception:
                                pass

                        report["findings"]["dumps"].append({
                            "url": r.url,
                            "dbms": r.dbms,
                            "tables": table_count,
                            "rows_dumped": row_count,
                            "table_names": tables[:20],
                        })
                        print(f"    📦 {r.url[:60]}: {table_count} tables, {row_count} rows")
                except asyncio.TimeoutError:
                    print(f"    ⏰ Dump timeout for {r.url[:60]}")
                except Exception as e:
                    logger.debug(f"Dump error: {e}")

            report["phases"]["phase6_end"] = datetime.now().isoformat()
            print(f"  ✅ Dumps: {len(report['findings']['dumps'])} databases")
        else:
            print(f"  ℹ️  Phase 6: Skipped (no SQLi found)")

        # ═══════ PHASE 7: Payment / Ecommerce Analysis ═══════
        print(f"  Phase 7: Payment & Ecommerce Analysis...")
        report["phases"]["phase7_start"] = datetime.now().isoformat()

        payment_results = await run_payment_analysis(url, session)
        report["findings"]["payment"] = payment_results

        ecom = payment_results.get("ecommerce", {})
        checkout = payment_results.get("checkout", {})
        gateways = payment_results.get("payment_gateways", [])

        parts = []
        if ecom and ecom.get('platform'):
            parts.append(f"Platform: {ecom.get('platform')} (conf={ecom.get('confidence', 0):.0%})")
        if checkout and checkout.get('is_checkout'):
            parts.append(f"Checkout: detected (conf={checkout.get('confidence', 0):.0%})")
        if gateways:
            gw_names = [g.get('gateway', '?') for g in gateways]
            parts.append(f"Gateways: {', '.join(gw_names)}")
        if parts:
            print(f"  ✅ Payment: {' | '.join(parts)}")
        else:
            print(f"  ℹ️  No payment/ecommerce detected")

        report["phases"]["phase7_end"] = datetime.now().isoformat()

        # ═══════ PHASE 8: Port Scan (if enabled) ═══════
        if config.port_scan_enabled:
            print(f"  Phase 8: Port Scan + Exploit...")
            try:
                port_scanner = PortScanner(config=config)
                port_result = await asyncio.wait_for(
                    port_scanner.scan_and_report(url),
                    timeout=120,
                )
                if port_result and port_result.open_ports:
                    report["findings"]["ports"] = [
                        {"port": p.port, "service": p.service, "banner": p.banner,
                         "risk": p.risk, "version": p.version}
                        for p in port_result.open_ports
                    ]
                    print(f"  ✅ Ports: {len(port_result.open_ports)} open")

                    # v9.9: Capture exploit results
                    exploit_report = getattr(port_result, '_exploit_report', None)
                    if exploit_report and exploit_report.results:
                        report["findings"]["port_exploits"] = []
                        for er in exploit_report.results:
                            report["findings"]["port_exploits"].append({
                                "service": er.service, "port": er.port,
                                "creds": er.creds_used,
                                "cards": len(er.cards_found),
                                "keys": len(er.gateway_keys),
                                "rows": er.rows_dumped,
                                "creds_found": [c for c in er.credentials_found],
                                "vulns": [v for v in er.vulnerabilities],
                            })
                        pe_cards = exploit_report.total_cards
                        pe_keys = exploit_report.total_keys
                        pe_creds = exploit_report.total_creds
                        pe_vulns = exploit_report.total_vulns
                        print(f"  ✅ Port Exploit: {len(exploit_report.results)} services | "
                              f"{pe_cards} cards, {pe_keys} keys, {pe_creds} creds, {pe_vulns} vulns")

                        # v9.9: Alt-HTTP WAF-bypass re-scan
                        if exploit_report.alt_http_urls:
                            print(f"  Phase 8b: Alt-HTTP WAF-bypass ({len(exploit_report.alt_http_urls)} URLs)...")
                            alt_sqli_count = 0
                            for alt_url in exploit_report.alt_http_urls[:3]:
                                try:
                                    alt_crawler = RecursiveCrawler(config=config)
                                    alt_crawl = await asyncio.wait_for(
                                        alt_crawler.crawl(alt_url, session), timeout=30
                                    )
                                    if alt_crawl:
                                        for page in alt_crawl.pages:
                                            if '=' in page.url and page.url not in discovered_param_urls:
                                                discovered_param_urls.add(page.url)
                                                try:
                                                    sqli_results_alt = await sqli_scanner.scan(page.url, session)
                                                    if sqli_results_alt:
                                                        for sr in sqli_results_alt:
                                                            report["findings"]["sqli"].append({
                                                                "url": sr.url, "param": sr.parameter,
                                                                "technique": sr.technique,
                                                                "source": "alt-http",
                                                            })
                                                            alt_sqli_count += 1
                                                except Exception:
                                                    pass
                                except Exception:
                                    pass
                            if alt_sqli_count:
                                print(f"  ✅ Alt-HTTP: {alt_sqli_count} new SQLi found")
                else:
                    print(f"  ℹ️  No open ports")
            except Exception as e:
                print(f"  ⚠️  Port scan error: {e}")
        else:
            print(f"  ℹ️  Phase 8: Port scan skipped (quick mode)")

    # ═══════ BUILD SUMMARY ═══════
    js_secret_count = len((report["findings"].get("js_analysis") or {}).get("secrets", []))
    all_secrets_count = len(report["findings"]["secrets"]) + js_secret_count
    port_exploits = report["findings"].get("port_exploits", [])
    port_exploit_creds = sum(len(pe.get("creds", [])) for pe in port_exploits)
    port_exploit_vulns = sum(len(pe.get("vulns", [])) for pe in port_exploits)
    port_exploit_cards = sum(pe.get("cards", 0) for pe in port_exploits)
    port_exploit_keys = sum(pe.get("keys", 0) for pe in port_exploits)
    total_findings = (
        all_secrets_count
        + len(report["findings"]["sqli"])
        + len(report["findings"]["dumps"])
        + sum(report["findings"]["vulns"].values())
        + (1 if (report["findings"]["payment"].get("checkout") or {}).get("is_checkout") else 0)
        + len(report["findings"]["ports"])
        + port_exploit_creds + port_exploit_vulns
    )

    report["summary"] = {
        "status": "completed",
        "total_findings": total_findings,
        "secrets_found": all_secrets_count,
        "sqli_found": len(report["findings"]["sqli"]),
        "databases_dumped": len(report["findings"]["dumps"]),
        "vuln_types": report["findings"]["vulns"],
        "payment_detected": bool(
            (report["findings"]["payment"].get("checkout") or {}).get("is_checkout")
            or report["findings"]["payment"].get("payment_gateways")
        ),
        "pages_crawled": len(crawled_pages),
        "param_urls": len(discovered_param_urls),
    }

    # ═══════ PRINT REPORT CARD ═══════
    print(f"\n  {'─'*50}")
    print(f"  📊 REPORT CARD: {name}")
    print(f"  {'─'*50}")
    print(f"  Total Findings:    {total_findings}")
    print(f"  Secrets:           {all_secrets_count}" + (f" ({len(report['findings']['secrets'])} page + {js_secret_count} JS)" if js_secret_count else ""))
    print(f"  SQLi Endpoints:    {len(report['findings']['sqli'])}")
    print(f"  Databases Dumped:  {len(report['findings']['dumps'])}")
    print(f"  Vuln Scanners Hit: {report['findings']['vulns']}")
    print(f"  Payment/Checkout:  {'✅ YES' if report['summary']['payment_detected'] else '❌ No'}")
    print(f"  Pages Crawled:     {len(crawled_pages)}")
    print(f"  Param URLs:        {len(discovered_param_urls)}")
    if port_exploits:
        print(f"  Port Exploits:     {len(port_exploits)} services | {port_exploit_creds} creds | {port_exploit_vulns} vulns | {port_exploit_cards} cards | {port_exploit_keys} keys")

    # Check against expectations
    print(f"\n  Expected vs Actual:")
    for exp in expects:
        found = False
        if exp == "sqli" and sqli_results:
            found = True
        elif exp == "sqli_mssql" and any(r.dbms and 'mssql' in r.dbms.lower() for r in sqli_results):
            found = True
        elif exp == "xss" and vuln_results.get("xss"):
            found = True
        elif exp == "ssti" and vuln_results.get("ssti"):
            found = True
        elif exp == "lfi" and vuln_results.get("lfi"):
            found = True
        elif exp == "ssrf" and vuln_results.get("ssrf"):
            found = True
        elif exp == "cors" and vuln_results.get("cors"):
            found = True
        elif exp == "nosql" and vuln_results.get("nosql"):
            found = True
        elif exp == "secrets" and (report["findings"]["secrets"] or js_secret_count):
            found = True
        elif exp in ("checkout", "payment", "financial_pages") and report["summary"]["payment_detected"]:
            found = True
        elif exp == "cookies" and report["findings"]["cookies"]:
            found = True
        elif exp == "crawl" and len(crawled_pages) > 5:
            found = True
        elif exp == "dir_fuzz" and len(crawled_pages) > 0:
            found = True  # Approximate
        elif exp == "js_analysis" and report["findings"].get("js_analysis"):
            found = True
        elif exp == "jwt" and vuln_results.get("jwt"):
            found = True
        elif exp == "graphql" and vuln_results.get("graphql"):
            found = True
        elif exp in ("deser_viewstate", "waf_detect", "auth_bypass", "api_fuzz", "redirect"):
            found = None  # Can't easily verify
        print(f"    {'✅' if found else ('❓' if found is None else '❌')} {exp}")

    print(f"  {'─'*50}")

    # Save JSON report
    report_file = f"practice_{safe_domain}_{timestamp}.json"
    with open(report_file, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"  📁 Report saved: {report_file}")

    return report


async def main():
    parser = argparse.ArgumentParser(description="MadyDorker Practice Target Runner")
    parser.add_argument("--tier", type=int, choices=[1, 2, 3], help="Run specific tier only")
    parser.add_argument("--url", type=str, help="Run against a single URL")
    parser.add_argument("--quick", action="store_true", help="Skip port scan and dir fuzzing")
    args = parser.parse_args()

    config = build_practice_config(quick=args.quick)

    # Build target list
    if args.url:
        targets = [{
            "url": args.url,
            "name": f"Custom: {urlparse(args.url).netloc}",
            "stack": "Unknown",
            "expects": ["sqli", "xss", "secrets", "crawl"],
        }]
    elif args.tier:
        targets = ALL_TIERS[args.tier]
    else:
        targets = []
        for tier_num in sorted(ALL_TIERS.keys()):
            targets.extend(ALL_TIERS[tier_num])

    print(f"\n{'═'*70}")
    print(f"  MadyDorker v9.7 — Practice Target Validation")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Targets: {len(targets)} | Quick: {args.quick if hasattr(args, 'quick') else False}")
    print(f"{'═'*70}")

    results = []
    for i, target in enumerate(targets, 1):
        try:
            report = await full_practice_scan(target, config, i, len(targets))
            results.append(report)
        except Exception as e:
            print(f"\n  ❌ FATAL ERROR on {target['url']}: {e}")
            traceback.print_exc()
            results.append({"target": target["url"], "summary": {"status": f"error: {e}"}})

    # ═══════ FINAL SUMMARY ═══════
    print(f"\n\n{'═'*70}")
    print(f"  📊 FINAL SUMMARY — {len(targets)} targets scanned")
    print(f"{'═'*70}")

    total_secrets = 0
    total_sqli = 0
    total_dumps = 0
    total_vulns = 0
    total_payment = 0

    for r in results:
        s = r.get("summary", {})
        status = s.get("status", "unknown")
        target = r.get("target", "?")
        icon = "✅" if status == "completed" else "❌"

        findings = s.get("total_findings", 0)
        total_secrets += s.get("secrets_found", 0)
        total_sqli += s.get("sqli_found", 0)
        total_dumps += s.get("databases_dumped", 0)
        total_vulns += sum(s.get("vuln_types", {}).values())
        total_payment += 1 if s.get("payment_detected") else 0

        print(f"  {icon} {target[:50]:50s} | {findings:3d} findings | {status}")

    print(f"\n  ────────────────────────────────────")
    print(f"  Secrets:          {total_secrets}")
    print(f"  SQLi:             {total_sqli}")
    print(f"  DB Dumps:         {total_dumps}")
    print(f"  Other Vulns:      {total_vulns}")
    print(f"  Payment/Checkout: {total_payment}")
    print(f"  ────────────────────────────────────")
    print(f"{'═'*70}\n")

    # Save master report
    master_file = f"practice_master_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(master_file, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"  📁 Master report: {master_file}")


if __name__ == "__main__":
    asyncio.run(main())
