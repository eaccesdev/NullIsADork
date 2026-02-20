#!/usr/bin/env python3
"""
MadyDorker v7.1 — Comprehensive Test Suite
Tests every module for import, instantiation, and basic functionality.
"""

import asyncio
import sys
import os
import time
import json
import traceback

# Make sure we're in the right directory
os.chdir(os.path.dirname(os.path.abspath(__file__)))

PASS = 0
FAIL = 0
WARN = 0
results = []


def log_pass(name, detail=""):
    global PASS
    PASS += 1
    msg = f"  ✅ {name}" + (f" — {detail}" if detail else "")
    print(msg)
    results.append(("PASS", name, detail))


def log_fail(name, detail=""):
    global FAIL
    FAIL += 1
    msg = f"  ❌ {name}" + (f" — {detail}" if detail else "")
    print(msg)
    results.append(("FAIL", name, detail))


def log_warn(name, detail=""):
    global WARN
    WARN += 1
    msg = f"  ⚠️  {name}" + (f" — {detail}" if detail else "")
    print(msg)
    results.append(("WARN", name, detail))


# ════════════════════════════════════════════════════
# TEST 1: Config
# ════════════════════════════════════════════════════
print("\n═══ TEST 1: config_v3.py ═══")
try:
    from config_v3 import DorkerConfig
    cfg = DorkerConfig()
    log_pass("Import & instantiate DorkerConfig")
    
    # Check new v3.10-v3.14 fields exist
    new_fields = [
        'port_scan_enabled', 'port_scan_timeout', 'port_scan_concurrent',
        'oob_sqli_enabled', 'oob_callback_host', 'oob_use_interactsh',
        'union_dump_enabled', 'union_dump_max_tables', 'union_dump_max_rows',
        'key_validation_enabled', 'key_validation_timeout', 'key_validation_concurrent',
        'ml_filter_enabled', 'ml_filter_threshold', 'ml_filter_auto_train',
    ]
    missing = [f for f in new_fields if not hasattr(cfg, f)]
    if missing:
        log_fail("v3.10-v3.14 config fields", f"Missing: {missing}")
    else:
        log_pass("v3.10-v3.14 config fields", f"All {len(new_fields)} present")
    
    # Verify defaults
    assert cfg.port_scan_enabled == True
    assert cfg.oob_sqli_enabled == True  # v9.5: matches actual default in config_v3.py
    assert cfg.union_dump_enabled == True
    assert cfg.key_validation_enabled == True
    assert cfg.ml_filter_enabled == True
    assert cfg.ml_filter_threshold == 0.5
    log_pass("Config defaults correct")
except Exception as e:
    log_fail("config_v3", str(e))


# ════════════════════════════════════════════════════
# TEST 2: Persistence
# ════════════════════════════════════════════════════
print("\n═══ TEST 2: persistence.py ═══")
try:
    from persistence import DorkerDB
    
    # Use temp DB
    test_db_path = "/tmp/test_dorker_v314.db"
    if os.path.exists(test_db_path):
        os.remove(test_db_path)
    
    db = DorkerDB(test_db_path)
    log_pass("DorkerDB init", f"created {test_db_path}")
    
    # Test new tables exist
    conn = db._get_conn()
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    
    for tbl in ["port_scans", "oob_results", "key_validations"]:
        if tbl in tables:
            log_pass(f"Table '{tbl}' exists")
        else:
            log_fail(f"Table '{tbl}' missing")
    
    # Test insert methods
    db.add_port_scan("http://test.com", "test.com", "1.2.3.4", 80, "http", "Apache", "2.4", "medium", "Web server")
    scans = db.get_port_scans("test.com")
    if len(scans) == 1 and scans[0]["port"] == 80:
        log_pass("add_port_scan + get_port_scans")
    else:
        log_fail("add_port_scan", f"Got {len(scans)} rows")
    
    db.add_oob_result({
        "url": "http://test.com?id=1",
        "parameter": "id",
        "dbms": "mysql",
        "channel": "dns",
        "extraction": {"version": "5.7"},
        "callbacks": 3,
        "payloads_sent": 5,
    })
    log_pass("add_oob_result")
    
    db.add_key_validation({
        "key_type": "stripe_secret",
        "key_hash": "abc123hash",
        "is_live": True,
        "confidence": 0.95,
        "risk_level": "critical",
        "account_info": "{}",
        "permissions": "[]",
        "source_url": "http://test.com/config.js",
    })
    keys = db.get_live_keys()
    if len(keys) == 1 and keys[0]["key_type"] == "stripe_secret":
        log_pass("add_key_validation + get_live_keys")
    else:
        log_fail("add_key_validation", f"Got {len(keys)} rows")
    
    # Cleanup
    os.remove(test_db_path)
    
except Exception as e:
    log_fail("persistence", f"{e}\n{traceback.format_exc()}")


# ════════════════════════════════════════════════════
# TEST 3: Dork Generator
# ════════════════════════════════════════════════════
print("\n═══ TEST 3: dork_generator.py ═══")
try:
    from dork_generator import DorkGenerator
    gen = DorkGenerator("params")
    dorks = gen.generate_all(max_total=50)
    if len(dorks) >= 10:
        log_pass("DorkGenerator", f"Generated {len(dorks)} dorks")
        log_pass("Sample dork", dorks[0][:80])
    else:
        log_fail("DorkGenerator", f"Only {len(dorks)} dorks")
except Exception as e:
    log_fail("dork_generator", str(e))


# ════════════════════════════════════════════════════
# TEST 4: WAF Detector
# ════════════════════════════════════════════════════
print("\n═══ TEST 4: waf_detector.py ═══")
try:
    from waf_detector import WAFDetector, ProtectionInfo
    waf = WAFDetector()
    log_pass("WAFDetector instantiated")
    # Actual detection requires aiohttp session — tested in E2E
except Exception as e:
    log_fail("waf_detector", str(e))


# ════════════════════════════════════════════════════
# TEST 5: SQLi Scanner
# ════════════════════════════════════════════════════
print("\n═══ TEST 5: sqli_scanner.py ═══")
try:
    from sqli_scanner import SQLiScanner, SQLiResult
    scanner = SQLiScanner()
    log_pass("SQLiScanner instantiated")
except Exception as e:
    log_fail("sqli_scanner", str(e))


# ════════════════════════════════════════════════════
# TEST 6: SQLi Dumper
# ════════════════════════════════════════════════════
print("\n═══ TEST 6: sqli_dumper.py ═══")
try:
    from sqli_dumper import SQLiDumper, DumpedData
    dumper = SQLiDumper(scanner=SQLiScanner())
    log_pass("SQLiDumper instantiated")
except Exception as e:
    log_fail("sqli_dumper", str(e))


# ════════════════════════════════════════════════════
# TEST 7: Blind Dumper
# ════════════════════════════════════════════════════
print("\n═══ TEST 7: blind_dumper.py ═══")
try:
    from blind_dumper import BlindDumper
    log_pass("BlindDumper imported")
except Exception as e:
    log_fail("blind_dumper", str(e))


# ════════════════════════════════════════════════════
# TEST 8: Secret Extractor
# ════════════════════════════════════════════════════
print("\n═══ TEST 8: secret_extractor.py ═══")
try:
    from secret_extractor import SecretExtractor, ExtractedSecret
    se = SecretExtractor()
    
    # Test pattern matching with a known key format
    test_html = '''
    <script>
    var stripe_key = "sk_live_REDACTED_TEST_KEY_000000";
    var aws = "AKIAIOSFODNN7EXAMPLE";
    </script>
    '''
    secrets = se.extract_from_text(test_html, "http://test.com")
    if secrets and len(secrets) >= 1:
        log_pass("SecretExtractor patterns", f"Found {len(secrets)} secrets in test HTML")
    else:
        log_warn("SecretExtractor patterns", "No secrets matched test HTML (may need different patterns)")
except Exception as e:
    log_fail("secret_extractor", str(e))


# ════════════════════════════════════════════════════
# TEST 9: Reporter
# ════════════════════════════════════════════════════
print("\n═══ TEST 9: reporter.py ═══")
try:
    from reporter import TelegramReporter
    reporter = TelegramReporter(bot_token="test", chat_id="test")
    log_pass("TelegramReporter instantiated")
except Exception as e:
    log_fail("reporter", str(e))


# ════════════════════════════════════════════════════
# TEST 10: Captcha Solver
# ════════════════════════════════════════════════════
print("\n═══ TEST 10: captcha_solver.py ═══")
try:
    from captcha_solver import CaptchaSolver, SitekeyExtractor
    solver = CaptchaSolver(nopecha_key="test")
    log_pass("CaptchaSolver instantiated")
except Exception as e:
    log_fail("captcha_solver", str(e))


# ════════════════════════════════════════════════════
# TEST 11: Proxy Manager
# ════════════════════════════════════════════════════
print("\n═══ TEST 11: proxy_manager.py ═══")
try:
    from proxy_manager import ProxyManager
    pm = ProxyManager(proxy_files=[
        "/home/null/Desktop/GooglePicsToMoveToPRoton/proxies.csv",
        "/home/null/Desktop/1000Proxies.csv",
    ])
    total = len(pm.proxies) if hasattr(pm, 'proxies') else pm.total_proxies if hasattr(pm, 'total_proxies') else "?"
    log_pass("ProxyManager instantiated", f"{total} proxies loaded")
except Exception as e:
    log_fail("proxy_manager", str(e))


# ════════════════════════════════════════════════════
# TEST 12: Browser Engine
# ════════════════════════════════════════════════════
print("\n═══ TEST 12: browser_engine.py ═══")
try:
    from browser_engine import BrowserManager, _HAS_PLAYWRIGHT
    if _HAS_PLAYWRIGHT:
        bm = BrowserManager()
        log_pass("BrowserManager instantiated", "Playwright available")
    else:
        log_warn("BrowserManager", "Playwright not installed")
except Exception as e:
    log_fail("browser_engine", str(e))


# ════════════════════════════════════════════════════
# TEST 13: Cookie Hunter
# ════════════════════════════════════════════════════
print("\n═══ TEST 13: cookie_hunter.py ═══")
try:
    from cookie_hunter import CookieHunter
    log_pass("CookieHunter imported")
except Exception as e:
    log_fail("cookie_hunter", str(e))


# ════════════════════════════════════════════════════
# TEST 14: Ecommerce Checker
# ════════════════════════════════════════════════════
print("\n═══ TEST 14: ecommerce_checker.py ═══")
try:
    from ecommerce_checker import EcommerceChecker
    log_pass("EcommerceChecker imported")
except Exception as e:
    log_fail("ecommerce_checker", str(e))


# ════════════════════════════════════════════════════
# TEST 15: Recursive Crawler
# ════════════════════════════════════════════════════
print("\n═══ TEST 15: recursive_crawler.py ═══")
try:
    from recursive_crawler import RecursiveCrawler, CrawlPage, CrawlResult, generate_seed_urls
    seeds = generate_seed_urls("https://example.com")
    if seeds:
        log_pass("RecursiveCrawler + generate_seed_urls", f"{len(seeds)} seed URLs")
    else:
        log_pass("RecursiveCrawler imported")
except Exception as e:
    log_fail("recursive_crawler", str(e))


# ════════════════════════════════════════════════════
# TEST 16: Port Scanner (v3.10)
# ════════════════════════════════════════════════════
print("\n═══ TEST 16: port_scanner.py (v3.10) ═══")
try:
    from port_scanner import PortScanner, PortScanResult, OpenPort
    # Test dataclass
    op = OpenPort(port=80, service="http", banner="Apache/2.4", version="2.4", risk="medium")
    assert op.port == 80
    assert op.service == "http"
    log_pass("OpenPort dataclass")
    
    pr = PortScanResult(
        domain="test.com", ip="1.2.3.4",
        open_ports=[op], total_scanned=31, elapsed=1.5, error=None,
    )
    assert len(pr.open_ports) == 1
    log_pass("PortScanResult dataclass")
    
    ps = PortScanner(config=cfg)
    log_pass("PortScanner instantiated")
    
    # Quick functional test: scan localhost
    async def _test_port_scan():
        result = await ps.scan("http://127.0.0.1", ports=[22, 80, 443])
        return result
    
    r = asyncio.run(_test_port_scan())
    log_pass("PortScanner.scan() executed", f"{len(r.open_ports)} open on localhost, scanned {r.total_scanned} ports in {r.elapsed:.1f}s")
    
    stats = ps.get_stats_text()
    if "<b>" in stats:
        log_pass("PortScanner.get_stats_text()", "HTML formatted")
    else:
        log_warn("get_stats_text", "No HTML tags")
    
except Exception as e:
    log_fail("port_scanner", f"{e}\n{traceback.format_exc()}")


# ════════════════════════════════════════════════════
# TEST 17: OOB SQLi (v3.11)
# ════════════════════════════════════════════════════
print("\n═══ TEST 17: oob_sqli.py (v3.11) ═══")
try:
    from oob_sqli import OOBInjector, OOBResult, OOBCallback, OOBCallbackServer, InteractShClient
    
    # Test dataclasses
    cb = OOBCallback(timestamp=time.time(), token="test123", data="5.7.38", source_ip="1.2.3.4", channel="http")
    assert cb.token == "test123"
    log_pass("OOBCallback dataclass")
    
    oob_r = OOBResult(
        url="http://test.com?id=1", parameter="id", vulnerable=True,
        dbms="mysql", channel="dns", extraction={"version": "5.7"},
        callbacks_received=2, payloads_sent=4, error=None,
    )
    assert oob_r.vulnerable == True
    log_pass("OOBResult dataclass")
    
    # Test payload templates exist
    from oob_sqli import DETECT_PAYLOADS, DATA_EXPRS
    dbms_list = list(DETECT_PAYLOADS.keys())
    if len(dbms_list) >= 4:
        log_pass("DETECT_PAYLOADS", f"{len(dbms_list)} DBMS: {dbms_list}")
    else:
        log_fail("DETECT_PAYLOADS", f"Only {len(dbms_list)} DBMS")
    
    data_items = list(DATA_EXPRS.keys())
    log_pass("DATA_EXPRS", f"{len(data_items)} DBMS extraction templates")
    
    # OOBInjector instantiation (disabled in config, so test with override)
    cfg_oob = DorkerConfig()
    cfg_oob.oob_sqli_enabled = True
    cfg_oob.oob_use_interactsh = True
    injector = OOBInjector(config=cfg_oob)
    log_pass("OOBInjector instantiated")
    
    stats = injector.get_stats_text()
    if "<b>" in stats:
        log_pass("OOBInjector.get_stats_text()")
    
except Exception as e:
    log_fail("oob_sqli", f"{e}\n{traceback.format_exc()}")


# ════════════════════════════════════════════════════
# TEST 18: Union Dumper (v3.12)
# ════════════════════════════════════════════════════
print("\n═══ TEST 18: union_dumper.py (v3.12) ═══")
try:
    from union_dumper import MultiUnionDumper, UnionDumpResult, UnionProfile
    from union_dumper import VERSION_QUERIES, TABLE_ENUM, COLUMN_ENUM, DATA_CONCAT, DBMS_ERRORS
    
    # Test dataclasses
    profile = UnionProfile(
        url="http://test.com?id=1", parameter="id", dbms="mysql",
        column_count=5, injectable_columns=[2, 3], comment="-- -",
        string_col=2, prefix="", suffix="", is_numeric=True,
    )
    assert profile.column_count == 5
    log_pass("UnionProfile dataclass")
    
    dr = UnionDumpResult(
        url="http://test.com", dbms="mysql", version="5.7.38",
        current_user="root@localhost", current_db="testdb", hostname="db-server",
        tables={"users": ["id", "name", "email"]}, data={"users": [["1", "admin", "a@b.com"]]},
        rows_extracted=1, requests_made=15, elapsed=3.2, error=None,
    )
    assert dr.total_tables == 1
    assert dr.total_columns == 3
    log_pass("UnionDumpResult dataclass + properties")
    
    # Check DBMS coverage
    for name, mapping in [("VERSION_QUERIES", VERSION_QUERIES), ("TABLE_ENUM", TABLE_ENUM),
                           ("COLUMN_ENUM", COLUMN_ENUM), ("DATA_CONCAT", DATA_CONCAT)]:
        dbms_keys = list(mapping.keys())
        if len(dbms_keys) >= 4:
            log_pass(f"{name}", f"{len(dbms_keys)} DBMS: {dbms_keys}")
        else:
            log_fail(f"{name}", f"Only {len(dbms_keys)} DBMS")
    
    # DBMS fingerprinting patterns
    error_dbms_count = len(DBMS_ERRORS)
    log_pass("DBMS_ERRORS", f"{error_dbms_count} DBMS fingerprint pattern sets")
    
    # Instantiation
    dumper = MultiUnionDumper(config=cfg, scanner=SQLiScanner())
    log_pass("MultiUnionDumper instantiated")
    
    stats = dumper.get_stats_text()
    if "<b>" in stats:
        log_pass("MultiUnionDumper.get_stats_text()")
    
except Exception as e:
    log_fail("union_dumper", f"{e}\n{traceback.format_exc()}")


# ════════════════════════════════════════════════════
# TEST 19: Key Validator (v3.13)
# ════════════════════════════════════════════════════
print("\n═══ TEST 19: key_validator.py (v3.13) ═══")
try:
    from key_validator import KeyValidator, KeyValidation, ValidationBatch, KEY_PATTERNS
    
    # Test dataclasses
    kv = KeyValidation(
        key_type="stripe_secret", key_value="sk_live_REDACTED_TEST_KEY_000000",
        key_full="sk_live_REDACTED_TEST_KEY_000000",
        is_live=True, confidence=0.95, account_info={"id": "acct_123"},
        permissions=["read", "write"], error=None,
        source_url="http://test.com", checked_at=time.time(),
    )
    risk = kv.risk_level
    log_pass("KeyValidation dataclass + properties", f"risk_level={risk}")
    
    # Pattern coverage
    pattern_count = len(KEY_PATTERNS)
    if pattern_count >= 15:
        log_pass("KEY_PATTERNS", f"{pattern_count} key type patterns")
    else:
        log_fail("KEY_PATTERNS", f"Only {pattern_count}")
    
    # Key detection test
    validator = KeyValidator(config=cfg)
    test_text = '''
    STRIPE_SECRET_KEY=sk_live_REDACTED_TEST_KEY_000000
    AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE
    GITHUB_TOKEN=ghp_ABCDEFghijklmnopqrstuvwxyz123456
    '''
    detected = validator.detect_keys(test_text)
    if len(detected) >= 2:
        types = [d.get("type", d.get("key_type", "?")) for d in detected]
        log_pass("KeyValidator.detect_keys()", f"Detected {len(detected)} keys: {types}")
    else:
        log_warn("KeyValidator.detect_keys()", f"Only {len(detected)} keys found")
    
    # Live validation of Telegram bot token — read from env to avoid hardcoded creds
    _test_bot_token = os.environ.get("DORKER_BOT_TOKEN", "")
    if _test_bot_token:
        async def _test_key_validation():
            result = await validator.validate_key(
                "telegram_bot", _test_bot_token, _test_bot_token,
            )
            return result
        
        kv_result = asyncio.run(_test_key_validation())
        if kv_result.is_live:
            log_pass("KeyValidator LIVE test (Telegram bot token)", f"✅ LIVE — confidence={kv_result.confidence}")
        else:
            log_warn("KeyValidator LIVE test", f"Token validation failed: {kv_result.error}")
    else:
        log_warn("KeyValidator LIVE test", "Skipped — DORKER_BOT_TOKEN not set in environment")
    
    stats = validator.get_stats_text()
    if "<b>" in stats:
        log_pass("KeyValidator.get_stats_text()")
    
except Exception as e:
    log_fail("key_validator", f"{e}\n{traceback.format_exc()}")


# ════════════════════════════════════════════════════
# TEST 20: ML Filter (v3.14)
# ════════════════════════════════════════════════════
print("\n═══ TEST 20: ml_filter.py (v3.14) ═══")
try:
    from ml_filter import MLFilter, FilterResult, FeatureExtractor, GradientBoostedClassifier, RuleBasedFilter
    
    # Test FeatureExtractor
    # Test FeatureExtractor with object-style input (matching actual API)
    fe = FeatureExtractor()
    
    # Create a mock sqli_result object
    class _MockSQLi:
        url = "http://test.com/page.php?id=1"
        parameter = "id"
        injection_type = "union"
        dbms = "mysql"
        confidence = 0.9
        column_count = 5
        payload_used = "' UNION SELECT 1,2,3-- -"
        technique = "union"
        db_version = "5.7"
    
    sqli_features = fe.extract_sqli_features(
        sqli_result=_MockSQLi(),
        response_time_normal=0.2,
        response_time_injected=0.5,
    )
    if len(sqli_features) >= 5:
        log_pass("FeatureExtractor.extract_sqli_features()", f"{len(sqli_features)} features")
    else:
        log_fail("FeatureExtractor", f"Only {len(sqli_features)} features")
    
    secret_match = {
        "url": "http://test.com",
        "type": "stripe_secret",
        "value": "sk_live_REDACTED_TEST_KEY_000000",
        "confidence": 0.9,
        "key_name": "stripe_key",
    }
    secret_features = fe.extract_secret_features(
        secret_match=secret_match,
    )
    if len(secret_features) >= 5:
        log_pass("FeatureExtractor.extract_secret_features()", f"{len(secret_features)} features")

    # Test RuleBasedFilter
    rbf = RuleBasedFilter()
    sqli_score, sqli_reason = rbf.score_sqli(sqli_features)
    secret_score, secret_reason = rbf.score_secret(secret_features)
    log_pass("RuleBasedFilter scores", f"SQLi={sqli_score:.3f}, Secret={secret_score:.3f}")
    
    # Test full MLFilter
    ml = MLFilter(config=cfg)
    ml.bootstrap_training()
    log_pass("MLFilter.bootstrap_training()", f"stats={ml.stats}")
    
    # Filter a likely-real SQLi finding
    mock_sqli = _MockSQLi()
    fr = ml.filter_sqli(sqli_result=mock_sqli)
    log_pass("MLFilter.filter_sqli()", f"is_positive={fr.is_positive}, score={fr.score:.3f}, confidence={fr.confidence:.3f}")
    
    # Filter a likely false positive
    class _MockWeakSQLi:
        url = "http://normal.com/page"
        parameter = "q"
        injection_type = "error"
        dbms = "unknown"
        confidence = 0.15
        column_count = 0
        payload_used = "a"
        technique = "error"
        db_version = ""
    
    fr2 = ml.filter_sqli(sqli_result=_MockWeakSQLi())
    log_pass("MLFilter FP test", f"is_positive={fr2.is_positive}, score={fr2.score:.3f} (expect lower)")
    
    stats = ml.get_stats_text()
    if "<b>" in stats:
        log_pass("MLFilter.get_stats_text()")
    
except Exception as e:
    log_fail("ml_filter", f"{e}\n{traceback.format_exc()}")


# ════════════════════════════════════════════════════
# TEST 21: Search Engines
# ════════════════════════════════════════════════════
print("\n═══ TEST 21: engines.py ═══")
try:
    from engines import MultiSearch
    ms = MultiSearch()
    log_pass("MultiSearch instantiated", f"engines: {ms.engine_names}")
except Exception as e:
    log_fail("engines", str(e))


# ════════════════════════════════════════════════════
# TEST 22: Full Pipeline Import
# ════════════════════════════════════════════════════
print("\n═══ TEST 22: main_v3.py full import ═══")
try:
    # This tests ALL imports chain together
    import importlib
    spec = importlib.util.spec_from_file_location("main_v3", "main_v3.py")
    mod = importlib.util.module_from_spec(spec)
    # Don't execute (it would start the bot), just verify it loads
    spec.loader.exec_module(mod)
    
    # Verify the pipeline class has all new attributes
    pipeline_cls = mod.MadyDorkerPipeline
    log_pass("MadyDorkerPipeline class loaded")
    
    # Verify new command functions exist
    new_cmds = ['cmd_ports', 'cmd_oob', 'cmd_unionstats', 'cmd_keys', 'cmd_mlfilter']
    for cmd in new_cmds:
        if hasattr(mod, cmd):
            log_pass(f"Command handler: {cmd}")
        else:
            log_fail(f"Command handler: {cmd}", "not found in main_v3")
    
except Exception as e:
    log_fail("main_v3 import", f"{e}\n{traceback.format_exc()}")


# ════════════════════════════════════════════════════
# TEST 23: Live Network Test — Port Scan testphp.vulnweb.com
# ════════════════════════════════════════════════════
print("\n═══ TEST 23: Live Port Scan — testphp.vulnweb.com ═══")
try:
    async def _live_port_scan():
        ps = PortScanner(config=cfg)
        result = await ps.scan("http://testphp.vulnweb.com", ports=[80, 443, 22, 21, 8080, 8443, 3306])
        return result
    
    r = asyncio.run(_live_port_scan())
    open_ports = [p.port for p in r.open_ports]
    log_pass("Live port scan testphp.vulnweb.com", f"Open: {open_ports}, IP: {r.ip}, time: {r.elapsed:.1f}s")
    
    for p in r.open_ports:
        log_pass(f"  Port {p.port}", f"service={p.service}, banner={p.banner[:60] if p.banner else 'none'}, risk={p.risk}")
    
except Exception as e:
    log_fail("Live port scan", str(e))


# ════════════════════════════════════════════════════
# TEST 24: Live WAF Detection — testphp.vulnweb.com
# ════════════════════════════════════════════════════
print("\n═══ TEST 24: Live WAF Detection ═══")
try:
    import aiohttp
    
    async def _live_waf():
        waf = WAFDetector()
        async with aiohttp.ClientSession() as session:
            info = await waf.detect("http://testphp.vulnweb.com/listproducts.php?cat=1", session)
            return info
    
    waf_info = asyncio.run(_live_waf())
    log_pass("WAF detection testphp.vulnweb.com",
             f"WAF={waf_info.waf}, CDN={waf_info.cdn}, risk={waf_info.risk_level}, CMS={waf_info.cms}")

except Exception as e:
    log_fail("Live WAF detection", str(e))


# ════════════════════════════════════════════════════
# TEST 25: Live SQLi Scan — testphp.vulnweb.com
# ════════════════════════════════════════════════════
print("\n═══ TEST 25: Live SQLi Scan — testphp.vulnweb.com ═══")
try:
    async def _live_sqli():
        scanner = SQLiScanner(timeout=15, max_concurrent=3)
        async with aiohttp.ClientSession() as session:
            results = await scanner.scan(
                "http://testphp.vulnweb.com/listproducts.php?cat=1",
                session,
            )
            return results
    
    sqli_results = asyncio.run(_live_sqli())
    if sqli_results:
        for r in sqli_results:
            log_pass(f"SQLi found!", f"param={r.parameter}, type={r.injection_type}, "
                     f"dbms={r.dbms}, columns={r.column_count}")
    else:
        log_warn("SQLi scan", "No SQLi found on testphp.vulnweb.com (may be down)")

except Exception as e:
    log_fail("Live SQLi scan", str(e))


# ════════════════════════════════════════════════════
# TEST 26: Live Secret Extraction — testphp.vulnweb.com
# ════════════════════════════════════════════════════
print("\n═══ TEST 26: Live Secret Extraction ═══")
try:
    async def _live_secrets():
        se = SecretExtractor()
        async with aiohttp.ClientSession() as session:
            async with session.get("http://testphp.vulnweb.com", ssl=False) as resp:
                html = await resp.text()
            secrets = se.extract_from_text(html, "http://testphp.vulnweb.com")
            return secrets, len(html)
    
    secrets, html_len = asyncio.run(_live_secrets())
    log_pass("Secret extraction", f"Scanned {html_len} bytes, found {len(secrets)} secrets")
    for s in secrets[:5]:
        log_pass(f"  Secret: {s.type}", f"{s.key_name}={s.value[:40]}...")

except Exception as e:
    log_fail("Live secret extraction", str(e))


# ════════════════════════════════════════════════════
# SUMMARY
# ════════════════════════════════════════════════════
print("\n" + "═" * 60)
print(f"  RESULTS: {PASS} passed, {FAIL} failed, {WARN} warnings")
print("═" * 60)

if FAIL > 0:
    print("\n❌ FAILURES:")
    for status, name, detail in results:
        if status == "FAIL":
            print(f"  • {name}: {detail}")

if WARN > 0:
    print("\n⚠️  WARNINGS:")
    for status, name, detail in results:
        if status == "WARN":
            print(f"  • {name}: {detail}")

print()
sys.exit(1 if FAIL > 0 else 0)
