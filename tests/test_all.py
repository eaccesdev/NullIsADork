"""
MadyDorker v8.6 — Comprehensive Test Suite (pytest)

Migrated from custom harness to pytest.
Tests 1-22 are offline unit/integration tests.
Tests 23-26 are live network tests (mark: @pytest.mark.live).
"""

import asyncio
import os
import time

import pytest

# ════════════════════════════════════════════════════
# TEST 1: Config
# ════════════════════════════════════════════════════


class TestConfig:
    def test_import_and_instantiate(self, dorker_config):
        from config_v3 import DorkerConfig

        assert isinstance(dorker_config, DorkerConfig)

    def test_v3_config_fields_present(self, dorker_config):
        new_fields = [
            "port_scan_enabled",
            "port_scan_timeout",
            "port_scan_concurrent",
            "oob_sqli_enabled",
            "oob_callback_host",
            "oob_use_interactsh",
            "union_dump_enabled",
            "union_dump_max_tables",
            "union_dump_max_rows",
            "key_validation_enabled",
            "key_validation_timeout",
            "key_validation_concurrent",
            "ml_filter_enabled",
            "ml_filter_threshold",
            "ml_filter_auto_train",
        ]
        missing = [f for f in new_fields if not hasattr(dorker_config, f)]
        assert not missing, f"Missing config fields: {missing}"

    def test_defaults(self, dorker_config):
        assert dorker_config.port_scan_enabled is True
        assert dorker_config.oob_sqli_enabled is True
        assert dorker_config.union_dump_enabled is True
        assert dorker_config.key_validation_enabled is True
        assert dorker_config.ml_filter_enabled is True
        assert dorker_config.ml_filter_threshold == 0.5


# ════════════════════════════════════════════════════
# TEST 2: Persistence
# ════════════════════════════════════════════════════


class TestPersistence:
    def test_init(self, dorker_db):
        assert dorker_db is not None

    def test_required_tables_exist(self, dorker_db):
        conn = dorker_db._get_conn()
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        ]
        for tbl in ["port_scans", "oob_results", "key_validations"]:
            assert tbl in tables, f"Table '{tbl}' missing"

    def test_add_and_get_port_scan(self, dorker_db):
        dorker_db.add_port_scan(
            "http://test.com", "test.com", "1.2.3.4", 80, "http",
            "Apache", "2.4", "medium", "Web server",
        )
        scans = dorker_db.get_port_scans("test.com")
        assert len(scans) == 1
        assert scans[0]["port"] == 80

    def test_add_oob_result(self, dorker_db):
        dorker_db.add_oob_result({
            "url": "http://test.com?id=1",
            "parameter": "id",
            "dbms": "mysql",
            "channel": "dns",
            "extraction": {"version": "5.7"},
            "callbacks": 3,
            "payloads_sent": 5,
        })

    def test_add_and_get_key_validation(self, dorker_db):
        dorker_db.add_key_validation({
            "key_type": "stripe_secret",
            "key_hash": "abc123hash",
            "is_live": True,
            "confidence": 0.95,
            "risk_level": "critical",
            "account_info": "{}",
            "permissions": "[]",
            "source_url": "http://test.com/config.js",
        })
        keys = dorker_db.get_live_keys()
        assert len(keys) == 1
        assert keys[0]["key_type"] == "stripe_secret"


# ════════════════════════════════════════════════════
# TEST 3: Dork Generator
# ════════════════════════════════════════════════════


class TestDorkGenerator:
    def test_generate_dorks(self):
        from dork_generator import DorkGenerator

        gen = DorkGenerator("params")
        dorks = gen.generate_all(max_total=50)
        assert len(dorks) >= 10, f"Only {len(dorks)} dorks generated"


# ════════════════════════════════════════════════════
# TEST 4: WAF Detector
# ════════════════════════════════════════════════════


class TestWAFDetector:
    def test_instantiate(self):
        from waf_detector import WAFDetector

        waf = WAFDetector()
        assert waf is not None


# ════════════════════════════════════════════════════
# TEST 5-6: SQLi Scanner + Dumper
# ════════════════════════════════════════════════════


class TestSQLiComponents:
    def test_scanner_instantiate(self, sqli_scanner):
        assert sqli_scanner is not None

    def test_dumper_instantiate(self, sqli_scanner):
        from sqli_dumper import SQLiDumper

        dumper = SQLiDumper(scanner=sqli_scanner)
        assert dumper is not None


# ════════════════════════════════════════════════════
# TEST 7: Blind Dumper
# ════════════════════════════════════════════════════


def test_blind_dumper_import():
    from blind_dumper import BlindDumper  # noqa: F401


# ════════════════════════════════════════════════════
# TEST 8: Secret Extractor
# ════════════════════════════════════════════════════


class TestSecretExtractor:
    def test_instantiate(self):
        from secret_extractor import SecretExtractor

        se = SecretExtractor()
        assert se is not None

    def test_pattern_matching(self):
        from secret_extractor import SecretExtractor

        se = SecretExtractor()
        test_html = '''
        <script>
        var stripe_key = "sk_live_REDACTED_TEST_KEY_000000";
        var aws = "AKIAIOSFODNN7EXAMPLE";
        </script>
        '''
        secrets = se.extract_from_text(test_html, "http://test.com")
        assert secrets and len(secrets) >= 1, "No secrets matched test HTML"


# ════════════════════════════════════════════════════
# TEST 9: Reporter
# ════════════════════════════════════════════════════


def test_reporter_instantiate():
    from reporter import TelegramReporter

    reporter = TelegramReporter(bot_token="test", chat_id="test")
    assert reporter is not None


# ════════════════════════════════════════════════════
# TEST 10: Captcha Solver
# ════════════════════════════════════════════════════


def test_captcha_solver_instantiate():
    from captcha_solver import CaptchaSolver

    solver = CaptchaSolver(nopecha_key="test")
    assert solver is not None


# ════════════════════════════════════════════════════
# TEST 11: Proxy Manager
# ════════════════════════════════════════════════════


def test_proxy_manager_instantiate():
    from proxy_manager import ProxyManager

    pm = ProxyManager(proxy_files=[])
    assert pm is not None


# ════════════════════════════════════════════════════
# TEST 12: Browser Engine
# ════════════════════════════════════════════════════


def test_browser_engine_import():
    from browser_engine import BrowserManager, _HAS_PLAYWRIGHT

    if _HAS_PLAYWRIGHT:
        bm = BrowserManager()
        assert bm is not None
    else:
        pytest.skip("Playwright not installed")


# ════════════════════════════════════════════════════
# TEST 13-15: Module Imports
# ════════════════════════════════════════════════════


@pytest.mark.parametrize("module_name,class_name", [
    ("cookie_hunter", "CookieHunter"),
    ("ecommerce_checker", "EcommerceChecker"),
    ("recursive_crawler", "RecursiveCrawler"),
])
def test_module_import(module_name, class_name):
    import importlib

    mod = importlib.import_module(module_name)
    assert hasattr(mod, class_name)


# ════════════════════════════════════════════════════
# TEST 16: Port Scanner
# ════════════════════════════════════════════════════


class TestPortScanner:
    def test_dataclasses(self):
        from port_scanner import OpenPort, PortScanResult

        op = OpenPort(port=80, service="http", banner="Apache/2.4",
                      version="2.4", risk="medium")
        assert op.port == 80 and op.service == "http"

        pr = PortScanResult(
            domain="test.com", ip="1.2.3.4",
            open_ports=[op], total_scanned=31, elapsed=1.5, error=None,
        )
        assert len(pr.open_ports) == 1

    def test_instantiate(self, dorker_config):
        from port_scanner import PortScanner

        ps = PortScanner(config=dorker_config)
        assert ps is not None

    async def test_scan_localhost(self, dorker_config):
        from port_scanner import PortScanner

        ps = PortScanner(config=dorker_config)
        result = await ps.scan("http://127.0.0.1", ports=[22, 80, 443])
        assert result.total_scanned > 0

    def test_stats_text(self, dorker_config):
        from port_scanner import PortScanner

        ps = PortScanner(config=dorker_config)
        stats = ps.get_stats_text()
        assert "<b>" in stats


# ════════════════════════════════════════════════════
# TEST 17: OOB SQLi
# ════════════════════════════════════════════════════


class TestOOBSQLi:
    def test_dataclasses(self):
        from oob_sqli import OOBCallback, OOBResult

        cb = OOBCallback(timestamp=time.time(), token="test123", data="5.7.38",
                         source_ip="1.2.3.4", channel="http")
        assert cb.token == "test123"

        oob_r = OOBResult(
            url="http://test.com?id=1", parameter="id", vulnerable=True,
            dbms="mysql", channel="dns", extraction={"version": "5.7"},
            callbacks_received=2, payloads_sent=4, error=None,
        )
        assert oob_r.vulnerable is True

    def test_payload_templates(self):
        from oob_sqli import DETECT_PAYLOADS, DATA_EXPRS

        assert len(DETECT_PAYLOADS) >= 4
        assert len(DATA_EXPRS) >= 4

    def test_instantiate(self):
        from config_v3 import DorkerConfig
        from oob_sqli import OOBInjector

        cfg = DorkerConfig()
        cfg.oob_sqli_enabled = True
        cfg.oob_use_interactsh = True
        injector = OOBInjector(config=cfg)
        assert injector is not None
        assert "<b>" in injector.get_stats_text()


# ════════════════════════════════════════════════════
# TEST 18: Union Dumper
# ════════════════════════════════════════════════════


class TestUnionDumper:
    def test_dataclasses(self):
        from union_dumper import UnionProfile, UnionDumpResult

        profile = UnionProfile(
            url="http://test.com?id=1", parameter="id", dbms="mysql",
            column_count=5, injectable_columns=[2, 3], comment="-- -",
            string_col=2, prefix="", suffix="", is_numeric=True,
        )
        assert profile.column_count == 5

        dr = UnionDumpResult(
            url="http://test.com", dbms="mysql", version="5.7.38",
            current_user="root@localhost", current_db="testdb", hostname="db-server",
            tables={"users": ["id", "name", "email"]},
            data={"users": [["1", "admin", "a@b.com"]]},
            rows_extracted=1, requests_made=15, elapsed=3.2, error=None,
        )
        assert dr.total_tables == 1
        assert dr.total_columns == 3

    def test_dbms_coverage(self):
        from union_dumper import VERSION_QUERIES, TABLE_ENUM, COLUMN_ENUM, DATA_CONCAT

        for name, mapping in [
            ("VERSION_QUERIES", VERSION_QUERIES),
            ("TABLE_ENUM", TABLE_ENUM),
            ("COLUMN_ENUM", COLUMN_ENUM),
            ("DATA_CONCAT", DATA_CONCAT),
        ]:
            assert len(mapping) >= 4, f"{name} has only {len(mapping)} DBMS entries"

    def test_instantiate(self, dorker_config, sqli_scanner):
        from union_dumper import MultiUnionDumper

        dumper = MultiUnionDumper(config=dorker_config, scanner=sqli_scanner)
        assert dumper is not None
        assert "<b>" in dumper.get_stats_text()


# ════════════════════════════════════════════════════
# TEST 19: Key Validator
# ════════════════════════════════════════════════════


class TestKeyValidator:
    def test_dataclass(self):
        from key_validator import KeyValidation

        kv = KeyValidation(
            key_type="stripe_secret",
            key_value="sk_live_REDACTED_TEST_KEY_000000",
            key_full="sk_live_REDACTED_TEST_KEY_000000",
            is_live=True, confidence=0.95,
            account_info={"id": "acct_123"},
            permissions=["read", "write"], error=None,
            source_url="http://test.com", checked_at=time.time(),
        )
        assert kv.risk_level is not None

    def test_pattern_coverage(self):
        from key_validator import KEY_PATTERNS

        assert len(KEY_PATTERNS) >= 15

    def test_detect_keys(self, dorker_config):
        from key_validator import KeyValidator

        validator = KeyValidator(config=dorker_config)
        test_text = """
        STRIPE_SECRET_KEY=sk_live_REDACTED_TEST_KEY_000000
        AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE
        GITHUB_TOKEN=ghp_ABCDEFghijklmnopqrstuvwxyz123456
        """
        detected = validator.detect_keys(test_text)
        assert len(detected) >= 2, f"Only {len(detected)} keys found"

    def test_stats_text(self, dorker_config):
        from key_validator import KeyValidator

        validator = KeyValidator(config=dorker_config)
        assert "<b>" in validator.get_stats_text()


# ════════════════════════════════════════════════════
# TEST 20: ML Filter
# ════════════════════════════════════════════════════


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


class TestMLFilter:
    def test_feature_extractor_sqli(self):
        from ml_filter import FeatureExtractor

        fe = FeatureExtractor()
        features = fe.extract_sqli_features(
            sqli_result=_MockSQLi(),
            response_time_normal=0.2,
            response_time_injected=0.5,
        )
        assert len(features) >= 5

    def test_feature_extractor_secret(self):
        from ml_filter import FeatureExtractor

        fe = FeatureExtractor()
        features = fe.extract_secret_features(
            secret_match={
                "url": "http://test.com",
                "type": "stripe_secret",
                "value": "sk_live_REDACTED_TEST_KEY_000000",
                "confidence": 0.9,
                "key_name": "stripe_key",
            },
        )
        assert len(features) >= 5

    def test_rule_based_filter(self):
        from ml_filter import FeatureExtractor, RuleBasedFilter

        fe = FeatureExtractor()
        rbf = RuleBasedFilter()

        sqli_features = fe.extract_sqli_features(
            sqli_result=_MockSQLi(),
            response_time_normal=0.2,
            response_time_injected=0.5,
        )
        score, reason = rbf.score_sqli(sqli_features)
        assert isinstance(score, float)

    def test_ml_filter_bootstrap(self, dorker_config):
        from ml_filter import MLFilter

        ml = MLFilter(config=dorker_config)
        ml.bootstrap_training()
        assert ml.stats is not None

    def test_filter_sqli(self, dorker_config):
        from ml_filter import MLFilter

        ml = MLFilter(config=dorker_config)
        ml.bootstrap_training()
        fr = ml.filter_sqli(sqli_result=_MockSQLi())
        assert hasattr(fr, "is_positive")
        assert hasattr(fr, "score")

    def test_filter_weak_sqli_lower_score(self, dorker_config):
        from ml_filter import MLFilter

        ml = MLFilter(config=dorker_config)
        ml.bootstrap_training()
        strong = ml.filter_sqli(sqli_result=_MockSQLi())
        weak = ml.filter_sqli(sqli_result=_MockWeakSQLi())
        assert weak.score <= strong.score

    def test_stats_text(self, dorker_config):
        from ml_filter import MLFilter

        ml = MLFilter(config=dorker_config)
        assert "<b>" in ml.get_stats_text()


# ════════════════════════════════════════════════════
# TEST 21: Search Engines
# ════════════════════════════════════════════════════


def test_multi_search_instantiate():
    from engines import MultiSearch

    ms = MultiSearch()
    assert ms.engine_names is not None


# ════════════════════════════════════════════════════
# TEST 22: Full Pipeline Import
# ════════════════════════════════════════════════════


class TestPipelineImport:
    def test_pipeline_class_loads(self):
        import importlib

        mod = importlib.import_module("main_v3")
        assert hasattr(mod, "MadyDorkerPipeline")

    @pytest.mark.parametrize("cmd_name", [
        "cmd_ports", "cmd_oob", "cmd_unionstats", "cmd_keys", "cmd_mlfilter",
    ])
    def test_command_handlers_exist(self, cmd_name):
        import importlib

        mod = importlib.import_module("main_v3")
        assert hasattr(mod, cmd_name), f"Handler {cmd_name} not found in main_v3"


# ════════════════════════════════════════════════════
# LIVE NETWORK TESTS (marked: live)
# ════════════════════════════════════════════════════


@pytest.mark.live
class TestLivePortScan:
    async def test_scan_vulnweb(self, dorker_config):
        from port_scanner import PortScanner

        ps = PortScanner(config=dorker_config)
        result = await ps.scan(
            "http://testphp.vulnweb.com",
            ports=[80, 443, 22, 21, 8080, 8443, 3306],
        )
        assert result.ip is not None
        assert result.total_scanned > 0


@pytest.mark.live
class TestLiveWAF:
    async def test_detect_waf_vulnweb(self):
        import aiohttp
        from waf_detector import WAFDetector

        waf = WAFDetector()
        async with aiohttp.ClientSession() as session:
            info = await waf.detect(
                "http://testphp.vulnweb.com/listproducts.php?cat=1", session,
            )
        assert info is not None


@pytest.mark.live
class TestLiveSQLi:
    async def test_sqli_vulnweb(self):
        import aiohttp
        from sqli_scanner import SQLiScanner

        scanner = SQLiScanner(timeout=15, max_concurrent=3)
        async with aiohttp.ClientSession() as session:
            results = await scanner.scan(
                "http://testphp.vulnweb.com/listproducts.php?cat=1", session,
            )
        # testphp.vulnweb.com is known-vulnerable, but might be down
        assert isinstance(results, list)


@pytest.mark.live
class TestLiveSecretExtraction:
    async def test_extract_secrets_vulnweb(self):
        import aiohttp
        from secret_extractor import SecretExtractor

        se = SecretExtractor()
        async with aiohttp.ClientSession() as session:
            async with session.get("http://testphp.vulnweb.com", ssl=False) as resp:
                html = await resp.text()
        secrets = se.extract_from_text(html, "http://testphp.vulnweb.com")
        assert isinstance(secrets, list)
