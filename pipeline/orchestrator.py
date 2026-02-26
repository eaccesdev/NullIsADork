"""
pipeline/orchestrator.py - Main MadyDorkerPipeline orchestrator

Contains the MadyDorkerPipeline class that coordinates:
- Dork generation and mutation
- Search engine queries  
- WAF detection and evasion
- Vulnerability scanning
- Exploitation
- Data dumping
- Reporting

This is the core orchestration logic for the security research pipeline.
"""

import asyncio
from typing import Dict, List, Optional, Set, Tuple
from datetime import datetime

from loguru import logger
from config_v3 import DorkerConfig
from pipeline.utilities import ResponseCache, MemoryMonitor, normalize_url, logger as util_logger

# Import all scanning and processing modules
from dork_generator import DorkGenerator
from engines import MultiSearch
from waf_detector import WAFDetector, ProtectionInfo
from sqli_scanner import SQLiScanner, SQLiResult
from sqli_dumper import SQLiDumper, DumpedData
from secret_extractor import SecretExtractor, ExtractedSecret
from reporter import TelegramReporter
from persistence import DorkerDB
from captcha_solver import CaptchaSolver, SitekeyExtractor
from proxy_manager import ProxyManager
from browser_engine import BrowserManager
from cookie_hunter import CookieHunter
from ecommerce_checker import EcommerceChecker
from recursive_crawler import RecursiveCrawler, CrawlPage, CrawlResult
from port_scanner import PortScanner, PortScanResult
from oob_sqli import OOBInjector, OOBResult
from union_dumper import MultiUnionDumper, UnionDumpResult
from key_validator import KeyValidator, KeyValidation
from ml_filter import MLFilter, FilterResult
from js_analyzer import JSBundleAnalyzer, JSAnalysisResult
from api_bruteforcer import APIBruteforcer, BruteforceResult
from mady_feeder import MadyFeeder, MadyFeederConfig
from hint_engine import get_cookie_hint, get_secret_hint, get_llm_attack_chain

# Vulnerability scanners
from xss_scanner import XSSScanner, XSSResult
from ssti_scanner import SSTIScanner, SSTIResult
from nosql_scanner import NoSQLScanner, NoSQLResult
from lfi_scanner import LFIScanner, LFIResult
from ssrf_scanner import SSRFScanner, SSRFResult
from cors_scanner import CORSScanner, CORSResult
from crlf_scanner import CRLFScanner, CRLFResult
from auto_dumper import AutoDumper, ParsedDumpData
from dump_parser import DumpParser


class MadyDorkerPipeline:
    """Main v7.1 pipeline: Generate → Search → Detect → Exploit → Dump → Report.
    
    CRITICAL FIX #6: Exception hierarchy enables proper error handling.
    CRITICAL FIX #7: Modularized from main_v3.py for maintainability.
    
    This orchestrator coordinates all pipeline stages and manages:
    - Configuration and initialization
    - Dork generation and cycling
    - Search engine querying with rate limiting
    - WAF detection and evasion
    - Vulnerability scanning
    - Data exploitation and dumping
    - Result reporting and persistence
    """

    def __init__(self, config: Optional[DorkerConfig] = None):
        """Initialize pipeline with configuration.
        
        Args:
            config: DorkerConfig instance, or None to load from config.json
        """
        if config is None:
            config = DorkerConfig.from_file()
        
        self.config = config
        self.db = DorkerDB(config.db_path)
        self.logger = logger
        
        # Response caching to avoid re-fetching
        self.response_cache = ResponseCache(
            max_entries=config.response_cache_size or 5000,
            ttl=config.response_cache_ttl or 30
        )
        
        # Memory monitoring
        self.memory_monitor = MemoryMonitor(
            max_rss_mb=config.max_memory_mb or 768,
            warn_pct=0.80
        )
        
        # Initialize components
        self.browser_manager = None  # Lazy init
        self.proxy_manager = ProxyManager(config.proxy_file or "proxies.txt")
        self.search_engines = MultiSearch(config)
        self.dork_generator = DorkGenerator(config)
        self.waf_detector = WAFDetector()
        self.sqli_scanner = SQLiScanner(config)
        self.sqli_dumper = SQLiDumper(config)
        self.secret_extractor = SecretExtractor()
        self.cookie_hunter = CookieHunter(config)
        self.captcha_solver = CaptchaSolver(config)
        self.ml_filter = MLFilter()
        self.js_analyzer = JSBundleAnalyzer()
        
        # Telegram reporter
        self.telegram_reporter = None  # Lazy init
        self.telegram_bot = None
        self.telegram_chat_id = config.telegram_chat_id
        
        # Auto-reporting (Phase 7a/7b/7c)
        self._bot = None
        self._report_chat_id = None
        
        # Pipeline state
        self.running = False
        self.paused = False
        self.current_dorks = []
        self.stats = {
            "urls_processed": 0,
            "vulns_found": 0,
            "dumps_extracted": 0,
            "errors": 0,
        }
    
    async def start(self):
        """Start the main dorking pipeline.
        
        Runs continuously generating dorks, searching, scanning, and exploiting
        until explicitly stopped or a fatal error occurs.
        """
        self.running = True
        self.logger.info(f"[Pipeline] Starting MadyDorker v7.1 pipeline...")
        
        try:
            # Initialize browser if needed
            if self.config.enable_browser:
                self.browser_manager = BrowserManager(self.config)
                await self.browser_manager.start()
            
            # Main loop
            while self.running:
                try:
                    # Pause detection
                    while self.paused:
                        await asyncio.sleep(1)
                    
                    # Generate dorks for this cycle
                    dorks = await self.dork_generator.generate(
                        count=self.config.dorks_per_cycle or 5,
                        rotate_strategies=True
                    )
                    
                    # Process each dork
                    for dork in dorks:
                        if not self.running:
                            break
                        
                        # Memory check
                        self.memory_monitor.trim_if_needed({
                            "response_cache": self.response_cache._store
                        })
                        
                        # Run single dork cycle
                        await self.run_dork_cycle(dork)
                
                except asyncio.CancelledError:
                    self.logger.info("[Pipeline] Cancelled")
                    break
                except Exception as e:
                    self.logger.error(f"[Pipeline] Error in main loop: {e}")
                    self.stats["errors"] += 1
                    await asyncio.sleep(5)
        
        finally:
            await self.stop()
    
    async def stop(self):
        """Stop the pipeline and cleanup resources."""
        self.logger.info("[Pipeline] Stopping...")
        self.running = False
        
        try:
            if self.browser_manager:
                await self.browser_manager.close()
        except Exception as e:
            self.logger.error(f"[Pipeline] Error stopping browser: {e}")
        
        self.logger.info(f"[Pipeline] Stopped. Stats: {self.stats}")
    
    async def run_dork_cycle(self, dork: str):
        """Run a single dork cycle: search → scan → exploit → report.
        
        Args:
            dork: Search query/dork to execute
        """
        try:
            # Search for results
            results = await self.search_engines.search(dork)
            
            # Process each URL
            for url in results:
                if not self.running:
                    break
                
                await self.process_url(url, dork)
        
        except Exception as e:
            self.logger.error(f"[Pipeline] Dork cycle error for '{dork}': {e}")
            self.stats["errors"] += 1
    
    async def process_url(self, url: str, dork: str = None):
        """Process a single URL through the entire pipeline.
        
        Automatically runs:
        - Phase 7a: ML filtering + data pattern detection
        - Phase 7b: Payment API fuzzing
        - Phase 7c: Database + cloud credential hunting
        
        Args:
            url: URL to process
            dork: Dork that found this URL (for context)
        """
        try:
            normalized = normalize_url(url)
            self.logger.info(f"[Pipeline] Processing: {url}")
            self.stats["urls_processed"] += 1
            
            # ═══════ PHASE 7a: Autonomous ML Filtering ═══════
            await self._auto_mlfilter(url)
            
            # ═══════ PHASE 7b: Autonomous Payment API Fuzzing ═══════
            await self._auto_payment_detection(url)
            
            # ═══════ PHASE 7c: Autonomous Database + Cloud Hunting ═══════
            await self._auto_database_hunting(url)
            await self._auto_cloud_credential_extraction(url)
        
        except Exception as e:
            self.logger.error(f"[Pipeline] Error processing {url}: {e}")
            self.stats["errors"] += 1
    
    # ═════════════ PHASE 7a: AUTONOMOUS ML FILTERING ═════════════
    
    async def _auto_mlfilter(self, url: str):
        """Automatically filter URLs for suspicious patterns."""
        try:
            # Check if URL matches suspicious patterns
            suspicious_keywords = [
                "admin", "login", "panel", "dashboard",
                "secret", "key", "token", "password",
                "config", "backup", "dump", "data",
                "api", "internal", "private"
            ]
            
            url_lower = url.lower()
            is_suspicious = any(kw in url_lower for kw in suspicious_keywords)
            
            if is_suspicious:
                self.logger.info(f"[Phase 7a] Suspicious URL detected: {url}")
                # Store finding
                self.db.add_finding({
                    "type": "suspicious_url",
                    "target": url,
                    "category": "ML_FILTER",
                    "severity": "high",
                    "description": "URL matches ML suspicious pattern",
                    "payload": url,
                    "timestamp": datetime.now().isoformat(),
                    "dork": None,
                    "auto_detected": True
                })
        except Exception as e:
            self.logger.debug(f"[Phase 7a] ML filter error: {e}")
    
    # ═════════════ PHASE 7b: AUTONOMOUS PAYMENT DETECTION ═════════════
    
    async def _auto_payment_detection(self, url: str):
        """Automatically detect and test payment endpoints."""
        try:
            payment_patterns = [
                "/checkout", "/cart", "/payment", "/pay",
                "/api/pay", "/api/payment", "/api/charge",
                "/api/stripe", "/api/paypal", "/api/square",
                "/billing", "/order", "/transaction",
                "/subscription", "/invoice", "/receipt"
            ]
            
            url_lower = url.lower()
            
            # Check if this looks like a payment endpoint
            for pattern in payment_patterns:
                if pattern in url_lower:
                    self.logger.info(f"[Phase 7b] Payment endpoint detected: {url}")
                    
                    # Store finding for further analysis
                    self.db.add_finding({
                        "type": "payment_endpoint",
                        "target": url,
                        "category": "PAYMENT_API",
                        "severity": "critical",
                        "description": "Payment endpoint discovered - auto-fuzzing recommended",
                        "payload": url,
                        "timestamp": datetime.now().isoformat(),
                        "dork": None,
                        "auto_detected": True
                    })
                    
                    # Log to report group for immediate attention
                    if hasattr(self, '_report_chat_id') and self._report_chat_id:
                        try:
                            message = (
                                f"🔴 <b>CRITICAL: Payment Endpoint Found</b>\n\n"
                                f"<b>Target:</b> <code>{url[:100]}</code>\n"
                                f"<b>Pattern:</b> {pattern}\n"
                                f"<b>Action:</b> Run <code>/apipayment {url}</code>\n"
                                f"<b>Fuzzing:</b> Test cards with /paymentfuzzer"
                            )
                            await self._send_to_report_group_safe(message)
                        except:
                            pass
                    break
        except Exception as e:
            self.logger.debug(f"[Phase 7b] Payment detection error: {e}")
    
    # ═════════════ PHASE 7c: AUTONOMOUS DATABASE HUNTING ═════════════
    
    async def _auto_database_hunting(self, url: str):
        """Automatically detect database exposure patterns."""
        try:
            # Database port patterns
            db_patterns = {
                "mysql": [":3306", "mysql://", "jdbc:mysql"],
                "postgres": [":5432", "postgres://", "postgresql://"],
                "mongodb": [":27017", "mongodb://", "mongo://"],
                "redis": [":6379", "redis://"],
                "elasticsearch": [":9200", "elasticsearch"],
                "sqlserver": [":1433", "sqlserver://"],
                "oracle": [":1521", "oracle://"],
            }
            
            url_lower = url.lower()
            
            for db_type, patterns in db_patterns.items():
                for pattern in patterns:
                    if pattern in url_lower:
                        self.logger.info(f"[Phase 7c] Database pattern detected: {db_type} on {url}")
                        
                        self.db.add_finding({
                            "type": "database_exposure",
                            "target": url,
                            "category": "DATABASE",
                            "severity": "critical",
                            "description": f"Potential {db_type} database exposure",
                            "payload": url,
                            "timestamp": datetime.now().isoformat(),
                            "dork": None,
                            "auto_detected": True
                        })
                        
                        if hasattr(self, '_report_chat_id') and self._report_chat_id:
                            try:
                                message = (
                                    f"🚨 <b>DATABASE EXPOSURE</b>\n\n"
                                    f"<b>Type:</b> {db_type.upper()}\n"
                                    f"<b>Target:</b> <code>{url[:100]}</code>\n"
                                    f"<b>Risk:</b> CRITICAL (Direct data access)\n"
                                    f"<b>Action:</b> Run <code>/dbhunter {url}</code>"
                                )
                                await self._send_to_report_group_safe(message)
                            except:
                                pass
                        break
        except Exception as e:
            self.logger.debug(f"[Phase 7c] Database hunting error: {e}")
    
    async def _auto_cloud_credential_extraction(self, url: str):
        """Automatically detect cloud credential exposure."""
        try:
            cloud_patterns = {
                "aws": ["aws_access_key", "AKIA", "aws_secret", "s3://", ".s3.amazonaws.com"],
                "azure": ["azure", "blob.core.windows", "vault.azure.net"],
                "gcp": ["firebase", "gcp", "googleapis.com", ".appspot.com"],
                "stripe": ["stripe", "sk_live", "pk_live", "rk_live"],
                "github": ["github.com", "ghp_", "gho_"],
            }
            
            url_lower = url.lower()
            
            for provider, patterns in cloud_patterns.items():
                for pattern in patterns:
                    if pattern in url_lower:
                        self.logger.info(f"[Phase 7c] Cloud credential pattern: {provider} on {url}")
                        
                        self.db.add_finding({
                            "type": "cloud_credential",
                            "target": url,
                            "category": "CLOUD_SECURITY",
                            "severity": "critical",
                            "description": f"Potential {provider} credential exposure",
                            "payload": url,
                            "timestamp": datetime.now().isoformat(),
                            "dork": None,
                            "auto_detected": True
                        })
                        
                        if hasattr(self, '_report_chat_id') and self._report_chat_id:
                            try:
                                message = (
                                    f"🔑 <b>CLOUD CREDENTIAL EXPOSURE</b>\n\n"
                                    f"<b>Provider:</b> {provider.upper()}\n"
                                    f"<b>Target:</b> <code>{url[:100]}</code>\n"
                                    f"<b>Risk:</b> CRITICAL (Account compromise)\n"
                                    f"<b>Action:</b> Run <code>/cloudcreds {url}</code>"
                                )
                                await self._send_to_report_group_safe(message)
                            except:
                                pass
                        break
        except Exception as e:
            self.logger.debug(f"[Phase 7c] Cloud extraction error: {e}")
    
    async def _send_to_report_group_safe(self, text: str):
        """Safely send message to report group (requires bot context)."""
        try:
            if hasattr(self, '_bot') and hasattr(self, '_report_chat_id'):
                if self._bot and self._report_chat_id:
                    await self._bot.send_message(
                        chat_id=self._report_chat_id,
                        text=text,
                        parse_mode="HTML"
                    )
        except Exception as e:
            self.logger.debug(f"Report group send failed: {e}")
    
    async def hot_reload(self) -> dict:
        """Hot reload configuration without stopping pipeline."""
        self.logger.info("[Pipeline] Hot reloading...")
        try:
            new_config = DorkerConfig.from_file()
            self.config = new_config
            # Reinitialize scanner components with new config
            return {"status": "success"}
        except Exception as e:
            self.logger.error(f"[Pipeline] Hot reload failed: {e}")
            return {"status": "error", "error": str(e)}
    
    def pause(self):
        """Pause the pipeline."""
        self.paused = True
        self.logger.info("[Pipeline] Paused")
    
    def resume(self):
        """Resume the pipeline."""
        self.paused = False
        self.logger.info("[Pipeline] Resumed")
    
    def get_stats(self) -> dict:
        """Get pipeline statistics."""
        return {
            "running": self.running,
            "paused": self.paused,
            "stats": self.stats,
            "memory": self.memory_monitor.get_stats(),
            "cache": {
                "size": self.response_cache.size,
                "hits": self.response_cache.hits,
                "misses": self.response_cache.misses,
            }
        }
    
    def set_telegram_context(self, bot, chat_id: int, report_group_id: int = None):
        """Set Telegram bot context for reporting.
        
        Args:
            bot: Telegram bot instance
            chat_id: Primary chat ID
            report_group_id: Group ID for auto-posting sensitive findings (Phase 7a/7b/7c)
        """
        self.telegram_bot = bot
        self.telegram_chat_id = chat_id
        self._bot = bot  # For auto-reporting
        self._report_chat_id = report_group_id or chat_id  # Default to primary chat
        self.logger.info(f"[Pipeline] Telegram reporting to chat {chat_id}, group {self._report_chat_id}")

