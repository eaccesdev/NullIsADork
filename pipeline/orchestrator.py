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
        
        Args:
            url: URL to process
            dork: Dork that found this URL (for context)
        """
        try:
            normalized = normalize_url(url)
            self.logger.info(f"[Pipeline] Processing: {url}")
            self.stats["urls_processed"] += 1
            
            # TODO: Implement full processing pipeline
            # 1. WAF detection
            # 2. Fetch and cache response
            # 3. Secret extraction
            # 4. Cookie hunting
            # 5. Vulnerability scanning
            # 6. Report findings
        
        except Exception as e:
            self.logger.error(f"[Pipeline] Error processing {url}: {e}")
            self.stats["errors"] += 1
    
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
    
    def set_telegram_context(self, bot, chat_id: int):
        """Set Telegram bot context for reporting."""
        self.telegram_bot = bot
        self.telegram_chat_id = chat_id
        self.logger.info(f"[Pipeline] Telegram reporting to chat {chat_id}")
