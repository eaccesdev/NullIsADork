"""
MadyDorker v7.1 — Recon Pipeline Orchestrator

Full automated reconnaissance pipeline:
    Subdomains → Domain Intel → Port Scan → Nuclei CVE Scan → Vulnerability Scanning

Features:
  - Configurable stage pipeline (enable/disable any stage)
  - Per-domain result aggregation with risk scoring
  - Progress callbacks for Telegram/CLI reporting
  - Parallel stage execution where possible
  - Cooldown tracking (skip already-scanned domains)
  - JSON/dict export for downstream consumption
  - Both async API and standalone CLI runner
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Coroutine, Dict, List, Optional, Set
from urllib.parse import urlparse

import aiohttp
from loguru import logger

# ─────────────── Local Imports (graceful) ─────────────────

try:
    from config_v3 import DorkerConfig
except ImportError:
    DorkerConfig = None  # type: ignore[assignment, misc]

try:
    from subdomain_enum import SubdomainEnumerator, SubdomainResult
    HAS_SUBENUM = True
except ImportError:
    HAS_SUBENUM = False

try:
    from domain_intel import DomainIntel, DomainProfile
    HAS_DOMAIN_INTEL = True
except ImportError:
    HAS_DOMAIN_INTEL = False

try:
    from port_scanner import PortScanner, PortScanResult
    HAS_PORT_SCANNER = True
except ImportError:
    HAS_PORT_SCANNER = False

try:
    from nuclei_runner import NucleiRunner, NucleiScanResult, is_nuclei_available
    HAS_NUCLEI = True
except ImportError:
    HAS_NUCLEI = False

try:
    from waf_detector import WAFDetector, ProtectionInfo
    HAS_WAF = True
except ImportError:
    HAS_WAF = False

try:
    from persistence import DorkerDB
    HAS_DB = True
except ImportError:
    HAS_DB = False

try:
    from recursive_crawler import RecursiveCrawler, CrawlResult
    HAS_CRAWLER = True
except ImportError:
    HAS_CRAWLER = False


# ─────────────────── Configuration ────────────────────────


@dataclass
class ReconConfig:
    """Configuration for the recon pipeline."""

    # Stage toggles
    subdomain_enum: bool = True
    domain_intel: bool = True
    port_scan: bool = True
    waf_detection: bool = True
    nuclei_scan: bool = True
    crawl: bool = False          # disabled by default (slow)

    # Subdomain settings
    subenum_check_live: bool = True
    subenum_timeout: float = 5.0
    subenum_check_takeover: bool = True

    # Port scan settings
    port_scan_top_n: int = 100  # top N ports
    port_scan_timeout: float = 60.0

    # Nuclei settings
    nuclei_severity: List[str] = field(
        default_factory=lambda: ["critical", "high", "medium"]
    )
    nuclei_timeout: int = 600
    nuclei_proxy: str = ""
    nuclei_rate_limit: int = 150
    nuclei_exclude_tags: List[str] = field(
        default_factory=lambda: ["dos", "fuzz", "intrusive"]
    )

    # WAF settings
    waf_timeout: float = 15.0

    # Crawl settings
    crawl_depth: int = 2
    crawl_max_pages: int = 50
    crawl_timeout: float = 120.0

    # General
    max_concurrent_domains: int = 5
    stage_timeout: float = 300.0  # per-stage max
    cooldown_hours: int = 24  # skip re-scanned domains

    @classmethod
    def from_dorker_config(cls, config: Any) -> "ReconConfig":
        """Build ReconConfig from pipeline DorkerConfig."""
        rc = cls()
        if config:
            rc.nuclei_proxy = getattr(config, "proxy_url", "") or ""
            rc.port_scan_timeout = getattr(config, "stage_timeout_port_scan", 60.0)
            rc.cooldown_hours = getattr(config, "domain_cooldown_hours", 24)
        return rc


# ─────────────────── Result Dataclasses ───────────────────


@dataclass
class StageResult:
    """Result from a single pipeline stage."""

    stage: str
    success: bool = True
    duration_s: float = 0.0
    data: Dict[str, Any] = field(default_factory=dict)
    error: str = ""
    finding_count: int = 0


@dataclass
class DomainReconResult:
    """Full recon result for a single domain."""

    domain: str
    started_at: str = ""
    finished_at: str = ""
    total_duration_s: float = 0.0
    stages: Dict[str, StageResult] = field(default_factory=dict)

    # Aggregated data
    subdomains_found: int = 0
    subdomains_live: int = 0
    live_subdomains: List[str] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    cms: str = ""
    waf: str = ""
    open_ports: List[Dict[str, Any]] = field(default_factory=list)
    nuclei_findings: int = 0
    nuclei_critical: int = 0
    nuclei_high: int = 0
    cve_count: int = 0
    crawled_urls: int = 0
    risk_score: float = 0.0
    error: str = ""

    @property
    def total_findings(self) -> int:
        return sum(s.finding_count for s in self.stages.values())

    def compute_risk_score(self) -> float:
        """Calculate aggregate risk score (0-10)."""
        score = 0.0
        # Nuclei CVEs
        score += self.nuclei_critical * 2.5
        score += self.nuclei_high * 1.5
        score += max(0, self.nuclei_findings - self.nuclei_critical - self.nuclei_high) * 0.3
        # Open ports
        high_risk_ports = {21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 27017}
        for p in self.open_ports:
            if p.get("port") in high_risk_ports:
                score += 0.5
        # No WAF = higher risk
        if not self.waf:
            score += 0.5
        # Large attack surface
        if self.subdomains_live > 20:
            score += 0.5
        return min(10.0, round(score, 1))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": self.total_duration_s,
            "risk_score": self.risk_score,
            "subdomains": {
                "found": self.subdomains_found,
                "live": self.subdomains_live,
                "hosts": self.live_subdomains[:50],
            },
            "technologies": self.technologies,
            "cms": self.cms,
            "waf": self.waf,
            "open_ports": self.open_ports,
            "nuclei": {
                "total": self.nuclei_findings,
                "critical": self.nuclei_critical,
                "high": self.nuclei_high,
                "cves": self.cve_count,
            },
            "crawled_urls": self.crawled_urls,
            "stages": {k: {"success": v.success, "duration_s": v.duration_s, "findings": v.finding_count, "error": v.error} for k, v in self.stages.items()},
        }

    def telegram_summary(self) -> str:
        """Generate Telegram-formatted summary."""
        risk_emoji = "🔴" if self.risk_score >= 7 else "🟠" if self.risk_score >= 4 else "🟡" if self.risk_score >= 2 else "🟢"

        lines = [
            f"🔍 <b>Recon Complete: {self.domain}</b>",
            f"{risk_emoji} Risk Score: <b>{self.risk_score}/10</b>",
            f"⏱ Duration: {self.total_duration_s:.0f}s",
            "",
        ]

        if self.subdomains_live:
            lines.append(f"🌐 Subdomains: {self.subdomains_found} found, {self.subdomains_live} live")
        if self.technologies:
            lines.append(f"🛠 Tech: {', '.join(self.technologies[:8])}")
        if self.cms:
            lines.append(f"📦 CMS: {self.cms}")
        if self.waf:
            lines.append(f"🛡 WAF: {self.waf}")
        if self.open_ports:
            ports_str = ", ".join(str(p["port"]) for p in self.open_ports[:10])
            lines.append(f"🔌 Ports: {ports_str}")
        if self.nuclei_findings:
            lines.append(
                f"⚠️ Nuclei: {self.nuclei_findings} findings "
                f"({self.nuclei_critical}C/{self.nuclei_high}H, {self.cve_count} CVEs)"
            )

        return "\n".join(lines)


# Progress callback type
ProgressCallback = Callable[[str, str, float], Coroutine[Any, Any, None]]
# Args: (domain, stage_name, progress_pct)


# ─────────────────── Recon Pipeline ───────────────────────


class ReconPipeline:
    """
    Orchestrates full-domain reconnaissance through configurable stages.

    Usage:
        pipeline = ReconPipeline(config=ReconConfig())
        result = await pipeline.run("example.com")
        print(result.telegram_summary())

    Or batch:
        results = await pipeline.run_batch(["example.com", "test.com"])
    """

    def __init__(
        self,
        config: Optional[ReconConfig] = None,
        db: Optional[Any] = None,
        proxy: str = "",
        progress_callback: Optional[ProgressCallback] = None,
    ):
        self.config = config or ReconConfig()
        self.db = db
        self.proxy = proxy or self.config.nuclei_proxy
        self.progress_callback = progress_callback

        # Init components
        self._subenum: Optional[Any] = None
        self._domain_intel: Optional[Any] = None
        self._port_scanner: Optional[Any] = None
        self._nuclei: Optional[Any] = None
        self._waf_detector: Optional[Any] = None
        self._crawler: Optional[Any] = None

        self._init_components()

    def _init_components(self) -> None:
        """Initialize available scanner components."""
        if self.config.subdomain_enum and HAS_SUBENUM:
            self._subenum = SubdomainEnumerator(
                timeout=self.config.subenum_timeout,
            )

        if self.config.domain_intel and HAS_DOMAIN_INTEL:
            self._domain_intel = DomainIntel(db=self.db)

        if self.config.port_scan and HAS_PORT_SCANNER:
            self._port_scanner = PortScanner()

        if self.config.nuclei_scan and HAS_NUCLEI and is_nuclei_available():
            self._nuclei = NucleiRunner(
                proxy=self.proxy,
                rate_limit=self.config.nuclei_rate_limit,
            )

        if self.config.waf_detection and HAS_WAF:
            self._waf_detector = WAFDetector()

        if self.config.crawl and HAS_CRAWLER:
            self._crawler = RecursiveCrawler(config=self.config, proxy_manager=self.proxy)

    async def _notify_progress(self, domain: str, stage: str, pct: float) -> None:
        """Send progress update via callback if available."""
        if self.progress_callback:
            try:
                await self.progress_callback(domain, stage, pct)
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass

    # ────────── Individual Stages ──────────

    async def _stage_subdomain_enum(
        self, domain: str, session: aiohttp.ClientSession,
    ) -> StageResult:
        """Stage: Subdomain enumeration via crt.sh + DNS brute."""
        stage = StageResult(stage="subdomain_enum")
        if not self._subenum:
            stage.success = False
            stage.error = "subdomain enumerator not available"
            return stage

        start = time.monotonic()
        try:
            if self.config.subenum_check_takeover:
                subs_live, takeover_list = await asyncio.wait_for(
                    self._subenum.enumerate_with_takeover(domain, session=session),
                    timeout=self.config.stage_timeout,
                )
                # Build a SubdomainResult from the tuple
                sub_result = SubdomainResult(
                    base_domain=domain,
                    subdomains=subs_live,
                    live_subdomains=subs_live,
                    total_found=len(subs_live),
                    total_live=len(subs_live),
                )
                sub_result._takeover_candidates = takeover_list
            else:
                sub_result = await asyncio.wait_for(
                    self._subenum.enumerate(
                        domain,
                        check_live=self.config.subenum_check_live,
                    ),
                    timeout=self.config.stage_timeout,
                )

            stage.data = {
                "total_found": sub_result.total_found,
                "total_live": sub_result.total_live,
                "live_subdomains": sub_result.live_subdomains,
                "sources": sub_result.sources,
                "takeovers": getattr(sub_result, "_takeover_candidates", []),
            }
            stage.finding_count = sub_result.total_live
            logger.info(
                f"[Recon:{domain}] Subdomains: {sub_result.total_found} found, "
                f"{sub_result.total_live} live"
            )
        except asyncio.TimeoutError:
            stage.error = "timed out"
            logger.warning(f"[Recon:{domain}] Subdomain enum timed out")
        except Exception as e:
            stage.success = False
            stage.error = str(e)
            logger.error(f"[Recon:{domain}] Subdomain enum error: {e}")

        stage.duration_s = round(time.monotonic() - start, 1)
        return stage

    async def _stage_domain_intel(
        self, domain: str, session: aiohttp.ClientSession,
    ) -> StageResult:
        """Stage: Domain profiling (DNS, headers, tech stack, SSL, risk)."""
        stage = StageResult(stage="domain_intel")
        if not self._domain_intel:
            stage.success = False
            stage.error = "domain intel not available"
            return stage

        start = time.monotonic()
        try:
            profile: DomainProfile = await asyncio.wait_for(
                self._domain_intel.profile_domain(domain, session),
                timeout=self.config.stage_timeout,
            )
            stage.data = {
                "technologies": profile.technologies,
                "cms": profile.cms,
                "cdn": profile.cdn_provider,
                "hosting": profile.hosting_provider,
                "waf_from_headers": profile.waf_name,
                "has_waf": profile.has_waf,
                "risk_score": profile.risk_score,
                "ip_addresses": profile.ip_addresses,
                "summary": profile.summary,
            }
            stage.finding_count = len(profile.technologies)
            logger.info(
                f"[Recon:{domain}] Domain intel: {len(profile.technologies)} tech, "
                f"CMS={profile.cms or 'unknown'}, risk={profile.risk_score}"
            )
        except asyncio.TimeoutError:
            stage.error = "timed out"
        except Exception as e:
            stage.success = False
            stage.error = str(e)
            logger.error(f"[Recon:{domain}] Domain intel error: {e}")

        stage.duration_s = round(time.monotonic() - start, 1)
        return stage

    async def _stage_waf_detection(
        self, domain: str, session: aiohttp.ClientSession,
    ) -> StageResult:
        """Stage: WAF/CDN detection."""
        stage = StageResult(stage="waf_detection")
        if not self._waf_detector:
            stage.success = False
            stage.error = "WAF detector not available"
            return stage

        start = time.monotonic()
        try:
            url = f"https://{domain}/"
            protection: ProtectionInfo = await asyncio.wait_for(
                self._waf_detector.detect(url, session),
                timeout=self.config.waf_timeout,
            )
            stage.data = {
                "waf": protection.waf,
                "confidence": protection.confidence,
                "bypass_techniques": protection.bypass_hints,
                "cdn": protection.cdn,
            }
            if protection.waf:
                stage.finding_count = 1
            logger.info(
                f"[Recon:{domain}] WAF: {protection.waf or 'none'} "
                f"(conf={protection.confidence})"
            )
        except asyncio.TimeoutError:
            stage.error = "timed out"
        except Exception as e:
            stage.success = False
            stage.error = str(e)

        stage.duration_s = round(time.monotonic() - start, 1)
        return stage

    async def _stage_port_scan(self, domain: str) -> StageResult:
        """Stage: Port scanning and service discovery."""
        stage = StageResult(stage="port_scan")
        if not self._port_scanner:
            stage.success = False
            stage.error = "port scanner not available"
            return stage

        start = time.monotonic()
        try:
            port_result: PortScanResult = await asyncio.wait_for(
                self._port_scanner.scan(domain),
                timeout=self.config.port_scan_timeout,
            )
            open_ports = []
            if port_result and port_result.open_ports:
                for p in port_result.open_ports:
                    open_ports.append({
                        "port": p.port,
                        "service": p.service,
                        "banner": getattr(p, "banner", ""),
                        "version": getattr(p, "version", ""),
                        "risk": getattr(p, "risk", ""),
                    })

            stage.data = {"open_ports": open_ports}
            stage.finding_count = len(open_ports)
            logger.info(
                f"[Recon:{domain}] Ports: {len(open_ports)} open"
            )
        except asyncio.TimeoutError:
            stage.error = "timed out"
        except Exception as e:
            stage.success = False
            stage.error = str(e)
            logger.error(f"[Recon:{domain}] Port scan error: {e}")

        stage.duration_s = round(time.monotonic() - start, 1)
        return stage

    async def _stage_nuclei_scan(
        self,
        domain: str,
        technologies: Optional[List[str]] = None,
        extra_targets: Optional[List[str]] = None,
    ) -> StageResult:
        """Stage: Nuclei CVE and misconfiguration scanning."""
        stage = StageResult(stage="nuclei_scan")
        if not self._nuclei:
            stage.success = False
            stage.error = "nuclei not available"
            return stage

        start = time.monotonic()
        try:
            # Build target list: main domain + live subdomains
            targets = [f"https://{domain}/"]
            if extra_targets:
                targets.extend(f"https://{t}/" for t in extra_targets[:20])

            nuclei_result: NucleiScanResult = await self._nuclei.scan_batch(
                targets=targets,
                severity=self.config.nuclei_severity,
                technologies=technologies,
                exclude_tags=self.config.nuclei_exclude_tags,
                scan_timeout=self.config.nuclei_timeout,
            )

            stage.data = {
                "total": nuclei_result.total,
                "critical": nuclei_result.critical_count,
                "high": nuclei_result.high_count,
                "cve_count": nuclei_result.cve_count,
                "findings": [f.to_dict() for f in nuclei_result.findings],
                "templates_used": nuclei_result.templates_used,
                "nuclei_version": nuclei_result.nuclei_version,
                "scan_duration": nuclei_result.scan_duration_s,
            }
            stage.finding_count = nuclei_result.total

            if nuclei_result.error:
                stage.error = nuclei_result.error

            logger.info(
                f"[Recon:{domain}] Nuclei: {nuclei_result.total} findings "
                f"({nuclei_result.critical_count}C/{nuclei_result.high_count}H, "
                f"{nuclei_result.cve_count} CVEs)"
            )
        except asyncio.TimeoutError:
            stage.error = "timed out"
        except Exception as e:
            stage.success = False
            stage.error = str(e)
            logger.error(f"[Recon:{domain}] Nuclei error: {e}")

        stage.duration_s = round(time.monotonic() - start, 1)
        return stage

    async def _stage_crawl(
        self, domain: str, session: aiohttp.ClientSession,
    ) -> StageResult:
        """Stage: Recursive web crawling for URL discovery."""
        stage = StageResult(stage="crawl")
        if not self._crawler:
            stage.success = False
            stage.error = "crawler not available"
            return stage

        start = time.monotonic()
        try:
            url = f"https://{domain}/"
            crawl_result: CrawlResult = await asyncio.wait_for(
                self._crawler.crawl(
                    url,
                    max_depth=self.config.crawl_depth,
                    max_pages=self.config.crawl_max_pages,
                    session=session,
                ),
                timeout=self.config.crawl_timeout,
            )
            stage.data = {
                "pages_crawled": len(crawl_result.pages),
                "urls_found": len(crawl_result.all_urls),
                "forms_found": len(crawl_result.form_targets),
                "js_files": len(crawl_result.script_urls),
            }
            stage.finding_count = len(crawl_result.all_urls)
            logger.info(
                f"[Recon:{domain}] Crawl: {len(crawl_result.pages)} pages, "
                f"{len(crawl_result.all_urls)} URLs"
            )
        except asyncio.TimeoutError:
            stage.error = "timed out"
        except Exception as e:
            stage.success = False
            stage.error = str(e)

        stage.duration_s = round(time.monotonic() - start, 1)
        return stage

    # ────────── Pipeline Orchestration ──────────

    async def run(
        self,
        domain: str,
        session: Optional[aiohttp.ClientSession] = None,
    ) -> DomainReconResult:
        """
        Run the full recon pipeline on a single domain.

        Stages execute in dependency order:
            1. [Parallel] Subdomain Enum + Domain Intel + WAF Detection
            2. Port Scan
            3. Nuclei CVE Scan (uses tech stack from step 1 + subdomains)
            4. [Optional] Crawl

        Args:
            domain: Target domain (e.g. "example.com")
            session: Optional aiohttp session to reuse

        Returns:
            DomainReconResult with all stage outputs
        """
        result = DomainReconResult(
            domain=domain,
            started_at=datetime.utcnow().isoformat(),
        )

        # Check cooldown
        if self.db and HAS_DB:
            cooldown_key = f"_recon_{domain}"
            try:
                if self.db.is_domain_on_cooldown(cooldown_key, self.config.cooldown_hours):
                    result.error = f"on cooldown (scanned within {self.config.cooldown_hours}h)"
                    logger.info(f"[Recon:{domain}] Skipping — on cooldown")
                    return result
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass

        start = time.monotonic()
        logger.info(f"[Recon:{domain}] Starting recon pipeline")

        own_session = session is None
        if own_session:
            timeout = aiohttp.ClientTimeout(total=30, connect=10)
            connector = aiohttp.TCPConnector(limit=20, ssl=False)
            session = aiohttp.ClientSession(timeout=timeout, connector=connector)

        try:
            # ── Phase 1: Parallel discovery ──
            await self._notify_progress(domain, "discovery", 0.0)

            phase1_tasks = []
            if self.config.subdomain_enum:
                phase1_tasks.append(self._stage_subdomain_enum(domain, session))
            if self.config.domain_intel:
                phase1_tasks.append(self._stage_domain_intel(domain, session))
            if self.config.waf_detection:
                phase1_tasks.append(self._stage_waf_detection(domain, session))

            if phase1_tasks:
                phase1_results = await asyncio.gather(
                    *phase1_tasks, return_exceptions=True,
                )
                for r in phase1_results:
                    if isinstance(r, StageResult):
                        result.stages[r.stage] = r
                    elif isinstance(r, Exception):
                        logger.error(f"[Recon:{domain}] Phase 1 error: {r}")

            # Extract data from phase 1 for downstream stages
            subenum_stage = result.stages.get("subdomain_enum")
            intel_stage = result.stages.get("domain_intel")
            waf_stage = result.stages.get("waf_detection")

            if subenum_stage and subenum_stage.data:
                result.subdomains_found = subenum_stage.data.get("total_found", 0)
                result.subdomains_live = subenum_stage.data.get("total_live", 0)
                result.live_subdomains = subenum_stage.data.get("live_subdomains", [])

            technologies: List[str] = []
            if intel_stage and intel_stage.data:
                technologies = intel_stage.data.get("technologies", [])
                result.technologies = technologies
                result.cms = intel_stage.data.get("cms", "")

            if waf_stage and waf_stage.data:
                result.waf = waf_stage.data.get("waf", "")

            await self._notify_progress(domain, "scanning", 0.3)

            # ── Phase 2: Port scan ──
            if self.config.port_scan:
                port_stage = await self._stage_port_scan(domain)
                result.stages["port_scan"] = port_stage
                if port_stage.data:
                    result.open_ports = port_stage.data.get("open_ports", [])

            await self._notify_progress(domain, "nuclei", 0.5)

            # ── Phase 3: Nuclei CVE scan ──
            if self.config.nuclei_scan:
                # Feed live subdomains + tech stack to nuclei
                extra_targets = result.live_subdomains[:20] if result.live_subdomains else None
                nuclei_stage = await self._stage_nuclei_scan(
                    domain,
                    technologies=technologies,
                    extra_targets=extra_targets,
                )
                result.stages["nuclei_scan"] = nuclei_stage
                if nuclei_stage.data:
                    result.nuclei_findings = nuclei_stage.data.get("total", 0)
                    result.nuclei_critical = nuclei_stage.data.get("critical", 0)
                    result.nuclei_high = nuclei_stage.data.get("high", 0)
                    result.cve_count = nuclei_stage.data.get("cve_count", 0)

            await self._notify_progress(domain, "crawl", 0.8)

            # ── Phase 4: Optional crawl ──
            if self.config.crawl:
                crawl_stage = await self._stage_crawl(domain, session)
                result.stages["crawl"] = crawl_stage
                if crawl_stage.data:
                    result.crawled_urls = crawl_stage.data.get("urls_found", 0)

        except Exception as e:
            result.error = str(e)
            logger.error(f"[Recon:{domain}] Pipeline error: {e}")
        finally:
            if own_session and session:
                await session.close()

        result.total_duration_s = round(time.monotonic() - start, 1)
        result.finished_at = datetime.utcnow().isoformat()
        result.risk_score = result.compute_risk_score()

        # Mark cooldown
        if self.db and HAS_DB:
            try:
                self.db.add_seen_domain(f"_recon_{domain}")
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass

        await self._notify_progress(domain, "complete", 1.0)

        logger.info(
            f"[Recon:{domain}] Complete: risk={result.risk_score}/10, "
            f"{result.total_findings} findings, {result.total_duration_s}s"
        )

        return result

    async def run_batch(
        self,
        domains: List[str],
        session: Optional[aiohttp.ClientSession] = None,
    ) -> List[DomainReconResult]:
        """
        Run recon pipeline on multiple domains with concurrency control.

        Args:
            domains: List of target domains
            session: Optional shared aiohttp session

        Returns:
            List of DomainReconResult for each domain
        """
        sem = asyncio.Semaphore(self.config.max_concurrent_domains)

        async def _bounded_run(d: str) -> DomainReconResult:
            async with sem:
                return await self.run(d, session=session)

        logger.info(f"[Recon] Batch scanning {len(domains)} domains (max concurrent: {self.config.max_concurrent_domains})")

        results = await asyncio.gather(
            *[_bounded_run(d) for d in domains],
            return_exceptions=True,
        )

        out: List[DomainReconResult] = []
        for i, r in enumerate(results):
            if isinstance(r, DomainReconResult):
                out.append(r)
            elif isinstance(r, Exception):
                out.append(DomainReconResult(
                    domain=domains[i],
                    error=str(r),
                ))

        # Sort by risk (highest first)
        out.sort(key=lambda x: x.risk_score, reverse=True)
        return out


# ─────────────── Convenience Functions ────────────────────


async def quick_recon(
    domain: str,
    proxy: str = "",
    nuclei: bool = True,
) -> DomainReconResult:
    """
    One-shot domain recon with sensible defaults.

    Args:
        domain: Target domain
        proxy: Optional proxy URL
        nuclei: Whether to run nuclei (requires binary)

    Returns:
        DomainReconResult
    """
    config = ReconConfig(
        nuclei_scan=nuclei and HAS_NUCLEI and is_nuclei_available(),
        crawl=False,
    )
    pipeline = ReconPipeline(config=config, proxy=proxy)
    return await pipeline.run(domain)


# ─────────────── CLI Runner ───────────────────────────────


async def _cli_main() -> None:
    """CLI entry point for standalone recon."""
    import sys
    import json as _json

    if len(sys.argv) < 2:
        print("Usage: python recon_pipeline.py <domain> [domain2 ...] [--json] [--no-nuclei]")
        print("  --json        Output raw JSON instead of summary")
        print("  --no-nuclei   Skip Nuclei scan")
        print("  --crawl       Enable web crawling")
        sys.exit(1)

    domains = []
    json_output = False
    use_nuclei = True
    use_crawl = False

    for arg in sys.argv[1:]:
        if arg == "--json":
            json_output = True
        elif arg == "--no-nuclei":
            use_nuclei = False
        elif arg == "--crawl":
            use_crawl = True
        elif not arg.startswith("-"):
            domains.append(arg)

    config = ReconConfig(
        nuclei_scan=use_nuclei,
        crawl=use_crawl,
    )
    pipeline = ReconPipeline(config=config)

    if len(domains) == 1:
        result = await pipeline.run(domains[0])
        results = [result]
    else:
        results = await pipeline.run_batch(domains)

    if json_output:
        print(_json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in results:
            print(r.telegram_summary().replace("<b>", "").replace("</b>", "")
                  .replace("<code>", "").replace("</code>", ""))
            print(f"  Stages: {', '.join(f'{k}({v.duration_s}s)' for k, v in r.stages.items())}")
            print()


if __name__ == "__main__":
    asyncio.run(_cli_main())
