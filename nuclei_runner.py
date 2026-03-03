"""
MadyDorker v7.1 — Nuclei Template Integration for CVE Scanning

Wraps ProjectDiscovery's Nuclei scanner to leverage 12,000+ community templates
for CVE detection, misconfiguration checking, and technology fingerprinting.

Features:
  - Auto-detects nuclei binary (PATH or ~/go/bin)
  - Technology-aware template selection (WordPress, Laravel, Apache, etc.)
  - Severity filtering (critical/high by default)
  - JSON output parsing → NucleiResult dataclass
  - Rate limiting and timeout controls
  - Proxy support (reuses pipeline proxy)
  - Batch scanning of multiple targets
  - Graceful degradation when nuclei not installed
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from loguru import logger

# ─────────────────────── Result Dataclasses ───────────────────────


@dataclass
class NucleiResult:
    """Single finding from a Nuclei scan."""

    template_id: str = ""
    template_name: str = ""
    severity: str = ""           # critical, high, medium, low, info
    vuln_type: str = ""          # cve, misconfiguration, exposure, etc.
    matched_url: str = ""
    matched_at: str = ""         # specific match location
    host: str = ""
    ip: str = ""
    extracted_results: List[str] = field(default_factory=list)
    curl_command: str = ""
    description: str = ""
    reference: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    cve_id: str = ""             # e.g. CVE-2024-1234
    cvss_score: float = 0.0
    matcher_name: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_cve(self) -> bool:
        return bool(self.cve_id)

    @property
    def severity_rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(
            self.severity.lower(), -1
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "template_name": self.template_name,
            "severity": self.severity,
            "type": self.vuln_type,
            "url": self.matched_url,
            "host": self.host,
            "cve": self.cve_id,
            "cvss": self.cvss_score,
            "description": self.description,
            "references": self.reference,
            "tags": self.tags,
            "extracted": self.extracted_results,
        }

    def telegram_summary(self) -> str:
        sev_emoji = {
            "critical": "🔴", "high": "🟠", "medium": "🟡",
            "low": "🔵", "info": "⚪",
        }.get(self.severity.lower(), "⚫")

        lines = [
            f"{sev_emoji} <b>[{self.severity.upper()}]</b> {self.template_name}",
            f"🎯 <code>{self.matched_url}</code>",
        ]
        if self.cve_id:
            lines.append(f"🛡 CVE: <b>{self.cve_id}</b> (CVSS {self.cvss_score})")
        if self.description:
            desc = self.description[:200]
            lines.append(f"📝 {desc}")
        if self.extracted_results:
            lines.append(f"📦 Extracted: <code>{', '.join(self.extracted_results[:3])}</code>")
        return "\n".join(lines)


@dataclass
class NucleiScanResult:
    """Aggregated results from a Nuclei scan run."""

    target: str = ""
    findings: List[NucleiResult] = field(default_factory=list)
    templates_used: int = 0
    scan_duration_s: float = 0.0
    error: str = ""
    nuclei_version: str = ""

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.lower() == "critical")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.lower() == "high")

    @property
    def cve_count(self) -> int:
        return sum(1 for f in self.findings if f.is_cve)

    @property
    def total(self) -> int:
        return len(self.findings)

    def findings_by_severity(self) -> Dict[str, List[NucleiResult]]:
        out: Dict[str, List[NucleiResult]] = {}
        for f in self.findings:
            out.setdefault(f.severity.lower(), []).append(f)
        return out


# ─────────────── Technology → Template Tag Mapping ────────────────

# Maps technology/CMS names (lowercase) to nuclei template tags
TECH_TO_TAGS: Dict[str, List[str]] = {
    # CMS
    "wordpress": ["wordpress", "wp-plugin", "wp-theme", "wpscan"],
    "joomla": ["joomla"],
    "drupal": ["drupal"],
    "magento": ["magento"],
    "shopify": ["shopify"],
    "woocommerce": ["wordpress", "woocommerce"],
    "prestashop": ["prestashop"],
    "opencart": ["opencart"],
    # Frameworks
    "laravel": ["laravel"],
    "django": ["django"],
    "flask": ["flask"],
    "spring": ["spring", "springboot"],
    "struts": ["struts", "apache-struts"],
    "rails": ["rails", "ruby-on-rails"],
    "express": ["express", "nodejs"],
    "nextjs": ["nextjs"],
    "nuxt": ["nuxt"],
    "angular": ["angular"],
    "react": ["react"],
    # Servers
    "apache": ["apache"],
    "nginx": ["nginx"],
    "iis": ["iis", "microsoft"],
    "tomcat": ["tomcat", "apache-tomcat"],
    "weblogic": ["weblogic", "oracle"],
    "websphere": ["websphere", "ibm"],
    "jetty": ["jetty"],
    # Databases
    "mysql": ["mysql"],
    "postgresql": ["postgres"],
    "mongodb": ["mongodb"],
    "redis": ["redis"],
    "elasticsearch": ["elasticsearch", "elastic"],
    "couchdb": ["couchdb"],
    # DevOps / Infra
    "jenkins": ["jenkins"],
    "gitlab": ["gitlab"],
    "grafana": ["grafana"],
    "kibana": ["kibana"],
    "docker": ["docker"],
    "kubernetes": ["kubernetes", "k8s"],
    "prometheus": ["prometheus"],
    "sonarqube": ["sonarqube"],
    # Cloud / Services
    "aws": ["aws", "amazon"],
    "azure": ["azure", "microsoft"],
    "gcp": ["gcp", "google-cloud"],
    "cloudflare": ["cloudflare"],
    # Panels
    "phpmyadmin": ["phpmyadmin"],
    "cpanel": ["cpanel"],
    "plesk": ["plesk"],
    "webmin": ["webmin"],
}

# Default tags when no tech stack is known
DEFAULT_TAGS = [
    "cve", "misconfiguration", "exposure", "default-login",
    "unauth", "rce", "sqli", "xss", "ssrf", "lfi",
]


# ─────────────────────── Nuclei Runner ────────────────────────────

class NucleiRunner:
    """
    Async wrapper around the Nuclei scanner binary.

    Usage:
        runner = NucleiRunner()
        if not runner.available:
            print(runner.install_instructions)
            return

        result = await runner.scan("https://example.com",
                                   severity=["critical", "high"],
                                   technologies=["wordpress", "apache"])
    """

    # Possible binary locations
    BINARY_SEARCH_PATHS = [
        "nuclei",
        os.path.expanduser("~/go/bin/nuclei"),
        "/usr/local/bin/nuclei",
        "/usr/bin/nuclei",
        os.path.expanduser("~/.pdtm/go/bin/nuclei"),
    ]

    def __init__(
        self,
        binary_path: str = "",
        templates_dir: str = "",
        proxy: str = "",
        rate_limit: int = 150,
        bulk_size: int = 25,
        concurrency: int = 25,
        timeout: int = 10,
        retries: int = 1,
        max_host_errors: int = 30,
    ):
        self.binary = binary_path or self._find_binary()
        self.templates_dir = templates_dir
        self.proxy = proxy
        self.rate_limit = rate_limit
        self.bulk_size = bulk_size
        self.concurrency = concurrency
        self.timeout = timeout
        self.retries = retries
        self.max_host_errors = max_host_errors
        self._version_cache: str = ""

    @property
    def available(self) -> bool:
        """Check if nuclei binary is accessible."""
        return bool(self.binary) and os.path.isfile(self.binary) if "/" in self.binary else bool(shutil.which(self.binary or "nuclei"))

    @property
    def install_instructions(self) -> str:
        return (
            "Nuclei is not installed. Install it with:\n"
            "  go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest\n"
            "Or download from: https://github.com/projectdiscovery/nuclei/releases\n"
            "Then ensure it's in your PATH or pass binary_path= to NucleiRunner."
        )

    # ────────── Binary Discovery ──────────

    def _find_binary(self) -> str:
        """Search common locations for the nuclei binary."""
        for path in self.BINARY_SEARCH_PATHS:
            if "/" in path:
                if os.path.isfile(path) and os.access(path, os.X_OK):
                    return path
            else:
                found = shutil.which(path)
                if found:
                    return found
        return ""

    async def version(self) -> str:
        """Return nuclei version string."""
        if self._version_cache:
            return self._version_cache
        if not self.available:
            return "not installed"
        try:
            proc = await asyncio.create_subprocess_exec(
                self.binary, "-version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
            # nuclei prints version to stderr
            version_text = stderr.decode().strip()
            # Extract version number (e.g., "v3.3.7")
            for token in version_text.split():
                if token.startswith("v") and "." in token:
                    self._version_cache = token
                    return token
            self._version_cache = version_text[:50]
            return self._version_cache
        except Exception as e:
            logger.debug(f"nuclei version check failed: {e}")
            return "unknown"

    # ────────── Template Tag Selection ──────────

    def select_tags(
        self,
        technologies: Optional[List[str]] = None,
        extra_tags: Optional[List[str]] = None,
    ) -> List[str]:
        """
        Convert a list of detected technologies to nuclei template tags.

        Args:
            technologies: List of tech names (from DomainIntel, WAFDetector, etc.)
            extra_tags: Additional tags to include

        Returns:
            Deduplicated list of nuclei tags
        """
        tags: Set[str] = set()

        if technologies:
            for tech in technologies:
                tech_lower = tech.lower().strip()
                if tech_lower in TECH_TO_TAGS:
                    tags.update(TECH_TO_TAGS[tech_lower])
                else:
                    # Try partial matching
                    for key, vals in TECH_TO_TAGS.items():
                        if key in tech_lower or tech_lower in key:
                            tags.update(vals)
                            break

        if extra_tags:
            tags.update(extra_tags)

        if not tags:
            # Fallback: Use broad default tags
            tags.update(DEFAULT_TAGS)

        return sorted(tags)

    # ────────── Core Scan Methods ──────────

    def _build_command(
        self,
        targets_file: str,
        output_file: str,
        severity: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        exclude_tags: Optional[List[str]] = None,
        template_ids: Optional[List[str]] = None,
        extra_args: Optional[List[str]] = None,
    ) -> List[str]:
        """Build the nuclei command line."""
        cmd = [
            self.binary,
            "-l", targets_file,
            "-jsonl",
            "-o", output_file,
            "-silent",
            "-rate-limit", str(self.rate_limit),
            "-bulk-size", str(self.bulk_size),
            "-concurrency", str(self.concurrency),
            "-timeout", str(self.timeout),
            "-retries", str(self.retries),
            "-max-host-error", str(self.max_host_errors),
            "-no-color",
            "-stats",
        ]

        if severity:
            cmd.extend(["-severity", ",".join(s.lower() for s in severity)])

        if tags:
            cmd.extend(["-tags", ",".join(tags)])

        if exclude_tags:
            cmd.extend(["-etags", ",".join(exclude_tags)])

        if template_ids:
            cmd.extend(["-id", ",".join(template_ids)])

        if self.templates_dir:
            cmd.extend(["-t", self.templates_dir])

        if self.proxy:
            cmd.extend(["-proxy", self.proxy])

        if extra_args:
            cmd.extend(extra_args)

        return cmd

    def _parse_finding(self, line: str) -> Optional[NucleiResult]:
        """Parse a single JSONL line from nuclei output."""
        try:
            data = json.loads(line.strip())
        except (json.JSONDecodeError, ValueError):
            return None

        info = data.get("info", {})
        classification = info.get("classification", {})

        # Extract CVE ID
        cve_id = ""
        cve_ids = classification.get("cve-id") or []
        if isinstance(cve_ids, list) and cve_ids:
            cve_id = cve_ids[0]
        elif isinstance(cve_ids, str):
            cve_id = cve_ids

        # Extract CVSS score
        cvss = 0.0
        cvss_metrics = classification.get("cvss-metrics", "")
        cvss_score = classification.get("cvss-score")
        if cvss_score:
            try:
                cvss = float(cvss_score)
            except (ValueError, TypeError):
                pass

        # Extract results
        extracted = data.get("extracted-results") or []
        if isinstance(extracted, str):
            extracted = [extracted]

        return NucleiResult(
            template_id=data.get("template-id", ""),
            template_name=info.get("name", data.get("template-id", "")),
            severity=info.get("severity", "unknown"),
            vuln_type=data.get("type", info.get("type", "")),
            matched_url=data.get("matched-at", data.get("host", "")),
            matched_at=data.get("matched-at", ""),
            host=data.get("host", ""),
            ip=data.get("ip", ""),
            extracted_results=extracted,
            curl_command=data.get("curl-command", ""),
            description=info.get("description", ""),
            reference=info.get("reference") or [],
            tags=info.get("tags") or [],
            cve_id=cve_id,
            cvss_score=cvss,
            matcher_name=data.get("matcher-name", ""),
            raw=data,
        )

    async def scan(
        self,
        target: str,
        severity: Optional[List[str]] = None,
        technologies: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        exclude_tags: Optional[List[str]] = None,
        template_ids: Optional[List[str]] = None,
        scan_timeout: int = 600,
        extra_args: Optional[List[str]] = None,
    ) -> NucleiScanResult:
        """
        Run Nuclei against a single target or URL.

        Args:
            target: URL or host to scan
            severity: Filter by severity (default: critical, high)
            technologies: Detected tech for smart template selection
            tags: Override template tags (if not provided, derived from technologies)
            exclude_tags: Tags to exclude
            template_ids: Specific template IDs to run
            scan_timeout: Max scan duration in seconds
            extra_args: Additional CLI arguments

        Returns:
            NucleiScanResult with all findings
        """
        return (await self.scan_batch(
            targets=[target],
            severity=severity,
            technologies=technologies,
            tags=tags,
            exclude_tags=exclude_tags,
            template_ids=template_ids,
            scan_timeout=scan_timeout,
            extra_args=extra_args,
        ))

    async def scan_batch(
        self,
        targets: List[str],
        severity: Optional[List[str]] = None,
        technologies: Optional[List[str]] = None,
        tags: Optional[List[str]] = None,
        exclude_tags: Optional[List[str]] = None,
        template_ids: Optional[List[str]] = None,
        scan_timeout: int = 900,
        extra_args: Optional[List[str]] = None,
    ) -> NucleiScanResult:
        """
        Run Nuclei against multiple targets.

        Args:
            targets: List of URLs or hosts
            severity: Filter by severity (default: critical, high)
            technologies: Detected tech for smart template selection
            tags: Override template tags
            exclude_tags: Tags to exclude
            template_ids: Specific template IDs to run
            scan_timeout: Max scan duration in seconds
            extra_args: Additional CLI arguments

        Returns:
            NucleiScanResult with aggregated findings
        """
        result = NucleiScanResult(
            target=targets[0] if len(targets) == 1 else f"{len(targets)} targets",
        )

        if not self.available:
            result.error = "nuclei binary not found"
            logger.warning(f"Nuclei not available: {self.install_instructions}")
            return result

        # Defaults
        if severity is None:
            severity = ["critical", "high", "medium"]

        # Build tags from technology stack if not explicitly provided
        if tags is None and not template_ids:
            tags = self.select_tags(technologies=technologies)

        # Exclude noisy / slow tags by default
        if exclude_tags is None:
            exclude_tags = ["dos", "fuzz", "intrusive"]

        tmpdir = tempfile.mkdtemp(prefix="nuclei_")
        targets_file = os.path.join(tmpdir, "targets.txt")
        output_file = os.path.join(tmpdir, "output.jsonl")

        try:
            # Write targets
            with open(targets_file, "w") as f:
                f.write("\n".join(targets))

            cmd = self._build_command(
                targets_file=targets_file,
                output_file=output_file,
                severity=severity,
                tags=tags,
                exclude_tags=exclude_tags,
                template_ids=template_ids,
                extra_args=extra_args,
            )

            logger.info(
                f"Nuclei scan: {len(targets)} target(s), "
                f"severity={severity}, tags={len(tags or [])} tag(s)"
            )
            logger.debug(f"Nuclei cmd: {' '.join(cmd)}")

            import time
            start = time.monotonic()

            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            stdout, stderr = b"", b""
            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=scan_timeout
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                result.error = f"scan timed out after {scan_timeout}s"
                logger.warning(f"Nuclei scan timed out: {result.error}")

            elapsed = time.monotonic() - start
            result.scan_duration_s = round(elapsed, 1)
            result.nuclei_version = await self.version()

            # Parse stats from stderr
            stderr_text = stderr.decode(errors="replace") if stderr else ""
            if "templates loaded" in stderr_text.lower():
                for line in stderr_text.split("\n"):
                    if "templates loaded" in line.lower():
                        # Try to extract template count
                        for token in line.split():
                            if token.isdigit():
                                result.templates_used = int(token)
                                break

            # Parse JSONL output
            if os.path.exists(output_file):
                with open(output_file, "r") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        finding = self._parse_finding(line)
                        if finding:
                            result.findings.append(finding)

            # Sort by severity (critical first)
            result.findings.sort(key=lambda f: f.severity_rank, reverse=True)

            logger.info(
                f"Nuclei scan complete: {result.total} finding(s) "
                f"({result.critical_count}C/{result.high_count}H) "
                f"in {result.scan_duration_s}s"
            )

        except FileNotFoundError:
            result.error = "nuclei binary not found at runtime"
            logger.error(result.error)
        except Exception as e:
            result.error = str(e)
            logger.error(f"Nuclei scan error: {e}")
        finally:
            # Cleanup
            try:
                import shutil as _shutil
                _shutil.rmtree(tmpdir, ignore_errors=True)
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                pass

        return result

    # ────────── Quick Scan Profiles ──────────

    async def quick_cve_scan(
        self,
        target: str,
        scan_timeout: int = 300,
    ) -> NucleiScanResult:
        """Fast CVE-only scan (critical + high severity, cve tag only)."""
        return await self.scan(
            target=target,
            severity=["critical", "high"],
            tags=["cve"],
            scan_timeout=scan_timeout,
        )

    async def misconfig_scan(
        self,
        target: str,
        scan_timeout: int = 300,
    ) -> NucleiScanResult:
        """Scan for misconfigurations and default credentials."""
        return await self.scan(
            target=target,
            severity=["critical", "high", "medium"],
            tags=["misconfiguration", "default-login", "exposure", "unauth"],
            scan_timeout=scan_timeout,
        )

    async def tech_scan(
        self,
        target: str,
        technologies: List[str],
        scan_timeout: int = 300,
    ) -> NucleiScanResult:
        """Technology-specific scan based on detected tech stack."""
        return await self.scan(
            target=target,
            technologies=technologies,
            scan_timeout=scan_timeout,
        )

    async def full_scan(
        self,
        target: str,
        scan_timeout: int = 900,
    ) -> NucleiScanResult:
        """Full scan with all severity levels and default templates."""
        return await self.scan(
            target=target,
            severity=["critical", "high", "medium", "low"],
            tags=None,
            template_ids=None,
            scan_timeout=scan_timeout,
            extra_args=["-as"],  # automatic selection based on wappalyzer
        )

    # ────────── Template Management ──────────

    async def update_templates(self) -> bool:
        """Run nuclei -update-templates to fetch latest community templates."""
        if not self.available:
            return False
        try:
            proc = await asyncio.create_subprocess_exec(
                self.binary, "-update-templates",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=120)
            logger.info("Nuclei templates updated successfully")
            return proc.returncode == 0
        except Exception as e:
            logger.error(f"Failed to update nuclei templates: {e}")
            return False

    async def list_tags(self) -> List[str]:
        """List available nuclei template tags."""
        if not self.available:
            return []
        try:
            proc = await asyncio.create_subprocess_exec(
                self.binary, "-tl", "-silent",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
            return [line.strip() for line in stdout.decode().split("\n") if line.strip()]
        except Exception:
            return []


# ─────────────────── Convenience Functions ────────────────────────


async def nuclei_scan(
    target: str,
    severity: Optional[List[str]] = None,
    technologies: Optional[List[str]] = None,
    proxy: str = "",
    scan_timeout: int = 600,
) -> NucleiScanResult:
    """
    One-shot convenience function for running a Nuclei scan.

    Args:
        target: URL or host to scan
        severity: Filter severity levels
        technologies: Detected tech for template selection
        proxy: Proxy URL
        scan_timeout: Max duration

    Returns:
        NucleiScanResult
    """
    runner = NucleiRunner(proxy=proxy)
    if not runner.available:
        logger.warning("Nuclei not installed — skipping CVE scan")
        return NucleiScanResult(target=target, error="nuclei not installed")
    return await runner.scan(
        target=target,
        severity=severity,
        technologies=technologies,
        scan_timeout=scan_timeout,
    )


def is_nuclei_available() -> bool:
    """Quick check if nuclei binary exists."""
    return NucleiRunner().available
