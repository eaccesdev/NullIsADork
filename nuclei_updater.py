"""
MadyDorker — Nuclei Template Auto-Updater

Periodically checks for and pulls latest nuclei-templates from
ProjectDiscovery's GitHub repository.  Also supports custom template
directories.

Purely additive — does NOT modify existing NucleiRunner logic.

Usage:
    from nuclei_updater import NucleiTemplateUpdater

    updater = NucleiTemplateUpdater()
    result = await updater.update()       # Pull latest templates
    info = await updater.check_update()   # Check without pulling
    
    # Auto-update loop (run in background)
    await updater.auto_update_loop(interval_hours=24)
"""

from __future__ import annotations

import asyncio
import os
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from loguru import logger

try:
    import aiohttp
    HAS_AIOHTTP = True
except ImportError:
    HAS_AIOHTTP = False


# ──── Data Models ────

@dataclass
class UpdateResult:
    """Result of an update operation."""
    success: bool = False
    templates_before: int = 0
    templates_after: int = 0
    new_templates: int = 0
    updated_at: float = 0.0
    version: str = ""
    error: str = ""
    duration_s: float = 0.0

    @property
    def summary(self) -> str:
        if not self.success:
            return f"❌ Update failed: {self.error}"
        if self.new_templates > 0:
            return (
                f"✅ Updated nuclei-templates: "
                f"{self.templates_before} → {self.templates_after} "
                f"(+{self.new_templates} new) in {self.duration_s:.1f}s"
            )
        return f"✅ Templates up to date ({self.templates_after} templates)"


@dataclass
class TemplateStats:
    """Statistics about installed templates."""
    total: int = 0
    by_severity: Dict[str, int] = field(default_factory=dict)
    by_type: Dict[str, int] = field(default_factory=dict)
    last_updated: float = 0.0
    version: str = ""


class NucleiTemplateUpdater:
    """
    Manages nuclei-templates updates via nuclei CLI or direct Git pull.
    """

    # GitHub API endpoint for latest release
    GITHUB_API = "https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest"

    # Default template locations (in order of preference)
    DEFAULT_TEMPLATE_DIRS = [
        os.path.expanduser("~/nuclei-templates"),
        os.path.expanduser("~/.local/nuclei-templates"),
        "/opt/nuclei-templates",
    ]

    def __init__(
        self,
        templates_dir: str = "",
        nuclei_binary: str = "",
        auto_install: bool = False,
    ):
        self.templates_dir = templates_dir or self._find_templates_dir()
        self.nuclei_binary = nuclei_binary or self._find_nuclei()
        self.auto_install = auto_install
        self._last_check: float = 0
        self._last_version: str = ""
        self._running = False

    def _find_templates_dir(self) -> str:
        """Find existing templates directory."""
        for d in self.DEFAULT_TEMPLATE_DIRS:
            if os.path.isdir(d):
                return d
        return self.DEFAULT_TEMPLATE_DIRS[0]  # Default to ~/nuclei-templates

    def _find_nuclei(self) -> str:
        """Find nuclei binary."""
        paths = [
            "nuclei",
            os.path.expanduser("~/go/bin/nuclei"),
            "/usr/local/bin/nuclei",
            os.path.expanduser("~/.pdtm/go/bin/nuclei"),
        ]
        for p in paths:
            if "/" in p:
                if os.path.isfile(p) and os.access(p, os.X_OK):
                    return p
            else:
                found = shutil.which(p)
                if found:
                    return found
        return ""

    def _count_templates(self) -> int:
        """Count .yaml template files in the templates directory."""
        tdir = Path(self.templates_dir)
        if not tdir.exists():
            return 0
        return sum(1 for _ in tdir.rglob("*.yaml"))

    # ──── Update Methods ────

    async def check_update(self) -> Dict[str, Any]:
        """
        Check GitHub for the latest release without pulling.
        Returns dict with version, published_at, download_url.
        """
        if not HAS_AIOHTTP:
            return {"error": "aiohttp not available"}

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    self.GITHUB_API,
                    timeout=aiohttp.ClientTimeout(total=15),
                    headers={"Accept": "application/vnd.github.v3+json"},
                ) as resp:
                    if resp.status != 200:
                        return {"error": f"GitHub API returned {resp.status}"}
                    data = await resp.json()
                    return {
                        "version": data.get("tag_name", ""),
                        "published_at": data.get("published_at", ""),
                        "html_url": data.get("html_url", ""),
                        "current_count": self._count_templates(),
                    }
        except Exception as e:
            return {"error": str(e)}

    async def update(self) -> UpdateResult:
        """
        Update nuclei templates using the nuclei binary or git.

        Calls `nuclei -update-templates` if binary is available,
        otherwise falls back to `git pull` if the templates dir is a
        git repository.
        """
        result = UpdateResult()
        result.templates_before = self._count_templates()
        start = time.time()

        try:
            if self.nuclei_binary:
                result = await self._update_via_nuclei(result)
            elif os.path.isdir(os.path.join(self.templates_dir, ".git")):
                result = await self._update_via_git(result)
            else:
                result.error = (
                    "No nuclei binary found and templates dir is not a git repo. "
                    "Install nuclei or clone nuclei-templates."
                )
                return result

            result.templates_after = self._count_templates()
            result.new_templates = max(0, result.templates_after - result.templates_before)
            result.updated_at = time.time()
            result.duration_s = time.time() - start
            result.success = not result.error

            self._last_check = time.time()
            if result.success:
                logger.info(f"[Nuclei] {result.summary}")

        except Exception as e:
            result.error = str(e)
            result.duration_s = time.time() - start
            logger.error(f"[Nuclei] Update failed: {e}")

        return result

    async def _update_via_nuclei(self, result: UpdateResult) -> UpdateResult:
        """Run `nuclei -update-templates`."""
        try:
            proc = await asyncio.create_subprocess_exec(
                self.nuclei_binary, "-update-templates",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=300)
            output = (stdout or b"").decode(errors="replace")
            err_output = (stderr or b"").decode(errors="replace")

            if proc.returncode != 0:
                result.error = f"nuclei exited {proc.returncode}: {err_output[:200]}"
            else:
                # Try to extract version from output
                for line in output.splitlines():
                    if "version" in line.lower():
                        result.version = line.strip()
                        break
        except asyncio.TimeoutError:
            result.error = "Template update timed out after 300s"
        except FileNotFoundError:
            result.error = f"Nuclei binary not found: {self.nuclei_binary}"

        return result

    async def _update_via_git(self, result: UpdateResult) -> UpdateResult:
        """Run `git -C <templates_dir> pull`."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "git", "-C", self.templates_dir, "pull", "--ff-only",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
            output = (stdout or b"").decode(errors="replace")

            if proc.returncode != 0:
                err_output = (stderr or b"").decode(errors="replace")
                result.error = f"git pull failed: {err_output[:200]}"
            elif "Already up to date" in output:
                pass  # No updates
            else:
                logger.info(f"[Nuclei] git pull: {output.strip()[:200]}")
        except asyncio.TimeoutError:
            result.error = "git pull timed out after 120s"
        except FileNotFoundError:
            result.error = "git not found in PATH"

        return result

    # ──── Auto-Update Loop ────

    async def auto_update_loop(self, interval_hours: float = 24):
        """
        Background loop that periodically updates templates.

        Designed to be run as an asyncio task:
            task = asyncio.create_task(updater.auto_update_loop())
        """
        self._running = True
        interval_s = interval_hours * 3600
        logger.info(
            f"[Nuclei] Auto-update loop started (interval={interval_hours}h)"
        )

        while self._running:
            try:
                result = await self.update()
                if result.new_templates > 0:
                    logger.info(
                        f"[Nuclei] Auto-update: +{result.new_templates} templates"
                    )
            except Exception as e:
                logger.error(f"[Nuclei] Auto-update error: {e}")

            await asyncio.sleep(interval_s)

    def stop(self):
        """Stop the auto-update loop."""
        self._running = False

    # ──── Stats ────

    def get_stats(self) -> TemplateStats:
        """
        Count templates by severity and type.

        This scans YAML files — may be slow for large template sets.
        Use sparingly.
        """
        stats = TemplateStats()
        tdir = Path(self.templates_dir)
        if not tdir.exists():
            return stats

        for yaml_path in tdir.rglob("*.yaml"):
            stats.total += 1
            # Classify by parent directory (e.g., cves/, vulnerabilities/, etc.)
            parent = yaml_path.parent.name
            stats.by_type[parent] = stats.by_type.get(parent, 0) + 1

            # Quick severity extraction (avoid full YAML parse)
            try:
                content = yaml_path.read_text(errors="replace")
                for line in content.splitlines()[:30]:
                    line = line.strip()
                    if line.startswith("severity:"):
                        sev = line.split(":", 1)[1].strip().lower()
                        stats.by_severity[sev] = stats.by_severity.get(sev, 0) + 1
                        break
            except Exception:
                pass

        stats.last_updated = self._last_check
        return stats

    # ──── Telegram Helpers ────

    def status_text(self) -> str:
        """Return formatted update status for Telegram."""
        count = self._count_templates()
        tdir = self.templates_dir
        binary = "✅" if self.nuclei_binary else "❌"

        lines = [
            "🔬 <b>Nuclei Template Status</b>\n",
            f"Binary: {binary} {self.nuclei_binary or 'Not found'}",
            f"Templates dir: <code>{tdir}</code>",
            f"Template count: <b>{count:,}</b>",
        ]

        if self._last_check:
            age = int(time.time() - self._last_check)
            if age < 3600:
                lines.append(f"Last check: {age // 60}m ago")
            elif age < 86400:
                lines.append(f"Last check: {age // 3600}h ago")
            else:
                lines.append(f"Last check: {age // 86400}d ago")

        lines.append(f"\nAuto-update: {'🟢 Running' if self._running else '⚪ Stopped'}")

        return "\n".join(lines)
