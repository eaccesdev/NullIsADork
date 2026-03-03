"""
MadyDorker — Scope Management

First-class scope definition with enforcement.  Supports in-scope and
out-of-scope domains/IPs/wildcards, plus import from HackerOne and
Bugcrowd scope files.

Purely additive — does NOT modify existing scan logic.  Used as an optional
gate that callers can check before processing a URL.

Usage:
    from scope_manager import ScopeManager

    scope = ScopeManager()
    scope.add_in_scope("*.example.com")
    scope.add_in_scope("10.0.0.0/24")
    scope.add_out_of_scope("admin.example.com")

    if scope.is_in_scope("https://shop.example.com/cart"):
        # proceed with scan
    else:
        # skip

    # Import from HackerOne scope JSON
    scope.import_hackerone("scope.json")
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from loguru import logger


class ScopeManager:
    """
    Manages in-scope and out-of-scope targets with wildcard/CIDR support.

    Scope rules:
      1. If in_scope is empty, everything is in scope (unless out_of_scope blocks it).
      2. If in_scope is non-empty, only matching targets are allowed.
      3. out_of_scope always takes precedence over in_scope.
    """

    def __init__(self):
        self._in_scope_domains: List[str] = []       # Wildcard patterns: *.example.com
        self._out_of_scope_domains: List[str] = []
        self._in_scope_networks: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._out_of_scope_networks: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._in_scope_urls: List[re.Pattern] = []    # URL regex patterns
        self._out_of_scope_urls: List[re.Pattern] = []
        self.enabled: bool = False                     # Disabled by default

    # ──── Adding Rules ────

    def add_in_scope(self, pattern: str) -> None:
        """Add an in-scope pattern (domain wildcard, CIDR, or URL regex)."""
        self._add_rule(pattern, in_scope=True)
        self.enabled = True

    def add_out_of_scope(self, pattern: str) -> None:
        """Add an out-of-scope pattern."""
        self._add_rule(pattern, in_scope=False)

    def _add_rule(self, pattern: str, in_scope: bool) -> None:
        pattern = pattern.strip()
        if not pattern:
            return

        # CIDR notation (e.g., 10.0.0.0/24, 192.168.1.0/16)
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            if in_scope:
                self._in_scope_networks.append(net)
            else:
                self._out_of_scope_networks.append(net)
            return
        except ValueError:
            pass

        # URL pattern (starts with http:// or https://)
        # H-fix: Escape user-supplied patterns to prevent ReDoS; use fnmatch-style
        if pattern.startswith("http://") or pattern.startswith("https://"):
            try:
                # Treat '*' as glob wildcard, escape everything else
                escaped = re.escape(pattern).replace(r'\*', '.*')
                rx = re.compile(escaped, re.IGNORECASE)
                if in_scope:
                    self._in_scope_urls.append(rx)
                else:
                    self._out_of_scope_urls.append(rx)
                return
            except re.error:
                pass

        # Domain wildcard (e.g., *.example.com, example.com)
        pattern = pattern.lower().lstrip(".")
        if in_scope:
            self._in_scope_domains.append(pattern)
        else:
            self._out_of_scope_domains.append(pattern)

    # ──── Scope Check ────

    def is_in_scope(self, url_or_domain: str) -> bool:
        """
        Check if a URL or domain is in scope.

        Returns True if scope is disabled (no rules defined).
        """
        if not self.enabled:
            return True

        # Extract domain and IP from URL
        domain = ""
        ip_str = ""
        if "://" in url_or_domain:
            try:
                parsed = urlparse(url_or_domain)
                domain = (parsed.hostname or "").lower()
            except Exception:
                domain = url_or_domain.lower()
        else:
            domain = url_or_domain.lower().split("/")[0].split(":")[0]

        # Check if domain is an IP
        try:
            ip_obj = ipaddress.ip_address(domain)
            ip_str = str(ip_obj)
        except ValueError:
            pass

        # Out-of-scope checks (always take priority)
        if self._check_out_of_scope(url_or_domain, domain, ip_str):
            return False

        # If no in-scope rules, everything is allowed (except out-of-scope)
        if not self._in_scope_domains and not self._in_scope_networks and not self._in_scope_urls:
            return True

        # In-scope checks
        return self._check_in_scope(url_or_domain, domain, ip_str)

    def _check_out_of_scope(self, url: str, domain: str, ip_str: str) -> bool:
        """Return True if the target is explicitly out of scope."""
        # Domain wildcards
        for pattern in self._out_of_scope_domains:
            if self._domain_matches(domain, pattern):
                return True

        # IP/CIDR
        if ip_str:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                for net in self._out_of_scope_networks:
                    if ip_obj in net:
                        return True
            except ValueError:
                pass

        # URL regex
        for rx in self._out_of_scope_urls:
            if rx.search(url):
                return True

        return False

    def _check_in_scope(self, url: str, domain: str, ip_str: str) -> bool:
        """Return True if the target matches any in-scope rule."""
        # Domain wildcards
        for pattern in self._in_scope_domains:
            if self._domain_matches(domain, pattern):
                return True

        # IP/CIDR
        if ip_str:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                for net in self._in_scope_networks:
                    if ip_obj in net:
                        return True
            except ValueError:
                pass

        # URL regex
        for rx in self._in_scope_urls:
            if rx.search(url):
                return True

        return False

    @staticmethod
    def _domain_matches(domain: str, pattern: str) -> bool:
        """Check if a domain matches a wildcard pattern."""
        if not domain or not pattern:
            return False
        # Exact match
        if domain == pattern:
            return True
        # Wildcard: *.example.com matches sub.example.com
        if pattern.startswith("*."):
            suffix = pattern[1:]  # .example.com
            return domain.endswith(suffix) or domain == pattern[2:]
        # Plain domain: example.com matches example.com and *.example.com
        return domain == pattern or domain.endswith("." + pattern)

    # ──── Import/Export ────

    def import_hackerone(self, filepath: str) -> int:
        """
        Import scope from HackerOne program scope JSON.

        Expected format: {"in_scope": [{"asset_identifier": "*.example.com", ...}], ...}
        Returns count of rules imported.
        """
        count = 0
        try:
            data = json.loads(Path(filepath).read_text())

            for item in data.get("in_scope", []):
                identifier = item.get("asset_identifier", "")
                asset_type = item.get("asset_type", "").upper()
                if identifier and asset_type in ("URL", "DOMAIN", "WILDCARD", "CIDR", ""):
                    self.add_in_scope(identifier)
                    count += 1

            for item in data.get("out_of_scope", []):
                identifier = item.get("asset_identifier", "")
                if identifier:
                    self.add_out_of_scope(identifier)
                    count += 1

            logger.info(f"[Scope] Imported {count} rules from HackerOne scope: {filepath}")
        except Exception as e:
            logger.error(f"[Scope] Failed to import HackerOne scope: {e}")
        return count

    def import_bugcrowd(self, filepath: str) -> int:
        """
        Import scope from Bugcrowd program scope (JSON or plain text).

        Plain text format: one target per line, lines starting with '-' are out-of-scope.
        """
        count = 0
        try:
            content = Path(filepath).read_text().strip()

            # Try JSON first
            try:
                data = json.loads(content)
                for target in data.get("targets", data.get("scope", [])):
                    if isinstance(target, dict):
                        uri = target.get("uri", target.get("target", ""))
                    else:
                        uri = str(target)
                    if uri:
                        self.add_in_scope(uri)
                        count += 1
                return count
            except (json.JSONDecodeError, AttributeError):
                pass

            # Plain text
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("-"):
                    self.add_out_of_scope(line[1:].strip())
                else:
                    self.add_in_scope(line)
                count += 1

            logger.info(f"[Scope] Imported {count} rules from Bugcrowd scope: {filepath}")
        except Exception as e:
            logger.error(f"[Scope] Failed to import Bugcrowd scope: {e}")
        return count

    def export_rules(self) -> Dict[str, Any]:
        """Export all scope rules as a dict."""
        return {
            "enabled": self.enabled,
            "in_scope": {
                "domains": self._in_scope_domains[:],
                "networks": [str(n) for n in self._in_scope_networks],
                "url_patterns": [r.pattern for r in self._in_scope_urls],
            },
            "out_of_scope": {
                "domains": self._out_of_scope_domains[:],
                "networks": [str(n) for n in self._out_of_scope_networks],
                "url_patterns": [r.pattern for r in self._out_of_scope_urls],
            },
        }

    def save(self, filepath: str = "scope_config.json") -> None:
        """Save scope configuration to file."""
        Path(filepath).write_text(json.dumps(self.export_rules(), indent=2))
        logger.info(f"[Scope] Saved configuration to {filepath}")

    def load(self, filepath: str = "scope_config.json") -> bool:
        """Load scope configuration from file."""
        try:
            data = json.loads(Path(filepath).read_text())
            for d in data.get("in_scope", {}).get("domains", []):
                self.add_in_scope(d)
            for n in data.get("in_scope", {}).get("networks", []):
                self.add_in_scope(n)
            for p in data.get("in_scope", {}).get("url_patterns", []):
                self.add_in_scope(p)
            for d in data.get("out_of_scope", {}).get("domains", []):
                self.add_out_of_scope(d)
            for n in data.get("out_of_scope", {}).get("networks", []):
                self.add_out_of_scope(n)
            for p in data.get("out_of_scope", {}).get("url_patterns", []):
                self.add_out_of_scope(p)
            self.enabled = data.get("enabled", bool(self._in_scope_domains or self._in_scope_networks))
            logger.info(f"[Scope] Loaded configuration from {filepath}")
            return True
        except FileNotFoundError:
            return False
        except Exception as e:
            logger.error(f"[Scope] Failed to load config: {e}")
            return False

    # ──── Telegram Helpers ────

    def status_text(self) -> str:
        """Return formatted scope status for Telegram."""
        if not self.enabled:
            return "🎯 Scope enforcement: <b>DISABLED</b> (all targets allowed)"

        lines = ["🎯 <b>Scope Configuration</b>\n"]

        if self._in_scope_domains or self._in_scope_networks:
            lines.append("<b>In Scope:</b>")
            for d in self._in_scope_domains[:10]:
                lines.append(f"  ✅ {d}")
            for n in self._in_scope_networks[:5]:
                lines.append(f"  ✅ {n}")
            total_in = len(self._in_scope_domains) + len(self._in_scope_networks) + len(self._in_scope_urls)
            if total_in > 15:
                lines.append(f"  ... and {total_in - 15} more")

        if self._out_of_scope_domains or self._out_of_scope_networks:
            lines.append("\n<b>Out of Scope:</b>")
            for d in self._out_of_scope_domains[:10]:
                lines.append(f"  ❌ {d}")
            for n in self._out_of_scope_networks[:5]:
                lines.append(f"  ❌ {n}")

        return "\n".join(lines)

    def clear(self) -> None:
        """Remove all scope rules."""
        self._in_scope_domains.clear()
        self._out_of_scope_domains.clear()
        self._in_scope_networks.clear()
        self._out_of_scope_networks.clear()
        self._in_scope_urls.clear()
        self._out_of_scope_urls.clear()
        self.enabled = False
