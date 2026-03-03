"""
threat_correlator.py — Phase 7g Real-Time Threat Correlation Engine

Correlates findings across all pipeline phases to:
- Link discovered card data, credentials, and secrets to their source stores
- Build end-to-end exploitation chains (dork → sqli → dump → exfil)
- Score and rank targets by data yield and exploitability
- Track timeline of all events per target domain
- Detect cross-site patterns (same card at multiple stores)
- Auto-escalate when a complete chain is confirmed

Integrates with:
- persistence.py: Reads card_data, credentials, gateway_keys, stripe_keys,
                  vulnerable_urls, found_secrets, payment_sites, dump_meta
- orchestrator.py: Called from _auto_threat_correlation() on every URL
- reporting.py: Exposes /correlate, /chains, /timeline, /topfinds commands
"""

import time
import json
import hashlib
import sqlite3
from typing import Dict, List, Optional, Tuple, Any
from datetime import datetime, timedelta
from dataclasses import dataclass, field, asdict
from collections import defaultdict
from loguru import logger


# ─────────────────────────────────────────────────────────────────────────────
# Data structures
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ChainStep:
    """One step in an exploitation chain."""
    phase: str          # 7a, 7b, 7c, 7d, 7e, 7f, 7g
    action: str         # ml_filter, payment_detect, card_extract, exfil, etc.
    timestamp: float
    detail: str
    severity: str       # critical, high, medium, low
    data_extracted: bool = False

    def age_str(self) -> str:
        delta = time.time() - self.timestamp
        if delta < 60:
            return f"{int(delta)}s ago"
        if delta < 3600:
            return f"{int(delta/60)}m ago"
        return f"{int(delta/3600)}h ago"


@dataclass
class ExploitChain:
    """Complete exploitation chain for a single target domain."""
    domain: str
    chain_id: str
    first_seen: float
    last_updated: float
    steps: List[ChainStep] = field(default_factory=list)
    cards_found: int = 0
    creds_found: int = 0
    secrets_found: int = 0
    keys_found: int = 0
    data_exfiltrated: bool = False
    chain_complete: bool = False    # dork → vuln → dump → exfil
    risk_score: float = 0.0         # 0–100
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["steps"] = [asdict(s) for s in self.steps]
        d["first_seen_str"] = datetime.fromtimestamp(self.first_seen).strftime("%Y-%m-%d %H:%M")
        d["last_updated_str"] = datetime.fromtimestamp(self.last_updated).strftime("%Y-%m-%d %H:%M")
        return d

    def summary_line(self) -> str:
        parts = []
        if self.cards_found:
            parts.append(f"{self.cards_found}💳")
        if self.creds_found:
            parts.append(f"{self.creds_found}🔑")
        if self.secrets_found:
            parts.append(f"{self.secrets_found}🗝")
        if self.keys_found:
            parts.append(f"{self.keys_found}🔐")
        data_str = " ".join(parts) if parts else "no data yet"
        complete_str = "✅ CHAIN COMPLETE" if self.chain_complete else "⏳ partial"
        return f"{self.domain} | risk={self.risk_score:.0f} | {data_str} | {complete_str}"


@dataclass
class CrossSitePattern:
    """A data point seen across multiple domains (e.g. same card)."""
    pattern_type: str   # card_number, email, ip_address, stripe_key, credential
    value_hash: str     # SHA256 of the actual value (never store raw)
    value_preview: str  # First 4 + last 4 chars for display
    domains: List[str] = field(default_factory=list)
    first_seen: float = 0.0
    count: int = 1


# ─────────────────────────────────────────────────────────────────────────────
# Core engine
# ─────────────────────────────────────────────────────────────────────────────

class ThreatCorrelator:
    """
    Phase 7g Threat Correlation Engine.

    Lives in-process.  All state is rebuilt from the SQLite DB at startup
    and updated incrementally as new findings arrive via correlate_url().
    """

    # Phases present in a "complete" chain
    COMPLETE_CHAIN_PHASES = {"discovery", "vulnerability", "extraction", "exfiltration"}

    def __init__(self, db_path: str = "dorker.db"):
        self.db_path = db_path
        self._chains: Dict[str, ExploitChain] = {}          # domain → chain
        self._cross_patterns: Dict[str, CrossSitePattern] = {}  # hash → pattern
        self._domain_events: Dict[str, List[dict]] = defaultdict(list)  # domain → timeline
        self._correlation_stats = {
            "total_correlated": 0,
            "chains_completed": 0,
            "cross_patterns": 0,
            "targets_ranked": 0,
        }
        # Rebuild state from existing DB findings
        self._rebuild_from_db()

    # ─── public API ──────────────────────────────────────────────────────────

    def correlate_url(self, url: str, event_type: str, detail: str,
                      severity: str = "medium", phase: str = "7g",
                      data: Optional[dict] = None) -> ExploitChain:
        """
        Record a new event for a URL and return its updated chain.
        Called from orchestrator._auto_threat_correlation().
        """
        domain = self._extract_domain(url)
        chain = self._get_or_create_chain(domain)

        # Map event type → chain phase category
        phase_cat = self._classify_phase(event_type)

        step = ChainStep(
            phase=phase,
            action=event_type,
            timestamp=time.time(),
            detail=detail[:200],
            severity=severity,
            data_extracted=(severity in ("critical", "high") and
                            event_type in ("card_found", "cred_found",
                                           "secret_found", "key_found", "dump_complete"))
        )
        chain.steps.append(step)
        chain.last_updated = time.time()

        # Update counters from data
        if data:
            chain.cards_found += data.get("cards", 0)
            chain.creds_found += data.get("creds", 0)
            chain.secrets_found += data.get("secrets", 0)
            chain.keys_found += data.get("keys", 0)
            if data.get("exfiltrated"):
                chain.data_exfiltrated = True

        # Track domain timeline
        self._domain_events[domain].append({
            "ts": time.time(),
            "event": event_type,
            "detail": detail[:100],
            "severity": severity,
        })

        # Update tags
        self._update_tags(chain, event_type, severity)

        # Check if chain is complete
        phases_seen = {self._classify_phase(s.action) for s in chain.steps}
        chain.chain_complete = self.COMPLETE_CHAIN_PHASES.issubset(phases_seen)

        # Recalculate risk score
        chain.risk_score = self._calculate_risk(chain)

        if chain.chain_complete and chain.risk_score >= 70:
            self._correlation_stats["chains_completed"] += 1

        self._correlation_stats["total_correlated"] += 1
        return chain

    def record_cross_pattern(self, pattern_type: str, value: str, domain: str):
        """Record a value seen across multiple domains."""
        h = hashlib.sha256(value.encode()).hexdigest()[:16]
        preview = value[:4] + "…" + value[-4:] if len(value) > 8 else value[:4] + "…"

        if h in self._cross_patterns:
            p = self._cross_patterns[h]
            if domain not in p.domains:
                p.domains.append(domain)
                p.count += 1
                if p.count > 1:
                    self._correlation_stats["cross_patterns"] += 1
        else:
            self._cross_patterns[h] = CrossSitePattern(
                pattern_type=pattern_type,
                value_hash=h,
                value_preview=preview,
                domains=[domain],
                first_seen=time.time(),
                count=1,
            )

    def get_top_targets(self, limit: int = 10) -> List[ExploitChain]:
        """Return top targets ranked by risk score × data yield."""
        sorted_chains = sorted(
            self._chains.values(),
            key=lambda c: (c.risk_score * 2 +
                           c.cards_found * 15 +
                           c.creds_found * 10 +
                           c.secrets_found * 8 +
                           c.keys_found * 12 +
                           (50 if c.chain_complete else 0)),
            reverse=True
        )
        self._correlation_stats["targets_ranked"] = len(sorted_chains)
        return sorted_chains[:limit]

    def get_chain(self, domain: str) -> Optional[ExploitChain]:
        return self._chains.get(domain)

    def get_all_chains(self) -> List[ExploitChain]:
        return list(self._chains.values())

    def get_complete_chains(self) -> List[ExploitChain]:
        return [c for c in self._chains.values() if c.chain_complete]

    def get_cross_patterns(self, min_domains: int = 2) -> List[CrossSitePattern]:
        return [p for p in self._cross_patterns.values() if len(p.domains) >= min_domains]

    def get_domain_timeline(self, domain: str) -> List[dict]:
        """Return chronological event timeline for a domain."""
        events = self._domain_events.get(domain, [])
        return sorted(events, key=lambda e: e["ts"])

    def get_stats(self) -> dict:
        total = len(self._chains)
        complete = len(self.get_complete_chains())
        high_risk = len([c for c in self._chains.values() if c.risk_score >= 70])
        return {
            **self._correlation_stats,
            "total_targets": total,
            "complete_chains": complete,
            "high_risk_targets": high_risk,
            "cross_site_patterns": len(self.get_cross_patterns()),
        }

    def build_report_message(self, chain: ExploitChain) -> str:
        """Build a Telegram-formatted chain report."""
        lines = [
            f"🔗 <b>Threat Chain — {chain.domain}</b>",
            f"<b>Risk:</b> {chain.risk_score:.0f}/100  |  <b>Chain:</b> {'✅ COMPLETE' if chain.chain_complete else '⏳ partial'}",
            f"<b>Data:</b> 💳{chain.cards_found}  🔑{chain.creds_found}  🗝{chain.secrets_found}  🔐{chain.keys_found}",
        ]
        if chain.tags:
            lines.append(f"<b>Tags:</b> {', '.join(chain.tags[:6])}")
        lines.append("")
        lines.append("<b>Steps:</b>")
        for step in chain.steps[-8:]:   # last 8 steps
            icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(step.severity, "⚪")
            lines.append(f"{icon} [{step.age_str()}] {step.action}: {step.detail[:60]}")
        return "\n".join(lines)

    # ─── internal helpers ────────────────────────────────────────────────────

    def _rebuild_from_db(self):
        """Bootstrap chains from all existing DB tables on startup."""
        conn = None
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row

            # Vulnerable URLs → discovery + vulnerability steps
            try:
                for row in conn.execute(
                    "SELECT url, injection_type, confidence, found_at FROM vulnerable_urls"
                ).fetchall():
                    domain = self._extract_domain(row["url"])
                    chain = self._get_or_create_chain(domain, ts=row["found_at"])
                    chain.steps.append(ChainStep("7a", "sqli_found", row["found_at"],
                                                 f"{row['injection_type']} conf={row['confidence']:.2f}",
                                                 "high"))
            except Exception as e:
                logger.debug(f"[Phase 7g] vulnerable_urls table: {e}")

            # Card data → extraction step
            try:
                for row in conn.execute(
                    "SELECT url, found_at FROM card_data WHERE url IS NOT NULL"
                ).fetchall():
                    domain = self._extract_domain(row["url"] or "")
                    if domain:
                        chain = self._get_or_create_chain(domain, ts=row["found_at"])
                        chain.cards_found += 1
                        chain.steps.append(ChainStep("7d", "card_found", row["found_at"],
                                                     "card extracted", "critical", data_extracted=True))
            except Exception as e:
                logger.debug(f"[Phase 7g] card_data table: {e}")

            # Credentials
            try:
                for row in conn.execute(
                    "SELECT url, found_at FROM credentials WHERE url IS NOT NULL"
                ).fetchall():
                    domain = self._extract_domain(row["url"] or "")
                    if domain:
                        chain = self._get_or_create_chain(domain, ts=row["found_at"])
                        chain.creds_found += 1
                        chain.steps.append(ChainStep("7d", "cred_found", row["found_at"],
                                                     "credential extracted", "high", data_extracted=True))
            except Exception as e:
                logger.debug(f"[Phase 7g] credentials table: {e}")

            # Stripe keys → key found
            try:
                for row in conn.execute(
                    "SELECT url, found_at FROM stripe_keys WHERE url IS NOT NULL"
                ).fetchall():
                    domain = self._extract_domain(row["url"] or "")
                    if domain:
                        chain = self._get_or_create_chain(domain, ts=row["found_at"])
                        chain.keys_found += 1
                        chain.steps.append(ChainStep("7b", "key_found", row["found_at"],
                                                     "stripe key found", "critical", data_extracted=True))
            except Exception as e:
                logger.debug(f"[Phase 7g] stripe_keys table: {e}")

            # Found secrets
            try:
                for row in conn.execute(
                    "SELECT url, secret_type, found_at FROM found_secrets WHERE url IS NOT NULL"
                ).fetchall():
                    domain = self._extract_domain(row["url"] or "")
                    if domain:
                        chain = self._get_or_create_chain(domain, ts=row["found_at"])
                        chain.secrets_found += 1
                        chain.steps.append(ChainStep("7c", "secret_found", row["found_at"],
                                                     row["secret_type"] or "unknown", "high",
                                                     data_extracted=True))
            except Exception as e:
                logger.debug(f"[Phase 7g] found_secrets table: {e}")

            # Payment sites → discovery
            try:
                for row in conn.execute(
                    "SELECT url, gateway, discovered_at FROM payment_sites"
                ).fetchall():
                    domain = self._extract_domain(row["url"] or "")
                    if domain:
                        chain = self._get_or_create_chain(domain, ts=row["discovered_at"])
                        chain.steps.append(ChainStep("7b", "payment_site", row["discovered_at"],
                                                     f"gateway={row['gateway']}", "medium"))
            except Exception as e:
                logger.debug(f"[Phase 7g] payment_sites table: {e}")

            # Now recalculate all chains
            for chain in self._chains.values():
                phases_seen = {self._classify_phase(s.action) for s in chain.steps}
                chain.chain_complete = self.COMPLETE_CHAIN_PHASES.issubset(phases_seen)
                chain.risk_score = self._calculate_risk(chain)

            logger.info(f"[Phase 7g] Correlation engine rebuilt: "
                        f"{len(self._chains)} chains, "
                        f"{len(self.get_complete_chains())} complete")
        except Exception as e:
            logger.warning(f"[Phase 7g] DB rebuild skipped: {e}")
        finally:
            if conn:
                conn.close()

    def _get_or_create_chain(self, domain: str, ts: float = None) -> ExploitChain:
        if domain not in self._chains:
            now = ts or time.time()
            cid = hashlib.md5(domain.encode()).hexdigest()[:8]
            self._chains[domain] = ExploitChain(
                domain=domain,
                chain_id=cid,
                first_seen=now,
                last_updated=now,
            )
        return self._chains[domain]

    @staticmethod
    def _extract_domain(url: str) -> str:
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url if url.startswith("http") else "http://" + url)
            host = parsed.netloc.lower()
            return host[4:] if host.startswith("www.") else host
        except Exception:
            return url[:50]

    @staticmethod
    def _classify_phase(action: str) -> str:
        """Map an action name to a chain phase category."""
        discovery_actions = {
            "ml_filter", "suspicious_url", "payment_site", "dork_found",
            "payment_detect", "mobile_app",
        }
        vuln_actions = {
            "sqli_found", "xss_found", "lfi_found", "ssrf_found", "idor_found",
            "nosql_found", "ssti_found", "sqli_error", "payment_sqli",
        }
        extraction_actions = {
            "card_found", "cred_found", "secret_found", "key_found",
            "db_dump", "dump_complete", "stripe_key", "card_extracted",
            "database_credential",
        }
        exfil_actions = {
            "exfil_dns", "exfil_http", "exfil_oob", "exfil_webhook",
            "data_exfiltrated", "exfiltration",
        }
        if action in discovery_actions:
            return "discovery"
        if action in vuln_actions:
            return "vulnerability"
        if action in extraction_actions:
            return "extraction"
        if action in exfil_actions:
            return "exfiltration"
        return "other"

    @staticmethod
    def _calculate_risk(chain: ExploitChain) -> float:
        score = 0.0
        score += min(chain.cards_found * 20, 40)
        score += min(chain.creds_found * 12, 24)
        score += min(chain.secrets_found * 8, 16)
        score += min(chain.keys_found * 15, 30)
        if chain.data_exfiltrated:
            score += 20
        if chain.chain_complete:
            score += 15
        # Steps-based bonus (evidence of deep exploitation)
        critical_steps = sum(1 for s in chain.steps if s.severity == "critical")
        score += min(critical_steps * 5, 25)
        return min(100.0, score)

    @staticmethod
    def _update_tags(chain: ExploitChain, event: str, severity: str):
        tag_map = {
            "card_found":          "card-data",
            "cred_found":          "credentials",
            "key_found":           "payment-key",
            "secret_found":        "secret-exposed",
            "sqli_found":          "sql-injectable",
            "payment_site":        "payment-site",
            "data_exfiltrated":    "exfiltrated",
            "dump_complete":       "dumped",
            "stripe_key":          "stripe-key",
        }
        tag = tag_map.get(event)
        if tag and tag not in chain.tags:
            chain.tags.append(tag)
        if severity == "critical" and "critical" not in chain.tags:
            chain.tags.append("critical")


# ─────────────────────────────────────────────────────────────────────────────
# Module-level singleton (used by orchestrator + reporting)
# ─────────────────────────────────────────────────────────────────────────────

_correlator: Optional[ThreatCorrelator] = None
_correlator_lock = __import__('threading').Lock()


def get_correlator(db_path: str = "dorker.db") -> ThreatCorrelator:
    global _correlator
    if _correlator is None:
        with _correlator_lock:
            if _correlator is None:
                _correlator = ThreatCorrelator(db_path)
    return _correlator
