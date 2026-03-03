"""
HTML Reporter v1.0 — Comprehensive Pentest-Style Report Generator

Features:
1. Standalone HTML report — no external JS/CSS dependencies
2. Executive summary with severity breakdown
3. Per-domain vulnerability grouping
4. Detailed evidence for each finding (payloads, responses)
5. Category-specific sections (SQLi, XSS, SSRF, secrets, etc.)
6. Timeline chart (CSS-based, no JS)
7. PDF-friendly print stylesheet
8. Data loaded from findings list, SQLite DB, or dump files

Usage:
    reporter = HTMLReporter()
    reporter.add_finding(...)
    reporter.generate("exports/report.html")

    # Or from persistence DB:
    reporter = HTMLReporter.from_database("dorker.db")
    reporter.generate("exports/report.html")
"""

import os
import re
import json
import html
import asyncio
import sqlite3
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from pathlib import Path
from collections import Counter, defaultdict
from loguru import logger

try:
    import weasyprint  # type: ignore
    HAS_WEASY = True
except ImportError:
    HAS_WEASY = False


# ──────────────────────────────────────────────────────────────
# Data structures
# ──────────────────────────────────────────────────────────────

@dataclass
class Finding:
    """A single vulnerability or discovery."""
    category: str                   # sqli, xss, ssrf, secret, cookie, card, ws, etc.
    url: str
    severity: str = "medium"        # critical, high, medium, low, info
    score: float = 0.0
    title: str = ""
    description: str = ""
    evidence: str = ""
    payload: str = ""
    parameter: str = ""
    remediation: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    domain: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.domain:
            try:
                from urllib.parse import urlparse
                self.domain = urlparse(self.url).netloc or self.url
            except Exception:
                self.domain = self.url
        if not self.title:
            self.title = f"{self.category.upper()} vulnerability"


@dataclass
class ReportConfig:
    """Configuration for report generation."""
    title: str = "Security Scan Report"
    subtitle: str = "MadyDorker v7.1 — Automated Penetration Test"
    logo_text: str = "MadyDorker"
    include_evidence: bool = True
    include_remediation: bool = True
    include_timeline: bool = True
    max_evidence_length: int = 2000
    max_findings_per_category: int = 100
    dark_mode: bool = True


# ──────────────────────────────────────────────────────────────
# Severity helpers
# ──────────────────────────────────────────────────────────────

_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEV_COLORS = {
    "critical": "#e74c3c",
    "high": "#e67e22",
    "medium": "#f1c40f",
    "low": "#2ecc71",
    "info": "#3498db",
}
_SEV_LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}

_CATEGORY_DESCRIPTIONS = {
    "sqli": "SQL Injection — allows attackers to read, modify, or delete database contents",
    "xss": "Cross-Site Scripting — enables execution of malicious scripts in user browsers",
    "ssrf": "Server-Side Request Forgery — allows the server to make requests to internal resources",
    "lfi": "Local File Inclusion — enables reading of arbitrary files on the server",
    "ssti": "Server-Side Template Injection — allows remote code execution via template engines",
    "crlf": "CRLF Injection — enables HTTP header injection and response splitting",
    "cors": "CORS Misconfiguration — allows unauthorized cross-origin data access",
    "redirect": "Open Redirect — enables phishing via trusted domain redirects",
    "secret": "Exposed Secret — API keys, tokens, or credentials found in source code",
    "cookie": "Sensitive Cookie — authentication or session cookies intercepted",
    "card": "Payment Card Data — credit/debit card numbers found in application data",
    "gateway": "Payment Gateway — live payment processing credentials discovered",
    "nosql": "NoSQL Injection — allows manipulation of NoSQL database queries",
    "jwt": "JWT Vulnerability — authentication bypass via weak JWT implementation",
    "graphql": "GraphQL Vulnerability — introspection, injection, or access control issues",
    "prototype": "Prototype Pollution — JavaScript prototype chain manipulation",
    "xxe": "XML External Entity — allows reading files or SSRF via XML parsing",
    "smuggling": "HTTP Smuggling — request desynchronization attacks",
    "deser": "Deserialization — remote code execution via insecure deserialization",
    "ws_cswsh": "WebSocket Hijacking — cross-site WebSocket connection hijacking",
    "ws_sqli": "WebSocket SQL Injection — SQL injection via WebSocket messages",
    "ws_xss": "WebSocket XSS — cross-site scripting via WebSocket echo/reflection",
    "port_exploit": "Port Exploitation — default credentials or unauthorized service access",
}

_REMEDIATIONS = {
    "sqli": "Use parameterized queries (prepared statements). Never concatenate user input into SQL.",
    "xss": "Encode all output, use Content-Security-Policy headers, sanitize input with a whitelist.",
    "ssrf": "Validate and whitelist URLs, block internal IP ranges, use network segmentation.",
    "lfi": "Use whitelists for file paths, disable directory traversal, chroot the web server.",
    "ssti": "Avoid user input in templates, use sandboxed template engines, apply input validation.",
    "crlf": "Strip or encode \\r\\n from all user input reflected in HTTP headers.",
    "cors": "Restrict Access-Control-Allow-Origin to specific trusted domains. Never reflect Origin.",
    "redirect": "Validate redirect targets against a whitelist of allowed domains.",
    "secret": "Rotate the exposed credential immediately. Store secrets in environment variables or vaults.",
    "cookie": "Use HttpOnly, Secure, and SameSite flags. Implement proper session management.",
    "card": "Encrypt cardholder data at rest. Comply with PCI DSS requirements.",
    "gateway": "Rotate API keys immediately. Restrict key permissions to minimum required scope.",
    "nosql": "Sanitize user input, use type checking, avoid $where and $regex with user input.",
    "jwt": "Use strong secrets (256+ bits), validate algorithm, check expiration, use RS256 over HS256.",
    "graphql": "Disable introspection in production, implement per-field authorization, rate limit queries.",
    "prototype": "Freeze Object.prototype, use Map instead of plain objects, validate JSON keys.",
    "xxe": "Disable external entities in XML parsers, use JSON instead of XML where possible.",
    "smuggling": "Normalize HTTP parsing between frontend and backend, reject ambiguous requests.",
    "deser": "Never deserialize untrusted data, use safe serialization formats (JSON), apply type whitelists.",
}


# ──────────────────────────────────────────────────────────────
# Reporter class
# ──────────────────────────────────────────────────────────────

class HTMLReporter:
    """Generates comprehensive HTML security reports."""

    def __init__(self, config: Optional[ReportConfig] = None):
        self.config = config or ReportConfig()
        self.findings: List[Finding] = []
        self._llm_narrative: str = ""  # v9.6: LLM-generated exec summary narrative
        self.scan_metadata: Dict[str, Any] = {
            "start_time": datetime.now().isoformat(),
            "scanner_version": "7.0",
            "total_urls_scanned": 0,
            "total_dorks_processed": 0,
        }

    # ── Public API ──────────────────────────────────

    def add_finding(self, finding: Finding):
        """Add a single finding to the report."""
        self.findings.append(finding)

    def add_findings_from_dicts(self, findings: List[Dict]):
        """Import findings from a list of dicts (e.g. reporter._findings_log)."""
        for f in findings:
            category = f.get("category", f.get("type", "unknown"))
            # Normalise ws_ prefix categories
            base_cat = category.replace("ws_", "") if category.startswith("ws_") else category
            self.findings.append(Finding(
                category=category,
                url=f.get("url", ""),
                severity=f.get("severity", "medium"),
                score=f.get("score", 0.0),
                title=f.get("title", ""),
                description=f.get("description", ""),
                evidence=f.get("evidence", ""),
                payload=f.get("payload", f.get("details", {}).get("payload", "")),
                parameter=f.get("parameter", f.get("details", {}).get("param", "")),
                timestamp=f.get("time", f.get("timestamp", datetime.now().isoformat())),
                extra=f.get("details", {}),
            ))

    def set_metadata(self, **kwargs):
        """Set scan metadata (start_time, urls_scanned, etc.)."""
        self.scan_metadata.update(kwargs)

    @classmethod
    def from_database(cls, db_path: str, config: Optional[ReportConfig] = None) -> "HTMLReporter":
        """Create an HTMLReporter populated with findings from a persistence DB.
        
        Reads domains, findings, secrets, and dump data from the SQLite database.
        """
        reporter = cls(config=config)

        if not os.path.exists(db_path):
            logger.warning(f"Database not found: {db_path}")
            return reporter

        try:
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row

            # Load findings table
            try:
                rows = conn.execute(
                    "SELECT * FROM finding_dedup ORDER BY found_at DESC LIMIT 5000"
                ).fetchall()
                for row in rows:
                    reporter.findings.append(Finding(
                        category=row["finding_type"] if "finding_type" in row.keys() else "unknown",
                        url=row["url"] if "url" in row.keys() else "",
                        severity=row["severity"] if "severity" in row.keys() else "medium",
                        score=float(row["score"]) if "score" in row.keys() else 0.0,
                        evidence=row["evidence"] if "evidence" in row.keys() else "",
                        payload=row["payload"] if "payload" in row.keys() else "",
                        parameter=row["parameter"] if "parameter" in row.keys() else "",
                        timestamp=row["discovered_at"] if "discovered_at" in row.keys() else "",
                        extra=json.loads(row["extra_json"]) if "extra_json" in row.keys() and row["extra_json"] else {},
                    ))
            except sqlite3.OperationalError:
                pass  # Table doesn't exist

            # Load secrets
            try:
                secrets = conn.execute(
                    "SELECT * FROM found_secrets ORDER BY found_at DESC LIMIT 2000"
                ).fetchall()
                for s in secrets:
                    stype = s["secret_type"] if "secret_type" in s.keys() else "secret"
                    reporter.findings.append(Finding(
                        category="secret",
                        url=s["url"] if "url" in s.keys() else "",
                        severity="high",
                        title=f"Exposed {stype}",
                        evidence=s["value"][:100] + "..." if "value" in s.keys() and len(s["value"]) > 100 else (s["value"] if "value" in s.keys() else ""),
                        timestamp=s["discovered_at"] if "discovered_at" in s.keys() else "",
                        extra={"secret_type": stype},
                    ))
            except sqlite3.OperationalError:
                pass

            # Load scan stats
            try:
                stats = conn.execute(
                    "SELECT COUNT(DISTINCT domain) as domains, COUNT(*) as urls FROM seen_domains"
                ).fetchone()
                if stats:
                    reporter.scan_metadata["total_urls_scanned"] = stats["urls"]
                    reporter.scan_metadata["unique_domains"] = stats["domains"]
            except sqlite3.OperationalError:
                pass

        except Exception as e:
            logger.error(f"Failed to load DB for report: {e}")
        finally:
            try:
                conn.close()
            except Exception:
                pass

        return reporter

    # ── Generation ──────────────────────────────────

    def generate(self, output_path: str = "exports/report.html") -> str:
        """Generate the HTML report and write to disk.
        
        Returns:
            Path to the generated file.
        """
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        html_content = self._build_html()

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info(f"[HTMLReporter] Report saved: {output_path} ({len(self.findings)} findings)")
        return output_path

    async def generate_async(self, output_path: str = "exports/report.html") -> str:
        """Generate the HTML report with LLM-powered executive narrative.

        Calls Ollama to produce a 3-paragraph executive summary, then writes
        the report to disk.  Falls back to the standard metrics-only summary
        if the LLM is unavailable.

        Returns:
            Path to the generated file.
        """
        await self._generate_llm_narrative()
        return await asyncio.to_thread(self.generate, output_path)

    async def _generate_llm_narrative(self) -> None:
        """Build a 3-paragraph executive summary via the LLM."""
        try:
            import llm_client
        except ImportError:
            return

        if not self.findings:
            return

        if not await llm_client.is_available():
            return

        sev = self._severity_counts()
        cats = self._category_counts()
        domains = self._domain_groups()

        # Build a compact JSON digest for the LLM (keeps prompt small)
        top5 = []
        for f in sorted(
            self.findings,
            key=lambda f: (-_SEV_ORDER.get(f.severity.lower(), 0), f.url),
        )[:5]:
            top5.append({"url": f.url[:80], "sev": f.severity, "cat": f.category, "title": f.title[:60]})

        digest = {
            "total_findings": len(self.findings),
            "severity": dict(sev),
            "categories": dict(cats),
            "domains_scanned": len(domains),
            "urls_scanned": self.scan_metadata.get("total_urls_scanned", 0),
            "top_5_findings": top5,
        }

        import json as _json
        _SYS = (
            "You are a senior penetration tester writing the executive summary section of "
            "a security assessment report. Write for a non-technical executive audience."
        )
        prompt = (
            "Based on this scan data, write a concise 3-paragraph executive summary:\n"
            "1) Overall risk posture and key statistics\n"
            "2) Most critical findings and their potential business impact\n"
            "3) Recommended immediate remediation priorities\n\n"
            f"Scan data:\n```json\n{_json.dumps(digest, indent=2)}\n```\n\n"
            "Write in professional third person. No markdown headers. "
            "Each paragraph should be 2-3 sentences. Total under 200 words."
        )

        raw = await llm_client.ask(prompt, system=_SYS, temperature=0.4, max_tokens=512)
        if raw:
            # Sanitise HTML
            import html as _html
            self._llm_narrative = _html.escape(raw).replace("\n\n", "</p><p>").replace("\n", " ")
            self._llm_narrative = f"<p>{self._llm_narrative}</p>"
            logger.info("[LLM] Executive narrative generated for HTML report")

    def generate_pdf(self, output_path: str = "exports/report.pdf") -> Optional[str]:
        """Generate a PDF report using WeasyPrint (if available).
        
        Returns:
            Path to the PDF file, or None if WeasyPrint is not installed.
        """
        if not HAS_WEASY:
            logger.warning("[HTMLReporter] WeasyPrint not installed — PDF export unavailable. "
                          "Install with: pip install weasyprint")
            return None

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        html_content = self._build_html()

        try:
            doc = weasyprint.HTML(string=html_content)
            doc.write_pdf(output_path)
            logger.info(f"[HTMLReporter] PDF report saved: {output_path}")
            return output_path
        except Exception as e:
            logger.error(f"[HTMLReporter] PDF generation failed: {e}")
            return None

    # ── Analysis helpers ────────────────────────────

    def _severity_counts(self) -> Dict[str, int]:
        counts = Counter(f.severity.lower() for f in self.findings)
        return {s: counts.get(s, 0) for s in _SEV_ORDER}

    def _category_counts(self) -> Dict[str, int]:
        return Counter(f.category for f in self.findings)

    def _domain_groups(self) -> Dict[str, List[Finding]]:
        groups: Dict[str, List[Finding]] = defaultdict(list)
        for f in self.findings:
            groups[f.domain].append(f)
        return dict(sorted(groups.items(), key=lambda x: -len(x[1])))

    def _timeline_buckets(self) -> List[Tuple[str, int]]:
        """Group findings by hour for timeline chart."""
        buckets: Dict[str, int] = defaultdict(int)
        for f in self.findings:
            try:
                dt = datetime.fromisoformat(f.timestamp.replace("Z", "+00:00"))
                key = dt.strftime("%Y-%m-%d %H:00")
            except Exception:
                key = "Unknown"
            buckets[key] += 1
        return sorted(buckets.items())

    def _risk_score(self) -> float:
        """Calculate overall risk score (0-10)."""
        if not self.findings:
            return 0.0
        weights = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}
        total = sum(weights.get(f.severity.lower(), 0) for f in self.findings)
        # Normalise: log scale to prevent runaway scores
        import math
        return min(10.0, round(math.log2(total + 1) * 1.5, 1))

    def _risk_label(self, score: float) -> Tuple[str, str]:
        """Return (label, color) for a risk score."""
        if score >= 8:
            return "CRITICAL", _SEV_COLORS["critical"]
        elif score >= 6:
            return "HIGH", _SEV_COLORS["high"]
        elif score >= 4:
            return "MEDIUM", _SEV_COLORS["medium"]
        elif score >= 2:
            return "LOW", _SEV_COLORS["low"]
        return "MINIMAL", _SEV_COLORS["info"]

    # ── HTML builder ────────────────────────────────

    def _build_html(self) -> str:
        """Build the complete HTML report string."""
        sev = self._severity_counts()
        cats = self._category_counts()
        domains = self._domain_groups()
        risk = self._risk_score()
        risk_label, risk_color = self._risk_label(risk)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Sort findings by severity
        sorted_findings = sorted(
            self.findings,
            key=lambda f: (-_SEV_ORDER.get(f.severity.lower(), 0), f.category, f.url)
        )

        parts = [self._html_head(now)]
        parts.append(self._html_executive_summary(sev, risk, risk_label, risk_color, len(domains)))
        parts.append(self._html_severity_breakdown(sev))
        parts.append(self._html_category_breakdown(cats))

        if self.config.include_timeline and len(self.findings) > 5:
            parts.append(self._html_timeline())

        parts.append(self._html_domain_summary(domains))
        parts.append(self._html_findings_table(sorted_findings))

        # Per-category detailed sections
        for cat in sorted(cats.keys(), key=lambda c: -cats[c]):
            cat_findings = [f for f in sorted_findings if f.category == cat]
            if cat_findings:
                parts.append(self._html_category_section(cat, cat_findings))

        parts.append(self._html_footer(now))
        return "\n".join(parts)

    def _html_head(self, now: str) -> str:
        bg = "#0d1117" if self.config.dark_mode else "#ffffff"
        fg = "#e6edf3" if self.config.dark_mode else "#1f2937"
        card_bg = "#161b22" if self.config.dark_mode else "#f8fafc"
        card_border = "#30363d" if self.config.dark_mode else "#e5e7eb"
        th_bg = "#21262d" if self.config.dark_mode else "#f1f5f9"
        hover_bg = "#1c2128" if self.config.dark_mode else "#f0f4ff"
        accent = "#58a6ff"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{html.escape(self.config.title)}</title>
<style>
/* ── Base ── */
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:{bg};color:{fg};
     line-height:1.6;padding:30px;max-width:1400px;margin:0 auto}}
a{{color:{accent};text-decoration:none}}
a:hover{{text-decoration:underline}}
h1{{font-size:2em;color:{accent};margin-bottom:4px}}
h2{{font-size:1.4em;color:{accent};margin-top:32px;margin-bottom:12px;
    border-bottom:1px solid {card_border};padding-bottom:6px}}
h3{{font-size:1.15em;color:{accent};margin-top:20px;margin-bottom:8px}}
.subtitle{{color:#8b949e;font-size:1em;margin-bottom:24px}}

/* ── Cards grid ── */
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0}}
.card{{background:{card_bg};border:1px solid {card_border};border-radius:10px;padding:18px;text-align:center}}
.card .num{{font-size:2.2em;font-weight:700;line-height:1.2}}
.card .lbl{{font-size:.82em;color:#8b949e;margin-top:4px;text-transform:uppercase;letter-spacing:.5px}}

/* ── Risk badge ── */
.risk-badge{{display:inline-block;padding:8px 24px;border-radius:20px;font-weight:700;
            font-size:1.1em;letter-spacing:1px;margin:8px 0}}

/* ── Tables ── */
table{{width:100%;border-collapse:collapse;margin:12px 0;font-size:.88em}}
th{{background:{th_bg};padding:10px 12px;text-align:left;font-weight:600;
   border-bottom:2px solid {card_border};position:sticky;top:0}}
td{{padding:8px 12px;border-bottom:1px solid {card_border};vertical-align:top}}
tr:hover{{background:{hover_bg}}}

/* ── Severity pills ── */
.sev{{display:inline-block;padding:2px 10px;border-radius:12px;font-weight:600;font-size:.8em;
     text-transform:uppercase;letter-spacing:.3px}}
.sev-critical{{background:#e74c3c20;color:#e74c3c;border:1px solid #e74c3c40}}
.sev-high{{background:#e67e2220;color:#e67e22;border:1px solid #e67e2240}}
.sev-medium{{background:#f1c40f20;color:#f1c40f;border:1px solid #f1c40f40}}
.sev-low{{background:#2ecc7120;color:#2ecc71;border:1px solid #2ecc7140}}
.sev-info{{background:#3498db20;color:#3498db;border:1px solid #3498db40}}

/* ── Evidence block ── */
.evidence{{background:#0d1117;border:1px solid {card_border};border-radius:6px;padding:12px;
          font-family:'Cascadia Code','Fira Code',monospace;font-size:.82em;
          white-space:pre-wrap;word-break:break-all;max-height:200px;overflow-y:auto;margin:6px 0}}

/* ── Timeline bar chart ── */
.timeline {{display:flex;align-items:flex-end;gap:3px;height:100px;margin:16px 0;
           padding:8px;background:{card_bg};border:1px solid {card_border};border-radius:8px}}
.tbar{{flex:1;background:{accent};border-radius:3px 3px 0 0;min-width:4px;
      transition:height .3s;position:relative}}
.tbar:hover::after{{content:attr(data-label);position:absolute;bottom:100%;left:50%;
                   transform:translateX(-50%);background:#000;color:#fff;padding:2px 6px;
                   border-radius:4px;font-size:.7em;white-space:nowrap}}

/* ── Collapsible sections ── */
details{{margin:8px 0}}
details>summary{{cursor:pointer;padding:8px 12px;background:{card_bg};border:1px solid {card_border};
                border-radius:6px;font-weight:600}}
details[open]>summary{{border-radius:6px 6px 0 0;border-bottom:none}}
details>.detail-body{{padding:12px;border:1px solid {card_border};border-top:none;border-radius:0 0 6px 6px}}

/* ── Progress bar ── */
.bar-container{{background:{card_bg};border-radius:6px;overflow:hidden;height:24px;margin:4px 0;
               border:1px solid {card_border}}}
.bar-fill{{height:100%;border-radius:6px;display:flex;align-items:center;padding-left:8px;
          font-size:.75em;font-weight:600;color:#fff;transition:width .5s}}

/* ── Print ── */
@media print{{
  body{{background:#fff;color:#000;padding:10px}}
  .card{{break-inside:avoid;border:1px solid #ddd}}
  th{{background:#f0f0f0 !important}}
  .sev{{border:1px solid #999}}
  .evidence{{background:#f5f5f5;border:1px solid #ddd}}
  h1,h2,h3{{color:#1a1a1a}}
  .subtitle{{color:#666}}
  details{{break-inside:avoid}}
  .timeline{{height:60px}}
}}
</style>
</head>
<body>
<h1>&#128269; {html.escape(self.config.title)}</h1>
<div class="subtitle">{html.escape(self.config.subtitle)} &middot; Generated: {now}</div>
"""

    def _html_executive_summary(
        self, sev: Dict[str, int], risk: float, risk_label: str, risk_color: str,
        domain_count: int,
    ) -> str:
        total = len(self.findings)
        urls_scanned = self.scan_metadata.get("total_urls_scanned", 0)
        dorks = self.scan_metadata.get("total_dorks_processed", 0)

        return f"""
<h2>Executive Summary</h2>
<div class="grid">
  <div class="card"><div class="num" style="color:{risk_color}">{risk}</div><div class="lbl">Risk Score</div>
    <div class="risk-badge" style="background:{risk_color}22;color:{risk_color};border:2px solid {risk_color}">{risk_label}</div>
  </div>
  <div class="card"><div class="num">{total}</div><div class="lbl">Total Findings</div></div>
  <div class="card"><div class="num" style="color:{_SEV_COLORS['critical']}">{sev.get('critical',0)}</div><div class="lbl">Critical</div></div>
  <div class="card"><div class="num" style="color:{_SEV_COLORS['high']}">{sev.get('high',0)}</div><div class="lbl">High</div></div>
  <div class="card"><div class="num">{domain_count}</div><div class="lbl">Domains</div></div>
  <div class="card"><div class="num">{urls_scanned}</div><div class="lbl">URLs Scanned</div></div>
</div>
{('<div style="margin-top:16px;line-height:1.6;font-size:.95em">' + self._llm_narrative + '</div>') if self._llm_narrative else ''}
"""

    def _html_severity_breakdown(self, sev: Dict[str, int]) -> str:
        total = max(sum(sev.values()), 1)
        bars = ""
        for s in ("critical", "high", "medium", "low", "info"):
            count = sev.get(s, 0)
            pct = count * 100 / total
            color = _SEV_COLORS[s]
            bars += f"""<div style="display:flex;align-items:center;gap:8px;margin:4px 0">
  <div style="width:80px;text-align:right;font-size:.85em">{_SEV_LABELS[s]}</div>
  <div class="bar-container" style="flex:1">
    <div class="bar-fill" style="width:{max(pct, 0.5)}%;background:{color}">{count}</div>
  </div>
</div>\n"""

        return f"""
<h2>Severity Distribution</h2>
{bars}
"""

    def _html_category_breakdown(self, cats: Dict[str, int]) -> str:
        if not cats:
            return ""
        rows = ""
        for cat, count in sorted(cats.items(), key=lambda x: -x[1]):
            desc = _CATEGORY_DESCRIPTIONS.get(cat, cat)
            rows += f"<tr><td><b>{html.escape(cat.upper())}</b></td><td>{count}</td><td>{html.escape(desc)}</td></tr>\n"

        return f"""
<h2>Vulnerability Categories</h2>
<table>
<tr><th>Category</th><th>Count</th><th>Description</th></tr>
{rows}
</table>
"""

    def _html_timeline(self) -> str:
        buckets = self._timeline_buckets()
        if not buckets or len(buckets) < 2:
            return ""

        max_count = max(c for _, c in buckets)
        bars = ""
        for label, count in buckets:
            pct = count * 100 / max(max_count, 1)
            bars += (
                f'<div class="tbar" style="height:{max(pct, 2)}%" '
                f'data-label="{html.escape(label)}: {count}" title="{html.escape(label)}: {count}"></div>\n'
            )

        return f"""
<h2>Discovery Timeline</h2>
<div class="timeline">
{bars}
</div>
<div style="display:flex;justify-content:space-between;font-size:.75em;color:#8b949e;margin-top:2px">
  <span>{html.escape(buckets[0][0])}</span>
  <span>{html.escape(buckets[-1][0])}</span>
</div>
"""

    def _html_domain_summary(self, domains: Dict[str, List[Finding]]) -> str:
        if not domains:
            return ""

        rows = ""
        for domain, findings in list(domains.items())[:50]:
            dsev = Counter(f.severity.lower() for f in findings)
            worst = "info"
            for s in ("critical", "high", "medium", "low", "info"):
                if dsev.get(s, 0) > 0:
                    worst = s
                    break
            cats = ", ".join(sorted(set(f.category for f in findings)))
            rows += (
                f"<tr>"
                f"<td><b>{html.escape(domain)}</b></td>"
                f"<td>{len(findings)}</td>"
                f"<td><span class='sev sev-{worst}'>{_SEV_LABELS.get(worst, worst).upper()}</span></td>"
                f"<td>{dsev.get('critical',0)}</td>"
                f"<td>{dsev.get('high',0)}</td>"
                f"<td>{dsev.get('medium',0)}</td>"
                f"<td>{dsev.get('low',0)}</td>"
                f"<td>{html.escape(cats[:80])}</td>"
                f"</tr>\n"
            )

        return f"""
<h2>Per-Domain Summary ({len(domains)} domains)</h2>
<table>
<tr><th>Domain</th><th>Findings</th><th>Worst</th><th>Crit</th><th>High</th><th>Med</th><th>Low</th><th>Categories</th></tr>
{rows}
</table>
"""

    def _html_findings_table(self, findings: List[Finding]) -> str:
        if not findings:
            return "<h2>No findings to report.</h2>"

        rows = ""
        for i, f in enumerate(findings[:500], 1):
            sev_lower = f.severity.lower()
            details_parts = []
            if f.parameter:
                details_parts.append(f"param={html.escape(f.parameter)}")
            if f.payload:
                details_parts.append(f"payload={html.escape(f.payload[:80])}")
            details_str = "; ".join(details_parts)

            rows += (
                f"<tr>"
                f"<td>{i}</td>"
                f"<td>{html.escape(f.timestamp[:19] if f.timestamp else '')}</td>"
                f"<td><span class='sev sev-{sev_lower}'>{_SEV_LABELS.get(sev_lower, sev_lower).upper()}</span></td>"
                f"<td>{html.escape(f.category.upper())}</td>"
                f"<td title='{html.escape(f.url)}'>{html.escape(f.url[:80])}</td>"
                f"<td>{f.score:.1f}</td>"
                f"<td>{html.escape(details_str[:150])}</td>"
                f"</tr>\n"
            )

        return f"""
<h2>All Findings ({len(findings)})</h2>
<table>
<tr><th>#</th><th>Time</th><th>Severity</th><th>Category</th><th>URL</th><th>Score</th><th>Details</th></tr>
{rows}
</table>
"""

    def _html_category_section(self, category: str, findings: List[Finding]) -> str:
        """Build a collapsible section for a specific vulnerability category."""
        cat_label = category.upper()
        desc = _CATEGORY_DESCRIPTIONS.get(category, "")
        remediation = _REMEDIATIONS.get(category.split("_")[0] if "_" in category else category, "")

        sev_counts = Counter(f.severity.lower() for f in findings)
        badges = " ".join(
            f"<span class='sev sev-{s}'>{sev_counts[s]} {_SEV_LABELS.get(s, s)}</span>"
            for s in ("critical", "high", "medium", "low", "info")
            if sev_counts.get(s, 0) > 0
        )

        finding_blocks = ""
        limit = self.config.max_findings_per_category
        for i, f in enumerate(findings[:limit], 1):
            ev = ""
            if self.config.include_evidence and f.evidence:
                truncated = f.evidence[:self.config.max_evidence_length]
                ev = f'<div class="evidence">{html.escape(truncated)}</div>'

            payload_block = ""
            if f.payload:
                payload_block = (
                    f"<div><b>Payload:</b></div>"
                    f'<div class="evidence">{html.escape(f.payload[:500])}</div>'
                )

            finding_blocks += f"""
<details>
  <summary>
    <span class="sev sev-{f.severity.lower()}">{_SEV_LABELS.get(f.severity.lower(), f.severity).upper()}</span>
    {html.escape(f.title or f.category.upper())}
    &mdash; <code>{html.escape(f.url[:80])}</code>
  </summary>
  <div class="detail-body">
    <p><b>URL:</b> {html.escape(f.url)}</p>
    {"<p><b>Parameter:</b> " + html.escape(f.parameter) + "</p>" if f.parameter else ""}
    {"<p><b>Score:</b> " + str(f.score) + "</p>" if f.score else ""}
    {payload_block}
    {"<div><b>Evidence:</b></div>" + ev if ev else ""}
    {"<p><b>Time:</b> " + html.escape(f.timestamp[:19]) + "</p>" if f.timestamp else ""}
  </div>
</details>
"""

        if len(findings) > limit:
            finding_blocks += (
                f"<p><i>... and {len(findings) - limit} more findings in this category</i></p>"
            )

        rem_block = ""
        if self.config.include_remediation and remediation:
            rem_block = f"""
<h3>&#128736; Remediation</h3>
<p>{html.escape(remediation)}</p>
"""

        return f"""
<h2>&#128270; {cat_label} ({len(findings)} findings)</h2>
<p>{html.escape(desc)}</p>
<p>{badges}</p>
{rem_block}
{finding_blocks}
"""

    def _html_footer(self, now: str) -> str:
        return f"""
<hr style="border:none;border-top:1px solid #30363d;margin:40px 0 20px">
<div style="text-align:center;color:#8b949e;font-size:.8em">
  {html.escape(self.config.logo_text)} &mdash; Automated Security Scan Report<br>
  Generated: {now}<br>
  Findings: {len(self.findings)} | Scanner: v{self.scan_metadata.get('scanner_version', '7.0')}
</div>
</body>
</html>
"""
