#!/usr/bin/env python3
"""
feed_shopify.py — Bulk Shopify Store Scanner
=============================================
Reads a file of Shopify-powered domains (one per line, or CSV with 'domain'/'url'
column) and deeply probes each store for:
  • Exposed Shopify Admin / Storefront / Custom-App tokens
  • Stripe / Braintree / PayPal live keys embedded in theme JS
  • Leaked .env / debug files
  • Customer / order data via public JSON APIs
  • Full EcommerceChecker probe suite

Usage:
  python scripts/feed_shopify.py --file shopify_sites.txt [options]

  -f / --file       Input file (TXT one-per-line, or CSV with domain/url col)
  -o / --out        Output CSV of findings   (default: exports/shopify_scan_<ts>.csv)
  -w / --workers    Concurrent workers        (default: 25)
  -t / --timeout    Per-request timeout (s)   (default: 12)
  --proxy           Use proxy pool from combined_proxies_alive.csv
  --seen-skip       Skip domains already in dorker.db seen_domains
  --dry-run         List targets only, no network requests
  --limit N         Process at most N domains
  --resume          Skip domains already present in output CSV
"""
import argparse
import asyncio
import csv
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import aiohttp
from loguru import logger

# ── repo root on path ──────────────────────────────────────────────────────
REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

# ── regex patterns ─────────────────────────────────────────────────────────
RE_KEYS = [
    # Shopify tokens
    (re.compile(r'shpat_[a-fA-F0-9]{32}'), "shopify_admin_token", "critical"),
    (re.compile(r'shpca_[a-fA-F0-9]{32}'), "shopify_custom_app", "critical"),
    (re.compile(r'shppa_[a-fA-F0-9]{32}'), "shopify_partner_token", "critical"),
    (re.compile(r'shpss_[a-fA-F0-9]{32}'), "shopify_shared_secret", "high"),
    (re.compile(r'(?:Storefront-Access-Token|X-Shopify-Storefront-Access-Token)["\']?\s*[=:]\s*["\']([a-fA-F0-9]{30,})'), "shopify_storefront_token", "high"),
    (re.compile(r'storefrontAccessToken["\']?\s*[=:]\s*["\']([a-fA-F0-9]{30,})'), "shopify_storefront_token", "high"),
    # Stripe live keys
    (re.compile(r'pk_live_[a-zA-Z0-9]{20,}'), "stripe_pk_live", "high"),
    (re.compile(r'sk_live_[a-zA-Z0-9]{20,}'), "stripe_sk_live", "critical"),
    (re.compile(r'rk_live_[a-zA-Z0-9]{20,}'), "stripe_rk_live", "critical"),
    (re.compile(r'whsec_[a-zA-Z0-9]{30,}'), "stripe_webhook_secret", "high"),
    # Other payment keys
    (re.compile(r'(?:key_id|apiKey|client_id|merchant_id)["\']?\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})'), "generic_api_key", "medium"),
    (re.compile(r'access_token["\']?\s*[=:]\s*["\']([A-Za-z0-9_\-\.]{20,})'), "access_token", "medium"),
    # Braintree
    (re.compile(r'braintree["\']?\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})'), "braintree_token", "high"),
    (re.compile(r'tokenizationKey["\']?\s*[=:]\s*["\']([a-z0-9_]+_[a-z]+_[a-z0-9]+)'), "braintree_tokenization_key", "high"),
    # PayPal
    (re.compile(r'(?:paypal-client-id|data-partner-attribution-id)["\']?\s*[=:]\s*["\']([A-Za-z0-9_\-]{15,})'), "paypal_client_id", "medium"),
]

# Shopify public API endpoints to probe
SHOPIFY_PROBES: List[Tuple[str, str, bool]] = [
    ("/products.json?limit=250",     "products",     True),
    ("/collections.json?limit=250",  "collections",  True),
    ("/cart.json",                   "cart",         True),
    ("/meta.json",                   "meta",         True),
    ("/pages.json?limit=25",         "pages",        True),
    ("/blogs.json?limit=25",         "blogs",        True),
    ("/sitemap.xml",                 "sitemap",      False),
    ("/.env",                        "env_leak",     False),
    ("/.env.local",                  "env_leak",     False),
    ("/.env.production",             "env_leak",     False),
    ("/config/database.yml",         "db_config",    False),
    ("/admin/",                      "admin_panel",  False),
    ("/admin/login",                 "admin_login",  False),
    ("/wp-config.php.bak",           "wp_config",    False),
    ("/debug.log",                   "debug_log",    False),
]

# Shopify detection patterns
RE_SHOPIFY = [
    re.compile(r'cdn\.shopify\.com', re.I),
    re.compile(r'myshopify\.com', re.I),
    re.compile(r'Shopify\.theme', re.I),
    re.compile(r'Shopify\.shop', re.I),
    re.compile(r'"shop_id":', re.I),
    re.compile(r'window\.Shopify\s*=', re.I),
]

JS_EXTENSIONS = re.compile(r'\.(js|mjs|jsx|ts)(\?[^"]*)?$', re.I)
RE_JS_SRC = re.compile(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', re.I)
RE_ENV_SENSITIVE = re.compile(r'(PASSWORD|SECRET|KEY|TOKEN|PRIVATE|API_KEY|ACCESS)\s*=\s*[^\s#\n]{4,}', re.I)


# ── helper: load domains from file ────────────────────────────────────────
def load_targets(path: str, limit: Optional[int] = None) -> List[str]:
    p = Path(path)
    if not p.exists():
        logger.error(f"Input file not found: {path}")
        sys.exit(1)
    urls: List[str] = []
    suffix = p.suffix.lower()
    if suffix == ".csv":
        with open(p, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            for row in reader:
                val = row.get("url") or row.get("domain") or row.get("URL") or row.get("Domain") or ""
                val = val.strip()
                if val:
                    urls.append(normalise_url(val))
    else:
        with open(p, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    urls.append(normalise_url(line))
    # Deduplicate preserving order
    seen: Set[str] = set()
    deduped = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            deduped.append(u)
    if limit:
        deduped = deduped[:limit]
    logger.info(f"Loaded {len(deduped)} unique targets from {path}")
    return deduped


def normalise_url(raw: str) -> str:
    raw = raw.strip().strip('"').strip("'")
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    try:
        parsed = urlparse(raw)
        return f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        return raw


def domain_of(url: str) -> str:
    try:
        host = urlparse(url).netloc.lower()
        return host[4:] if host.startswith("www.") else host
    except Exception:
        return url


# ── load already-processed from output CSV ────────────────────────────────
def load_done(out_path: str) -> Set[str]:
    p = Path(out_path)
    if not p.exists():
        return set()
    done = set()
    with open(p, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            d = row.get("domain", "")
            if d:
                done.add(d.lower())
    logger.info(f"Resuming — {len(done)} domains already scanned")
    return done


# ── core scanner ──────────────────────────────────────────────────────────
class ShopifyScanner:
    def __init__(self, workers: int = 25, timeout: int = 12,
                 use_proxy: bool = False, db=None):
        self.workers = workers
        self.timeout = timeout
        self.use_proxy = use_proxy
        self.db = db
        self._sem = asyncio.Semaphore(workers)
        self._proxy_list: List[str] = []
        self._proxy_idx = 0
        self.stats = {
            "scanned": 0, "shopify_confirmed": 0, "keys_found": 0,
            "env_leaks": 0, "api_json": 0, "errors": 0,
        }

    def load_proxies(self):
        proxy_file = REPO / "combined_proxies_alive.csv"
        if not proxy_file.exists():
            return
        with open(proxy_file, newline="") as f:
            for row in csv.DictReader(f):
                p = row.get("proxy", "").strip()
                if p:
                    if not p.startswith("http"):
                        p = "http://" + p
                    self._proxy_list.append(p)
        logger.info(f"Loaded {len(self._proxy_list)} proxies")

    def _next_proxy(self) -> Optional[str]:
        if not self._proxy_list:
            return None
        p = self._proxy_list[self._proxy_idx % len(self._proxy_list)]
        self._proxy_idx += 1
        return p

    async def scan_all(self, targets: List[str]) -> List[Dict]:
        self._total = len(targets)
        if self.use_proxy:
            self.load_proxies()
        connector = aiohttp.TCPConnector(ssl=False, limit=self.workers * 2)
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) "
                          "Chrome/122.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
        timeout = aiohttp.ClientTimeout(total=self.timeout, connect=8)
        async with aiohttp.ClientSession(connector=connector, headers=headers,
                                         timeout=timeout) as session:
            tasks = [self._scan_one(session, url) for url in targets]
            results = await asyncio.gather(*tasks, return_exceptions=True)
        all_findings = []
        for r in results:
            if isinstance(r, list):
                all_findings.extend(r)
        return all_findings

    async def _scan_one(self, session: aiohttp.ClientSession, base_url: str) -> List[Dict]:
        domain = domain_of(base_url)
        async with self._sem:
            try:
                result = await self._do_scan(session, base_url, domain)
                print(f"Scanned {self.stats['scanned']}/{self._total}", flush=True)
                return result
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.stats["errors"] += 1
                logger.debug(f"[ShopifyScan] {domain} error: {e}")
                return []

    async def _do_scan(self, session: aiohttp.ClientSession,
                       base_url: str, domain: str) -> List[Dict]:
        findings: List[Dict] = []
        proxy = self._next_proxy() if self.use_proxy else None

        # 1. Fetch homepage
        try:
            async with session.get(base_url, proxy=proxy,
                                   allow_redirects=True, max_redirects=5) as resp:
                final_url = str(resp.url)
                body = await resp.text(errors="ignore")
                resp_headers = dict(resp.headers)
                status = resp.status
        except Exception as e:
            logger.debug(f"[{domain}] homepage fetch failed: {e}")
            self.stats["errors"] += 1
            return []

        # 2. Shopify detection
        is_shopify = self._is_shopify(body, resp_headers)
        self.stats["scanned"] += 1
        if is_shopify:
            self.stats["shopify_confirmed"] += 1
            logger.info(f"[+] SHOPIFY confirmed: {domain}")

        # 3. Scan homepage body for secrets
        findings += self._extract_secrets(body, base_url, domain, "homepage")

        # 4. Scan linked JS files
        js_urls = self._extract_js_urls(body, base_url)
        for js_url in js_urls[:20]:  # cap at 20 JS files per site
            try:
                async with session.get(js_url, proxy=proxy,
                                       allow_redirects=True) as jsresp:
                    if jsresp.status == 200:
                        js_body = await jsresp.text(errors="ignore")
                        findings += self._extract_secrets(js_body, js_url, domain, "js_file")
            except Exception:
                pass

        # 5. Probe Shopify-specific endpoints
        for path, probe_name, expect_json in SHOPIFY_PROBES:
            url = base_url.rstrip("/") + path
            try:
                async with session.get(url, proxy=proxy,
                                       allow_redirects=False) as resp:
                    pstatus = resp.status
                    pbody = await resp.text(errors="ignore")

                    if probe_name == "env_leak" and pstatus == 200:
                        env_secrets = RE_ENV_SENSITIVE.findall(pbody)
                        if env_secrets:
                            self.stats["env_leaks"] += 1
                            for ev in env_secrets[:10]:
                                findings.append(self._make_finding(
                                    domain, url,
                                    f"env_{ev[0].lower()}", ev[1][:120],
                                    "critical", "env_file"
                                ))
                        else:
                            findings.append(self._make_finding(
                                domain, url, "env_leaked", f"Status {pstatus}",
                                "high", "env_file"
                            ))

                    elif probe_name == "debug_log" and pstatus == 200 and len(pbody) > 100:
                        findings.append(self._make_finding(
                            domain, url, "debug_log_exposed",
                            pbody[:200], "high", "debug_log"
                        ))

                    elif probe_name == "admin_login" and pstatus in (200, 302):
                        findings.append(self._make_finding(
                            domain, url, "shopify_admin_exposed",
                            f"Admin panel reachable (HTTP {pstatus})",
                            "medium", "admin_panel"
                        ))

                    elif expect_json and pstatus == 200:
                        try:
                            data = json.loads(pbody)
                            self.stats["api_json"] += 1
                            count = 0
                            if isinstance(data, dict):
                                count = len(next(iter(data.values()), []) or [])
                            findings.append(self._make_finding(
                                domain, url,
                                f"shopify_api_{probe_name}",
                                f"Public API exposed — {count} items",
                                "medium", "shopify_api"
                            ))
                        except Exception:
                            pass
                    # Also scan probe body for secrets
                    if pstatus == 200:
                        findings += self._extract_secrets(pbody, url, domain, probe_name)
            except Exception:
                pass

        # 6. Persist to DB
        if findings and self.db:
            for f in findings:
                try:
                    sev = f.get("severity", "")
                    if f["type"] in ("stripe_pk_live", "stripe_sk_live",
                                     "stripe_rk_live", "shopify_admin_token",
                                     "shopify_custom_app"):
                        self.db.add_gateway_key(
                            url=f["url"], domain=f["domain"],
                            key_type=f["type"], key_value=f["value"][:500],
                            confidence=0.9, source="shopify_feed",
                            raw=json.dumps(f),
                        )
                    else:
                        self.db.add_secret(
                            url=f["url"], domain=f["domain"],
                            secret_type=f["type"], secret_value=f["value"][:500],
                            confidence=0.75, source="shopify_feed",
                        )
                except Exception as e:
                    logger.debug(f"DB write error: {e}")
            self.db.add_seen_domain(domain)
            self.stats["keys_found"] += len(findings)

        return findings

    def _is_shopify(self, body: str, headers: dict) -> bool:
        # Check response headers
        for h in ("X-ShopId", "X-Shopify-Stage", "X-Sorting-Hat-ShopId",
                  "X-Shopify-Request-Id"):
            if h.lower() in {k.lower() for k in headers}:
                return True
        # Check body patterns
        for pat in RE_SHOPIFY:
            if pat.search(body):
                return True
        return False

    def _extract_secrets(self, body: str, url: str,
                         domain: str, source: str) -> List[Dict]:
        findings = []
        for regex, key_type, severity in RE_KEYS:
            for m in regex.finditer(body):
                val = m.group(1) if m.lastindex else m.group(0)
                val = val.strip()
                if len(val) < 10:
                    continue
                findings.append(self._make_finding(
                    domain, url, key_type, val, severity, source
                ))
        return findings

    def _extract_js_urls(self, body: str, base_url: str) -> List[str]:
        urls = []
        for m in RE_JS_SRC.finditer(body):
            src = m.group(1)
            if src.startswith("//"):
                src = "https:" + src
            elif not src.startswith("http"):
                src = urljoin(base_url, src)
            if JS_EXTENSIONS.search(src):
                urls.append(src)
        return list(dict.fromkeys(urls))  # deduplicate

    @staticmethod
    def _make_finding(domain: str, url: str, key_type: str,
                       value: str, severity: str, source: str) -> Dict:
        return {
            "domain": domain,
            "url": url,
            "type": key_type,
            "value": value,
            "severity": severity,
            "source": source,
            "ts": datetime.now(timezone.utc).isoformat(),
        }


# ── CSV output ───────────────────────────────────────────────────────────
def write_csv(findings: List[Dict], path: str, append: bool = False):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if append else "w"
    write_header = not (append and p.exists() and p.stat().st_size > 0)
    with open(p, mode, newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["domain","url","type","value","severity","source","ts"])
        if write_header:
            writer.writeheader()
        writer.writerows(findings)
    logger.info(f"Wrote {len(findings)} findings → {path}")


# ── main ──────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description="Bulk Shopify store scanner")
    ap.add_argument("-f", "--file", required=True, help="Input file (TXT or CSV)")
    ap.add_argument("-o", "--out", default="", help="Output CSV path")
    ap.add_argument("-w", "--workers", type=int, default=25, help="Concurrent workers")
    ap.add_argument("-t", "--timeout", type=int, default=12, help="Per-request timeout (s)")
    ap.add_argument("--proxy", action="store_true", help="Use proxy pool")
    ap.add_argument("--seen-skip", action="store_true", help="Skip seen domains in DB")
    ap.add_argument("--dry-run", action="store_true", help="Print targets only")
    ap.add_argument("--limit", type=int, default=0, help="Max domains to process")
    ap.add_argument("--resume", action="store_true", help="Skip already-scanned in output")
    args = ap.parse_args()

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = args.out or str(REPO / "exports" / f"shopify_scan_{ts}.csv")

    targets = load_targets(args.file, args.limit or None)

    # Resume: skip already done
    if args.resume:
        done = load_done(out_path)
        targets = [t for t in targets if domain_of(t) not in done]
        logger.info(f"After resume filter: {len(targets)} remaining")

    # Seen-skip: skip domains in DB
    db = None
    if args.seen_skip or True:
        try:
            from persistence import DorkerDB
            db = DorkerDB(str(REPO / "dorker.db"))
            if args.seen_skip:
                before = len(targets)
                targets = [t for t in targets if not db.is_domain_seen(domain_of(t))]
                logger.info(f"Skipped {before - len(targets)} already-seen domains")
        except Exception as e:
            logger.warning(f"Could not open DB: {e} — proceeding without dedup")

    if args.dry_run:
        print(f"\nDRY RUN — {len(targets)} targets:")
        for t in targets[:50]:
            print(f"  {t}")
        if len(targets) > 50:
            print(f"  ... and {len(targets) - 50} more")
        return

    if not targets:
        logger.warning("No targets to scan.")
        return

    logger.info(f"Starting Shopify scan: {len(targets)} targets, {args.workers} workers")
    scanner = ShopifyScanner(
        workers=args.workers,
        timeout=args.timeout,
        use_proxy=args.proxy,
        db=db,
    )

    t0 = time.time()
    findings = asyncio.run(scanner.scan_all(targets))
    elapsed = time.time() - t0

    write_csv(findings, out_path, append=args.resume)

    # Summary
    stats = scanner.stats
    print(f"\n{'═'*55}")
    print(f"  Shopify Scan Complete — {elapsed:.1f}s")
    print(f"{'═'*55}")
    print(f"  Targets scanned     : {stats['scanned']:>6}")
    print(f"  Shopify confirmed   : {stats['shopify_confirmed']:>6}")
    print(f"  Findings total      : {len(findings):>6}")
    print(f"  Keys/tokens found   : {stats['keys_found']:>6}")
    print(f"  Public API exposed  : {stats['api_json']:>6}")
    print(f"  .env leaks          : {stats['env_leaks']:>6}")
    print(f"  Errors              : {stats['errors']:>6}")
    print(f"  Output              : {out_path}")
    print(f"{'═'*55}\n")

    # Print critical findings
    crits = [f for f in findings if f["severity"] == "critical"]
    if crits:
        print(f"  🔴 CRITICAL FINDINGS ({len(crits)}):")
        for f in crits[:20]:
            print(f"    [{f['type']}] {f['domain']} ← {f['value'][:60]}")


if __name__ == "__main__":
    main()
