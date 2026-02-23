#!/usr/bin/env python3
"""
Guest Checkout Discovery — Find stores with payment processors that
accept guest checkout (no login/account required).

Targets: Stripe, Shopify, PayPal, Adyen, Braintree, Square, Authorize.Net,
         Mollie, Razorpay, Klarna, 2Checkout/Verifone, WooCommerce, Magento,
         BigCommerce, OpenCart, PrestaShop.

Usage:
    python run_guest_checkout_discovery.py [--gateways stripe,paypal,adyen]
                                           [--max-results 200]
                                           [--output guest_stores.json]
"""

import os, sys, json, asyncio, logging, argparse, time
from typing import List, Dict, Optional
from dataclasses import dataclass, field, asdict
from datetime import datetime

# ── Setup path ──────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("guest_discovery")

# Import project components
from config_v3 import DorkerConfig
from engines import MultiSearch

try:
    from payment_discovery import PaymentDiscovery, PAYMENT_GATEWAYS, DiscoveredSite
    HAS_PAY_DISCOVERY = True
except ImportError as e:
    logger.warning(f"PaymentDiscovery import failed: {e}")
    HAS_PAY_DISCOVERY = False

try:
    from proxy_manager import ProxyManager
    HAS_PROXY = True
except ImportError:
    HAS_PROXY = False

try:
    from persistence import DorkerDB
    HAS_DB = True
except ImportError:
    HAS_DB = False

# ═══════════════════════════════════════════════════════════════
#  GUEST CHECKOUT DORKS — no-login / guest-checkout specific
#  These target stores that explicitly allow purchases without
#  creating an account. Covers all major processors + platforms.
# ═══════════════════════════════════════════════════════════════

GUEST_CHECKOUT_DORKS = {
    # ── Stripe Guest Checkout ──
    "Stripe": [
        '"js.stripe.com" "guest checkout" -github -stackoverflow',
        '"js.stripe.com" "checkout as guest" -github',
        '"js.stripe.com" "no account required" inurl:checkout',
        '"js.stripe.com" "continue as guest" inurl:checkout',
        '"pk_live_" "guest checkout" "card number"',
        '"stripe" "checkout" "without an account" -docs -github',
        '"js.stripe.com" inurl:checkout -inurl:login -inurl:register -inurl:signin',
        '"stripe" "express checkout" "card" -github -docs',
        '"js.stripe.com" "buy now" "card number" -github',
        '"js.stripe.com" "quick checkout" "payment" -github',
    ],

    # ── PayPal Guest Checkout ──
    "PayPal": [
        '"paypal.com/sdk/js" "guest checkout" -github',
        '"paypal.com/sdk/js" "checkout as guest" -github',
        '"paypal" "pay without account" inurl:checkout',
        '"paypal-button" "guest" inurl:checkout -github',
        '"paypal.Buttons" "no account" inurl:pay -github',
        '"paypal" "continue as guest" inurl:checkout -site:paypal.com',
        '"paypal express checkout" "guest" -docs -github',
        '"paypal.com/sdk/js" inurl:checkout -inurl:login -inurl:register',
        '"paypal smart button" "checkout" "guest" -github',
        '"paypal" "checkout without signing in" -site:paypal.com',
    ],

    # ── Adyen Guest Checkout ──
    "Adyen": [
        '"adyen.com" "guest checkout" -github',
        '"adyen-checkout" "guest" inurl:payment -github',
        '"AdyenCheckout" "checkout as guest" -github',
        '"checkoutshopper" "adyen" "guest" -site:adyen.com',
        '"adyen" "express checkout" "card" -docs -github',
        '"adyen-checkout" inurl:checkout -inurl:login -inurl:signin -github',
        '"adyen" "pay now" "card number" -github -docs',
        '"adyen drop-in" "checkout" -github',
    ],

    # ── Braintree Guest Checkout ──
    "Braintree": [
        '"braintreegateway.com" "guest checkout" -github',
        '"braintree.dropin" "guest" inurl:checkout -github',
        '"braintree" "checkout as guest" -github',
        '"braintreegateway" "continue as guest" -github',
        '"braintree-web" "no account" inurl:checkout -github',
        '"braintreegateway.com" inurl:checkout -inurl:login -inurl:register',
        '"braintree" "express checkout" "card" -github -docs',
        '"braintree" "pay now" "card number" -github',
    ],

    # ── Shopify Guest Checkout ──
    "Shopify": [
        'site:*.myshopify.com "checkout as guest"',
        '"Powered by Shopify" "guest checkout" inurl:checkout',
        '"Powered by Shopify" "continue as guest"',
        'site:*.myshopify.com inurl:checkouts -inurl:login',
        '"Shopify" "express checkout" "buy now" -github -docs',
        '"Powered by Shopify" inurl:cart "add to cart" -github',
        '"cdn.shopify.com" "checkout" "guest" -github',
        '"Shopify" "shop pay" "buy now" -github -docs',
        '"myshopify.com" "checkout" "contact information" -inurl:login',
        '"Powered by Shopify" "checkout" "email" "shipping" -inurl:account',
    ],

    # ── Square Guest Checkout ──
    "Square": [
        '"squareup.com" "guest checkout" -github',
        '"sq-payment-form" "guest" inurl:checkout -github',
        '"squarecdn.com" "checkout as guest" -github',
        '"square" "pay now" "card number" -site:squareup.com -github',
        '"SqPaymentForm" inurl:checkout -inurl:login -github',
    ],

    # ── Authorize.Net Guest Checkout ──
    "Authorize.Net": [
        '"authorize.net" "guest checkout" -github',
        '"AcceptUI" "guest" inurl:checkout -github',
        '"authorize.net" "checkout as guest" -github',
        '"Accept.dispatchData" "guest" -github',
        '"authorize.net" inurl:checkout -inurl:login -inurl:signin',
    ],

    # ── Klarna Guest Checkout ──
    "Klarna": [
        '"klarna" "guest checkout" inurl:checkout -github',
        '"klarna" "buy now pay later" "guest" -github -docs',
        '"klarna-payments" "guest" inurl:checkout -github',
        '"klarna" "checkout" "no account" -site:klarna.com',
        '"klarna" "express checkout" -github -docs',
    ],

    # ── Mollie Guest Checkout ──
    "Mollie": [
        '"mollie.com" "guest checkout" -github',
        '"mollie" "checkout as guest" inurl:payment -github',
        '"mollie-components" "guest" -github',
    ],

    # ── WooCommerce Guest Checkout ──
    "WooCommerce": [
        '"woocommerce" "guest checkout" inurl:checkout -github',
        '"woocommerce" "checkout as guest" -github',
        '"wc-ajax" "checkout" -inurl:login -inurl:my-account -github',
        '"woocommerce" "place order" "card number" -inurl:login -github',
        '"woocommerce" "express checkout" "add to cart" -github',
        '"woocommerce_checkout" "billing" "payment" -inurl:my-account',
        '"woocommerce" "proceed to checkout" -inurl:login -inurl:register -github',
    ],

    # ── Magento Guest Checkout ──
    "Magento": [
        '"Magento" "guest checkout" -github',
        '"Magento" "checkout as guest" -github',
        'inurl:"/checkout/onepage" "guest" "Magento" -github',
        'inurl:"/checkout" "email" "Magento" -inurl:login -github',
        '"Magento" "checkout" "shipping" "payment" -inurl:customer -github',
    ],

    # ── BigCommerce Guest Checkout ──
    "BigCommerce": [
        '"BigCommerce" "guest checkout" -github',
        '"Powered by BigCommerce" "checkout as guest" -github',
        'site:*.mybigcommerce.com "checkout" -inurl:login',
        '"BigCommerce" "checkout" "guest" "card" -github',
    ],

    # ── OpenCart Guest Checkout ──
    "OpenCart": [
        '"OpenCart" "guest checkout" -github',
        'inurl:"route=checkout" "guest" "OpenCart" -github',
        '"Powered by OpenCart" "guest" inurl:checkout -github',
        'inurl:"index.php?route=checkout/guest" -github',
    ],

    # ── PrestaShop Guest Checkout ──
    "PrestaShop": [
        '"PrestaShop" "guest checkout" -github',
        '"PrestaShop" "order as guest" -github',
        'inurl:"/order" "guest" "PrestaShop" -github',
        '"PrestaShop" "checkout" -inurl:login -inurl:my-account -github',
    ],

    # ── Generic Guest Checkout (any processor) ──
    "Generic": [
        '"guest checkout" "card number" "cvv" "expiry" -github -stackoverflow',
        '"checkout as guest" "payment" "card" -github -stackoverflow',
        '"continue as guest" "checkout" "payment method" -github',
        '"no account required" inurl:checkout "card" -github',
        '"express checkout" "card number" "buy now" -github -stackoverflow',
        '"quick checkout" "payment" "card number" -github',
        '"checkout" "email" "shipping" "payment" -inurl:login -inurl:register -inurl:signin -github -stackoverflow',
        'inurl:checkout "card number" "cvv" -inurl:login -inurl:account -github',
        'inurl:checkout "billing" "payment" "place order" -inurl:signin -github',
        '"guest" "checkout" "secure payment" "card" -github -docs',
    ],
}

# Total: ~130+ targeted guest checkout dorks


@dataclass
class GuestStore:
    """Discovered store with guest checkout."""
    url: str
    domain: str
    gateway: str
    source: str  # which dork/method found it
    confidence: float = 0.0
    guest_indicators: List[str] = field(default_factory=list)
    discovered_at: str = field(default_factory=lambda: datetime.now().isoformat())


class GuestCheckoutDiscovery:
    """
    Specialized discovery engine for stores with guest checkout.
    Uses MultiSearch + PaymentDiscovery infrastructure.
    """

    def __init__(
        self,
        gateways: Optional[List[str]] = None,
        config: Optional[DorkerConfig] = None,
        max_results: int = 500,
    ):
        self.config = config or DorkerConfig()
        self.max_results = max_results
        self.target_gateways = [g.lower() for g in gateways] if gateways else None

        # Build searcher
        self.searcher = MultiSearch(
            proxies=self._load_proxies(),
            engines=self.config.engines,
            max_pages=self.config.search_max_pages,
        )

        # Wire API keys from config
        self.searcher.google_pse_api_key = getattr(self.config, 'google_pse_api_key', '')
        self.searcher.google_pse_cx = getattr(self.config, 'google_pse_cx', '')
        self.searcher.bing_api_key = getattr(self.config, 'bing_api_key', '')
        self.searcher.you_api_key = getattr(self.config, 'you_api_key', '')
        self.searcher.firecrawl_api_key = getattr(self.config, 'firecrawl_api_key', '')

        # Optional proxy manager
        self.proxy_manager = None
        if HAS_PROXY and self.config.use_proxies:
            proxy_files = getattr(self.config, "proxy_files", [])
            if not proxy_files:
                pf = getattr(self.config, "proxy_file", "")
                if pf:
                    proxy_files = [pf]
            self.proxy_manager = ProxyManager(
                proxy_files=proxy_files,
                strategy=getattr(self.config, "proxy_rotation_strategy", "weighted"),
            )

        # DB for dedup
        self.db = None
        if HAS_DB:
            try:
                self.db = DorkerDB()
            except Exception as e:
                logger.debug(f"DB init: {e}")

        # Results
        self.stores: Dict[str, GuestStore] = {}
        self.seen_domains: set = set()
        self.stats = {
            "dorks_executed": 0,
            "urls_found": 0,
            "stores_found": 0,
            "by_gateway": {},
        }

    def _load_proxies(self) -> list:
        """Load proxies from config proxy_file."""
        pf = getattr(self.config, 'proxy_file', '')
        if not pf or not os.path.exists(pf):
            return []
        proxies = []
        with open(pf) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    if not line.startswith('http'):
                        parts = line.split(':')
                        if len(parts) == 4:
                            h, p, u, pw = parts
                            line = f"http://{u}:{pw}@{h}:{p}"
                        elif len(parts) == 2:
                            line = f"http://{line}"
                    proxies.append(line)
        logger.info(f"Loaded {len(proxies)} proxies")
        return proxies

    def _extract_domain(self, url: str) -> str:
        from urllib.parse import urlparse
        try:
            return urlparse(url).netloc.lower().strip()
        except Exception:
            return ""

    def _is_new(self, url: str) -> bool:
        domain = self._extract_domain(url)
        if not domain or domain in self.seen_domains:
            return False
        # Skip known noise
        skip = {
            "github.com", "stackoverflow.com", "medium.com", "reddit.com",
            "youtube.com", "facebook.com", "twitter.com", "x.com",
            "linkedin.com", "google.com", "paypal.com", "stripe.com",
            "adyen.com", "braintreegateway.com", "squareup.com",
            "authorize.net", "klarna.com", "shopify.com", "mollie.com",
            "razorpay.com", "npmjs.com", "pypi.org", "wordpress.org",
            "docs.python.org", "developer.mozilla.org", "wikipedia.org",
            "instagram.com", "amazon.com", "ebay.com", "etsy.com",
            "cloudflare.com", "jsdelivr.net", "w3.org", "apple.com",
            "microsoft.com", "docs.stripe.com",
        }
        if domain in skip or any(domain.endswith(f".{s}") for s in skip):
            return False
        return True

    async def _search_dork(self, dork: str, gateway: str) -> List[str]:
        """Execute a single dork and return found URLs."""
        self.stats["dorks_executed"] += 1
        try:
            urls = await asyncio.wait_for(
                self.searcher.search(dork, num_results=30),
                timeout=30,
            )
            return urls or []
        except asyncio.TimeoutError:
            return []
        except Exception as e:
            logger.debug(f"Dork error [{gateway}]: {e}")
            return []

    async def run(self, report_callback=None) -> List[GuestStore]:
        """
        Run the full guest checkout discovery.
        Executes all guest dorks in parallel batches, deduplicates, and returns stores.
        """
        start_time = time.time()

        # Build dork list based on target gateways
        dorks_to_run = []
        for gw_name, dork_list in GUEST_CHECKOUT_DORKS.items():
            if self.target_gateways:
                # Check if this gateway is in the target list
                if gw_name.lower() not in self.target_gateways and gw_name != "Generic":
                    continue
            for dork in dork_list:
                dorks_to_run.append((dork, gw_name))

        total = len(dorks_to_run)
        logger.info(f"{'='*60}")
        logger.info(f"GUEST CHECKOUT DISCOVERY")
        logger.info(f"{'='*60}")
        logger.info(f"Target Gateways: {', '.join(self.target_gateways) if self.target_gateways else 'ALL'}")
        logger.info(f"Dorks to execute: {total}")
        logger.info(f"Max results: {self.max_results}")
        logger.info(f"{'='*60}")

        if report_callback:
            gw_text = ', '.join(self.target_gateways) if self.target_gateways else 'ALL'
            await report_callback(
                f"🛒 <b>Guest Checkout Discovery Started</b>\n\n"
                f"<b>Gateways:</b> {gw_text}\n"
                f"<b>Dorks:</b> {total}\n"
                f"<b>Max:</b> {self.max_results}\n"
            )

        # Process dorks in parallel batches
        batch_size = 5
        processed = 0

        for batch_start in range(0, total, batch_size):
            if len(self.stores) >= self.max_results:
                logger.info(f"Reached max results ({self.max_results}), stopping.")
                break

            batch = dorks_to_run[batch_start:batch_start + batch_size]
            tasks = [self._search_dork(dork, gw) for dork, gw in batch]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for (dork, gw_name), result in zip(batch, results):
                if isinstance(result, Exception):
                    continue
                urls = result
                for url in urls:
                    if self._is_new(url):
                        domain = self._extract_domain(url)
                        self.seen_domains.add(domain)
                        store = GuestStore(
                            url=url,
                            domain=domain,
                            gateway=gw_name,
                            source=dork[:80],
                            confidence=0.7,
                            guest_indicators=["dork_match"],
                        )
                        self.stores[domain] = store
                        self.stats["urls_found"] += 1
                        self.stats["stores_found"] += 1
                        self.stats["by_gateway"][gw_name] = self.stats["by_gateway"].get(gw_name, 0) + 1
                        logger.info(f"  ✅ [{gw_name}] {domain} — {url[:80]}")

            processed += len(batch)
            if processed % 20 == 0 or processed == total:
                elapsed = time.time() - start_time
                logger.info(
                    f"  Progress: {processed}/{total} dorks | "
                    f"{len(self.stores)} stores found | {elapsed:.0f}s"
                )
                if report_callback and processed % 20 == 0:
                    await report_callback(
                        f"📊 Progress: {processed}/{total} dorks\n"
                        f"🏪 Stores: {len(self.stores)}\n"
                        f"⏱ {elapsed:.0f}s"
                    )

            # Small delay between batches to avoid rate limiting
            await asyncio.sleep(1.5)

        # ── Also run PaymentDiscovery if available ──
        if HAS_PAY_DISCOVERY and self.searcher:
            logger.info("\n📡 Phase 2: Running PaymentDiscovery engine...")
            try:
                gw_filter = self.target_gateways if self.target_gateways else None
                pd = PaymentDiscovery(
                    gateways=gw_filter,
                    proxy_manager=self.proxy_manager,
                    searcher=self.searcher,
                    db=self.db,
                    max_concurrent=15,
                )
                # Only run dork + tech methods (fastest)
                pd_results = await asyncio.wait_for(
                    pd.run_full_discovery(methods=["dorks", "tech"], report_callback=report_callback),
                    timeout=300,
                )
                for site in pd_results:
                    domain = self._extract_domain(site.url)
                    if domain and domain not in self.stores and domain not in self.seen_domains:
                        self.seen_domains.add(domain)
                        store = GuestStore(
                            url=site.url,
                            domain=domain,
                            gateway=site.gateway or "Unknown",
                            source="PaymentDiscovery",
                            confidence=site.confidence,
                            guest_indicators=["payment_discovery"],
                        )
                        self.stores[domain] = store
                        self.stats["stores_found"] += 1
                        gw = site.gateway or "Unknown"
                        self.stats["by_gateway"][gw] = self.stats["by_gateway"].get(gw, 0) + 1
                        logger.info(f"  ✅ [{gw}] {domain} — {site.url[:80]}")
            except asyncio.TimeoutError:
                logger.warning("PaymentDiscovery timed out (300s)")
            except Exception as e:
                logger.warning(f"PaymentDiscovery error: {e}")

        # ── Summary ──
        elapsed = time.time() - start_time
        logger.info(f"\n{'='*60}")
        logger.info(f"DISCOVERY COMPLETE")
        logger.info(f"{'='*60}")
        logger.info(f"Time: {elapsed:.1f}s")
        logger.info(f"Dorks executed: {self.stats['dorks_executed']}")
        logger.info(f"Stores found: {len(self.stores)}")
        logger.info(f"By gateway:")
        for gw, count in sorted(self.stats["by_gateway"].items(), key=lambda x: -x[1]):
            logger.info(f"  {gw}: {count}")
        logger.info(f"{'='*60}")

        if report_callback:
            gw_lines = "\n".join(
                f"  {gw}: {count}"
                for gw, count in sorted(self.stats["by_gateway"].items(), key=lambda x: -x[1])
            )
            await report_callback(
                f"✅ <b>Guest Checkout Discovery Complete</b>\n\n"
                f"⏱ {elapsed:.1f}s\n"
                f"🔍 Dorks: {self.stats['dorks_executed']}\n"
                f"🏪 Stores: {len(self.stores)}\n\n"
                f"<b>By Gateway:</b>\n<pre>{gw_lines}</pre>"
            )

        return list(self.stores.values())

    def export_json(self, path: str) -> str:
        """Export results to JSON."""
        data = {
            "discovery_time": datetime.now().isoformat(),
            "stats": self.stats,
            "stores": [asdict(s) for s in self.stores.values()],
        }
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        logger.info(f"Exported {len(self.stores)} stores to {path}")
        return path

    def export_csv(self, path: str) -> str:
        """Export results to CSV."""
        import csv
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["domain", "url", "gateway", "confidence", "source", "discovered_at"])
            for s in sorted(self.stores.values(), key=lambda x: x.gateway):
                w.writerow([s.domain, s.url, s.gateway, f"{s.confidence:.2f}", s.source[:60], s.discovered_at])
        logger.info(f"Exported {len(self.stores)} stores to {path}")
        return path

    async def close(self):
        """Cleanup."""
        if hasattr(self.searcher, 'close'):
            await self.searcher.close()


async def send_telegram(token: str, chat_id: str, text: str):
    """Send a Telegram message."""
    import aiohttp
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    async with aiohttp.ClientSession() as sess:
        await sess.post(url, json={
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
        })


async def main_async(args):
    config = DorkerConfig()

    # Build gateway filter
    gw_filter = None
    if args.gateways:
        gw_filter = [g.strip().lower() for g in args.gateways.split(",")]

    # Telegram callback
    tg_callback = None
    if config.telegram_bot_token and config.telegram_chat_id:
        async def tg_callback(text):
            try:
                await send_telegram(config.telegram_bot_token, config.telegram_chat_id, text)
            except Exception:
                pass

    discovery = GuestCheckoutDiscovery(
        gateways=gw_filter,
        config=config,
        max_results=args.max_results,
    )

    try:
        stores = await discovery.run(report_callback=tg_callback)

        if stores:
            # Export
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            json_path = args.output or f"exports/guest_stores_{ts}.json"
            csv_path = json_path.replace(".json", ".csv")
            os.makedirs(os.path.dirname(json_path) if os.path.dirname(json_path) else "exports", exist_ok=True)
            discovery.export_json(json_path)
            discovery.export_csv(csv_path)

            print(f"\n🏪 Found {len(stores)} guest checkout stores")
            print(f"📁 JSON: {json_path}")
            print(f"📁 CSV:  {csv_path}")
        else:
            print("\n❌ No stores found. Try broadening your gateway filter or check proxy config.")
    finally:
        await discovery.close()


def main():
    parser = argparse.ArgumentParser(description="Guest Checkout Store Discovery")
    parser.add_argument(
        "--gateways", "-g",
        type=str,
        default="stripe,shopify,paypal,adyen,braintree,square,klarna,woocommerce",
        help="Comma-separated gateway names (default: stripe,shopify,paypal,adyen,braintree,square,klarna,woocommerce)",
    )
    parser.add_argument(
        "--max-results", "-m",
        type=int,
        default=500,
        help="Max stores to discover (default: 500)",
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        default=None,
        help="Output JSON path (default: exports/guest_stores_<timestamp>.json)",
    )
    args = parser.parse_args()
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()
