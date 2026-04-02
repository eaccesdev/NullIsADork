"""
Deep Site Scanner for Payment and Donation Sites

Extracts comprehensive information including:
- Platform detection (WordPress, etc.)
- Payment gateways
- Form types
- AJAX endpoints
- Nonces
- Captchas
- Protection systems
- Gateway keys and secrets
- Other sensitive data
"""

import re
import asyncio
import aiohttp
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse, urljoin
import json

from config_v3 import DorkerConfig
from exceptions import ScannerError
from loguru import logger



class DeepSiteScanner:
    """Scans payment/donation sites for comprehensive information extraction."""

    def __init__(self, config: DorkerConfig):
        self.config = config
        self.session = None

    async def scan_site(self, url: str, session: aiohttp.ClientSession) -> Dict:
        """Perform deep scan of a payment/donation site."""
        self.session = session

        result = {
            "url": url,
            "pages_scanned": 0,
            "platform": None,
            "gateways": [],
            "form_type": None,
            "ajax": False,
            "nonce": False,
            "captcha": None,
            "protection": {},
            "gateway_keys": [],
            "other": []
        }

        try:
            # Scan main page
            main_html = await self._fetch_page(url)
            if main_html:
                result["pages_scanned"] += 1
                await self._analyze_page(url, main_html, result)

            # Scan checkout/donation pages
            checkout_urls = self._find_checkout_urls(url, main_html)
            for checkout_url in checkout_urls[:4]:  # Limit to 4 pages
                try:
                    checkout_html = await self._fetch_page(checkout_url)
                    if checkout_html:
                        result["pages_scanned"] += 1
                        await self._analyze_page(checkout_url, checkout_html, result)
                except Exception as e:
                    logger.debug(f"Failed to scan checkout URL {checkout_url}: {e}")

        except Exception as e:
            logger.error(f"Deep scan failed for {url}: {e}")

        return result

    async def _fetch_page(self, url: str) -> Optional[str]:
        """Fetch page content."""
        try:
            async with self.session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                if resp.status == 200:
                    return await resp.text()
        except Exception as e:
            logger.debug(f"Failed to fetch {url}: {e}")
        return None

    async def _analyze_page(self, url: str, html: str, result: Dict):
        """Analyze page content for all information types."""
        # Platform detection
        result["platform"] = self._detect_platform(html)

        # Gateway detection
        gateways = self._detect_gateways(html)
        for gw in gateways:
            if gw not in result["gateways"]:
                result["gateways"].append(gw)

        # Form type detection
        if not result["form_type"]:
            result["form_type"] = self._detect_form_type(html)

        # AJAX detection
        if not result["ajax"]:
            result["ajax"] = self._detect_ajax(html)

        # Nonce detection
        if not result["nonce"]:
            result["nonce"] = self._detect_nonce(html)

        # Captcha detection
        if not result["captcha"]:
            result["captcha"] = self._detect_captcha(html)

        # Protection detection
        protection = self._detect_protection(html)
        result["protection"].update(protection)

        # Gateway keys extraction
        keys = self._extract_gateway_keys(html, url)
        result["gateway_keys"].extend(keys)

        # Other sensitive data
        other = self._extract_other_data(html, url)
        result["other"].extend(other)

    def _detect_platform(self, html: str) -> Optional[str]:
        """Detect CMS/platform."""
        if 'wp-content' in html or 'wordpress' in html.lower():
            return "WordPress"
        if 'drupal' in html.lower():
            return "Drupal"
        if 'joomla' in html.lower():
            return "Joomla"
        if 'magento' in html.lower():
            return "Magento"
        if 'woocommerce' in html.lower():
            return "WooCommerce"
        if 'shopify' in html.lower():
            return "Shopify"
        return None

    def _detect_gateways(self, html: str) -> List[str]:
        """Detect payment gateways."""
        gateways = []
        gateway_patterns = {
            "Stripe": [r'stripe\.com', r'pk_live_', r'pk_test_', r'stripe-js'],
            "PayPal": [r'paypal\.com', r'paypal', r'paypalobjects'],
            "Braintree": [r'braintree', r'braintree\.com'],
            "Square": [r'squareup\.com', r'square'],
            "Authorize.Net": [r'authorize\.net', r'authorizenet'],
            "2Checkout": [r'2checkout', r'twocheckout'],
            "Adyen": [r'adyen\.com', r'adyen'],
            "Checkout.com": [r'checkout\.com', r'checkout'],
            "Razorpay": [r'razorpay', r'rzp_'],
            "Stripe UPE": [r'stripe.*upe', r'universal.*payment'],
        }

        for gateway, patterns in gateway_patterns.items():
            for pattern in patterns:
                if re.search(pattern, html, re.I):
                    gateways.append(gateway)
                    break

        return list(set(gateways))

    def _detect_form_type(self, html: str) -> Optional[str]:
        """Detect form type."""
        if 'woocommerce' in html.lower():
            return "WooCommerce"
        if 'donation' in html.lower() or 'give' in html.lower():
            return "Donation"
        if 'checkout' in html.lower():
            return "Checkout"
        return None

    def _detect_ajax(self, html: str) -> bool:
        """Detect AJAX usage."""
        ajax_indicators = [
            'wp-admin/admin-ajax.php',
            'admin-ajax.php',
            'wc-ajax',
            'ajax',
            'XMLHttpRequest'
        ]
        return any(indicator in html for indicator in ajax_indicators)

    def _detect_nonce(self, html: str) -> bool:
        """Detect nonce usage."""
        nonce_patterns = [
            r'nonce["\']\s*:\s*["\'][^"\']+["\']',
            r'_wpnonce',
            r'woocommerce_nonce',
            r'csrf.*token',
            r'security.*token'
        ]
        return any(re.search(pattern, html, re.I) for pattern in nonce_patterns)

    def _detect_captcha(self, html: str) -> Optional[str]:
        """Detect captcha systems."""
        if 'recaptcha' in html.lower() or 'g-recaptcha' in html:
            return "reCAPTCHA"
        if 'hcaptcha' in html.lower():
            return "hCaptcha"
        if 'cloudflare' in html.lower() and 'challenge' in html.lower():
            return "Cloudflare"
        return None

    def _detect_protection(self, html: str) -> Dict[str, str]:
        """Detect protection systems."""
        protection = {}

        # Bot protection
        if 'shape security' in html.lower():
            protection["Bot"] = "Shape Security"
        if 'akamai' in html.lower():
            protection["Bot"] = "Akamai"
        if 'cloudflare' in html.lower():
            protection["Bot"] = "Cloudflare"

        # WAF
        if 'mod_security' in html.lower():
            protection["WAF"] = "ModSecurity"
        if 'sucuri' in html.lower():
            protection["WAF"] = "Sucuri"

        return protection

    def _extract_gateway_keys(self, html: str, url: str) -> List[Dict]:
        """Extract gateway keys and secrets."""
        keys = []

        # Stripe keys
        stripe_pks = re.findall(r'pk_live_[a-zA-Z0-9_]{20,}', html)
        stripe_cks = re.findall(r'ck_live_[a-zA-Z0-9_]{20,}', html)
        stripe_pmc = re.findall(r'pmc_[a-zA-Z0-9_]{20,}', html)

        for pk in stripe_pks:
            keys.append({
                "type": "Stripe Publishable Key",
                "value": pk,
                "location": url
            })

        for ck in stripe_cks:
            keys.append({
                "type": "Stripe Client Key",
                "value": ck,
                "location": url
            })

        for pmc in stripe_pmc:
            keys.append({
                "type": "Stripe PMC",
                "value": pmc,
                "location": url
            })

        # Checkout.com keys
        checkout_pks = re.findall(r'pk_[a-zA-Z0-9_]{40,}', html)
        for pk in checkout_pks:
            if 'pk_live_' in pk or 'pk_test_' in pk:
                continue  # Already caught by Stripe
            keys.append({
                "type": "Checkout.com PK",
                "value": pk,
                "location": url
            })

        # Braintree tokens
        braintree_tokens = re.findall(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', html)
        for token in braintree_tokens:
            keys.append({
                "type": "Braintree Client Token Nonce",
                "value": token,
                "location": url
            })

        # Razorpay keys
        rzp_keys = re.findall(r'rzp_[a-zA-Z0-9_]{20,}', html)
        for key in rzp_keys:
            keys.append({
                "type": "Razorpay Key",
                "value": key,
                "location": url
            })

        return keys

    def _extract_other_data(self, html: str, url: str) -> List[str]:
        """Extract other sensitive data."""
        other = []

        # WP AJAX URL
        wp_ajax = re.search(r'ajaxurl["\']\s*:\s*["\']([^"\']+)["\']', html)
        if wp_ajax:
            other.append(f"WP AJAX URL: {wp_ajax.group(1)}")

        # WC AJAX URL
        wc_ajax = re.search(r'wc_ajax_url["\']\s*:\s*["\']([^"\']+)["\']', html)
        if wc_ajax:
            other.append(f"WC AJAX URL: {wc_ajax.group(1)}")

        # Nonces
        nonces = re.findall(r'["\']_wpnonce["\']\s*:\s*["\']([a-f0-9]{10})["\']', html)
        for nonce in nonces[:5]:  # Limit to 5
            other.append(f"WP Nonce: {nonce}")

        # WooCommerce nonces
        wc_nonces = re.findall(r'woocommerce[^"]*nonce["\']\s*:\s*["\']([a-f0-9]{10})["\']', html)
        for nonce in wc_nonces[:3]:
            other.append(f"WC Nonce: {nonce}")

        return other

    def _find_checkout_urls(self, base_url: str, html: str) -> List[str]:
        """Find checkout/donation URLs from main page."""
        urls = []
        parsed = urlparse(base_url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        # Common checkout paths
        checkout_paths = [
            '/checkout',
            '/checkout/',
            '/donate',
            '/donate/',
            '/give',
            '/give/',
            '/payment',
            '/payment/',
            '/cart',
            '/cart/',
            '/shop/checkout',
            '/shop/donate'
        ]

        for path in checkout_paths:
            urls.append(urljoin(base, path))

        # Extract from HTML
        checkout_links = re.findall(r'href=["\']([^"\']*?(?:checkout|donate|give|payment)[^"\']*)["\']', html, re.I)
        for link in checkout_links[:5]:  # Limit
            full_url = urljoin(base, link)
            if full_url not in urls:
                urls.append(full_url)

        return urls

    def format_result(self, result: Dict) -> str:
        """Format scan result for Telegram (condensed, card-checker focused)."""
        if not result or result['pages_scanned'] == 0:
            return ""

        parts = []
        
        # URL first (most important)
        url = result['url']
        if len(url) > 60:
            url = url[:60] + "..."
        parts.append(f"🔗 {url}")

        # Gateway info (primary focus for card checkers)
        gateways = result.get("gateways", [])
        form_type = result.get("form_type", "Web")
        
        if gateways:
            parts.append(f"💳 {' | '.join(gateways)} ({form_type})")
        else:
            parts.append(f"💳 {form_type}")

        # Gateway keys (CRITICAL)
        keys = result.get("gateway_keys", [])
        if keys:
            key_lines = []
            for key_data in keys[:5]:  # Limit to 5 keys max
                key_type = key_data.get("type", "").split()[-1]  # Get just the key type
                value = key_data.get("value", "")
                if len(value) > 25:
                    value = value[:25] + "..."
                key_lines.append(f"  {key_type}: `{value}`")
            
            if key_lines:
                parts.append("🔑 Keys:")
                parts.extend(key_lines)

        # Technical indicators
        indicators = []
        if result.get("ajax"):
            indicators.append("AJAX✓")
        if result.get("nonce"):
            indicators.append("Nonce✓")
        if result.get("captcha"):
            indicators.append(f"CAPTCHA: {result['captcha']}")
        
        if indicators:
            parts.append(f"⚙️ {' | '.join(indicators)}")

        # Other useful data
        other = result.get("other", [])
        if other:
            for item in other[:2]:  # Max 2 items
                if len(item) > 70:
                    item = item[:70] + "..."
                parts.append(f"📋 {item}")

        return "\n".join(filter(None, parts))