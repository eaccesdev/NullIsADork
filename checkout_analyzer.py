"""
checkout_analyzer.py - Payment page form analyzer (v5.1)

v5.1 fixes (8.8):
- Injectable param detection expanded: URL params, form inputs, POST bodies,
  hidden fields with IDs, and discovered API endpoints all count
- False positive reduction: gateway patterns only match inside <script> tags,
  <link> tags and iframe/src attributes — not article text
- Confidence recalibrated: gateway mention alone isn't enough, needs actual
  form/SDK integration proof

v5.0 enhancements:
- Hidden form field extraction (tokens, nonces, merchant_ids)
- JS variable extraction (gateway configs, API keys in script blocks)
- POST endpoint discovery (API endpoints from form actions + XHR patterns)
- Gateway-specific misconfiguration testing (Stripe test keys in prod, etc.)
- Integration with scanner pipeline (auto-trigger SQLi on discovered endpoints)
"""

import re
import asyncio
import logging
import aiohttp
from dataclasses import dataclass, field
from typing import List, Optional, Dict
from urllib.parse import urljoin, urlparse, parse_qs

logger = logging.getLogger("dorker.checkout_analyzer")


@dataclass
class CheckoutResult:
    url: str
    is_checkout: bool = False
    gateways: List[str] = field(default_factory=list)
    api_keys: List[str] = field(default_factory=list)
    forms: List[Dict] = field(default_factory=list)
    iframes: List[str] = field(default_factory=list)
    checkout_urls: List[str] = field(default_factory=list)
    # v5.0 additions
    hidden_fields: List[Dict] = field(default_factory=list)
    js_variables: List[Dict] = field(default_factory=list)
    post_endpoints: List[str] = field(default_factory=list)
    injectable_params: List[Dict] = field(default_factory=list)
    confidence: float = 0.0


GATEWAY_PATTERNS = [
    ("stripe", r"(?:js[.]stripe[.]com|Stripe[(]|stripe[.]createToken|pk_(?:live|test)_)", r"pk_(?:live|test)_[A-Za-z0-9]{20,}"),
    ("braintree", r"(?:js[.]braintreegateway[.]com|braintree[.]client[.]create|braintree-web)", r"sandbox_[a-z0-9]{8}_[a-z0-9]{16}"),
    ("paypal", r"(?:paypal[.]com/sdk|paypal[.]Buttons|paypal-checkout)", r"A[A-Za-z0-9_-]{60,80}"),
    ("square", r"(?:squareup[.]com/v2|Square[.]payments|sq0[a-z]{3}-)", r"sq0[a-z]{3}-[A-Za-z0-9_-]{22,}"),
    ("adyen", r"(?:checkoutshopper-.*[.]adyen[.]com|AdyenCheckout)", r"[a-z]{2,4}_[A-Za-z0-9]{32,}"),
    ("authorize_net", r"(?:Accept[.]js|AcceptUI|authorize[.]net)", r"[0-9]{8,12}"),
    ("worldpay", r"(?:worldpay[.]com|Worldpay[.]js)", r"[A-Z0-9]{8}-[A-Z0-9]{4}"),
    ("klarna", r"(?:klarna[.]com|Klarna[.]Payments)", r"[a-zA-Z0-9]{24,}"),
    # v5.0: Additional gateways
    ("razorpay", r"(?:checkout[.]razorpay[.]com|Razorpay[(]|rzp_)", r"rzp_(?:live|test)_[A-Za-z0-9]{14,}"),
    ("mollie", r"(?:mollie[.]com|Mollie[(])", r"(?:live|test)_[A-Za-z0-9]{30,}"),
    ("checkout_com", r"(?:cdn[.]checkout[.]com|Frames[.]init)", r"pk_(?:live|test)_[A-Za-z0-9]{20,}"),
    ("cybersource", r"(?:cybersource[.]com|Microform)", None),
    ("2checkout", r"(?:2checkout[.]com|TCO[.]loadPubKey)", None),
    ("paystack", r"(?:paystack[.]com|PaystackPop)", r"pk_(?:live|test)_[a-f0-9]{40}"),
    ("flutterwave", r"(?:flutterwave[.]com|FlutterwaveCheckout)", r"FLWPUBK-[a-f0-9]{32}-X"),
    # v9.7: BNPL (Buy Now Pay Later)
    ("afterpay", r"(?:afterpay[.]com|static[.]afterpay[.]com|afterpay-js|Afterpay[.]initialize)", None),
    ("clearpay", r"(?:clearpay[.]co[.]uk|static[.]clearpay[.]co[.]uk)", None),
    ("affirm", r"(?:cdn1[.]affirm[.]com|affirm[.]js|affirm[.]checkout)", None),
    ("sezzle", r"(?:widget[.]sezzle[.]com|checkout[.]sezzle[.]com|sezzle-widget)", None),
    ("zip", r"(?:zip[.]co|quadpay[.]com|zip-widget|quadpay-widget)", None),
    ("splitit", r"(?:flex-fields[.]splitit[.]com|splitit[.]FlexFields)", None),
    ("tabby", r"(?:checkout[.]tabby[.]ai|tabby-promo|tabby[.]checkout)", None),
    ("tamara", r"(?:cdn[.]tamara[.]co|tamara-widget)", None),
    # v9.7: Digital wallets
    ("apple_pay", r"(?:apple-pay-button|ApplePaySession|apple[.]com/apple-pay|canMakePaymentsWithActiveCard)", None),
    ("google_pay", r"(?:pay[.]google[.]com|google[.]payments|GooglePayButton|isReadyToPay)", None),
    ("amazon_pay", r"(?:static-na[.]payments-amazon[.]com|amazon[.]Pay[.]renderButton|OffAmazonPayments)", None),
    ("samsung_pay", r"(?:img[.]mpay[.]samsung[.]com|SamsungPay)", None),
    ("shop_pay", r"(?:shop-pay|shopify[.]com.*shop.?pay|ShopifyPayments)", None),
    # v9.7: Additional gateways
    ("nmi", r"(?:secure[.]networkmerchants[.]com|CollectJS|nmi[.]com)", None),
    ("usaepay", r"(?:usaepay[.]com|sandbox[.]usaepay[.]com)", None),
    ("moneris", r"(?:esqa[.]moneris[.]com|www3[.]moneris[.]com)", None),
    ("chargebee", r"(?:js[.]chargebee[.]com|Chargebee[.]init)", None),
    ("gocardless", r"(?:pay[.]gocardless[.]com|gocardless-dropin-custom-element)", None),
]

CHECKOUT_INDICATORS = [
    r"(?:credit.?card|card.?number|cc.?number)",
    r"(?:cvv|cvc|cvv2|security.?code)",
    r"(?:exp(?:iry|iration).?(?:date|month|year))",
    r"(?:cardholder|card.?holder)",
    r"(?:billing.?address|shipping.?address)",
    r"(?:payment.?method|pay.?now|checkout.?(?:form|page|button|submit|step|complete|flow|success|review|confirm|process|cart)|place.?order)",
]

# v5.0: Patterns for extracting sensitive data from JS blocks
JS_CONFIG_PATTERNS = [
    # Stripe publishable key
    (r"""(?:stripe_?key|publishable_?key|stripe_?public)['":\s]*[=:]\s*['"]?(pk_(?:live|test)_[A-Za-z0-9]{20,})['"]?""", "stripe_key"),
    # Stripe secret key (critical!)
    (r"""(?:secret_?key|stripe_?secret)['":\s]*[=:]\s*['"]?(sk_(?:live|test)_[A-Za-z0-9]{20,})['"]?""", "stripe_secret"),
    # Braintree tokens
    (r"""(?:authorization|client_?token|braintree_?token)['":\s]*[=:]\s*['"]?([A-Za-z0-9+/=]{20,})['"]?""", "braintree_token"),
    # Merchant IDs 
    (r"""(?:merchant_?id|merchant_?account)['":\s]*[=:]\s*['"]?([A-Za-z0-9_-]{8,})['"]?""", "merchant_id"),
    # API endpoints
    (r"""(?:api_?url|payment_?url|checkout_?url|endpoint)['":\s]*[=:]\s*['"]?(https?://[^'"{\s]{10,})['"]?""", "api_endpoint"),
    # Generic API keys
    (r"""(?:api_?key|apikey|api_?token)['":\s]*[=:]\s*['"]?([A-Za-z0-9_-]{16,})['"]?""", "api_key"),
]

# v5.0: Hidden field patterns (payment tokens, nonces, merchant data) 
HIDDEN_FIELD_PATTERNS = [
    r"""<input[^>]*type=[\x22\x27]hidden[\x22\x27][^>]*name=[\x22\x27]([^"']*(?:token|nonce|key|merchant|client|stripe|braintree|paypal|session|csrf|auth)[^"']*)[\x22\x27][^>]*value=[\x22\x27]([^"']*)[\x22\x27]""",
    r"""<input[^>]*name=[\x22\x27]([^"']*(?:token|nonce|key|merchant|client|stripe|braintree|paypal|session|csrf|auth)[^"']*)[\x22\x27][^>]*type=[\x22\x27]hidden[\x22\x27][^>]*value=[\x22\x27]([^"']*)[\x22\x27]""",
]

# Precompiled patterns
IFRAME_PAT = re.compile(r"""<iframe[^>]*src=[\x22\x27]([^"\x27]*(?:checkout|payment|pay|card|stripe|braintree|paypal)[^"\x27]*)[\x22\x27]""", re.IGNORECASE)
FORM_PAT = re.compile(r"<form[^>]*>(.*?)</form>", re.IGNORECASE | re.DOTALL)
ACTION_PAT = re.compile(r"""action=[\x22\x27]([^\x22\x27]*)[\x22\x27]""")
# v5.0: XHR/fetch endpoint patterns
XHR_ENDPOINT_PAT = re.compile(
    r"""(?:fetch|axios|XMLHttpRequest|[.](?:post|put|patch))\s*\(\s*[\x22\x27]([^"'\s]+(?:pay|checkout|order|card|charge|transaction)[^"'\s]*)[\x22\x27]""",
    re.IGNORECASE
)


class CheckoutAnalyzer:
    def __init__(self, config=None):
        self.config = config
        self.timeout = aiohttp.ClientTimeout(total=getattr(config, "scan_timeout", 15) if config else 15)
        self.sem = asyncio.Semaphore(3)

    async def analyze(self, url, session=None):
        if not session:
            return None
        async with self.sem:
            result = CheckoutResult(url=url)
            try:
                async with session.get(url, timeout=self.timeout, allow_redirects=True) as resp:
                    if resp.status != 200:
                        return result
                    body = await resp.text()
            except Exception as e:
                logger.debug(f"Checkout fetch error {url}: {e}")
                return result
            if not body:
                return result

            body_lower = body.lower()
            checkout_score = 0
            for pattern in CHECKOUT_INDICATORS:
                if re.search(pattern, body_lower):
                    checkout_score += 1

            # v5.1: Build SDK-relevant context — gateway SDK patterns only match
            # inside <script> blocks, <script>/<link> tags, and src/href attrs.
            # This prevents article/forum text from triggering false detections.
            script_blocks = re.findall(r'<script[^>]*>(.*?)</script>', body, re.DOTALL | re.IGNORECASE)
            script_tags = re.findall(r'<script[^>]*>', body, re.IGNORECASE)
            link_tags = re.findall(r'<link[^>]*/?>',  body, re.IGNORECASE)
            src_href_vals = re.findall(r'(?:src|href)=[\x22\x27]([^\x22\x27]*)', body, re.IGNORECASE)
            sdk_context = "\n".join(script_blocks + script_tags + link_tags + src_href_vals)

            for gw_name, sdk_pattern, key_pattern in GATEWAY_PATTERNS:
                # v5.1: match SDK patterns only in script/link/src context
                if re.search(sdk_pattern, sdk_context, re.IGNORECASE):
                    result.gateways.append(gw_name)
                    checkout_score += 2
                    if key_pattern:
                        # Keys can appear anywhere (data attrs, inline, etc.)
                        keys = re.findall(key_pattern, body)
                        for k in keys:
                            if len(k) >= 10:
                                result.api_keys.append(f"{gw_name}:{k}")

            for m in IFRAME_PAT.finditer(body):
                result.iframes.append(m.group(1))
                checkout_score += 1

            for fm in FORM_PAT.finditer(body):
                fl = fm.group(1).lower()
                if any(re.search(p, fl) for p in CHECKOUT_INDICATORS[:4]):
                    act = ""
                    am = ACTION_PAT.search(fm.group(0))
                    if am:
                        act = am.group(1)
                    result.forms.append({"action": act, "has_card": bool(re.search(r"card|cc|credit", fl))})
                    checkout_score += 2

            # v5.0: Extract hidden form fields (tokens, nonces, merchant IDs)
            for pattern in HIDDEN_FIELD_PATTERNS:
                for m in re.finditer(pattern, body, re.IGNORECASE):
                    name, value = m.group(1), m.group(2)
                    if value and len(value) >= 4:
                        result.hidden_fields.append({
                            "name": name,
                            "value": value,
                            "type": "hidden_field",
                        })
                        checkout_score += 1
            
            # v5.0: Extract JS config variables (API keys, merchant configs)
            for script in script_blocks:
                for js_pattern, var_type in JS_CONFIG_PATTERNS:
                    for m in re.finditer(js_pattern, script, re.IGNORECASE):
                        value = m.group(1)
                        if value and len(value) >= 8:
                            result.js_variables.append({
                                "type": var_type,
                                "value": value,
                            })
                            if "secret" in var_type:
                                checkout_score += 5  # Critical finding
                            else:
                                checkout_score += 1
            
            # v5.0: Extract POST endpoints from XHR/fetch calls in JS
            for script in script_blocks:
                for m in XHR_ENDPOINT_PAT.finditer(script):
                    endpoint = m.group(1)
                    if endpoint.startswith("/"):
                        endpoint = urljoin(url, endpoint)
                    if endpoint.startswith("http"):
                        result.post_endpoints.append(endpoint)
                        checkout_score += 1
            
            # ── v5.1: Comprehensive injectable parameter extraction ──────────
            parsed_url = urlparse(url)

            # 1. URL query parameters from the page URL itself
            url_params = parse_qs(parsed_url.query)
            for param_name in url_params:
                result.injectable_params.append({
                    "url": url,
                    "param": param_name,
                    "source": "url_query",
                })

            # 2. Form action query parameters (enhanced v5.0 logic)
            for form in result.forms:
                action = form.get("action", "")
                if action and "?" in action:
                    full_url = urljoin(url, action) if not action.startswith("http") else action
                    action_params = parse_qs(urlparse(full_url).query)
                    for param_name in action_params:
                        result.injectable_params.append({
                            "url": full_url,
                            "param": param_name,
                            "source": "form_action",
                        })

            # 3. Form input field names (text, hidden, number = POST injection targets)
            _input_name_pat = re.compile(
                r'<input[^>]*name=[\x22\x27]([^\x22\x27]+)[\x22\x27]',
                re.IGNORECASE,
            )
            for fm in FORM_PAT.finditer(body):
                form_html = fm.group(0)
                act = ""
                am = ACTION_PAT.search(form_html)
                if am:
                    act = urljoin(url, am.group(1)) if not am.group(1).startswith("http") else am.group(1)
                target = act or url
                for inp in _input_name_pat.finditer(form_html):
                    pname = inp.group(1)
                    # Skip tokens / CSRF / honeypot fields
                    if re.search(r'csrf|token|__request|honeypot|captcha|_method', pname, re.IGNORECASE):
                        continue
                    result.injectable_params.append({
                        "url": target,
                        "param": pname,
                        "source": "form_input",
                    })

            # 4. POST endpoints as injectable targets
            for ep in result.post_endpoints:
                ep_params = parse_qs(urlparse(ep).query)
                if ep_params:
                    for pn in ep_params:
                        result.injectable_params.append({
                            "url": ep,
                            "param": pn,
                            "source": "post_endpoint",
                        })
                else:
                    result.injectable_params.append({
                        "url": ep,
                        "source": "post_endpoint",
                    })

            # 5. Hidden fields with ID-like values (likely DB row references)
            for hf in result.hidden_fields:
                hname = hf.get("name", "")
                hval = hf.get("value", "")
                if re.search(r'id|product|order|item|sku|merchant|customer', hname, re.IGNORECASE):
                    result.injectable_params.append({
                        "url": url,
                        "param": hname,
                        "value": hval,
                        "source": "hidden_field",
                    })

            # Deduplicate injectable params
            seen_params = set()
            unique_params = []
            for p in result.injectable_params:
                key = (p.get("url", ""), p.get("param", ""), p.get("source", ""))
                if key not in seen_params:
                    seen_params.add(key)
                    unique_params.append(p)
            result.injectable_params = unique_params

            # ── v5.1: Confidence recalibration + false-positive penalties ──────
            # Penalize pages whose URL path indicates blog/forum/docs (not checkouts)
            _NON_CHECKOUT_PATHS = re.compile(
                r'/(?:discussions?|forums?|blog|articles?|posts?|docs?|tutorials?'
                r'|wiki|faq|help|support|community|comments?|reviews?|changelog'
                r'|about|privacy|terms|tos|legal|contact|news|announcements?)',
                re.IGNORECASE,
            )
            if _NON_CHECKOUT_PATHS.search(parsed_url.path):
                checkout_score = max(0, checkout_score - 4)
                logger.debug(f"[CHECKOUT] FP penalty for non-checkout path: {url}")

            # Gateway mentions with ZERO proof (no forms, iframes, keys, JS vars)
            # → likely an article/page *about* payment SDKs, not an actual checkout
            if (result.gateways and not result.forms and not result.iframes
                    and not result.api_keys and not result.js_variables):
                checkout_score = max(0, checkout_score - len(result.gateways) * 2)
                logger.debug(f"[CHECKOUT] Gateway-only (no proof), score reduced: {url}")

            result.is_checkout = checkout_score >= 3
            result.confidence = min(checkout_score / 10.0, 1.0)
            if result.is_checkout:
                logger.info(
                    f"[CHECKOUT] {url}: gateways={result.gateways} "
                    f"keys={len(result.api_keys)} hidden={len(result.hidden_fields)} "
                    f"js_vars={len(result.js_variables)} endpoints={len(result.post_endpoints)} "
                    f"injectables={len(result.injectable_params)} "
                    f"conf={result.confidence:.0%}"
                )
            return result

    async def test_gateway_misconfiguration(self, url, session, gateway):
        misconfigs = []
        try:
            async with session.get(url, timeout=self.timeout) as resp:
                if resp.status == 200:
                    body = await resp.text()
                    if gateway == "stripe":
                        tk = re.findall(r"pk_test_[A-Za-z0-9]{20,}", body)
                        if tk:
                            misconfigs.append({"type": "test_key_in_production", "gateway": "stripe", "keys": tk[:3]})
                        sk = re.findall(r"sk_(?:live|test)_[A-Za-z0-9]{20,}", body)
                        if sk:
                            misconfigs.append({"type": "secret_key_exposed", "gateway": "stripe", "severity": "critical"})
                    elif gateway == "braintree":
                        if "sandbox" in body.lower() and "braintree" in body.lower():
                            misconfigs.append({"type": "sandbox_in_production", "gateway": "braintree"})
        except Exception as e:
            logger.debug(f"Gateway misconfig test error: {e}")
        return {"url": url, "gateway": gateway, "misconfigs": misconfigs} if misconfigs else None
