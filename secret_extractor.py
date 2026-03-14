"""
Secret & Key Extractor — Extract API keys, gateway credentials, secrets from web pages

Scans HTML source code for exposed:
1. Payment gateway keys (Stripe pk/sk, Braintree, PayPal, Square, Adyen, etc.)
2. Cloud credentials (AWS, GCP, Azure)
3. Database connection strings
4. API tokens & OAuth secrets
5. .env file contents
6. Hardcoded passwords
"""

import re
import math
import asyncio
import aiohttp
from typing import Dict, List, Optional, Set, Tuple
from collections import OrderedDict, Counter
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlparse
from loguru import logger


@dataclass
class ExtractedSecret:
    """A single extracted secret/key."""
    url: str
    type: str  # stripe_pk, stripe_sk, aws_key, etc.
    category: str  # gateway, cloud, database, api, credential
    key_name: str  # Human-readable name
    value: str  # The actual secret value
    context: str = ""  # Surrounding text for validation
    confidence: float = 0.9
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


class SecretExtractor:
    """Extracts secrets, API keys, and gateway credentials from web pages."""

    # ── Content-type pre-filter ──
    # MIME types that never contain extractable secrets (binary / non-text).
    # Checked in extract_from_url (resp.content_type) and optionally in
    # extract_from_text when the caller passes content_type.
    _SKIP_MIME_PREFIXES = (
        "image/", "audio/", "video/", "font/",
        "application/pdf", "application/zip", "application/gzip",
        "application/x-tar", "application/x-rar", "application/x-7z",
        "application/octet-stream", "application/wasm",
        "application/x-shockwave-flash",
        "application/vnd.ms-",        # Excel, Word binary
        "application/vnd.openxmlformats",  # docx, xlsx
    )

    @classmethod
    def _is_skippable_content_type(cls, content_type: str) -> bool:
        """Return True if content_type is a MIME we should skip."""
        if not content_type:
            return False
        ct = content_type.lower().split(";")[0].strip()
        return any(ct.startswith(p) for p in cls._SKIP_MIME_PREFIXES)

    # Secret patterns: (name, category, type, regex, confidence)
    PATTERNS = [
        # =============== PAYMENT GATEWAY KEYS (PRIMARY) ===============
        
        # Stripe
        ("Stripe Publishable Key", "gateway", "stripe_pk",
         re.compile(r'(?:pk_live_[A-Za-z0-9_-]{20,120})', re.I), 0.99),
        ("Stripe Secret Key", "gateway", "stripe_sk",
         re.compile(r'(?:sk_live_[A-Za-z0-9_-]{20,120})', re.I), 0.99),
        ("Stripe Restricted Key", "gateway", "stripe_rk",
         re.compile(r'(?:rk_live_[A-Za-z0-9_-]{20,120})', re.I), 0.99),
        ("Stripe Webhook Secret", "gateway", "stripe_whsec",
         re.compile(r'(?:whsec_[A-Za-z0-9_-]{20,120})', re.I), 0.95),
        ("Stripe Test PK", "gateway", "stripe_pk_test",
         re.compile(r'(?:pk_test_[A-Za-z0-9_-]{20,120})', re.I), 0.80),
        ("Stripe Test SK", "gateway", "stripe_sk_test",
         re.compile(r'(?:sk_test_[A-Za-z0-9_-]{20,120})', re.I), 0.85),
        ("Stripe Connect Account", "gateway", "stripe_acct",
         re.compile(r'(?:acct_[a-z0-9]{12,40})', re.I), 0.85),
        ("Stripe Payment Intent", "gateway", "stripe_pi",
         re.compile(r'(?:pi_[a-z0-9]{20,60})', re.I), 0.80),
        ("Stripe Client Secret", "gateway", "stripe_client_secret",
         re.compile(r'(?:pi_[A-Za-z0-9_-]+_secret_[A-Za-z0-9_-]+)', re.I), 0.90),
        
        # Braintree
        ("Braintree Tokenization Key", "gateway", "braintree_token",
         re.compile(r'(?:sandbox|production)_[a-z0-9]{8}_[a-z0-9]{16,32}', re.I), 0.90),
        ("Braintree Merchant ID", "gateway", "braintree_merchant",
         re.compile(r'braintree[^\n]{0,80}(?:merchant[_\-]?id|merchantId)["\s:=]+["\']?([a-z0-9]{12,20})["\']?', re.I), 0.85),
        ("Braintree Client Token", "gateway", "braintree_client",
         re.compile(r'(?:braintree[._-]?(?:client[._-]?)?token)["\s:=]+["\']([A-Za-z0-9+/=_-]{50,1000})["\']', re.I), 0.85),
        
        # PayPal
        ("PayPal Client ID", "gateway", "paypal_client",
         re.compile(r'(?:paypal|pp)[._-]?client[._-]?id["\s:=]+["\']?([A-Za-z0-9_-]{50,100})["\']?', re.I), 0.85),
        ("PayPal Secret", "gateway", "paypal_secret",
         re.compile(r'(?:paypal|pp)[._-]?(?:secret|client_secret)["\s:=]+["\']?([A-Za-z0-9_-]{50,100})["\']?', re.I), 0.90),
        ("PayPal SDK", "gateway", "paypal_sdk",
         re.compile(r'paypal\.com/sdk/js\?client-id=([A-Za-z0-9_-]{30,100})', re.I), 0.85),
        
        # Square
        ("Square Access Token", "gateway", "square_token",
         re.compile(r'(?:sq0atp-[A-Za-z0-9_-]{22,60})', re.I), 0.95),
        ("Square OAuth Secret", "gateway", "square_secret",
         re.compile(r'(?:sq0csp-[A-Za-z0-9_-]{40,60})', re.I), 0.95),
        ("Square Application ID", "gateway", "square_app",
         re.compile(r'(?:sq0idp-[A-Za-z0-9_-]{22,60})', re.I), 0.90),
        
        # Adyen
        ("Adyen API Key", "gateway", "adyen_key",
         re.compile(r'(?:adyen)[._-]?(?:api[._-]?)?key["\s:=]+["\']?([A-Za-z0-9]{30,100})["\']?', re.I), 0.85),
        ("Adyen Client Key", "gateway", "adyen_client",
         re.compile(r'(?:adyen)[._-]?(?:client[._-]?)?key["\s:=]+["\']?((?:test|live)_[A-Za-z0-9]{20,50})["\']?', re.I), 0.85),
        
        # Authorize.net
        ("Authorize.net Login ID", "gateway", "authnet_login",
         re.compile(r'(?:x_login|api_login_id|apiLoginID)["\s:=]+["\']?([A-Za-z0-9]{8,25})["\']?', re.I), 0.80),
        ("Authorize.net Transaction Key", "gateway", "authnet_key",
         re.compile(r'(?:x_tran_key|transaction_key|transactionKey)["\s:=]+["\']?([A-Za-z0-9]{12,20})["\']?', re.I), 0.85),
        
        # Checkout.com — require sbox_/test_/live_ env prefix (real keys always have one)
        ("Checkout.com PK", "gateway", "checkout_pk",
         re.compile(r'pk_(?:sbox_|test_|live_)[a-zA-Z0-9]{20,80}', re.I), 0.80),
        ("Checkout.com SK", "gateway", "checkout_sk",
         re.compile(r'sk_(?:sbox_|test_|live_)[a-zA-Z0-9]{20,80}', re.I), 0.85),
        
        # Worldpay
        ("Worldpay Service Key", "gateway", "worldpay_key",
         re.compile(r'(?:worldpay|wp)[._-]?(?:service[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.85),
        
        # NMI
        ("NMI Security Key", "gateway", "nmi_key",
         re.compile(r'(?:nmi|network_merchants)[._-]?(?:security[._-]?)?key["\s:=]+["\']?([A-Za-z0-9]{20,60})["\']?', re.I), 0.80),
        
        # 2Checkout
        ("2Checkout Merchant Code", "gateway", "2checkout_merchant",
         re.compile(r'(?:2checkout|tco)[._-]?(?:merchant|seller)[._-]?(?:code|id)["\s:=]+["\']?([A-Za-z0-9]{6,20})["\']?', re.I), 0.75),
        
        # WooCommerce Stripe (embedded in JS vars)
        ("WC Stripe PK (UPE)", "gateway", "stripe_pk",
         re.compile(r'wc_stripe_(?:upe_)?params\s*=\s*\{[^}]*?"key"\s*:\s*"(pk_(?:live|test)_[A-Za-z0-9]{20,99})"', re.I), 0.99),
        ("WC Stripe PMC", "gateway", "stripe_pmc",
         re.compile(r'paymentMethodConfigurationParentId"\s*:\s*"(pmc_[A-Za-z0-9]{20,40})"', re.I), 0.90),
        # WC Stripe Account — removed: accountDescriptor pattern was too broad,
        # matched arbitrary text from any WooCommerce JSON config block.
        
        # WooCommerce Braintree PayPal
        ("WC Braintree PayPal Gateway", "gateway", "braintree_paypal",
         re.compile(r'WC_Braintree_(?:PayPal|Credit_Card)_Payment_Form_Handler\s*\(\s*(\{[^)]{50,500})', re.I), 0.90),
        ("WC Braintree Client Token Nonce", "gateway", "braintree_token_nonce",
         re.compile(r'client_token_nonce"\s*:\s*"([a-f0-9]{8,20})"', re.I), 0.85),
        
        # WordPress AJAX & Nonces
        ("WP AJAX URL", "config", "wp_ajax_url",
         re.compile(r'(?:ajax_url|ajaxurl)\s*[=:]\s*["\']?(https?://[^"\' ]+admin-ajax\.php)', re.I), 0.80),
        ("WP Nonce", "config", "wp_nonce",
         re.compile(r'(?:_wpnonce|nonce|security)"\s*:\s*"([a-f0-9]{8,20})"', re.I), 0.70),
        ("WC Checkout Nonce", "gateway", "wc_checkout_nonce",
         re.compile(r'(?:createPaymentIntentNonce|updatePaymentIntentNonce|createSetupIntentNonce)"\s*:\s*"([a-f0-9]{8,20})"', re.I), 0.85),
        ("WC AJAX URL", "config", "wc_ajax_url",
         re.compile(r'wc_ajax_url"\s*:\s*"([^"]+)"', re.I), 0.75),
        
        # Generic payment
        ("Publishable Key (Generic)", "gateway", "generic_pk",
         re.compile(r'(?:publishable[._-]?key|public[._-]?key)["\s:=]+["\']?([A-Za-z0-9_-]{20,100})["\']?', re.I), 0.70),
        ("Secret Key (Generic)", "gateway", "generic_sk",
         re.compile(r'(?:secret[._-]?key)["\s:=]+["\']?([A-Za-z0-9_-]{20,100})["\']?', re.I), 0.75),
        ("Merchant ID (Generic)", "gateway", "generic_merchant",
         re.compile(r'(?:merchant[._-]?id)["\s:=]+["\']?([A-Za-z0-9_-]{8,40})["\']?', re.I), 0.60),
        
        # =============== CLOUD CREDENTIALS ===============
        
        # AWS
        ("AWS Access Key", "cloud", "aws_access",
         re.compile(r'(?:AKIA[0-9A-Z]{16})', re.I), 0.95),
        ("AWS Secret Key", "cloud", "aws_secret",
         re.compile(r'(?:aws[._-]?secret[._-]?(?:access[._-]?)?key)["\s:=]+["\']?([A-Za-z0-9/+=]{40})["\']?', re.I), 0.90),
        ("AWS Session Token", "cloud", "aws_session",
         re.compile(r'(?:aws[._-]?session[._-]?token)["\s:=]+["\']?([A-Za-z0-9/+=]{100,500})["\']?', re.I), 0.85),
        ("AWS Account ID", "cloud", "aws_account",
         re.compile(r'(?:aws[._-]?account[._-]?id)["\s:=]+["\']?(\d{12})["\']?', re.I), 0.80),
        
        # GCP
        ("GCP API Key", "cloud", "gcp_key",
         re.compile(r'AIza[0-9A-Za-z_-]{35}', re.I), 0.90),
        ("GCP Service Account", "cloud", "gcp_service",
         re.compile(r'[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com', re.I), 0.85),
        
        # Azure
        ("Azure Storage Key", "cloud", "azure_storage",
         re.compile(r'(?:DefaultEndpointsProtocol|AccountKey)[=][A-Za-z0-9+/=]{40,100}', re.I), 0.90),
        ("Azure Connection String", "cloud", "azure_conn",
         re.compile(r'(?:Server|Data Source)=tcp:[a-z0-9.-]+\.database\.windows\.net', re.I), 0.85),
        
        # DigitalOcean
        ("DigitalOcean Token", "cloud", "do_token",
         re.compile(r'(?:do[._-]?(?:api[._-]?)?token|digitalocean[._-]?token)["\s:=]+["\']?([a-f0-9]{64})["\']?', re.I), 0.85),
        
        # =============== DATABASE CREDENTIALS ===============
        
        ("MySQL Connection", "database", "mysql_conn",
         re.compile(r'mysql://[^:]+:[^@]+@[^/]+(?:/[^\s"\'<>]+)?', re.I), 0.90),
        ("PostgreSQL Connection", "database", "pg_conn",
         re.compile(r'(?:postgres(?:ql)?|psql)://[^:]+:[^@]+@[^/]+(?:/[^\s"\'<>]+)?', re.I), 0.90),
        ("MongoDB Connection", "database", "mongo_conn",
         re.compile(r'mongodb(?:\+srv)?://[^:]+:[^@]+@[^/]+(?:/[^\s"\'<>]+)?', re.I), 0.90),
        ("Redis Connection", "database", "redis_conn",
         re.compile(r'redis://[^:]*:[^@]+@[^/]+(?:/\d+)?', re.I), 0.85),
        ("JDBC Connection", "database", "jdbc_conn",
         re.compile(r'jdbc:[a-z]+://[^:]+(?::\d+)?/\w+(?:\?[^\s"\'<>]+)?', re.I), 0.80),
        ("DB Password", "database", "db_password",
         re.compile(r'(?:DB[._-]?PASS(?:WORD)?|DATABASE[._-]?PASS(?:WORD)?)["\s:=]+["\']?([^\s"\'<>]{5,60})["\']?', re.I), 0.85),
        ("DB Host", "database", "db_host",
         re.compile(r'(?:DB[._-]?HOST|DATABASE[._-]?HOST)["\s:=]+["\']?([^\s"\'<>]{5,100})["\']?', re.I), 0.70),
        
        # =============== API TOKENS & OAUTH ===============
        
        ("Bearer Token", "api", "bearer",
         re.compile(r'[Bb]earer\s+([A-Za-z0-9._~+/=-]{20,500})', re.I), 0.80),
        ("JWT Token", "api", "jwt",
         re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', re.I), 0.85),
        ("GitHub Token", "api", "github_token",
         re.compile(r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}', re.I), 0.95),
        ("GitHub OAuth", "api", "github_oauth",
         re.compile(r'(?:github[._-]?(?:oauth[._-]?)?(?:client[._-]?)?secret)["\s:=]+["\']?([A-Za-z0-9]{30,50})["\']?', re.I), 0.85),
        ("Slack Token", "api", "slack_token",
         re.compile(r'xox[bpsa]-[A-Za-z0-9-]{10,250}', re.I), 0.95),
        # Slack Webhook, Discord Webhook/Bot, Telegram Bot — see dedicated sections below
        # Twilio suppressed — AC[a-f0-9]{32} regex is too broad, matches random hex on academic sites
        # ("Twilio Account SID", "api", "twilio_sid",
        #  re.compile(r'AC[a-f0-9]{32}', re.I), 0.90),
        # ("Twilio Auth Token", "api", "twilio_token",
        #  re.compile(r'(?:twilio[._-]?(?:auth[._-]?)?token)["\s:=]+["\']?([a-f0-9]{32})["\']?', re.I), 0.85),
        # SendGrid, Mailgun, Shopify Access Token — see dedicated sections below
        ("Shopify API Key", "api", "shopify_api",
         re.compile(r'shpka_[a-f0-9]{32}', re.I), 0.90),
        ("Facebook Token", "api", "facebook_token",
         re.compile(r'(?:facebook[._-]?(?:access[._-]?)?token|fb[._-]?token)["\s:=]+["\']?([A-Za-z0-9|]{50,300})["\']?', re.I), 0.80),
        ("Twitter API Key", "api", "twitter_key",
         re.compile(r'(?:twitter|tw)[._-]?(?:api[._-]?)?(?:key|consumer[._-]?key)["\s:=]+["\']?([A-Za-z0-9]{20,40})["\']?', re.I), 0.80),
        ("Mapbox Token", "api", "mapbox_token",
         re.compile(r'pk\.[A-Za-z0-9]{60,}', re.I), 0.80),
        
        # =============== PRIVATE KEYS & CERTIFICATES ===============
        
        ("RSA Private Key", "credential", "rsa_key",
         re.compile(r'-----BEGIN RSA PRIVATE KEY-----', re.I), 0.99),
        ("EC Private Key", "credential", "ec_key",
         re.compile(r'-----BEGIN EC PRIVATE KEY-----', re.I), 0.99),
        ("Private Key (Generic)", "credential", "private_key",
         re.compile(r'-----BEGIN PRIVATE KEY-----', re.I), 0.99),
        ("PGP Private Key", "credential", "pgp_key",
         re.compile(r'-----BEGIN PGP PRIVATE KEY BLOCK-----', re.I), 0.99),
        ("SSH Private Key", "credential", "ssh_key",
         re.compile(r'-----BEGIN OPENSSH PRIVATE KEY-----', re.I), 0.99),
        
        # =============== MISC CREDENTIALS ===============
        
        ("Hardcoded Password", "credential", "password",
         re.compile(r'(?:password|passwd|pwd|pass)["\s:=]+["\']([^\s"\'<>]{6,50})["\']', re.I), 0.65),
        ("Admin Password", "credential", "admin_password",
         re.compile(r'(?:admin[._-]?password|admin[._-]?pass|root[._-]?password)["\s:=]+["\']([^\s"\'<>]{4,50})["\']', re.I), 0.80),
        ("Email + Password", "credential", "email_password",
         re.compile(r'([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)[:\s|]+([^\s"\'<>]{6,50})', re.I), 0.60),
        ("Secret Key (Django/Flask)", "credential", "framework_secret",
         re.compile(r'SECRET_KEY["\s:=]+["\']([A-Za-z0-9!@#$%^&*()_+-=]{20,100})["\']', re.I), 0.85),
        
        # =============== CARD DATA / PAN / PII (v3.6.5) ===============
        # Raw credit card numbers (Luhn-validated at extraction time downstream)
        # These match card numbers in page content, HTML, JSON responses, logs
        
        ("Visa Card Number", "card", "visa_pan",
         re.compile(r'(?<![0-9])4[0-9]{3}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{1,4}(?![0-9])'), 0.70),
        ("Mastercard Number", "card", "mastercard_pan",
         re.compile(r'(?<![0-9])(?:5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[0-1][0-9]|2720)[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}(?![0-9])'), 0.70),
        ("Amex Card Number", "card", "amex_pan",
         re.compile(r'(?<![0-9])3[47][0-9]{2}[\s\-]?[0-9]{6}[\s\-]?[0-9]{5}(?![0-9])'), 0.70),
        ("Discover Card Number", "card", "discover_pan",
         re.compile(r'(?<![0-9])6(?:011|5[0-9]{2})[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}(?![0-9])'), 0.70),
        ("JCB Card Number", "card", "jcb_pan",
         re.compile(r'(?<![0-9])(?:2131|1800|35\d{3})[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}(?![0-9])'), 0.65),
        ("UnionPay Card Number", "card", "unionpay_pan",
         re.compile(r'(?<![0-9])62[0-9]{2}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{4}(?![0-9])'), 0.65),
        ("Diners Club Card", "card", "diners_pan",
         re.compile(r'(?<![0-9])3(?:0[0-5]|[68][0-9])[0-9][\s\-]?[0-9]{4}[\s\-]?[0-9]{4}[\s\-]?[0-9]{2}(?![0-9])'), 0.65),
        
        # Card-adjacent data exposed in pages/APIs
        ("CVV/CVC in Content", "card", "cvv_exposed",
         re.compile(r'(?:cvv|cvc|cvv2|cvc2|security.?code)["\s:=]+["\']?(\d{3,4})["\']?', re.I), 0.60),
        ("Card Expiry Date", "card", "card_expiry",
         re.compile(r'(?:exp(?:iry|iration)?[_\-\s]?(?:date)?|card_exp|cc_exp)["\s:=]+["\']?((?:0[1-9]|1[0-2])[/\-]\d{2,4})["\']?', re.I), 0.60),
        ("Card + CVV JSON", "card", "card_json",
         re.compile(r'"(?:card_number|cc_number|creditcard|pan)"[:\s]+"?(\d{13,19})"?', re.I), 0.80),
        ("Card Holder Name", "card", "cardholder",
         re.compile(r'(?:cardholder[_\-\s]?name|name_on_card|card_holder|cc_name)["\s:=]+["\']([A-Z][a-z]+ [A-Z][a-z]+)["\']', re.I), 0.55),
        
        # v12: Track data / magnetic stripe patterns
        ("Track1 Data", "card", "track1_data",
         re.compile(r'%B\d{13,19}\^[A-Z\s/]+\^\d{4}\d*\?'), 0.95),
        ("Track2 Data", "card", "track2_data",
         re.compile(r';\d{13,19}=\d{4}\d*\?'), 0.95),
        ("Track2 Raw (no sentinels)", "card", "track2_raw",
         re.compile(r'(?<![0-9])\d{13,19}[Dd]\d{4}\d{1,20}(?![0-9])'), 0.80),
        ("Pipe-delimited Dump", "card", "pipe_dump",
         re.compile(r'(?<![0-9])\d{13,19}\|\d{4}\|\d{3,4}(?![0-9])'), 0.90),
        ("Colon-delimited Dump", "card", "colon_dump",
         re.compile(r'(?<![0-9])\d{13,19}:\d{4}:\d{3,4}(?![0-9])'), 0.85),
        # Masked PAN in page content (indicates card storage)
        ("Masked PAN", "card", "masked_pan",
         re.compile(r'(?<![0-9])\d{4,6}[\s]*[*Xx.#]{2,12}[\s]*\d{4}(?![0-9])'), 0.70),
        
        # PII: Government IDs exposed in pages
        ("US SSN", "pii", "ssn",
         re.compile(r'(?<![0-9])(?!000|666|9\d{2})\d{3}[-\s](?!00)\d{2}[-\s](?!0000)\d{4}(?![0-9])'), 0.65),
        ("UK NINO", "pii", "nino",
         re.compile(r'(?i)\b[A-CEGHJ-PR-TW-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b'), 0.70),
        ("US EIN", "pii", "ein",
         re.compile(r'(?<![0-9])\d{2}[-]\d{7}(?![0-9])'), 0.50),
        ("Passport Number", "pii", "passport",
         re.compile(r'(?:passport[_\-\s]?(?:number|no|num)?)["\s:=]+["\']?([A-Z0-9]{6,12})["\']?', re.I), 0.60),
        ("Driver License", "pii", "drivers_license",
         re.compile(r'(?:driver[_\-\s]?(?:license|licence)[_\-\s]?(?:number|no|num)?|dl[_\-\s]?number)["\s:=]+["\']?([A-Z0-9]{5,20})["\']?', re.I), 0.55),
        
        # =============== CRYPTOCURRENCY WALLET PATTERNS (v7.2 D11) ===============
        
        ("Solana Wallet Address", "crypto", "solana_wallet",
         re.compile(r'(?:solana|sol_?addr|phantom|sol[_\-\s]?wallet)["\s:=]+["\']?([1-9A-HJ-NP-Za-km-z]{32,44})["\']?', re.I), 0.65),
        ("Bitcoin Address", "crypto", "btc_address",
         re.compile(r'(?:bitcoin|btc[_\-\s]?addr|btc[_\-\s]?wallet)["\s:=]+["\']?([13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})["\']?', re.I), 0.70),
        ("Ethereum Address", "crypto", "eth_address",
         re.compile(r'(?:ethereum|eth[_\-\s]?addr|eth[_\-\s]?wallet|metamask)["\s:=]+["\']?(0x[0-9a-fA-F]{40})["\']?', re.I), 0.70),
        
        # =============== .ENV FILE PATTERNS ===============
        
        ("ENV Variable", "config", "env_var",
         re.compile(r'^([A-Z][A-Z0-9_]{2,50})=([^\s]{3,200})$', re.M), 0.50),
        
        # =============== ADDITIONAL PAYMENT GATEWAYS ===============
        
        ("Razorpay Live Key", "gateway", "razorpay_live",
         re.compile(r'rzp_live_[A-Za-z0-9]{14,40}'), 0.95),
        ("Razorpay Test Key", "gateway", "razorpay_test",
         re.compile(r'rzp_test_[A-Za-z0-9]{14,40}'), 0.80),
        ("Flutterwave Secret Key", "gateway", "flutterwave_sk",
         re.compile(r'FLWSECK-[a-f0-9]{32}-X'), 0.95),
        ("Flutterwave Public Key", "gateway", "flutterwave_pk",
         re.compile(r'FLWPUBK-[a-f0-9]{32}-X'), 0.90),
        ("Paystack Secret Key", "gateway", "paystack_sk",
         re.compile(r'sk_live_[a-f0-9]{40}'), 0.90),
        ("Mollie API Key", "gateway", "mollie_key",
         re.compile(r'(?:mollie)[._\-]?(?:api[._\-]?)?(?:key|token)["\'\s:=]+["\']?((?:live|test)_[A-Za-z0-9]{30,50})', re.I), 0.85),
        ("Recurly API Key", "gateway", "recurly_key",
         re.compile(r'(?:recurly)[._-]?(?:api[._-]?)?key["\s:=]+["\']?([A-Za-z0-9]{20,80})', re.I), 0.80),
        
        # =============== AI / ML API KEYS ===============
        
        ("OpenAI API Key", "api", "openai_key",
         re.compile(r'sk-proj-[A-Za-z0-9_-]{40,200}'), 0.95),
        ("OpenAI API Key (Legacy)", "api", "openai_key_legacy",
         re.compile(r'sk-[A-Za-z0-9]{48}'), 0.85),
        ("Anthropic API Key", "api", "anthropic_key",
         re.compile(r'sk-ant-[A-Za-z0-9_-]{40,200}'), 0.95),
        
        # =============== COMMUNICATION / SaaS ===============
        
        ("Twilio API Key", "api", "twilio_api_key",
         re.compile(r'SK[a-f0-9]{32}'), 0.90),
        ("Supabase Service Key", "api", "supabase_key",
         re.compile(r'sbp_[a-f0-9]{40}'), 0.90),
        ("Clerk Secret Key", "api", "clerk_key",
         re.compile(r'sk_live_[A-Za-z0-9]{24,}\.[A-Za-z0-9_-]+'), 0.85),
        ("Vercel Token", "api", "vercel_token",
         re.compile(r'(?:vercel)[._-]?(?:token|api[._-]?token)["\s:=]+["\']?([A-Za-z0-9]{24,100})', re.I), 0.80),
        ("Netlify Token", "api", "netlify_token",
         re.compile(r'(?:netlify)[._-]?(?:token|auth[._-]?token)["\s:=]+["\']?([A-Za-z0-9_-]{40,100})', re.I), 0.80),

        # ── Firebase / Google Cloud ──────────────────────────────────────
        ("Firebase API Key", "cloud", "firebase_api_key",
         re.compile(r'AIza[0-9A-Za-z_-]{35}'), 0.90),
        ("Firebase Database URL", "cloud", "firebase_db_url",
         re.compile(r'https?://[a-z0-9-]+\.firebaseio\.com', re.I), 0.85),
        ("Firebase Storage Bucket", "cloud", "firebase_storage",
         re.compile(r'[a-z0-9-]+\.appspot\.com', re.I), 0.60),
        ("GCP Service Account", "cloud", "gcp_service_account",
         re.compile(r'"type"\s*:\s*"service_account"'), 0.95),
        ("GCP OAuth Client ID", "cloud", "gcp_oauth_client",
         re.compile(r'[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com'), 0.80),

        # ── Supabase ────────────────────────────────────────────────────
        ("Supabase Anon Key", "cloud", "supabase_anon_key",
         re.compile(r'(?:supabase|SUPABASE)[._-]?(?:ANON|anon)[._-]?(?:KEY|key)["\s:=]+["\']?(eyJ[A-Za-z0-9_-]{100,500})', re.I), 0.90),
        ("Supabase Service Role", "cloud", "supabase_service_role",
         re.compile(r'(?:supabase|SUPABASE)[._-]?(?:SERVICE|service)[._-]?(?:ROLE|role)[._-]?(?:KEY|key)["\s:=]+["\']?(eyJ[A-Za-z0-9_-]{100,500})', re.I), 0.95),
        ("Supabase URL", "cloud", "supabase_url",
         re.compile(r'https://[a-z0-9]+\.supabase\.co', re.I), 0.70),

        # ── HashiCorp Vault ─────────────────────────────────────────────
        ("HashiCorp Vault Token", "cloud", "vault_token",
         re.compile(r'(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{24,}'), 0.95),
        ("Vault Addr", "config", "vault_addr",
         re.compile(r'VAULT_ADDR["\s:=]+["\']?(https?://[^\s"\']+)', re.I), 0.70),

        # ── Datadog ─────────────────────────────────────────────────────
        ("Datadog API Key", "api", "datadog_api_key",
         re.compile(r'(?:datadog|DD)[._-]?API[._-]?KEY["\s:=]+["\']?([a-f0-9]{32})', re.I), 0.90),
        ("Datadog App Key", "api", "datadog_app_key",
         re.compile(r'(?:datadog|DD)[._-]?APP(?:LICATION)?[._-]?KEY["\s:=]+["\']?([a-f0-9]{40})', re.I), 0.90),

        # ── PagerDuty ───────────────────────────────────────────────────
        ("PagerDuty API Token", "api", "pagerduty_token",
         re.compile(r'(?:pagerduty|PD)[._-]?(?:API[._-]?)?(?:TOKEN|KEY)["\s:=]+["\']?([A-Za-z0-9_+-]{20,})', re.I), 0.80),

        # ── Sentry ──────────────────────────────────────────────────────
        ("Sentry DSN", "api", "sentry_dsn",
         re.compile(r'https://[a-f0-9]{32}@(?:o\d+\.)?(?:sentry\.io|[^/]+)/\d+'), 0.95),
        ("Sentry Auth Token", "api", "sentry_auth_token",
         re.compile(r'sntrys_[A-Za-z0-9_]{40,}'), 0.95),

        # ── LaunchDarkly ────────────────────────────────────────────────
        ("LaunchDarkly SDK Key", "api", "launchdarkly_sdk",
         re.compile(r'sdk-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'), 0.90),
        ("LaunchDarkly API Key", "api", "launchdarkly_api",
         re.compile(r'api-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'), 0.90),

        # ── Algolia ─────────────────────────────────────────────────────
        ("Algolia API Key", "api", "algolia_api_key",
         re.compile(r'(?:algolia)[._-]?(?:API[._-]?)?KEY["\s:=]+["\']?([a-f0-9]{32})', re.I), 0.85),
        ("Algolia App ID", "api", "algolia_app_id",
         re.compile(r'(?:algolia)[._-]?(?:APP(?:LICATION)?[._-]?)?ID["\s:=]+["\']?([A-Z0-9]{10})', re.I), 0.70),

        # ── Mapbox ──────────────────────────────────────────────────────
        ("Mapbox Access Token", "api", "mapbox_token",
         re.compile(r'(?:pk|sk|tk)\.eyJ[A-Za-z0-9_-]{50,300}\.[\w-]+'), 0.90),

        # ── Twitch ──────────────────────────────────────────────────────
        ("Twitch Client ID", "api", "twitch_client_id",
         re.compile(r'(?:twitch)[._-]?CLIENT[._-]?ID["\s:=]+["\']?([a-z0-9]{30})', re.I), 0.80),
        ("Twitch Client Secret", "api", "twitch_client_secret",
         re.compile(r'(?:twitch)[._-]?CLIENT[._-]?SECRET["\s:=]+["\']?([a-z0-9]{30})', re.I), 0.90),
        ("Twitch OAuth Token", "api", "twitch_oauth",
         re.compile(r'oauth:[a-z0-9]{30}'), 0.85),

        # ── Discord ─────────────────────────────────────────────────────
        ("Discord Bot Token", "api", "discord_bot_token",
         re.compile(r'[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}'), 0.90),
        ("Discord Webhook", "api", "discord_webhook",
         re.compile(r'https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+'), 0.95),
        ("Discord Client Secret", "api", "discord_client_secret",
         re.compile(r'(?:discord)[._-]?CLIENT[._-]?SECRET["\s:=]+["\']?([A-Za-z0-9_-]{32})', re.I), 0.85),

        # ── Telegram ────────────────────────────────────────────────────
        ("Telegram Bot Token", "api", "telegram_bot_token",
         re.compile(r'\d{8,10}:AA[A-Za-z0-9_-]{33}'), 0.95),

        # ── Heroku ──────────────────────────────────────────────────────
        ("Heroku API Key", "cloud", "heroku_api_key",
         re.compile(r'(?:heroku)[._-]?API[._-]?KEY["\s:=]+["\']?([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})', re.I), 0.90),
        ("Heroku API Key (bare)", "cloud", "heroku_api_key_bare",
         re.compile(r'[hH]eroku.*[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}'), 0.75),

        # ── Shopify ─────────────────────────────────────────────────────
        ("Shopify Access Token", "api", "shopify_access_token",
         re.compile(r'shpat_[a-fA-F0-9]{32}'), 0.95),
        ("Shopify Shared Secret", "api", "shopify_shared_secret",
         re.compile(r'shpss_[a-fA-F0-9]{32}'), 0.95),
        ("Shopify Custom App Token", "api", "shopify_custom_token",
         re.compile(r'shpca_[a-fA-F0-9]{32}'), 0.95),
        ("Shopify Private API Password", "api", "shopify_private_pw",
         re.compile(r'shppa_[a-fA-F0-9]{32}'), 0.95),

        # ── Linear ──────────────────────────────────────────────────────
        ("Linear API Key", "api", "linear_api_key",
         re.compile(r'lin_api_[A-Za-z0-9]{40}'), 0.95),

        # ── Notion ──────────────────────────────────────────────────────
        ("Notion Integration Token", "api", "notion_token",
         re.compile(r'(?:ntn_|secret_)[A-Za-z0-9]{40,50}'), 0.85),

        # ── Airtable ────────────────────────────────────────────────────
        ("Airtable API Key", "api", "airtable_key",
         re.compile(r'(?:airtable)[._-]?(?:API[._-]?)?KEY["\s:=]+["\']?(key[A-Za-z0-9]{14})', re.I), 0.85),
        ("Airtable PAT", "api", "airtable_pat",
         re.compile(r'pat[A-Za-z0-9]{14}\.[a-f0-9]{64}'), 0.95),

        # ── Contentful ──────────────────────────────────────────────────
        ("Contentful Delivery Token", "api", "contentful_delivery",
         re.compile(r'(?:contentful)[._-]?(?:DELIVERY|CDA)[._-]?(?:TOKEN|KEY)["\s:=]+["\']?([A-Za-z0-9_-]{40,60})', re.I), 0.85),
        ("Contentful Management Token", "api", "contentful_mgmt",
         re.compile(r'CFPAT-[A-Za-z0-9_-]{40,}'), 0.95),

        # ── Sanity ──────────────────────────────────────────────────────
        ("Sanity API Token", "api", "sanity_token",
         re.compile(r'(?<![A-Za-z0-9])sk[A-Z][A-Za-z0-9]{39,79}(?![A-Za-z0-9])'), 0.55),  # lower confidence — short prefix collides

        # ── PlanetScale / Neon / Turso ──────────────────────────────────
        ("PlanetScale DB Password", "database", "planetscale_pw",
         re.compile(r'pscale_pw_[A-Za-z0-9_-]{40,}'), 0.95),
        ("PlanetScale OAuth Token", "database", "planetscale_oauth",
         re.compile(r'pscale_tkn_[A-Za-z0-9_-]{40,}'), 0.95),
        ("Neon DB Connection String", "database", "neon_conn",
         re.compile(r'postgres(?:ql)?://[^:]+:[^@]+@[a-z0-9-]+\.neon\.tech/\w+', re.I), 0.90),
        ("Turso DB Token", "database", "turso_token",
         re.compile(r'(?:turso|TURSO)[._-]?(?:AUTH[._-]?)?TOKEN["\s:=]+["\']?([A-Za-z0-9._-]{100,})', re.I), 0.85),

        # ── Confluent / Kafka ───────────────────────────────────────────
        ("Confluent Cloud API Key", "api", "confluent_api_key",
         re.compile(r'(?:confluent|CONFLUENT)[._-]?(?:API[._-]?)?KEY["\s:=]+["\']?([A-Za-z0-9]{16})', re.I), 0.80),
        ("Confluent Cloud API Secret", "api", "confluent_api_secret",
         re.compile(r'(?:confluent|CONFLUENT)[._-]?(?:API[._-]?)?SECRET["\s:=]+["\']?([A-Za-z0-9+/]{60,80}=*)', re.I), 0.90),

        # ── Okta ────────────────────────────────────────────────────────
        ("Okta API Token", "api", "okta_api_token",
         re.compile(r'00[A-Za-z0-9_-]{40}\.[A-Za-z0-9_-]{6,}(?!\.[a-z]{2,5}\b)'), 0.85),
        ("Okta Domain", "config", "okta_domain",
         re.compile(r'(?:okta)[._-]?(?:DOMAIN|ORG[._-]?URL)["\s:=]+["\']?(https://[a-z0-9-]+\.okta(?:preview)?\.com)', re.I), 0.70),

        # ── Auth0 ───────────────────────────────────────────────────────
        ("Auth0 Client Secret", "api", "auth0_client_secret",
         re.compile(r'(?:auth0)[._-]?CLIENT[._-]?SECRET["\s:=]+["\']?([A-Za-z0-9_-]{40,80})', re.I), 0.90),
        ("Auth0 Management Token", "api", "auth0_mgmt_token",
         re.compile(r'(?:auth0)[._-]?(?:MGMT|MANAGEMENT)[._-]?TOKEN["\s:=]+["\']?(eyJ[A-Za-z0-9_-]{50,})', re.I), 0.90),

        # ── Git Platform PATs ───────────────────────────────────────────
        ("GitHub PAT (classic)", "api", "github_pat_classic",
         re.compile(r'ghp_[A-Za-z0-9]{36}'), 0.95),
        ("GitHub OAuth Token", "api", "github_oauth",
         re.compile(r'gho_[A-Za-z0-9]{36}'), 0.95),
        ("GitHub App Token", "api", "github_app_token",
         re.compile(r'(?:ghu|ghs)_[A-Za-z0-9]{36}'), 0.95),
        ("GitHub Refresh Token", "api", "github_refresh",
         re.compile(r'ghr_[A-Za-z0-9]{36,}'), 0.95),
        ("GitHub Fine-grained PAT", "api", "github_fine_pat",
         re.compile(r'github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}'), 0.98),
        ("GitLab PAT", "api", "gitlab_pat",
         re.compile(r'glpat-[A-Za-z0-9_-]{20}'), 0.95),
        ("GitLab Pipeline Trigger", "api", "gitlab_trigger",
         re.compile(r'glptt-[a-f0-9]{40}'), 0.95),
        ("Bitbucket App Password", "api", "bitbucket_app_pw",
         re.compile(r'(?:bitbucket)[._-]?(?:APP[._-]?)?(?:PASSWORD|PW)["\s:=]+["\']?([A-Za-z0-9]{18,24})', re.I), 0.80),

        # ── Package Registry Tokens ─────────────────────────────────────
        ("npm Token", "api", "npm_token",
         re.compile(r'npm_[A-Za-z0-9]{36}'), 0.95),
        ("PyPI API Token", "api", "pypi_token",
         re.compile(r'pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}'), 0.98),
        ("NuGet API Key", "api", "nuget_key",
         re.compile(r'oy2[a-z0-9]{43}', re.I), 0.85),
        ("RubyGems API Key", "api", "rubygems_key",
         re.compile(r'rubygems_[a-f0-9]{48}'), 0.95),
        ("Docker Hub PAT", "api", "dockerhub_pat",
         re.compile(r'dckr_pat_[A-Za-z0-9_-]{27}'), 0.95),

        # ── Slack ───────────────────────────────────────────────────────
        ("Slack Bot Token", "api", "slack_bot_token",
         re.compile(r'xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}'), 0.95),
        ("Slack User Token", "api", "slack_user_token",
         re.compile(r'xoxp-[0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[a-f0-9]{32}'), 0.95),
        ("Slack App Token", "api", "slack_app_token",
         re.compile(r'xapp-[0-9]+-[A-Z0-9]+-[0-9]+-[a-z0-9]+'), 0.90),
        ("Slack Webhook", "api", "slack_webhook",
         re.compile(r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+'), 0.95),
        ("Slack Config Token", "api", "slack_config_token",
         re.compile(r'xoxe\.xoxp-[0-9]+-[0-9]+-[0-9]+-[a-f0-9]+'), 0.90),

        # ── Email Service Providers ─────────────────────────────────────
        ("SendGrid API Key", "api", "sendgrid_key",
         re.compile(r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}'), 0.98),
        ("Mailgun API Key", "api", "mailgun_key",
         re.compile(r'key-[a-f0-9]{32}'), 0.80),
        ("Mailgun Domain Key", "api", "mailgun_domain_key",
         re.compile(r'(?:mailgun)[._-]?(?:API[._-]?)?KEY["\s:=]+["\']?([a-f0-9-]{36})', re.I), 0.80),
        ("Postmark Server Token", "api", "postmark_server",
         re.compile(r'(?:postmark)[._-]?(?:SERVER[._-]?)?TOKEN["\s:=]+["\']?([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})', re.I), 0.85),
        ("Mailchimp API Key", "api", "mailchimp_key",
         re.compile(r'[a-f0-9]{32}-us\d{1,2}'), 0.90),
        ("Resend API Key", "api", "resend_key",
         re.compile(r're_[A-Za-z0-9]{20,40}'), 0.75),
        ("Customer.io API Key", "api", "customerio_key",
         re.compile(r'(?:customerio|CUSTOMERIO)[._-]?API[._-]?KEY["\s:=]+["\']?([A-Za-z0-9]{20,})', re.I), 0.80),

        # ── CI/CD Platforms ─────────────────────────────────────────────
        ("CircleCI Token", "api", "circleci_token",
         re.compile(r'(?:circle|CIRCLE)[._-]?(?:CI[._-]?)?TOKEN["\s:=]+["\']?([a-f0-9]{40})', re.I), 0.85),
        ("Travis CI Token", "api", "travis_token",
         re.compile(r'(?:travis)[._-]?(?:CI[._-]?)?(?:TOKEN|API[._-]?TOKEN)["\s:=]+["\']?([A-Za-z0-9]{20,})', re.I), 0.80),
        ("Codecov Token", "api", "codecov_token",
         re.compile(r'(?:codecov)[._-]?TOKEN["\s:=]+["\']?([a-f0-9-]{36})', re.I), 0.85),
        ("Jenkins Token", "api", "jenkins_token",
         re.compile(r'(?:jenkins)[._-]?(?:API[._-]?)?TOKEN["\s:=]+["\']?([A-Fa-f0-9]{32,})', re.I), 0.80),
        ("Buildkite Token", "api", "buildkite_token",
         re.compile(r'bkua_[a-f0-9]{40}'), 0.95),

        # ── Monitoring / APM ────────────────────────────────────────────
        ("New Relic API Key", "api", "newrelic_api_key",
         re.compile(r'NRAK-[A-Z0-9]{27}'), 0.95),
        ("New Relic Ingest Key", "api", "newrelic_ingest",
         re.compile(r'(?:NRII|NRIQ)-[A-Za-z0-9_-]{32}'), 0.95),
        ("Grafana API Key", "api", "grafana_key",
         # eyJr(?!ZXki): blocks eyJrZXki which decodes to '{"key":' — CDN image path
         # configs (glamour, media sites) not real Grafana tokens. Real Grafana v1
         # keys decode to '{"k":' (eyJrIj...) and pass the negative lookahead.
         re.compile(r'(?:eyJr(?!ZXki)|glc_)[A-Za-z0-9_=-]{30,}'), 0.75),
        ("Grafana Service Account", "api", "grafana_sa",
         re.compile(r'glsa_[A-Za-z0-9]{32}_[a-f0-9]{8}'), 0.95),
        ("Dynatrace API Token", "api", "dynatrace_token",
         re.compile(r'dt0c01\.[A-Z0-9]{24}\.[A-Z0-9]{64}'), 0.95),
        ("Elastic APM Secret", "api", "elastic_apm",
         re.compile(r'(?:elastic|ELASTIC)[._-]?APM[._-]?SECRET[._-]?TOKEN["\s:=]+["\']?([A-Za-z0-9_-]{20,})', re.I), 0.85),

        # ── CDN / Edge ──────────────────────────────────────────────────
        ("Cloudflare API Token", "cloud", "cloudflare_api_token",
         re.compile(r'(?:cloudflare|CF)[._-]?API[._-]?TOKEN["\s:=]+["\']?([A-Za-z0-9_-]{40})', re.I), 0.90),
        ("Cloudflare Global API Key", "cloud", "cloudflare_global_key",
         re.compile(r'(?:cloudflare|CF)[._-]?(?:GLOBAL[._-]?)?API[._-]?KEY["\s:=]+["\']?([a-f0-9]{37})', re.I), 0.90),
        ("Fastly API Token", "api", "fastly_token",
         re.compile(r'(?:fastly)[._-]?(?:API[._-]?)?(?:TOKEN|KEY)["\s:=]+["\']?([A-Za-z0-9_-]{32})', re.I), 0.85),

        # ── CMS / Headless CMS ──────────────────────────────────────────
        ("Strapi API Token", "api", "strapi_token",
         re.compile(r'(?:strapi)[._-]?(?:API[._-]?)?TOKEN["\s:=]+["\']?([A-Za-z0-9_-]{80,})', re.I), 0.80),
        ("Prismic Token", "api", "prismic_token",
         re.compile(r'(?:prismic)[._-]?(?:ACCESS[._-]?)?TOKEN["\s:=]+["\']?([A-Za-z0-9._-]{40,})', re.I), 0.80),
        ("WP Engine API Key", "api", "wpengine_key",
         re.compile(r'(?:wpengine|WPE)[._-]?API[._-]?KEY["\s:=]+["\']?([A-Za-z0-9]{20,})', re.I), 0.80),

        # ── Payment (additional) ────────────────────────────────────────
        ("Square Access Token", "gateway", "square_access_token",
         re.compile(r'sq0atp-[A-Za-z0-9_-]{22}'), 0.90),
        ("Square OAuth Secret", "gateway", "square_oauth_secret",
         re.compile(r'sq0csp-[A-Za-z0-9_-]{43}'), 0.95),
        ("Braintree Access Token", "gateway", "braintree_access",
         re.compile(r'access_token\$(?:production|sandbox)\$[a-z0-9]+\$[a-f0-9]+'), 0.90),
        ("Adyen API Key", "gateway", "adyen_key",
         re.compile(r'(?:adyen)[._-]?API[._-]?KEY["\s:=]+["\']?([A-Za-z0-9]{24,})', re.I), 0.85),
        ("Klarna API Key", "gateway", "klarna_key",
         re.compile(r'(?:klarna)[._-]?API[._-]?(?:KEY|TOKEN)["\s:=]+["\']?([A-Za-z0-9_-]{20,})', re.I), 0.80),

        # ── Infrastructure / Secrets ────────────────────────────────────
        ("Doppler Service Token", "cloud", "doppler_service",
         re.compile(r'dp\.st\.[a-z0-9_-]+\.[A-Za-z0-9]{40,}'), 0.95),
        ("Infisical Token", "cloud", "infisical_token",
         re.compile(r'st\.[a-f0-9]{8}\.[a-f0-9]{32}\.[a-f0-9]{16}'), 0.90),
        ("Age Encryption Key", "credential", "age_secret_key",
         re.compile(r'AGE-SECRET-KEY-1[A-Z0-9]{58}'), 0.95),

        # ── Messaging / Realtime ────────────────────────────────────────
        ("Pusher App Secret", "api", "pusher_secret",
         re.compile(r'(?:pusher)[._-]?(?:APP[._-]?)?SECRET["\s:=]+["\']?([a-f0-9]{20})', re.I), 0.80),
        ("Ably API Key", "api", "ably_key",
         re.compile(r'[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}:[A-Za-z0-9_+/]{20,}'), 0.70),
        ("PubNub Subscribe Key", "api", "pubnub_sub",
         re.compile(r'sub-c-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'), 0.85),
        ("PubNub Publish Key", "api", "pubnub_pub",
         re.compile(r'pub-c-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'), 0.85),

        # ── Search / Analytics ──────────────────────────────────────────
        ("Mixpanel Token", "api", "mixpanel_token",
         re.compile(r'(?:mixpanel)[._-]?TOKEN["\s:=]+["\']?([a-f0-9]{32})', re.I), 0.80),
        ("Amplitude API Key", "api", "amplitude_key",
         re.compile(r'(?:amplitude)[._-]?API[._-]?KEY["\s:=]+["\']?([a-f0-9]{32})', re.I), 0.80),
        ("Segment Write Key", "api", "segment_write_key",
         re.compile(r'(?:segment)[._-]?WRITE[._-]?KEY["\s:=]+["\']?([A-Za-z0-9]{20,})', re.I), 0.80),
        ("Meilisearch API Key", "api", "meilisearch_key",
         re.compile(r'(?:meilisearch|MEILI)[._-]?(?:MASTER[._-]?)?KEY["\s:=]+["\']?([A-Za-z0-9_-]{20,})', re.I), 0.75),
        ("Typesense API Key", "api", "typesense_key",
         re.compile(r'(?:typesense)[._-]?API[._-]?KEY["\s:=]+["\']?([A-Za-z0-9]{20,})', re.I), 0.75),

        # ── Feature Flags / Config ──────────────────────────────────────
        ("Split.io SDK Key", "api", "splitio_key",
         re.compile(r'(?:split|SPLIT)[._-]?(?:IO[._-]?)?(?:SDK[._-]?)?KEY["\s:=]+["\']?([A-Za-z0-9]{30,})', re.I), 0.75),
        ("Flagsmith Key", "api", "flagsmith_key",
         re.compile(r'(?:flagsmith|FLAGSMITH)[._-]?(?:ENVIRONMENT[._-]?)?KEY["\s:=]+["\']?([A-Za-z0-9]{32,})', re.I), 0.75),
        ("Unleash API Token", "api", "unleash_token",
         re.compile(r'(?:unleash)[._-]?(?:API[._-]?)?TOKEN["\s:=]+["\']?([A-Za-z0-9:._-]{40,})', re.I), 0.80),

        # ── Misc Cloud / SaaS ───────────────────────────────────────────
        ("Pinecone API Key", "api", "pinecone_key",
         re.compile(r'(?:pinecone)[._-]?API[._-]?KEY["\s:=]+["\']?([a-f0-9-]{36})', re.I), 0.85),
        ("OpenSearch / Elasticsearch", "config", "es_connection",
         re.compile(r'https?://[^:]+:[^@]+@[^/]+(?::9[02]\d{2})', re.I), 0.75),
        ("Jira API Token", "api", "jira_token",
         re.compile(r'(?:jira|JIRA)[._-]?(?:API[._-]?)?TOKEN["\s:=]+["\']?([A-Za-z0-9_-]{24,})', re.I), 0.80),
        ("Confluence API Token", "api", "confluence_token",
         re.compile(r'(?:confluence)[._-]?(?:API[._-]?)?TOKEN["\s:=]+["\']?([A-Za-z0-9_-]{24,})', re.I), 0.80),
        ("Figma PAT", "api", "figma_pat",
         re.compile(r'figd_[A-Za-z0-9_-]{40,}'), 0.95),
        ("Vercel OIDC Token", "api", "vercel_oidc",
         re.compile(r'(?:VERCEL_OIDC_TOKEN)["\s:=]+["\']?(eyJ[A-Za-z0-9_-]{50,})', re.I), 0.85),
        ("Render API Key", "cloud", "render_key",
         re.compile(r'rnd_[A-Za-z0-9]{32,}'), 0.90),
        ("Fly.io Token", "cloud", "fly_token",
         re.compile(r'FlyV1\s+fm[12]_[A-Za-z0-9_-]{40,}'), 0.95),
        ("Railway Token", "cloud", "railway_token",
         re.compile(r'(?:railway|RAILWAY)[._-]?TOKEN["\s:=]+["\']?([a-f0-9-]{36})', re.I), 0.85),
        ("Planetscale Branch Password", "database", "planetscale_branch",
         re.compile(r'pscale_pw_[A-Za-z0-9_-]{43}'), 0.95),

        # ── Generic High-value Patterns ─────────────────────────────────
        ("Bearer Token in Code", "credential", "bearer_inline",
         re.compile(r'(?:Authorization|Bearer)["\s:=]+["\']?Bearer\s+(eyJ[A-Za-z0-9_-]{20,})', re.I), 0.70),
        ("Basic Auth Credentials", "credential", "basic_auth_inline",
         re.compile(r'(?:Authorization)["\s:=]+["\']?Basic\s+([A-Za-z0-9+/]{20,}={0,2})', re.I), 0.65),
        ("Private Key Block", "credential", "private_key_block",
         re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'), 0.98),
        ("PKCS8 Private Key", "credential", "pkcs8_key",
         re.compile(r'-----BEGIN ENCRYPTED PRIVATE KEY-----'), 0.95),
        ("PGP Private Key Block", "credential", "pgp_private_key",
         re.compile(r'-----BEGIN PGP PRIVATE KEY BLOCK-----'), 0.98),
        ("SSH Private Key", "credential", "ssh_private_key_content",
         re.compile(r'-----BEGIN OPENSSH PRIVATE KEY-----'), 0.98),
        ("Connection String (generic)", "database", "generic_conn_string",
         re.compile(r'(?:mongodb|mysql|postgres(?:ql)?|redis|amqp)://[^:]+:[^@\s]+@[^\s"\']+', re.I), 0.85),
        ("JDBC Connection String", "database", "jdbc_conn_string",
         re.compile(r'jdbc:[a-z]+://[^:]+:[^@]+@[^\s"\']+', re.I), 0.80),
        ("S3 Presigned URL", "cloud", "s3_presigned",
         re.compile(r'https://[a-z0-9.-]+\.s3[a-z0-9.-]*\.amazonaws\.com/.*[?&](?:X-Amz-Credential|AWSAccessKeyId)=', re.I), 0.85),
        ("Google Maps API Key", "api", "google_maps_key",
         re.compile(r'AIzaSy[A-Za-z0-9_-]{33}'), 0.85),
        ("Password in URL", "credential", "password_in_url",
         re.compile(r'://[A-Za-z0-9._%+-]+:([^@\s]{8,})@[^\s"\']+'), 0.70),
        ("Environment Variable Leak", "config", "env_var_leak",
         re.compile(r'(?:SECRET|PASSWORD|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|AUTH)\s*[=:]\s*["\']?(?!(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))([A-Za-z0-9/+=_-]{16,})', re.I), 0.55),

        # =============== v8.0: ADDITIONAL HIGH-VALUE PATTERNS ===============

        # ── AWS Session Tokens (temporary creds, often more powerful) ──
        ("AWS Session Token (Prefix)", "cloud", "aws_session_prefix",
         re.compile(r'(?:FwoGZXIvYXdzE|IQoJb3JpZ2luX)[A-Za-z0-9/+=]{100,600}'), 0.80),
        ("AWS Temp Access Key", "cloud", "aws_temp_access",
         re.compile(r'ASIA[0-9A-Z]{16}'), 0.92),

        # ── Git Credentials in URLs ──
        ("Git Credential URL", "credential", "git_cred_url",
         re.compile(r'https?://[A-Za-z0-9._%+-]+:[A-Za-z0-9._%+-]+@(?:github|gitlab|bitbucket)\.[a-z]+'), 0.90),

        # ── Docker / K8s ──
        ("Docker Registry Auth", "credential", "docker_registry_auth",
         re.compile(r'"auth"\s*:\s*"([A-Za-z0-9+/=]{20,})"'), 0.70),
        ("K8s Service Account Token", "cloud", "k8s_sa_token",
         re.compile(r'eyJhbGciOiJSUzI1NiIsImtpZCI6[A-Za-z0-9_-]{50,}'), 0.75),

        # ── Terraform / Infrastructure State ──
        ("Terraform State Secret", "credential", "tf_state_secret",
         re.compile(r'"(?:password|secret_key|auth_token|access_key)"\s*:\s*"([^"]{8,})"'), 0.65),

        # ── Webhook Secrets ──
        ("GitHub Webhook Secret", "credential", "github_webhook_secret",
         re.compile(r'(?:github|GITHUB)[._-]?WEBHOOK[._-]?SECRET["\s:=]+["\']?([A-Za-z0-9_-]{20,})', re.I), 0.85),

        # ── Payment Intent Client Secrets (high value — can confirm/capture) ──
        ("Stripe PI Client Secret", "gateway", "stripe_pi_client_secret",
         re.compile(r'pi_[A-Za-z0-9]{24,50}_secret_[A-Za-z0-9]{24,50}'), 0.95),
        ("Stripe SetupIntent Secret", "gateway", "stripe_seti_secret",
         re.compile(r'seti_[A-Za-z0-9]{24,50}_secret_[A-Za-z0-9]{24,50}'), 0.95),
        ("Stripe Client Secret in JSON", "gateway", "stripe_cs_json",
         re.compile(r'"client[_-]?[Ss]ecret"\s*:\s*"((?:pi|seti)_[A-Za-z0-9_]+_secret_[A-Za-z0-9_]+)"'), 0.95),

        # ── Tokenized Card Data (replayable in some configs) ──
        ("Stripe Payment Method Token", "gateway", "stripe_pm_token",
         re.compile(r'pm_[A-Za-z0-9]{24,50}'), 0.75),
        ("Stripe Customer Token", "gateway", "stripe_cus_token",
         re.compile(r'cus_[A-Za-z0-9]{14,30}'), 0.70),
        ("Stripe Charge ID", "gateway", "stripe_charge",
         re.compile(r'ch_[A-Za-z0-9]{24,50}'), 0.65),
        ("Stripe Subscription ID", "gateway", "stripe_sub",
         re.compile(r'sub_[A-Za-z0-9]{24,50}'), 0.60),
        ("Stripe Token (Card)", "gateway", "stripe_tok",
         re.compile(r'tok_[A-Za-z0-9]{24,50}'), 0.70),
        ("Stripe Invoice ID", "gateway", "stripe_invoice",
         re.compile(r'in_[A-Za-z0-9]{24,50}'), 0.55),
        ("Stripe Price ID", "gateway", "stripe_price",
         re.compile(r'price_[A-Za-z0-9]{24,50}'), 0.50),
        ("Stripe Payout ID", "gateway", "stripe_payout",
         re.compile(r'po_[A-Za-z0-9]{24,50}'), 0.55),
        ("Stripe Balance Txn", "gateway", "stripe_bal_txn",
         re.compile(r'txn_[A-Za-z0-9]{24,50}'), 0.55),
        ("Stripe Refund ID", "gateway", "stripe_refund",
         re.compile(r're_[A-Za-z0-9]{24,50}'), 0.55),
        ("Braintree Payment Nonce", "gateway", "braintree_nonce",
         re.compile(r'"(?:payment_method_nonce|nonce)"\s*:\s*"([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})"'), 0.80),
        ("Square Payment Nonce", "gateway", "square_nonce",
         re.compile(r'cnon:[A-Za-z0-9_-]{20,}'), 0.80),

        # =============== v9.7: FINANCIAL IDENTIFIERS ===============

        # ── IBAN (International Bank Account Number) ──
        ("IBAN (International)", "financial", "iban",
         re.compile(r'(?<![A-Z0-9])[A-Z]{2}\d{2}[A-Z0-9]{11,30}(?![A-Z0-9])'), 0.60),
        ("IBAN in JSON/Config", "financial", "iban_json",
         re.compile(r'(?:iban|bank_?account)["\s:=]+["\']?([A-Z]{2}\d{2}[A-Z0-9]{11,30})["\']?', re.I), 0.75),

        # ── SWIFT/BIC Code ──
        ("SWIFT/BIC Code", "financial", "swift_bic",
         re.compile(r'(?:swift|bic|swift_?code|bic_?code)["\s:=]+["\']?([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)["\']?', re.I), 0.70),

        # ── US Routing / ABA Number ──
        ("US ABA Routing Number", "financial", "aba_routing",
         re.compile(r'(?:routing[_\-\s]?(?:number|num|no)?|aba[_\-\s]?(?:number|routing)?)["\s:=]+["\']?(\d{9})["\']?', re.I), 0.70),
        ("US Bank Account Number", "financial", "us_bank_acct",
         re.compile(r'(?:bank[_\-\s]?account[_\-\s]?(?:number|num|no)?|acct[_\-\s]?(?:number|num))["\s:=]+["\']?(\d{8,17})["\']?', re.I), 0.65),

        # ── UK Sort Code ──
        ("UK Sort Code", "financial", "uk_sort_code",
         re.compile(r'(?:sort[_\-\s]?code)["\s:=]+["\']?(\d{2}[-\s]?\d{2}[-\s]?\d{2})["\']?', re.I), 0.70),

        # ── Australian BSB ──
        ("AU BSB Number", "financial", "au_bsb",
         re.compile(r'(?:bsb[_\-\s]?(?:number|code)?)["\s:=]+["\']?(\d{3}[-\s]?\d{3})["\']?', re.I), 0.65),

        # ── Canadian Transit / Institution ──
        ("CA Transit Number", "financial", "ca_transit",
         re.compile(r'(?:transit[_\-\s]?(?:number|no)|institution[_\-\s]?(?:number|no))["\s:=]+["\']?(\d{3,5})["\']?', re.I), 0.55),

        # ── ACH / Wire Transfer ──
        ("ACH Routing in Config", "financial", "ach_routing",
         re.compile(r'(?:ach[_\-\s]?routing|wire[_\-\s]?routing)["\s:=]+["\']?(\d{9})["\']?', re.I), 0.75),

        # =============== v9.7: BNPL GATEWAY KEYS ===============

        # ── Afterpay / Clearpay ──
        ("Afterpay Merchant ID", "gateway", "afterpay_merchant",
         re.compile(r'(?:afterpay|clearpay)[._-]?(?:merchant[._-]?)?(?:id|key)["\s:=]+["\']?([A-Za-z0-9_-]{8,60})["\']?', re.I), 0.80),
        ("Afterpay Secret Key", "gateway", "afterpay_secret",
         re.compile(r'(?:afterpay|clearpay)[._-]?(?:secret[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.85),

        # ── Affirm ──
        ("Affirm Public Key", "gateway", "affirm_pk",
         re.compile(r'(?:affirm)[._-]?(?:public[._-]?)?(?:api[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),
        ("Affirm Private Key", "gateway", "affirm_sk",
         re.compile(r'(?:affirm)[._-]?(?:private[._-]?|secret[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.85),

        # ── Sezzle ──
        ("Sezzle Public Key", "gateway", "sezzle_pk",
         re.compile(r'(?:sezzle)[._-]?(?:public[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),
        ("Sezzle Private Key", "gateway", "sezzle_sk",
         re.compile(r'(?:sezzle)[._-]?(?:private[._-]?|secret[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.85),

        # ── Zip (formerly Quadpay) ──
        ("Zip/Quadpay Key", "gateway", "zip_key",
         re.compile(r'(?:zip|quadpay)[._-]?(?:api[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.75),

        # ── Splitit ──
        ("Splitit API Key", "gateway", "splitit_key",
         re.compile(r'(?:splitit)[._-]?(?:api[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.75),

        # ── Tabby ──
        ("Tabby Public Key", "gateway", "tabby_pk",
         re.compile(r'(?:tabby)[._-]?(?:public[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.75),

        # ── Tamara ──
        ("Tamara API Token", "gateway", "tamara_token",
         re.compile(r'(?:tamara)[._-]?(?:api[._-]?)?(?:key|token)["\s:=]+["\']?([A-Za-z0-9_-]{20,120})["\']?', re.I), 0.75),

        # =============== v9.7: ADDITIONAL GATEWAYS ===============

        # ── NMI (Network Merchants Inc) ──
        ("NMI API Key", "gateway", "nmi_api_key",
         re.compile(r'(?:nmi|network_?merchants)[._-]?(?:api[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),

        # ── USAePay ──
        ("USAePay Source Key", "gateway", "usaepay_key",
         re.compile(r'(?:usaepay|usa_?epay)[._-]?(?:source[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),
        ("USAePay PIN", "gateway", "usaepay_pin",
         re.compile(r'(?:usaepay|usa_?epay)[._-]?pin["\s:=]+["\']?([A-Za-z0-9_-]{4,20})["\']?', re.I), 0.75),

        # ── Moneris ──
        ("Moneris Store ID", "gateway", "moneris_store",
         re.compile(r'(?:moneris)[._-]?(?:store[._-]?)?id["\s:=]+["\']?([A-Za-z0-9_-]{8,40})["\']?', re.I), 0.75),
        ("Moneris API Token", "gateway", "moneris_token",
         re.compile(r'(?:moneris)[._-]?(?:api[._-]?)?token["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),

        # ── WePay ──
        ("WePay Access Token", "gateway", "wepay_token",
         re.compile(r'(?:wepay)[._-]?access[._-]?token["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),

        # ── Paddle ──
        ("Paddle Vendor Auth Code", "gateway", "paddle_auth",
         re.compile(r'(?:paddle)[._-]?(?:vendor[._-]?)?(?:auth[._-]?)?code["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),
        ("Paddle API Key", "gateway", "paddle_api",
         re.compile(r'(?:paddle)[._-]?(?:api[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),

        # ── FastSpring ──
        ("FastSpring API Key", "gateway", "fastspring_key",
         re.compile(r'(?:fastspring)[._-]?(?:api[._-]?)?(?:key|credential)["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.75),

        # ── Chargebee ──
        ("Chargebee API Key", "gateway", "chargebee_key",
         re.compile(r'(?:chargebee)[._-]?(?:api[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),

        # ── GoCardless ──
        ("GoCardless Access Token", "gateway", "gocardless_token",
         re.compile(r'(?:gocardless)[._-]?(?:access[._-]?)?token["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.80),

        # ── Worldline / Ingenico ──
        ("Worldline API Key", "gateway", "worldline_key",
         re.compile(r'(?:worldline|ingenico)[._-]?(?:api[._-]?)?(?:key|secret)["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.75),

        # ── PayU ──
        ("PayU Merchant Key", "gateway", "payu_key",
         re.compile(r'(?:payu)[._-]?(?:merchant[._-]?)?key["\s:=]+["\']?([A-Za-z0-9_-]{8,40})["\']?', re.I), 0.75),
        ("PayU Salt", "gateway", "payu_salt",
         re.compile(r'(?:payu)[._-]?salt["\s:=]+["\']?([A-Za-z0-9_-]{8,40})["\']?', re.I), 0.80),

        # =============== v9.7: TRACK DATA / MAGSTRIPE ===============

        ("Track 1 Data", "card", "track1_data",
         re.compile(r'%B\d{13,19}\^[A-Z\s/]{2,26}\^\d{4}\d*\?'), 0.90),
        ("Track 2 Data", "card", "track2_data",
         re.compile(r';\d{13,19}=\d{4}\d*\?'), 0.90),
        ("EMV TLV Tag 57 (Track2 Equiv)", "card", "emv_tag57",
         re.compile(r'(?:tag[_\-\s]?57|track2[_\-\s]?equivalent)["\s:=]+["\']?([0-9A-Fa-f]{20,40})["\']?', re.I), 0.80),

        # =============== v9.7: DIGITAL WALLET TOKENS ===============

        ("Apple Pay Payment Token", "gateway", "apple_pay_token",
         re.compile(r'"paymentData"\s*:\s*\{[^}]*"signature"\s*:\s*"[A-Za-z0-9+/=]{40,}"', re.I), 0.85),
        ("Google Pay Token", "gateway", "gpay_token",
         re.compile(r'"protocolVersion"\s*:\s*"EC[vV]2"', re.I), 0.80),
        ("Apple Pay JS Session", "gateway", "apple_pay_session",
         re.compile(r'apple-pay\.apple\.com/paymentservices/startSession', re.I), 0.75),
        ("Samsung Pay Token", "gateway", "samsung_pay_token",
         re.compile(r'(?:samsung[_\-]?pay)[._-]?(?:token|reference)["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.70),
        ("Amazon Pay Session", "gateway", "amazon_pay_session",
         re.compile(r'(?:amazonPaySessionId|amazon_?pay[._-]?session)["\s:=]+["\']?([A-Za-z0-9_-]{20,80})["\']?', re.I), 0.75),

        # ── Masked PAN Detection (indicates live card DB) ──
        ("Masked PAN (Asterisk)", "card", "masked_pan_asterisk",
         re.compile(r'(?<![0-9])\d{4}[*]{4,8}\d{4}(?![0-9])'), 0.50),
        ("Masked PAN (X)", "card", "masked_pan_x",
         re.compile(r'(?<![0-9])\d{4}[Xx]{4,8}\d{4}(?![0-9])'), 0.50),
        ("Last4 in JSON", "card", "last4_json",
         re.compile(r'"(?:last4|last_four|card_last4)"\s*:\s*"?(\d{4})"?'), 0.45),

        # ── Apple Pay / Google Pay Merchant Config ──
        ("Apple Pay Merchant ID", "gateway", "apple_pay_merchant",
         re.compile(r'merchant\.(?:com|net|org)\.[a-zA-Z0-9.-]+'), 0.65),
        ("Google Pay Merchant ID", "gateway", "gpay_merchant",
         re.compile(r'"merchantId"\s*:\s*"(BCR2DN[A-Z0-9]{10,})"'), 0.80),

        # ── Neon / Upstash / Convex (modern serverless DB) ──
        ("Upstash Redis Token", "database", "upstash_redis",
         re.compile(r'(?:UPSTASH)[._-]?(?:REDIS[._-]?)?(?:REST[._-]?)?TOKEN["\s:=]+["\']?([A-Za-z0-9_=-]{20,})', re.I), 0.85),
        ("Convex Deploy Key", "cloud", "convex_deploy",
         re.compile(r'prod:[a-z0-9]{8}:[a-z0-9]{32,}'), 0.80),

        # =============== INFO-DISCLOSURE PATTERNS (v8.5 Fix 16) ===============

        # Database connection strings leaked in HTML/JS/comments
        ("Database Connection String", "info_disclosure", "db_connection_string",
         re.compile(r'(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|mssql)://[^\s"\'>]{10,200}'), 0.90),

        # Internal/private IP addresses leaked in HTML or comments
        ("Internal IP Address", "info_disclosure", "internal_ip",
         re.compile(
             r'(?:(?:^|[\s"\':=,;(])'
             r'(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}'
             r'|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}'
             r'|192\.168\.\d{1,3}\.\d{1,3})'
             r'(?::\d{2,5})?'
             r'(?=[\s"\':,;)/>]|$))'
         ), 0.70),

        # Internal email addresses (common corporate domains)
        ("Internal Email Address", "info_disclosure", "internal_email",
         re.compile(
             r'[a-zA-Z0-9._%+-]+@(?:internal|corp|local|intranet|private|dev|staging)\.[a-zA-Z]{2,}',
             re.I,
         ), 0.65),

        # Debug/stack trace information leaked in responses
        ("Stack Trace / Debug Info", "info_disclosure", "debug_trace",
         re.compile(
             r'(?:Traceback \(most recent call last\)'
             r'|File "/.{5,80}", line \d+'
             r'|at (?:com|org|net|io)\.[a-zA-Z0-9_.]{10,80}\(.+?:\d+\)'
             r'|(?:[A-Z]:\\|/(?:usr|opt|var|home|srv|etc)/).{5,120}\.(?:py|rb|php|java|js|go|rs))',
             re.I,
         ), 0.75),
    ]
    
    # False positive filters (skip matches containing these)
    FALSE_POSITIVE_INDICATORS = [
        "example", "sample", "test", "demo", "placeholder", "your_",
        "xxx", "TODO", "FIXME", "INSERT", "CHANGE_ME", "your-",
        "12345", "abcdef", "000000", "aaaa", "bbbb",
        # HTML/CSS/form field false positives (underscore variants)
        "_form", "_input", "_field", "_button", "_container", "_wrapper",
        "_modal", "_dialog", "_menu", "_nav", "_header", "_footer",
        "_sidebar", "_panel", "_tab", "_table", "_row", "_col",
        "_label", "_text", "_link", "_icon", "_image", "_img",
        "_list", "_item", "_card", "_section", "_page", "_view",
        "_add", "_edit", "_delete", "_submit", "_search", "_filter",
        "_librarian", "_library", "_admin", "_user", "_login",
        # Hyphen variants of the same (CSS class names)
        "-form", "-input", "-field", "-button", "-container", "-wrapper",
        "-modal", "-dialog", "-menu", "-nav", "-header", "-footer",
        "-sidebar", "-panel", "-tab", "-table", "-row", "-col",
        "-label", "-text", "-link", "-icon", "-image", "-img",
        "-list", "-item", "-card", "-section", "-page", "-view",
        "-overlay", "-toggle", "-dropdown", "-tooltip", "-popover",
        "-banner", "-widget", "-slider", "-carousel", "-spinner",
        "-alert", "-badge", "-breadcrumb", "-close", "-collapse",
        "-mini-cart", "-checkout", "-cart", "-product",
        # Common FP word fragments in identifiers
        "authorization", "authentication", "configuration",
        "integration", "description", "notification",
        "presentation", "implementation",
        "continue", "button", "widget", "component",
        "handler", "callback", "listener", "wrapper",
        "container", "overlay", "spinner", "loader",
        "Broken_", "Object_", "Level_",
    ]
    
    # v8.5: Public-by-design secret types — suppress per-finding, not per-page.
    _PUBLIC_BY_DESIGN = frozenset({
        "wp_nonce", "wc_ajax_url", "gcp_key", "google_analytics",
        "sentry_dsn", "firebase_api_key", "firebase_config",
        "supabase_anon_key", "supabase_url", "recaptcha_site_key",
        "google_maps_key", "google_tag_manager", "facebook_pixel",
        "hotjar_id", "intercom_app_id", "segment_write_key",
        "mixpanel_token", "amplitude_api_key", "fullstory_org",
        "algolia_app_id", "algolia_search_key", "pusher_key",
        "cloudinary_cloud_name", "mapbox_public_token",
        "stripe_publishable_key", "pk_live", "pk_test",
        "plausible_domain", "crisp_website_id",
    })

    # Domains that produce high false-positive card/secret matches
    # (market data, social media, documentation, crypto sites, etc.)
    DOMAIN_BLOCKLIST = frozenset({
        "coinmarketcap.com", "coingecko.com", "coinbase.com", "binance.com",
        "cryptocompare.com", "tradingview.com", "investing.com",
        "yahoo.com", "finance.yahoo.com", "bloomberg.com",
        "wikipedia.org", "wikimedia.org", "reddit.com", "quora.com",
        "stackoverflow.com", "stackexchange.com", "github.com", "gitlab.com",
        "medium.com", "dev.to", "twitter.com", "x.com", "facebook.com",
        "instagram.com", "tiktok.com", "kwai.com", "youtube.com",
        "linkedin.com", "pinterest.com", "tumblr.com",
        "amazon.com", "ebay.com", "etsy.com", "aliexpress.com",
        "meetup.com", "eventbrite.com", "yelp.com",
        "foodbloggerpro.com", "florafoodgroup.com",
        "googletagmanager.com", "google-analytics.com", "googleapis.com",
        "cloudflare.com", "cdn.jsdelivr.net", "unpkg.com",
        "w3.org", "schema.org", "json-ld.org",
        "umatechnology.org", "lbank.com", "awesomefintech.com",
        "docs.microsoft.com", "learn.microsoft.com", "developer.mozilla.org",
        # Known card false-positive sites (blog posts mentioning card numbers)
        "dcinside.com", "gall.dcinside.com",
        "shiphype.com", "mysubscriptionaddiction.com",
        "osome.com", "yeongnam.com",
        "binance.us", "roadmap.hostinger.com",
        # High-volume Grafana FP source — CDN image configs match eyJr* pattern
        "glamourmagazine.co.uk", "glamour.com",
    })

    # URL path segments that indicate editorial/content pages — skip card
    # extraction for these (gateway keys + other secrets still extracted)
    CARD_PATH_BLOCKLIST = frozenset({
        "/blog/", "/blogs/", "/news/", "/article/", "/articles/",
        "/forum/", "/forums/", "/board/", "/thread/",
        "/wiki/", "/docs/", "/documentation/",
        "/best-", "/top-", "-review", "-tutorial",
        "/press-release", "/press/", "/editorial/",
        "/learn/", "/education/",
    })

    # Card types that require Luhn validation
    _CARD_TYPES = frozenset({
        "visa_pan", "mastercard_pan", "amex_pan", "discover_pan",
        "jcb_pan", "unionpay_pan", "diners_pan",
    })

    # Maximum deduplicated values to track before evicting oldest entries
    _SEEN_VALUES_MAX = 50_000

    def __init__(self, timeout: int = 10, max_concurrent: int = 20):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self._seen_values: OrderedDict = OrderedDict()  # LRU-bounded dedup

    @staticmethod
    def _luhn_check(number: str) -> bool:
        """Validate a number string using the Luhn algorithm.
        Returns True if the number passes Luhn (plausible card number)."""
        digits = re.sub(r'[\s\-]', '', number)
        if not digits.isdigit() or len(digits) < 12:
            return False
        total = 0
        for i, d in enumerate(reversed(digits)):
            n = int(d)
            if i % 2 == 1:
                n *= 2
                if n > 9:
                    n -= 9
            total += n
        return total % 10 == 0

    @staticmethod
    def _url_domain(url: str) -> str:
        """Extract the domain from a URL for blocklist checking."""
        try:
            host = urlparse(url).hostname or ""
            # Strip www. prefix
            if host.startswith("www."):
                host = host[4:]
            return host.lower()
        except Exception:
            return ""

    def _is_false_positive(self, value: str) -> bool:
        """Check if extracted value looks like a false positive."""
        value_lower = value.lower()

        # Too short or all same chars
        if len(value) < 8:
            return True
        if len(set(value)) < 4:
            return True

        # ── Prefix-based identifier detection ──
        # Known-real prefixes from payment gateways & API services
        _prefixes = ('sk_', 'pk_', 'pmc_', 'rzp_', 'sq0', 'FLWSECK', 'FLWPUBK',
                     'whsec_', 'shpat_', 'shpss_', 'shpca_', 'shppa_',
                     'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'glpat-',
                     'test_', 'live_', 'sbp_', 're_')
        if value_lower.startswith(_prefixes) or value.startswith(_prefixes):
            # Known-real prefixes that DO contain mixed case (Stripe live/test keys)
            _real_prefixes = (
                'sk_live_', 'sk_test_', 'pk_live_', 'pk_test_',
                'sk_sbox_', 'pk_sbox_',  # Checkout.com
                'rk_live_', 'rk_test_',  # Stripe restricted keys
                'rzp_live_', 'rzp_test_',  # Razorpay
                'test_', 'live_',  # Adyen client keys
                'sq0atp-', 'sq0csp-', 'sq0idp-',  # Square tokens
                'FLWSECK-', 'FLWPUBK-',  # Flutterwave
                'whsec_',  # Stripe webhook signing
                'shpat_', 'shpss_', 'shpca_', 'shppa_',  # Shopify
                'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_',  # GitHub
                'glpat-',  # GitLab
                'sbp_',  # Supabase
                're_',  # Resend
            )
            if value.startswith(_real_prefixes):
                # This is a real key format — only reject if very obviously fake
                if len(value) < 20:
                    return True
                return False  # Trust the prefix, skip general FP checks

            # Too many underscores => CSS/HTML id, not a real key
            if value.count('_') > 4:
                return True
            # Contains hyphens => CSS class name pattern (real keys never have hyphens)
            if '-' in value:
                return True
            # CamelCase detection: real Stripe acct_/pi_ keys are lowercase+digits only
            # If any part after prefix has uppercase -> likely a code identifier
            prefix_len = value.index('_') + 1
            suffix = value[prefix_len:]
            if any(c.isupper() for c in suffix):
                return True
            # All-alpha word segments (no digits) => likely code identifier
            parts = value.split('_')[1:]  # skip prefix
            if len(parts) >= 2 and all(p.isalpha() and len(p) <= 15 for p in parts if p):
                return True

        # General FP indicator check (runs for non-prefix values)
        for indicator in self.FALSE_POSITIVE_INDICATORS:
            if indicator.lower() in value_lower:
                return True

        # Generic: CSS class pattern with hyphens (e.g., wc-mini-cart-overlay)
        if '-' in value and not value.startswith(('http', 'ftp')):
            hyphen_parts = value.split('-')
            if len(hyphen_parts) >= 3 and all(p.isalpha() and len(p) <= 12 for p in hyphen_parts if p):
                return True

        return False

    # ── Shannon Entropy Detection (v7.0) ──

    @staticmethod
    def _shannon_entropy(data: str) -> float:
        """Calculate Shannon entropy of a string (bits per character).
        
        High-entropy strings (>4.0 bits) are likely secrets/keys.
        English text averages ~3.5-4.0, random base64 averages ~5.0-6.0.
        """
        if not data:
            return 0.0
        freq = Counter(data)
        length = len(data)
        return -sum(
            (count / length) * math.log2(count / length)
            for count in freq.values()
        )

    # Regex for generic high-entropy tokens (base64, hex, mixed alphanumeric)
    _HIGH_ENTROPY_RE = re.compile(
        r'(?:'
        r'(?:key|token|secret|password|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)'
        r'[\s]*[\"\']?\s*[:=]\s*[\"\']?'
        r')([A-Za-z0-9+/=_-]{20,256})',
        re.IGNORECASE,
    )

    # Standalone high-entropy string patterns (hex, base64url)
    _HEX_TOKEN_RE = re.compile(r'\b[a-f0-9]{32,128}\b')
    _BASE64URL_TOKEN_RE = re.compile(r'\b[A-Za-z0-9_-]{40,256}={0,3}\b')

    _ENTROPY_THRESHOLD = 4.2  # bits — above this is likely a secret
    _ENTROPY_MIN_LENGTH = 20

    # Words that commonly appear as high-entropy false positives
    _ENTROPY_FP_WORDS = frozenset({
        'abcdefghijklmnop', 'aaaaaaaaaaaaaaaa', 'function', 'undefined',
        'constructor', 'prototype', 'classname', 'stylesheet',
        'application', 'javascript', 'text/html', 'text/css',
        'multipart', 'urlencoded', 'chunked', 'deflate',
    })

    def extract_high_entropy(self, text: str, url: str = "") -> List[ExtractedSecret]:
        """Extract high-entropy strings that may be unknown secret types.
        
        This catches generic API keys, tokens, and secrets that don't match
        any specific pattern. Uses Shannon entropy to filter noise.
        
        Returns:
            List of ExtractedSecret with category='entropy' and lower confidence.
        """
        secrets = []
        seen_in_call = set()

        # Pattern 1: key=value assignments with high entropy values
        for match in self._HIGH_ENTROPY_RE.finditer(text):
            value = match.group(1)
            if len(value) < self._ENTROPY_MIN_LENGTH:
                continue
            if value.lower() in self._ENTROPY_FP_WORDS:
                continue
            entropy = self._shannon_entropy(value)
            if entropy < self._ENTROPY_THRESHOLD:
                continue
            if value in self._seen_values or value in seen_in_call:
                continue
            seen_in_call.add(value)

            # Get context
            start = max(0, match.start() - 80)
            end = min(len(text), match.end() + 80)
            context = text[start:end].replace("\n", " ").strip()

            # Try to identify the key name from context
            key_ctx = text[max(0, match.start() - 40):match.start()].lower()
            key_name = "Unknown High-Entropy Token"
            for label in ('api_key', 'api-key', 'apikey', 'secret', 'token',
                          'password', 'access_token', 'auth_token', 'private_key',
                          'client_secret', 'app_secret', 'app_key'):
                if label in key_ctx:
                    key_name = f"High-Entropy {label.replace('_', ' ').title()}"
                    break

            # Confidence scales with entropy (4.2→0.5, 6.0→0.85)
            confidence = min(0.85, 0.5 + (entropy - self._ENTROPY_THRESHOLD) * 0.2)

            secrets.append(ExtractedSecret(
                url=url,
                type="entropy_token",
                category="entropy",
                key_name=key_name,
                value=value,
                context=context,
                confidence=round(confidence, 2),
            ))

        # Pattern 2: Standalone hex strings (32+ chars, e.g. API keys)
        for match in self._HEX_TOKEN_RE.finditer(text):
            value = match.group(0)
            if len(value) < 32 or value in self._seen_values or value in seen_in_call:
                continue
            # Skip common hex false positives (CSS colors, hashes in URLs)
            if len(value) == 32:  # Could be MD5 — require higher entropy
                entropy = self._shannon_entropy(value)
                if entropy < 3.8:
                    continue
            else:
                entropy = self._shannon_entropy(value)
                if entropy < self._ENTROPY_THRESHOLD:
                    continue
            # Check context for secret-like assignments
            ctx_start = max(0, match.start() - 60)
            ctx_text = text[ctx_start:match.start()].lower()
            secret_indicators = ('key', 'token', 'secret', 'password', 'hash',
                                 'auth', 'api', 'credential', 'private')
            if not any(ind in ctx_text for ind in secret_indicators):
                continue  # Skip hex strings without secret context
            seen_in_call.add(value)

            start = max(0, match.start() - 80)
            end = min(len(text), match.end() + 80)
            context = text[start:end].replace("\n", " ").strip()
            confidence = min(0.75, 0.4 + (entropy - 3.5) * 0.15)

            secrets.append(ExtractedSecret(
                url=url,
                type="entropy_hex",
                category="entropy",
                key_name="High-Entropy Hex Token",
                value=value,
                context=context,
                confidence=round(confidence, 2),
            ))

        # Update seen values with new finds
        for s in secrets:
            self._seen_values[s.value] = True
            if len(self._seen_values) > self._SEEN_VALUES_MAX:
                self._seen_values.popitem(last=False)

        return secrets

    def extract_from_text(self, text: str, url: str = "",
                          content_type: str = None) -> List[ExtractedSecret]:
        """Extract secrets from text content.
        
        Args:
            text: HTML/text content to scan
            url: Source URL for attribution
            content_type: Optional MIME type — if binary, skip extraction
            
        Returns:
            List of ExtractedSecret findings
        """
        secrets = []

        # Content-type pre-filter — skip binary MIME types entirely
        if content_type and self._is_skippable_content_type(content_type):
            logger.debug(f"[SecretExtractor] Skipping binary content-type {content_type}: {url[:80]}")
            return secrets
        
        # Domain blocklist check — skip entire extraction for noise sites
        _domain = self._url_domain(url)
        if _domain and any(_domain == d or _domain.endswith('.' + d) for d in self.DOMAIN_BLOCKLIST):
            logger.debug(f"[SecretExtractor] Skipping blocklisted domain: {_domain}")
            return secrets

        for name, category, secret_type, pattern, confidence in self.PATTERNS:
            matches = pattern.finditer(text)
            for match in matches:
                # Get the matched value
                value = match.group(1) if match.lastindex and match.lastindex >= 1 else match.group(0)
                
                if not value or self._is_false_positive(value):
                    continue
                
                # ── SSN context validation: require nearby PII words ──
                if secret_type == "ssn":
                    _ssn_ctx_start = max(0, match.start() - 300)
                    _ssn_ctx_end = min(len(text), match.end() + 300)
                    _ssn_ctx = text[_ssn_ctx_start:_ssn_ctx_end].lower()
                    _ssn_context_words = (
                        'ssn', 'social security', 'social_security', 'tax',
                        'taxpayer', 'tin', 'itin', 'personal', 'identity',
                        'applicant', 'employee', 'patient', 'member',
                        'background', 'credit check', 'verification',
                    )
                    if not any(w in _ssn_ctx for w in _ssn_context_words):
                        continue

                # ── IBAN mod-97 checksum validation ──
                if secret_type in ("iban", "iban_json"):
                    _iban_val = value.replace(' ', '').upper()
                    if len(_iban_val) >= 15:
                        _rearranged = _iban_val[4:] + _iban_val[:4]
                        _numeric = ''.join(
                            str(ord(c) - 55) if c.isalpha() else c
                            for c in _rearranged
                        )
                        try:
                            if int(_numeric) % 97 != 1:
                                continue
                        except (ValueError, OverflowError):
                            continue
                
                # ── Generic key FP filter: reject pure variable names ──
                if secret_type in ("generic_pk", "generic_sk"):
                    # Real keys have mixed case + digits; JS var names are camelCase only
                    _has_digit = any(c.isdigit() for c in value)
                    _has_special = any(c in '_-' for c in value)
                    if not _has_digit and not _has_special:
                        continue
                    # Also reject if value looks like a camelCase identifier
                    if re.match(r'^[a-z][a-zA-Z]+$', value):
                        continue

                # ── Card number validation: Luhn + context check ──
                if secret_type in self._CARD_TYPES:
                    # v8.4: Block well-known test PANs from documentation/examples
                    _clean_val = value.replace(' ', '').replace('-', '')
                    _TEST_PANS = {
                        '4111111111111111', '4242424242424242', '4000056655665556',
                        '5555555555554444', '5105105105105100', '5200828282828210',
                        '371449635398431', '378282246310005', '340000000000009',
                        '6011111111111117', '6011000990139424',
                        '3530111333300000', '3566002020360505',
                        '30569309025904', '38520000023237',
                        '6200000000000005', '4000000000000002', '4000000000000010',
                        '4012888888881881', '4917610000000000',
                        '5425233430109903', '2222420000001113', '2223000048410010',
                        '4263982640269299', '4917484589897107', '4000000000003220',
                    }
                    if _clean_val in _TEST_PANS:
                        continue
                    # Must pass Luhn algorithm
                    if not self._luhn_check(value):
                        continue
                    # Context check: must appear near payment-related words
                    ctx_start = max(0, match.start() - 500)
                    ctx_end = min(len(text), match.end() + 500)
                    context_window = text[ctx_start:ctx_end].lower()
                    _card_context_words = (
                        'card', 'credit', 'debit', 'payment', 'billing',
                        'checkout', 'pay', 'transaction', 'purchase', 'order',
                        'cvv', 'cvc', 'expir', 'cardholder', 'pan',
                        'visa', 'mastercard', 'amex', 'stripe', 'braintree',
                        'paypal', 'invoice', 'receipt', 'refund', 'charge',
                        'amount', 'total', 'subtotal', 'price', 'cart',
                        'shipping', 'buyer', 'seller', 'merchant', 'gateway',
                        'authorize', 'capture', 'settlement', 'payout',
                        'account', 'bank', 'routing', 'iban', 'swift',
                        'wallet', 'money', 'fund', 'balance', 'transfer',
                        'customer', 'subscriber', 'member', 'profile',
                        'secret_key', 'sk_live', 'pk_live', 'api_key',
                        'token', 'credential', 'passwd', 'password',
                        'ssn', 'social_security', 'tax_id', 'ein',
                        'woocommerce', 'shopify', 'magento', 'opencart',
                        'prestashop', 'bigcommerce', 'ecwid', 'squarespace',
                        'razorpay', 'adyen', 'mollie', 'square', 'klarna',
                        'afterpay', 'affirm', 'sezzle', 'coinbase',
                        'cc_number', 'card_number', 'creditcard', 'cc_',
                        'exp_month', 'exp_year', 'card_exp', 'mm/yy',
                        'security_code', 'card_code', 'verification',
                        'fullz', 'dump', 'track1', 'track2',
                    )
                    if not any(w in context_window for w in _card_context_words):
                        continue
                    # v8.4: Block card numbers from documentation/test domains
                    if _domain and any(kw in _domain for kw in (
                        'docs.', 'developer.', 'example.',
                        'stripe.com', 'adyen.com', 'paypal.com',
                        'square.com', 'checkout.com', 'github.',
                    )):
                        continue
                    # v10h: Skip cards from editorial/content URL paths
                    # (blog posts, reviews, forums mentioning card numbers in text)
                    if url:
                        try:
                            _upath = urlparse(url).path.lower()
                            if any(seg in _upath for seg in self.CARD_PATH_BLOCKLIST):
                                logger.debug(
                                    f"[SecretExtractor] Skipping card in content URL: {url[:80]}"
                                )
                                continue
                        except Exception:
                            pass
                    # ── Try to extract adjacent expiry / CVV from context window ──
                    _ctx_text = text[ctx_start:ctx_end]
                    _exp_m = re.search(
                        r'(?:expir\w*|exp(?:iry|iration)?|valid(?:ity|thru)?|mm[/\-]yy)'
                        r'["\s:=|,]*'
                        r'((?:0[1-9]|1[0-2])[/\-]\d{2,4})',
                        _ctx_text, re.I,
                    )
                    if not _exp_m:
                        # Bare MM/YY with no label
                        _exp_m = re.search(
                            r'(?<![\d/\-])((?:0[1-9]|1[0-2])[/\-](?:2[0-9]|\d{4}))(?![\d/\-])',
                            _ctx_text,
                        )
                    _cvv_m = re.search(
                        r'(?:cvv2?|cvc2?|security.?code)["\s:=|,]*(\d{3,4})',
                        _ctx_text, re.I,
                    )
                    _card_expiry = _exp_m.group(1) if _exp_m else ""
                    _card_cvv = _cvv_m.group(1) if _cvv_m else ""
                    if _card_expiry or _card_cvv:
                        value = f"{value}|{_card_expiry}|{_card_cvv}"
                
                # Dedup (LRU-bounded to _SEEN_VALUES_MAX)
                if value in self._seen_values:
                    self._seen_values.move_to_end(value)
                    continue
                self._seen_values[value] = True
                if len(self._seen_values) > self._SEEN_VALUES_MAX:
                    self._seen_values.popitem(last=False)
                
                # Get surrounding context (100 chars before and after)
                start = max(0, match.start() - 100)
                end = min(len(text), match.end() + 100)
                context = text[start:end].replace("\n", " ").strip()
                
                secret = ExtractedSecret(
                    url=url,
                    type=secret_type,
                    category=category,
                    key_name=name,
                    value=value,
                    context=context,
                    confidence=confidence,
                )
                # v8.4/v8.5: Suppress public-by-design keys — check the specific
                # finding's type BEFORE appending, so other secrets on the same
                # page are never affected.
                if secret_type in self._PUBLIC_BY_DESIGN:
                    logger.debug(f"[v8.5] Suppressed public-by-design: {name} from {url[:60]}")
                    continue

                secrets.append(secret)
                logger.info(f"Found {name}: {value[:50]} from {url[:80]}")
        
        # v7.0: Entropy-based detection for unknown secret types
        known_values = {s.value for s in secrets}
        entropy_secrets = self.extract_high_entropy(text, url)
        for es in entropy_secrets:
            if es.value not in known_values:
                secrets.append(es)
                logger.debug(f"Found entropy secret: {es.value[:30]}... (entropy) from {url[:60]}")
        
        return secrets

    async def extract_from_url(self, url: str, 
                                session: aiohttp.ClientSession = None) -> List[ExtractedSecret]:
        """Fetch a URL and extract secrets from its content.
        
        Args:
            url: Target URL to scan
            session: Optional aiohttp session
            
        Returns:
            List of ExtractedSecret findings
        """
        own_session = False
        try:
            if session is None:
                session = aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                    }
                )
                own_session = True
            
            async with self.semaphore:
                async with session.get(url, allow_redirects=True, ssl=False) as resp:
                    # Content-type pre-filter — skip binary responses
                    ct = resp.content_type or ""
                    if self._is_skippable_content_type(ct):
                        logger.debug(f"[SecretExtractor] Skipping {ct}: {url[:80]}")
                        return []
                    text = await resp.text(errors="ignore")
                    return self.extract_from_text(text, url, content_type=ct)
        
        except asyncio.TimeoutError:
            logger.debug(f"Timeout extracting from {url}")
        except Exception as e:
            logger.debug(f"Error extracting from {url}: {e}")
        finally:
            if own_session and session:
                await session.close()
        
        return []

    async def batch_extract(self, urls: List[str]) -> List[ExtractedSecret]:
        """Extract secrets from multiple URLs concurrently.
        
        Args:
            urls: List of URLs to scan
            
        Returns:
            Combined list of all findings
        """
        all_secrets = []
        
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.timeout),
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            }
        ) as session:
            tasks = [self.extract_from_url(url, session) for url in urls]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for result in results:
                if isinstance(result, list):
                    all_secrets.extend(result)
        
        return all_secrets

    async def auto_validate(
        self,
        secrets: List[ExtractedSecret],
        key_validator=None,
    ) -> List[ExtractedSecret]:
        """Auto-validate extracted secrets against live services.
        
        Integrates with KeyValidator to check if extracted keys are live.
        Updates confidence scores based on validation results:
        - Live key: confidence boosted to max(current, 0.95)
        - Dead key: confidence reduced by 50%
        - Unvalidatable: unchanged
        
        Args:
            secrets: List of extracted secrets to validate
            key_validator: Optional KeyValidator instance. If None, returns secrets unchanged.

        Returns:
            Updated list of secrets with validation results appended to context.
        """
        if key_validator is None:
            return secrets

        for secret in secrets:
            key_type = secret.type
            # Skip entropy-detected and non-validatable types
            if key_type.startswith("entropy_"):
                continue
            try:
                result = await key_validator.validate_key(
                    key_type=key_type,
                    key_value=secret.value,
                    source_url=secret.url,
                )
                if result.is_live is True:
                    secret.confidence = max(secret.confidence, 0.95)
                    perms = ", ".join(result.permissions[:5]) if result.permissions else "unknown"
                    secret.context += f" [LIVE — perms: {perms}]"
                    logger.info(
                        f"[AutoValidate] LIVE {secret.type}: {secret.value[:30]}... "
                        f"perms={perms}"
                    )
                elif result.is_live is False:
                    secret.confidence *= 0.5
                    secret.context += " [DEAD — validation failed]"
                # If is_live is None, validator didn't support this type — skip
            except Exception as e:
                logger.debug(f"[AutoValidate] Error validating {key_type}: {e}")

        return secrets

    def get_gateway_secrets(self, secrets: List[ExtractedSecret]) -> List[ExtractedSecret]:
        """Filter secrets to only gateway/payment related."""
        return [s for s in secrets if s.category == "gateway"]

    def get_high_value_secrets(self, secrets: List[ExtractedSecret]) -> List[ExtractedSecret]:
        """Filter to high-value secrets (gateways, cloud, database, cards, PII)."""
        return [s for s in secrets if s.confidence >= 0.50 and 
                s.category in ("gateway", "cloud", "database", "credential", "card", "pii")]

    # Payment-related paths to auto-discover
    PAYMENT_PATHS = [
        "/checkout/", "/cart/", "/my-account/", "/shop/",
        "/donate/", "/payment/", "/billing/", "/subscribe/",
        "/membership/", "/order/", "/purchase/", "/pay/",
        "/?add-to-cart=1",  # WooCommerce trigger
    ]
    
    # Extra endpoint paths for discovery (login, admin, config, etc.)
    ENDPOINT_PATHS = [
        "/wp-login.php", "/wp-admin/", "/xmlrpc.php",
        "/wp-json/wp/v2/users", "/wp-json/wp/v2/posts",
        "/wp-json/wp/v2/pages", "/wp-json/wc/v3/products",
        "/?rest_route=/wp/v2/users",  # Non-pretty permalink fallback
        "/?s=test",  # Search
        "/feed/", "/sitemap.xml", "/robots.txt",
        "/admin/", "/administrator/", "/login/",
        "/api/", "/graphql",
        # Swagger / OpenAPI spec discovery
        "/swagger.json", "/openapi.json",
        "/api-docs/openapi.json", "/api-docs/swagger.json",
        "/api-docs/", "/api-docs.json",
        "/swagger/", "/swagger-ui/", "/swagger-ui.html",
        "/api/swagger.json", "/api/openapi.json",
        "/swagger/v1/swagger.json",
        # Political donation platforms
        "/actblue/", "/anedot/", "/winred/",
        # v8.0: Git config leak probing
        "/.git/config", "/.git/HEAD", "/.gitignore",
        "/.env", "/.env.local", "/.env.production",
        # v8.0: JS bundles & Service Workers (often contain embedded keys)
        "/sw.js", "/service-worker.js", "/manifest.json",
        "/asset-manifest.json", "/build-manifest.json",
        # v8.0: Common config/debug endpoints
        "/debug/", "/info", "/health", "/status",
        "/server-status", "/server-info",
        "/.well-known/openid-configuration",
        "/wp-config.php.bak", "/web.config",
        "/.htpasswd", "/.htaccess",
        "/config.json", "/config.yml", "/config.yaml",
        "/package.json", "/composer.json",
    ]

    async def deep_extract_site(self, url: str,
                                 session: aiohttp.ClientSession = None) -> dict:
        """Deep extract: scan the given URL + auto-discover payment pages on the same domain.
        
        Returns dict with:
          - secrets: List[ExtractedSecret]
          - platform: dict from detect_platform()
          - endpoints: dict from discover_endpoints()
          - sqli_candidates: list from get_sqli_candidates()
          - pages_scanned: int
        """
        own_session = False
        if session is None:
            session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                }
            )
            own_session = True
        
        all_secrets = []
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        platform_info = None
        endpoints_info = {}
        sqli_candidates = []
        pages_scanned = 0
        
        try:
            # 1. Scan the original URL and gather platform/endpoint info
            secrets = await self.extract_from_url(url, session)
            all_secrets.extend(secrets)
            pages_scanned += 1
            
            try:
                async with session.get(url, ssl=False, allow_redirects=True) as resp:
                    main_html = await resp.text(errors='ignore')
                    platform_info = self.detect_platform(main_html)
                    endpoints_info = self.discover_endpoints(main_html, base)
                    sqli_candidates = self.get_sqli_candidates(endpoints_info, base)
            except Exception as e:
                logger.debug(f"getting SQLi candidates: {e}")
            
            # 2. Scan payment-related paths
            for path in self.PAYMENT_PATHS:
                payment_url = base + path
                if payment_url == url:
                    continue
                try:
                    page_secrets = await self.extract_from_url(payment_url, session)
                    all_secrets.extend(page_secrets)
                    pages_scanned += 1
                    
                    # Also gather platform info from payment pages (may have more gateways loaded)
                    if platform_info:
                        async with session.get(payment_url, ssl=False, allow_redirects=True) as resp:
                            if resp.status == 200:
                                pay_html = await resp.text(errors='ignore')
                                pay_info = self.detect_platform(pay_html)
                                for gw in pay_info.get('gateways', []):
                                    if gw not in platform_info['gateways']:
                                        platform_info['gateways'].append(gw)
                                # Merge endpoint discoveries  
                                pay_endpoints = self.discover_endpoints(pay_html, base)
                                for key in pay_endpoints:
                                    for ep in pay_endpoints[key]:
                                        if ep not in endpoints_info.get(key, []):
                                            endpoints_info.setdefault(key, []).append(ep)
                except Exception as e:
                    logger.debug(f"adding payment endpoints: {e}")
            
            # 3. Scan endpoint discovery paths (login, API, etc.)
            for path in self.ENDPOINT_PATHS:
                ep_url = base + path
                try:
                    async with session.get(ep_url, ssl=False, allow_redirects=False) as resp:
                        if resp.status in (200, 301, 302, 403):
                            # Page exists — interesting
                            if resp.status == 200:
                                ep_html = await resp.text(errors='ignore')
                                ep_secrets = self.extract_from_text(ep_html, ep_url)
                                all_secrets.extend(ep_secrets)
                                pages_scanned += 1
                                
                                # wp-json/wp/v2/users can expose usernames
                                if '/wp/v2/users' in path and '"slug"' in ep_html:
                                    all_secrets.append(ExtractedSecret(
                                        url=ep_url,
                                        type="wp_users_exposed",
                                        category="config",
                                        key_name="WP Users API (Exposed)",
                                        value=ep_url,
                                        confidence=0.90,
                                    ))
                            elif resp.status == 403:
                                # Exists but forbidden — still interesting
                                pass
                except Exception as e:
                    logger.debug(f"probing hidden endpoints: {e}")
            
            # 4. Discover JS files with gateway references from original page
            try:
                if main_html:
                    scripts = re.findall(
                        r'src=["\']([^"\']*/(?:checkout|payment|stripe|braintree|paypal|square|gateway)[^"\']*)["\'\s>]',
                        main_html, re.I
                    )
                    for script_url in scripts[:10]:
                        if script_url.startswith('//'):
                            script_url = parsed.scheme + ':' + script_url
                        elif script_url.startswith('/'):
                            script_url = base + script_url
                        try:
                            js_secrets = await self.extract_from_url(script_url, session)
                            all_secrets.extend(js_secrets)
                        except Exception as e:
                            logger.debug(f"extracting secrets from JS URL: {e}")
            except Exception as e:
                logger.debug(f"JS analysis block: {e}")
            
            # Refresh sqli candidates with all discovered endpoints
            sqli_candidates = self.get_sqli_candidates(endpoints_info, base)
        
        finally:
            if own_session:
                await session.close()
        
        return {
            "secrets": all_secrets,
            "platform": platform_info,
            "endpoints": endpoints_info,
            "sqli_candidates": sqli_candidates,
            "pages_scanned": pages_scanned,
        }

    def detect_platform(self, html: str) -> dict:
        """Detect CMS, gateway, form type from HTML source.
        
        Uses SDK-specific signatures to avoid false positives:
        - Braintree: only matches js.braintreegateway.com, braintree-web SDK, braintree client tokens
        - Square: only matches squareup.com SDK, sq0 tokens, square-payment-form
        - PayPal: only matches paypal.com/sdk, paypalobjects.com, PayPal client IDs
        - Stripe: only matches js.stripe.com, Stripe() calls, pk_live/pk_test tokens
        """
        info = {
            "platform": None,
            "gateways": [],
            "form_type": None,
            "has_ajax": False,
            "has_nonce": False,
            "has_captcha": False,
            "has_waf": False,
            "endpoints": [],
            "sqli_candidates": [],
        }
        
        html_lower = html.lower()
        
        # Platform — use definitive markers, not just keywords
        if 'wp-content/' in html_lower or 'wp-includes/' in html_lower:
            info['platform'] = 'WordPress'
        elif 'shopify.com' in html_lower or 'cdn.shopify.com' in html_lower:
            info['platform'] = 'Shopify'
        elif 'mage/' in html_lower or '/static/frontend/' in html_lower or 'magento' in html_lower:
            info['platform'] = 'Magento'
        elif 'drupal.js' in html_lower or 'drupal.settings' in html_lower:
            info['platform'] = 'Drupal'
        elif 'joomla' in html_lower and ('/media/system/' in html_lower or '/administrator/' in html_lower):
            info['platform'] = 'Joomla'
        elif 'prestashop' in html_lower:
            info['platform'] = 'PrestaShop'
        
        # Gateways — SDK-specific signatures ONLY (no keyword matching)
        # Stripe: js.stripe.com, Stripe() constructor, pk_ tokens
        stripe_sigs = [
            'js.stripe.com', 'stripe.js', 'stripe(', 'stripe.elements',
            'pk_live_', 'pk_test_', 'stripe.createtoken', 'stripe.confirmcard',
            'stripe.confirmpayment', 'stripepublishablekey', 'stripe_publishable',
            'wc-stripe', 'wc_stripe', 'stripe-payment',
        ]
        if any(sig in html_lower for sig in stripe_sigs):
            if 'wc_stripe_upe' in html_lower:
                info['gateways'].append('Stripe (UPE/embedded)')
            else:
                info['gateways'].append('Stripe')
        
        # Braintree: js.braintreegateway.com, braintree-web SDK, client tokens
        braintree_sigs = [
            'js.braintreegateway.com', 'braintree-web/', 'braintree.client.',
            'braintree.dropin.', 'braintree.hostedfields.', 'braintree.paypal.',
            'braintree-client', 'braintree-hosted-fields', 'braintree-dropin',
            'production_', 'sandbox_',  # tokenization key prefixes
            'wc-braintree', 'wc_braintree', 'client_token_nonce',
        ]
        # Extra validation: "production_" and "sandbox_" must have the right format
        braintree_token_match = bool(re.search(
            r'(?:production|sandbox)_[a-z0-9]{8}_[a-z0-9]{16,32}', html, re.I
        ))
        braintree_sdk = any(sig in html_lower for sig in braintree_sigs[:11])
        if braintree_sdk or braintree_token_match:
            info['gateways'].append('Braintree')
        
        # PayPal: paypal.com/sdk, paypalobjects.com, PayPal client IDs
        paypal_sigs = [
            'paypal.com/sdk', 'paypalobjects.com', 'paypal.buttons(',
            'paypal.checkout.', 'data-paypal-button', 'paypal-button',
            'paypal-sdk', 'paypal.payments.', 'paypal_client_id',
            'wc-paypal', 'ppcp-',
        ]
        if any(sig in html_lower for sig in paypal_sigs):
            info['gateways'].append('PayPal')
        
        # Square: squareup.com SDK, sq0 tokens, square payment form
        square_sigs = [
            'squareup.com', 'square.js', 'sq0atp-', 'sq0csp-', 'sq0idp-',
            'squarepaymentform', 'square-payment-form', 'square.payments(',
            'web.squarecdn.com', 'sandbox.squareup',
        ]
        if any(sig in html_lower for sig in square_sigs):
            info['gateways'].append('Square')
        
        # Adyen: adyen.com checkout SDK, adyen client key
        adyen_sigs = [
            'checkoutshopper-live.adyen.com', 'checkoutshopper-test.adyen.com',
            'adyen.checkout', 'adyencheckout', 'adyen-checkout',
            'test_', 'live_',  # but only if near "adyen"
        ]
        if any(sig in html_lower for sig in adyen_sigs[:5]):
            info['gateways'].append('Adyen')
        elif re.search(r'adyen[\s\S]{0,100}(?:test_|live_)[A-Za-z0-9]{20,}', html, re.I):
            info['gateways'].append('Adyen')
        
        # Checkout.com: checkout.com SDK, frames
        checkoutcom_sigs = [
            'cdn.checkout.com', 'frames.checkout.com', 'checkout.frames',
            'cko-', 'checkout-sdk',
        ]
        if any(sig in html_lower for sig in checkoutcom_sigs):
            info['gateways'].append('Checkout.com')
        
        # Authorize.net
        authnet_sigs = [
            'accept.js', 'jstest.authorize.net', 'js.authorize.net',
            'acceptui', 'authorizenet', 'x_login', 'apiloginid',
        ]
        if any(sig in html_lower for sig in authnet_sigs):
            info['gateways'].append('Authorize.net')
        
        # NMI
        nmi_sigs = ['secure.networkmerchants.com', 'collectjs', 'collect.js', 'nmi_']
        if any(sig in html_lower for sig in nmi_sigs):
            info['gateways'].append('NMI')
        
        # Form type — more precise checks (avoid CSS-only matches)
        # Strip <style> blocks before checking form types to avoid false positives
        html_no_style = re.sub(r'<style[^>]*>[\s\S]*?</style>', '', html, flags=re.I)
        html_no_style_lower = html_no_style.lower()
        
        if ('woocommerce' in html_no_style_lower and 
            ('wc-checkout' in html_no_style_lower or 
             'wc_checkout_params' in html_no_style_lower or 
             '/wc-ajax/' in html_no_style_lower or
             'woocommerce-cart' in html_no_style_lower or
             'class="woocommerce' in html_no_style_lower)):
            info['form_type'] = 'WooCommerce'
        elif 'give-form' in html_lower or 'give_vars' in html_lower or 'give-donation' in html_lower:
            info['form_type'] = 'GiveWP'
        elif ('gravityforms' in html_lower or 'gform_submit' in html_lower or
              'gform_wrapper' in html_lower):
            info['form_type'] = 'Gravity Forms'
        elif 'wpforms' in html_lower or 'wpforms-submit' in html_lower:
            info['form_type'] = 'WPForms'
        elif 'ninja-forms' in html_lower:
            info['form_type'] = 'Ninja Forms'
        elif 'formidable' in html_lower:
            info['form_type'] = 'Formidable Forms'
        elif 'elementor-form' in html_lower:
            info['form_type'] = 'Elementor Forms'
        elif 'wpcf7' in html_lower or 'contact-form-7' in html_lower:
            info['form_type'] = 'Contact Form 7'
        
        # AJAX
        if 'admin-ajax.php' in html_lower or 'ajaxurl' in html_lower:
            info['has_ajax'] = True
        
        # Nonces — must be actual WP nonce values, not just the word
        if re.search(r'_wpnonce["\s:=]+["\']?[a-f0-9]{8,}', html, re.I):
            info['has_nonce'] = True
        elif re.search(r'nonce["\s:=]+["\']?[a-f0-9]{8,}', html, re.I):
            info['has_nonce'] = True
        
        # Captcha
        if 'recaptcha' in html_lower or 'hcaptcha' in html_lower or 'turnstile' in html_lower:
            info['has_captcha'] = True
        
        return info

    def discover_endpoints(self, html: str, base_url: str) -> dict:
        """Discover all interesting endpoints from page HTML.
        
        Finds:
        - AJAX endpoints (admin-ajax.php, wc-ajax, custom)
        - REST API endpoints (wp-json)
        - Form action URLs
        - Login/admin pages
        - File upload endpoints
        - Search endpoints
        - URLs with parameters (SQLi candidates)
        - External API calls
        """
        from urllib.parse import urljoin, urlparse as _urlparse
        
        parsed = _urlparse(base_url)
        domain = parsed.netloc
        endpoints = {
            "ajax_endpoints": [],
            "rest_api": [],
            "form_actions": [],
            "login_pages": [],
            "search_endpoints": [],
            "param_urls": [],  # URLs with ?param= (SQLi candidates)
            "file_upload": [],
            "admin_pages": [],
            "api_calls": [],
            "interesting_js": [],
        }
        
        # 1. AJAX endpoints
        ajax_matches = re.findall(
            r'["\']([^"\']*/admin-ajax\.php[^"\']*)["\'\s]', html, re.I
        )
        for m in ajax_matches:
            full = urljoin(base_url, m)
            if full not in endpoints['ajax_endpoints']:
                endpoints['ajax_endpoints'].append(full)
        
        # WC-AJAX endpoints
        wc_ajax = re.findall(
            r'["\']([^"\']*/\?wc-ajax=[^"\']*)["\'\s]', html, re.I
        )
        for m in wc_ajax:
            full = urljoin(base_url, m)
            if full not in endpoints['ajax_endpoints']:
                endpoints['ajax_endpoints'].append(full)
        
        # ajaxurl variable
        ajaxurl_match = re.search(
            r'ajaxurl["\s:=]+["\']([^"\']*/admin-ajax\.php)["\']', html, re.I
        )
        if ajaxurl_match:
            full = urljoin(base_url, ajaxurl_match.group(1).replace('\\/', '/'))
            if full not in endpoints['ajax_endpoints']:
                endpoints['ajax_endpoints'].append(full)
        
        # 2. REST API endpoints
        rest_matches = re.findall(
            r'["\']([^"\']*/wp-json/[^"\']*)["\'\s]', html, re.I
        )
        for m in rest_matches:
            full = urljoin(base_url, m.replace('\\/', '/').split('&amp;')[0])
            if full not in endpoints['rest_api']:
                endpoints['rest_api'].append(full)
        
        # Generic API endpoints
        api_matches = re.findall(
            r'["\']([^"\']*/api/v[0-9]+/[^"\']*)["\'\s]', html, re.I
        )
        for m in api_matches:
            full = urljoin(base_url, m)
            if _urlparse(full).netloc == domain and full not in endpoints['rest_api']:
                endpoints['rest_api'].append(full)
        
        # 3. Form action URLs
        form_actions = re.findall(
            r'<form[^>]*action=["\']([^"\']*)["\'\s]', html, re.I
        )
        for action in form_actions:
            if action and action != '#' and not action.startswith('javascript:'):
                full = urljoin(base_url, action)
                if full not in endpoints['form_actions']:
                    endpoints['form_actions'].append(full)
        
        # 4. Login/admin pages
        login_patterns = re.findall(
            r'href=["\']([^"\']*/(?:wp-login|login|signin|admin|wp-admin|account|user|auth)[^"\']*)["\'\s]',
            html, re.I
        )
        for m in login_patterns:
            full = urljoin(base_url, m)
            if _urlparse(full).netloc == domain:
                if full not in endpoints['login_pages']:
                    endpoints['login_pages'].append(full)
        
        # 5. Search endpoints
        search_patterns = re.findall(
            r'action=["\']([^"\']*)["\'\s][^>]*>\s*(?:<[^>]*>)*\s*<input[^>]*name=["\']s["\'\s]',
            html, re.I
        )
        for m in search_patterns:
            full = urljoin(base_url, m) if m else base_url
            endpoints['search_endpoints'].append(full + '?s=')
        if not endpoints['search_endpoints']:
            # Check for standard WP search
            if 'wp-content' in html.lower():
                endpoints['search_endpoints'].append(base_url + '/?s=')
        
        # 6. URLs with parameters (SQLi candidates)
        param_urls = re.findall(
            r'href=["\']([^"\']*/[^"\']* \?[^"\']*)["\'\s]', html, re.I
        )
        # Simpler pattern for URLs with query params
        param_urls2 = re.findall(
            r'href=["\']([^"\s]*\?[a-zA-Z_]+=(?:[^"\']|%)[^"\']*)["\'\s]', html, re.I
        )
        for m in param_urls + param_urls2:
            full = urljoin(base_url, m)
            p = _urlparse(full)
            # Only same-domain, with real params
            if p.netloc == domain and p.query and full not in endpoints['param_urls']:
                endpoints['param_urls'].append(full)
        
        # 7. File upload endpoints
        upload_matches = re.findall(
            r'<input[^>]*type=["\']file["\'\s][^>]*>', html, re.I
        )
        if upload_matches:
            # Find the parent form
            for form_match in re.finditer(r'<form[^>]*action=["\']([^"\']*)["\'\s][^>]*>([\s\S]{0,2000}?)</form>', html, re.I):
                if 'type="file"' in form_match.group(2) or "type='file'" in form_match.group(2):
                    full = urljoin(base_url, form_match.group(1))
                    endpoints['file_upload'].append(full)
        
        # 8. Admin pages
        admin_patterns = re.findall(
            r'href=["\']([^"\']*/(?:wp-admin|admin|administrator|backend|dashboard|cpanel)[^"\']*)["\'\s]',
            html, re.I
        )
        for m in admin_patterns:
            full = urljoin(base_url, m)
            if _urlparse(full).netloc == domain and full not in endpoints['admin_pages']:
                endpoints['admin_pages'].append(full)
        
        # 9. Interesting JS files (config, gateway, checkout)
        js_files = re.findall(
            r'src=["\']([^"\']*/(?:config|settings|gateway|checkout|payment|billing|stripe|braintree|paypal)[^"\']*.js[^"\']*)["\'\s]',
            html, re.I
        )
        for m in js_files:
            full = urljoin(base_url, m)
            if full not in endpoints['interesting_js']:
                endpoints['interesting_js'].append(full)
        
        # 10. External API calls embedded in JS
        try:
            ext_api = re.findall(
                r'["\'](https?://(?!' + re.escape(domain) + r')[^"\']*?/api/[^"\']*)["\'\s]',
                html, re.I
            )
        except Exception:
            ext_api = []
        for m in ext_api[:10]:
            if m not in endpoints['api_calls']:
                endpoints['api_calls'].append(m)
        
        # 11. Swagger UI / OpenAPI spec discovery
        swagger_spec_urls = []
        # SwaggerUIBundle({ url: "..." })
        swagger_bundle = re.findall(
            r'SwaggerUIBundle\s*\(\s*\{[^}]*?url\s*:\s*["\']([^"\']+)["\']',
            html, re.DOTALL | re.I
        )
        for m in swagger_bundle:
            full = urljoin(base_url, m)
            if full not in swagger_spec_urls:
                swagger_spec_urls.append(full)
        # spec-url / specUrl / configUrl
        spec_url_matches = re.findall(
            r'(?:spec[_-]?url|specUrl|configUrl)\s*[=:]\s*["\']([^"\']+)["\']',
            html, re.I
        )
        for m in spec_url_matches:
            full = urljoin(base_url, m)
            if full not in swagger_spec_urls:
                swagger_spec_urls.append(full)
        # Links to swagger/openapi JSON/YAML
        spec_links = re.findall(
            r'(?:href|src)=["\']([^"\']*(?:swagger|openapi|api-docs)[^"\']*\.(?:json|yaml|yml))["\']',
            html, re.I
        )
        for m in spec_links:
            full = urljoin(base_url, m)
            if full not in swagger_spec_urls:
                swagger_spec_urls.append(full)
        # Swagger UI indicators (swagger-ui CSS/JS)
        if re.search(r'swagger-ui(?:-bundle|-standalone-preset)?(?:\.min)?\.(?:js|css)', html, re.I):
            # Page is a Swagger UI — mark it
            if base_url not in swagger_spec_urls:
                swagger_spec_urls.insert(0, base_url + "/swagger.json")
                swagger_spec_urls.insert(1, base_url + "/openapi.json")
        endpoints['swagger_spec_urls'] = swagger_spec_urls

        return endpoints

    def get_sqli_candidates(self, endpoints: dict, base_url: str) -> list:
        """Extract URLs most likely to be SQLi-injectable from discovered endpoints.
        
        Returns list of dicts: {url, type, priority}
        Priority: 1=highest (param URLs), 2=medium (search, forms), 3=lower (API)
        """
        candidates = []
        seen = set()
        
        # Priority 1: URLs with existing parameters (direct injection targets)
        for url in endpoints.get('param_urls', []):
            if url not in seen:
                seen.add(url)
                candidates.append({"url": url, "type": "parameter_url", "priority": 1})
        
        # Priority 2: Search endpoints
        for url in endpoints.get('search_endpoints', []):
            test_url = url + "test'"
            if test_url not in seen:
                seen.add(test_url)
                candidates.append({"url": url + "test", "type": "search", "priority": 2})
        
        # Priority 2: Form action URLs with parameters
        for url in endpoints.get('form_actions', []):
            if '?' in url and url not in seen:
                seen.add(url)
                candidates.append({"url": url, "type": "form_action", "priority": 2})
        
        # Priority 3: REST API endpoints with IDs
        for url in endpoints.get('rest_api', []):
            # wp-json/wp/v2/pages/2 → try injection on the ID param
            if re.search(r'/(?:pages|posts|users|comments|products|orders)/\d+', url, re.I):
                if url not in seen:
                    seen.add(url)
                    candidates.append({"url": url, "type": "rest_api", "priority": 3})
        
        # Priority 3: AJAX endpoints (need action parameter)
        for url in endpoints.get('ajax_endpoints', []):
            if url not in seen:
                seen.add(url)
                candidates.append({"url": url + "?action=test&id=1", "type": "ajax", "priority": 3})
        
        # Priority 2: Login pages (often have user lookup SQLi)
        for url in endpoints.get('login_pages', []):
            if url not in seen:
                seen.add(url)
                candidates.append({"url": url, "type": "login", "priority": 2})
        
        # Sort by priority
        candidates.sort(key=lambda x: x['priority'])
        
        return candidates

    def format_for_telegram(self, secrets: List[ExtractedSecret]) -> str:
        """Format secrets for Telegram reporting."""
        if not secrets:
            return ""
        
        lines = []
        
        # Group by category
        by_category: Dict[str, List[ExtractedSecret]] = {}
        for s in secrets:
            by_category.setdefault(s.category, []).append(s)
        
        category_icons = {
            "gateway": "🔑",
            "cloud": "☁️",
            "database": "🗄️",
            "api": "🔗",
            "credential": "🔐",
            "config": "⚙️",
        }
        
        for category, items in by_category.items():
            icon = category_icons.get(category, "📌")
            lines.append(f"\n{icon} <b>{category.upper()}</b>")
            
            for s in items:
                lines.append(f"  <b>{s.key_name}</b>")
                lines.append(f"  <code>{s.value}</code>")
                lines.append(f"  📍 {s.url}")
                lines.append("")
        
        return "\n".join(lines)
    # ═══════════════════════════════════════════════════════════════
    #   v9.6: LLM-POWERED FALSE-POSITIVE CLASSIFICATION
    # ═══════════════════════════════════════════════════════════════

    async def llm_validate_secrets(
        self, secrets: List[ExtractedSecret], *, confidence_threshold: float = 0.90,
    ) -> List[ExtractedSecret]:
        """Post-filter secrets through the LLM for false-positive classification.

        Only queries the LLM for ambiguous findings (confidence < threshold).
        High-confidence findings pass through untouched.

        Returns:
            Filtered list with FPs removed.
        """
        try:
            import llm_client
        except ImportError:
            return secrets  # LLM not available — pass through

        if not secrets:
            return secrets

        # Separate high-confidence (skip LLM) from ambiguous (needs LLM)
        passed: List[ExtractedSecret] = []
        candidates: List[ExtractedSecret] = []
        for s in secrets:
            if s.confidence >= confidence_threshold:
                passed.append(s)
            else:
                candidates.append(s)

        if not candidates:
            return passed

        # Check LLM availability once
        if not await llm_client.is_available():
            logger.debug("[LLM] Ollama unavailable — skipping secret validation")
            return secrets

        _SYS = (
            "You are a cybersecurity analyst classifying extracted strings from web pages. "
            "Determine if each string is a REAL secret (API key, token, password, credential) "
            "or a FALSE POSITIVE (CSS class, HTML id, code identifier, placeholder, example value, "
            "documentation sample, template variable, build hash, version string)."
        )

        # Batch up to 10 at a time for efficiency
        BATCH_SIZE = 10
        for i in range(0, len(candidates), BATCH_SIZE):
            batch = candidates[i : i + BATCH_SIZE]
            lines = []
            for idx, s in enumerate(batch, 1):
                # Truncate context to save tokens
                ctx = (s.context or "")[:200].replace("\n", " ")
                lines.append(
                    f"{idx}. type={s.type} value={s.value[:80]} context=\"{ctx}\""
                )

            prompt = (
                "Classify each item as REAL or FALSE_POSITIVE. "
                "Reply with ONLY the number and verdict, one per line. Example:\n"
                "1. REAL\n2. FALSE_POSITIVE\n\n"
                + "\n".join(lines)
            )

            raw = await llm_client.ask(prompt, system=_SYS, temperature=0.1, max_tokens=128)
            if not raw:
                # LLM failed — keep all candidates (fail-open)
                passed.extend(batch)
                continue

            # Parse verdicts
            verdicts: dict[int, str] = {}
            for line in raw.strip().splitlines():
                line = line.strip()
                while line and line[0] in '-•':
                    line = line[1:]
                line = line.strip()
                if not line:
                    continue
                parts = line.split(".", 1)
                if len(parts) == 2:
                    try:
                        num = int(parts[0].strip())
                        verdict = parts[1].strip().upper()
                        verdicts[num] = verdict
                    except ValueError:
                        continue

            for idx, s in enumerate(batch, 1):
                v = verdicts.get(idx, "REAL")  # Default: keep (fail-open)
                if "FALSE" in v or "FP" in v:
                    logger.info(
                        f"[LLM-FP] Filtered {s.type}: {s.value[:40]}… from {s.url[:60]}"
                    )
                else:
                    passed.append(s)

        logger.info(
            f"[LLM] Secret validation: {len(secrets)} in → {len(passed)} kept "
            f"({len(secrets) - len(passed)} filtered)"
        )
        return passed