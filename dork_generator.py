"""
Dynamic Dork Generator — XDumpGO-style pattern-based URL generation

Generates thousands of search dorks by combining keywords, page types,
parameters, and domains using configurable pattern templates.
"""

import os
import random
import itertools
from pathlib import Path
from typing import List, Dict, Set, Optional
from loguru import logger


class DorkGenerator:
    """Generates dork queries from keyword files and pattern templates."""

    # Pattern templates — v4.2.2 SQLi-FOCUSED ONLY
    # Every pattern MUST produce URLs with ?param=value for injection testing.
    # No filetype:, no intext:"pk_live_", no cloud storage — those produce noise.
    DEFAULT_PATTERNS = [
        # ── Core injectable URL patterns (high yield) ──
        'inurl:"(KW)(PT)?(PP)="',
        'inurl:"(PF)(PT)?(PP)=" (KW)',
        'site:*(DE) inurl:"(PT)?(PP)=" (KW)',
        'inurl:"(PP)=" "(KW)" ext:php',
        'inurl:"(PP)=" "(KW)" ext:asp',

        # ── Param-in-URL with store context ──
        'inurl:"(PT)?(PP)=" "(KW)" "add to cart" -github',
        'inurl:"(PT)?(PP)=" "(KW)" "buy now" -github',
        'inurl:"(PT)?(PP)=" "(KW)" "checkout" -github',
        'inurl:"(PT)?(PP)=" "(KW)" "price" -github',
        'inurl:"(PT)?(PP)=" "(KW)" "order" -github',

        # ── Page-type + param combos ──
        'inurl:"(PF)(PT)?(PP)=" "shop" -github',
        'inurl:"(PF)(PT)?(PP)=" "store" -github',
        'inurl:"(PF)(PT)?(PP)=" "cart" -github',
        'inurl:"(PF)(PT)?(PP)=" "payment" -github',

        # ── International injectable per domain ──
        'site:*(DE) inurl:"(PT)?(PP)=" "(KW)" -captcha',
        'site:*(DE) inurl:"(PF)(PT)?(PP)=" -github',
        'site:*(DE) inurl:".php?(PP)=" "(KW)"',
        'site:*(DE) inurl:".asp?(PP)=" "(KW)"',

        # ── SQL error + injectable URL (already vulnerable) ──
        'inurl:"(PF)(PT)?(PP)=" "error" "sql"',
        'inurl:"(PF)(PT)?(PP)=" "mysql" "warning"',
        'inurl:"(PP)=" "(KW)" intext:"error" ext:php',
        'inurl:"(PP)=" "(KW)" "sql syntax"',
        'inurl:"(PP)=" "(KW)" "mysql_fetch"',

        # ── E-commerce platform with params ──
        'inurl:"index.php?route=product/product&product_id=" "(KW)"',
        'inurl:"product_info.php?products_id=" "(KW)"',
        'inurl:"index.php?main_page=product_info&products_id=" "(KW)"',
        'inurl:"index.php?id_product=" "(KW)"',
        '"(KW)" inurl:"(PT)?(PP)=" "woocommerce" -github',
        '"(KW)" inurl:"(PT)?(PP)=" "prestashop" -github',
        '"(KW)" inurl:"(PT)?(PP)=" "opencart" -github',

        # ── Multi-param injection targets ──
        'inurl:"(PT)?(PP)=" "&cat=" "(KW)"',
        'inurl:"(PT)?action=view&(PP)=" "(KW)"',
        'inurl:"(PT)?action=buy&(PP)=" "(KW)"',
        'inurl:"(PT)?module=product&(PP)=" "(KW)"',
        'inurl:"(PT)?page=product&(PP)=" "(KW)"',

        # ── Sort/order injection (ORDER BY) ──
        'inurl:"(PT)?sort=" "(KW)" "products"',
        'inurl:"(PT)?order=" "(KW)" "catalog"',
        'inurl:"(PT)?orderby=" "(KW)" "shop"',

        # ── API endpoints with injectable params ──
        'inurl:"/api/product?(PP)=" "(KW)"',
        'inurl:"/api/v1/product?(PP)=" "(KW)"',
        'inurl:"/api/item?(PP)=" "(KW)"',

        # ── Search pages (injectable search param) ──
        'inurl:"search(PT)?q=" "(KW)" "add to cart"',
        'inurl:"search(PT)?keyword=" "(KW)" "price"',
        'inurl:"result(PT)?search=" "(KW)" "store"',
    ]

    # High-value static dorks — v5.0: RE-ENABLED from archive
    # These are operator-rich, hand-crafted dorks targeting exposed secrets,
    # payment keys, card data, cloud misconfigs, and vulnerable endpoints.
    # They run on engines that support filetype:/intext:/intitle: operators.
    STATIC_DORKS = [
        # === EXPOSED CREDENTIALS/SECRETS ===
        'filetype:env "STRIPE_SECRET" OR "STRIPE_KEY" OR "sk_live_"',
        'filetype:env "DB_PASSWORD" OR "DATABASE_URL" -github',
        'filetype:env "AWS_SECRET" OR "AWS_ACCESS_KEY" -github',
        'filetype:env "PAYPAL_SECRET" OR "PAYPAL_CLIENT" -github',
        'filetype:env "BRAINTREE_PRIVATE" OR "BRAINTREE_MERCHANT" -github',
        'filetype:env "SQUARE_ACCESS_TOKEN" OR "SQUARE_APPLICATION" -github',
        'filetype:env "AUTHORIZE_LOGIN" OR "AUTHORIZE_TRANSACTION" -github',
        'filetype:env "ADYEN_API_KEY" OR "ADYEN_MERCHANT" -github',
        'filetype:env "CHECKOUT_SECRET" OR "CHECKOUT_PUBLIC" -github',
        'filetype:env "WORLDPAY_SERVICE" OR "WORLDPAY_MERCHANT" -github',
        'filetype:env "NMI_SECURITY_KEY" OR "NMI_USERNAME" -github',
        'filetype:sql "INSERT INTO" "card_number" OR "cc_number"',
        'filetype:sql "INSERT INTO" "payment" OR "transaction"',
        'filetype:sql "INSERT INTO" "users" "password"',
        'filetype:sql "CREATE TABLE" "credit_card" OR "billing"',
        'filetype:log "card_number" OR "cc_num" OR "cvv"',
        'filetype:log "sk_live_" OR "pk_live_"',
        'filetype:log "password" "email" "login"',
        'filetype:bak "stripe" OR "payment" OR "billing"',
        'filetype:cfg "password" OR "secret" OR "key"',
        'filetype:conf "mysql" "password" -docs',
        'filetype:ini "password" "database" -docs',
        'filetype:yaml "api_key" OR "secret_key" -github',
        'filetype:json "sk_live_" OR "pk_live_" -github -npm',
        'filetype:json "client_secret" "client_id" -github',
        'filetype:xml "password" "username" "jdbc"',
        'intitle:"index of" ".env"',
        'intitle:"index of" "wp-config.php"',
        'intitle:"index of" ".git"',
        'intitle:"index of" "backup.sql"',
        'intitle:"index of" "dump.sql"',
        'intitle:"index of" "database.sql"',
        'intitle:"index of" "cards" OR "payments" ext:csv',
        'intitle:"index of" "customers" ext:csv',
        'intitle:"index of" "credentials"',
        'intitle:"index of" "private"',
        'intitle:"index of" "secret"',
        'inurl:".env" intext:"STRIPE" -github -gitlab',
        'inurl:".env" intext:"PAYPAL" -github -gitlab',
        'inurl:".env" intext:"DB_HOST" -github -gitlab',
        'inurl:"wp-config.php" intext:"DB_PASSWORD" -github',
        'inurl:"config.php" intext:"mysql" "password" -github -docs',
        'inurl:"settings.py" intext:"SECRET_KEY" -github -docs',
        'inurl:"application.properties" intext:"spring.datasource.password" -github',
        'inurl:".git/config" -github',
        'inurl:".git/HEAD" -github',
        'inurl:"phpinfo.php" intext:"mysql"',
        'inurl:"/server-status" "Apache"',

        # === EXPOSED DATABASES ===
        'intitle:"phpMyAdmin" intext:"Welcome to phpMyAdmin"',
        'intitle:"Adminer" intext:"Login" intext:"Server"',
        'intitle:"pgAdmin" intext:"Login"',
        'inurl:"/_utils" intitle:"Futon"',
        'inurl:":9200" intitle:"elasticsearch"',
        'inurl:phpmyadmin intext:"card_number" -github',
        'inurl:adminer intext:"credit_card" -github',

        # === CARD DATA SPECIFIC ===
        'intext:"card_number" "expiry" "cvv" -github -docs',
        'intext:"credit_card" "billing_address" -github -docs -tutorial',
        'intext:"cc_number" OR "ccnum" filetype:sql',
        'intext:"pan_number" "expiration" -docs -github',
        '"card_number" "exp_month" "exp_year" "cvc" -stripe.com -docs',
        '"cardNumber" "expiryDate" "securityCode" -docs -github',
        'filetype:csv "card" "number" "expiry" "cvv"',
        'filetype:xls "credit card" "expires"',
        'filetype:xlsx "card number" "security code"',
        'filetype:csv "email" "password" "card"',

        # === PAYMENT GATEWAY KEYS ===
        'intext:"pk_live_" -"pk_live_test" -github -stackoverflow -stripe.com -docs',
        'intext:"sk_live_" -github -stackoverflow -stripe.com -bitbucket',
        'intext:"rk_live_" -github -stripe.com',
        'intext:"whsec_" -github -stripe.com',
        'intext:"AKIA" intext:"aws" -github -docs',
        'intext:"access_token" "bearer" filetype:json -github',
        'intext:"private_key" filetype:pem -github',
        'intext:"-----BEGIN RSA PRIVATE KEY-----" -github',

        # === PAYMENT PROCESSORS (NO CAPTCHA) ===
        'site:*.org intitle:donate intext:"pk_live_" -recaptcha -cloudflare',
        'site:*.org "donate now" intext:"stripe" -captcha',
        'site:*.church donate intext:"stripe" -cloudflare',
        'site:*.foundation "support" intext:"stripe" checkout',
        'site:*.charity intext:"pk_live_" donate',
        '"make a donation" intext:"stripe" checkout -captcha',
        '"support us" intext:"stripe" payment -cloudflare',

        # === WOOCOMMERCE / SHOPIFY / BRAINTREE / PAYPAL ===
        '"woocommerce" intext:"pk_live_" -github -docs',
        'inurl:checkout "woocommerce" intext:"stripe" -captcha',
        'intext:"wc_stripe_params" -github -stackoverflow',
        'intext:"shopify" "access_token" -github -docs',
        'intext:"X-Shopify-Access-Token" -github',
        'intext:"braintree" "merchant_id" "public_key" "private_key" -github -docs',
        'intext:"braintree.client.create" -docs -github',
        'intext:"paypal" "client_id" "secret" -github -docs',

        # === VPS / PROXY / GAMING ===
        '"vps hosting" checkout intext:"stripe" -docs',
        '"cloud hosting" payment intext:"pk_live_"',
        '"proxy" checkout intext:"stripe" -docs',
        '"residential proxy" checkout intext:"stripe"',
        '"game server" payment intext:"stripe"',
        '"minecraft" payment intext:"stripe" -docs',

        # === SQL INJECTION TARGETS ===
        'inurl:"id=" "you have an error in your sql syntax"',
        'inurl:"cat=" "mysql_fetch"',
        'inurl:"page=" "warning" "mysql"',
        'inurl:"id=" "unclosed quotation"',
        'inurl:"id=" "ODBC" "driver"',
        'inurl:".php?id=" site:*.co.uk',
        'inurl:".php?id=" site:*.com.au',
        'inurl:".php?id=" site:*.ca',

        # === CLOUD MISCONFIGS ===
        'site:s3.amazonaws.com "payment" OR "card" OR "billing"',
        'site:s3.amazonaws.com "backup" OR "dump" OR "export"',
        'site:blob.core.windows.net "payment" OR "customer"',
        'site:storage.googleapis.com "database" OR "backup"',
        'site:firebaseio.com "users" OR "payments" OR "orders"',

        # === INTERNATIONAL TARGETS ===
        'site:*.co.uk "donate" intext:"stripe" -recaptcha',
        'site:*.com.au "checkout" intext:"stripe"',
        'site:*.ca "donate" intext:"pk_live_" -cloudflare',
        'site:*.eu payment intext:"stripe" -captcha',
        'site:*.in intext:"stripe" payment -paytm',
        'site:*.br intext:"pk_live_" -captcha',
        'site:*.za intext:"stripe" payment',

        # === RAZORPAY / FLUTTERWAVE / PAYSTACK ===
        'intext:"rzp_live_" -github -docs -razorpay.com',
        '"razorpay" "key_id" -github -docs',
        'intext:"paystack" "pk_live_" -github -docs',
        'intext:"flutterwave" "FLWPUBK" -github -docs',
        'intext:"FLWSECK-" -github -docs.flutterwave',

        # === .ENV FILES WITH PAYMENT KEYS ===
        'filetype:env "STRIPE_SECRET_KEY" "STRIPE_PUBLISHABLE" -github -gitlab',
        'filetype:env "BRAINTREE_MERCHANT_ID" "BRAINTREE_PRIVATE" -github',
        'filetype:env "PAYPAL_CLIENT_ID" "PAYPAL_SECRET" -github -gitlab',
        'filetype:env "RAZORPAY_KEY_ID" "rzp_live_" -github',
        'filetype:env "FLUTTERWAVE_SECRET" "FLWSECK" -github',
        'filetype:env "PAYSTACK_SECRET" "sk_live_" -github',
        'filetype:env "SQUARE_ACCESS_TOKEN" "sq0atp-" -github',
        'filetype:env "OPENAI_API_KEY" "sk-" -github',
        'filetype:env "SHOPIFY_API_SECRET" -github',
        'inurl:".env.production" "STRIPE_SECRET" -github -gitlab',
        'inurl:".env.local" "STRIPE_SECRET" OR "PAYPAL_SECRET" -github',

        # === JS BUNDLE KEY LEAKS ===
        'filetype:js "sk_live_" -github -npm -unpkg -cdnjs',
        'filetype:js "rzp_live_" -github -npm',
        'filetype:js "FLWSECK-" -github',
        'filetype:js "sq0atp-" -github -npm',
        'filetype:js "AKIA" "secretAccessKey" -github',
        'filetype:js "shpat_" -github',
        'inurl:".js.map" intext:"sk_live_" -github',
        'inurl:"/_next/static/" intext:"pk_live_" -github',

        # === EXPOSED API ENDPOINTS ===
        'intitle:"Swagger UI" intext:"/api/v" intext:"payment"',
        'intitle:"Swagger UI" intext:"/api/v" intext:"card"',
        'inurl:"/graphql" intext:"mutation" intext:"payment" -github',
        'intitle:"GraphQL Playground" intext:"payment" -github',
        'intitle:"GraphiQL" intext:"payment" OR "checkout" -github',

        # === EXPOSED PAYMENT SQL DUMPS ===
        'filetype:sql "INSERT INTO" "card_number" "cvv" -github',
        'filetype:sql "INSERT INTO" "credit_card" "expir" -github',
        'filetype:csv "card_number" "cvv" "expiry" -github',
        'intitle:"index of" "cards.csv" -github',
        'intitle:"index of" "payment" "backup.sql" -github',

        # === INJECTABLE CHECKOUT URLs ===
        'inurl:"checkout.php?cartid=" -github',
        'inurl:"cart.php?action=" -github',
        'inurl:"product_details.php?product_id=" -github',
        'inurl:"shop_detail.php?id=" -github',
        'inurl:"buy.php?category=" -github',
        'inurl:"order.php?id=" -github',
        'inurl:"payment.php?id=" -github',
        'inurl:"billing.php?id=" -github',
        'inurl:"payment.php?order_id=" -github',
        'inurl:"checkout.php?session=" -github',
        'inurl:"donate.php?amount=" -github',

        # === ERROR-BASED SQLi + PAYMENT CONTEXT ===
        '"Warning: mysql_" inurl:"checkout"',
        '"Warning: mysql_" inurl:"payment"',
        '"Warning: mysql_" inurl:"order.php"',
        '"SQL syntax" inurl:"product.php"',
        '"SQL syntax" inurl:"store.php"',
        'inurl:".php?id=" intext:"we accept visa" OR "mastercard"',
        'inurl:".php?id=" "major credit cards accepted"',

        # === PASTEBIN / COLLABORATION LEAKS ===
        'site:pastebin.com "sk_live_"',
        'site:pastebin.com "card_number" "cvv"',
        'site:trello.com "stripe" "api" "key"',
        'site:docs.google.com "sk_live_"',
        'site:docs.google.com "card_number" "cvv"',
        'site:gist.github.com "sk_live_"',
        'site:replit.com "sk_live_"',

        # === DOCKER / CI-CD / TERRAFORM LEAKS ===
        'filetype:yml "STRIPE_SECRET_KEY" -github',
        '"docker-compose" intext:"STRIPE_KEY" -github',
        'filetype:tf "stripe" "secret" -github',
        'filetype:tfstate "sk_live_" -github',
        'inurl:"/.env" intext:"sk_live_" -github',
        'inurl:"/.env.bak" -github',
        'inurl:"/.env.old" -github',

        # === CMS PAYMENT PLUGINS ===
        '"gravity forms" intext:"stripe" payment -github -docs',
        '"wpforms" intext:"stripe" -github -docs',
        '"give" intext:"pk_live_" donation -github -docs',
        '"easy digital downloads" intext:"stripe" -github -docs',
        '"memberpress" intext:"pk_live_" -github -docs',

        # === HEROKU / VERCEL / NETLIFY EXPOSED ===
        'site:herokuapp.com intext:"pk_live_" -github',
        'site:vercel.app intext:"pk_live_" -github',
        'site:netlify.app intext:"pk_live_" -github',

        # === WHMCS / HOSTING BILLING ===
        'inurl:"whmcs" "clientarea" -demo -docs',
        'inurl:"whmcs/cart.php" -github -docs',
        '"whmcs" intext:"stripe" OR "paypal" checkout',

        # === ADDITIONAL GATEWAY EXPANDED ===
        'intext:"adyen" "merchantAccount" -github -docs -adyen.com',
        'intext:"checkout.com" "secret_key" -github -docs -checkout.com',
        'intext:"worldpay" "service_key" -github -docs -worldpay.com',
        'intext:"cybersource" "access_key" "secret_key" -github -docs',
        'intext:"moneris" "store_id" "api_token" -github -docs',
        'intext:"eway" "api_key" "password" -github -docs',
        'intext:"pagseguro" "token" -github -docs',
        'intext:"mercadopago" "access_token" -github -docs',
        'intext:"iyzico" "api_key" "secret_key" -github -docs',
        'intext:"xendit" "secret_key" -github -docs',
        'intext:"klarna" "api_key" -github -docs',
        'intext:"recurly" "api_key" -github -docs',
        'intext:"chargebee" "api_key" -github -docs',
        'intext:"nuvei" "merchantId" "merchantSiteId" -github -docs',
        'intext:"paysafe" "apiKey" "environment" "LIVE" -github -docs',
        'intext:"sagepay" "vendor" "integration_key" -github -docs',
        'intext:"bluesnap" "hostedPaymentFieldsCreate" -github -docs',
        'intext:"gocardless" "access_token" -github -docs',
        'intext:"plaid" "client_id" "secret" -github -docs',
        'intext:"rapyd" "access_key" "secret_key" -github -docs',

        # === GOVERNMENT / EDUCATION / RELIGIOUS ===
        'site:*.gov "pay" "fee" intext:"stripe" -captcha',
        'site:*.edu "pay" "fee" intext:"stripe"',
        'site:*.edu "tuition" intext:"pk_live_"',
        'site:*.church "give" intext:"pk_live_" -captcha',
        'site:*.org "donate" "monthly" intext:"pk_live_" -captcha',

        # === HIGH-YIELD: SMALL BUSINESS ===
        'inurl:".php?id=" intext:"stripe" intext:"pk_live_" -github',
        '"powered by woocommerce" intext:"pk_live_" -github',
        '"powered by opencart" intext:"card" -github',
        'inurl:"/wp-content/" intext:"sk_live_" -github',

        # === MARKET-SPECIFIC ===
        'site:*.jp intext:"stripe" payment',
        '"payjp" "pk_" -github -docs',
        '"omise" intext:"pkey_live_" -github -docs',
        'site:*.ae intext:"telr" OR "payfort" payment',
        '"wechat pay" "mch_id" "api_key" -github -docs',
    ]
    def __init__(self, params_dir: str = None, custom_dork_file: str = None,
                 priority_dork_file: str = None):
        """Initialize the dork generator.
        
        Args:
            params_dir: Directory containing keyword parameter files.
                        Defaults to ./params/ relative to this file.
            custom_dork_file: Path to external custom dorks file (one dork per line).
                              Defaults to params/custom_dorks.txt if it exists.
            priority_dork_file: Path to high-priority dorks that are ALWAYS served
                                first in every cycle (e.g. SQLi-focused dorks).
                                These are never diluted by the main custom pool.
        """
        if params_dir is None:
            params_dir = os.path.join(os.path.dirname(__file__), "params")
        
        self.params_dir = Path(params_dir)
        self.params: Dict[str, List[str]] = {}
        self.patterns = self.DEFAULT_PATTERNS.copy()
        self.custom_dorks: List[str] = []
        self.priority_dorks: List[str] = []
        
        # Load parameter files
        self._load_params()
        
        # Load priority dorks (always served first, never diluted)
        if priority_dork_file:
            self._load_priority_dorks(priority_dork_file)
        
        # Load custom dorks from external file
        if custom_dork_file is None:
            custom_dork_file = str(self.params_dir / "custom_dorks.txt")
        self._load_custom_dorks(custom_dork_file)
        
        logger.info(f"DorkGenerator initialized: {len(self.patterns)} patterns, "
                    f"{sum(len(v) for v in self.params.values())} total keywords, "
                    f"{len(self.custom_dorks)} custom dorks, "
                    f"{len(self.priority_dorks)} priority dorks")

    def _load_priority_dorks(self, filepath: str):
        """Load high-priority dorks that are always served first every cycle."""
        path = Path(filepath)
        if not path.exists():
            logger.info(f"No priority dork file found at {filepath} — skipping")
            return
        
        count = 0
        with open(path, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    self.priority_dorks.append(line)
                    count += 1
        
        logger.info(f"Loaded {count:,} PRIORITY dorks from {path.name}")

    def _load_custom_dorks(self, filepath: str):
        """Load pre-built dorks from an external file (one dork per line)."""
        path = Path(filepath)
        if not path.exists():
            logger.info(f"No custom dork file found at {filepath} — skipping")
            return
        
        count = 0
        with open(path, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    self.custom_dorks.append(line)
                    count += 1
        
        logger.info(f"Loaded {count:,} custom dorks from {path.name}")

    def _load_params(self):
        """Load all parameter files from the params directory."""
        param_files = {
            "(KW)": "kw.txt",
            "(PT)": "pt.txt",
            "(PP)": "pp.txt",
            "(DE)": "de.txt",
            "(PF)": "pf.txt",
            "(SF)": "sf.txt",
        }
        
        for prefix, filename in param_files.items():
            filepath = self.params_dir / filename
            if filepath.exists():
                with open(filepath, "r") as f:
                    values = []
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            values.append(line)
                    self.params[prefix] = values
                    logger.info(f"Loaded {len(values)} values for {prefix} from {filename}")
            else:
                self.params[prefix] = []
                logger.warning(f"Parameter file not found: {filepath}")

    def _get_prefixes_in_pattern(self, pattern: str) -> List[str]:
        """Extract which prefixes are used in a pattern."""
        prefixes = []
        for prefix in self.params:
            if prefix in pattern:
                prefixes.append(prefix)
        return prefixes

    def generate_from_pattern(self, pattern: str, max_per_pattern: int = 500) -> List[str]:
        """Generate dorks from a single pattern template.
        
        Args:
            pattern: Pattern template like '(KW).(PT)?(PP)='
            max_per_pattern: Max dorks to generate per pattern
            
        Returns:
            List of generated dork strings
        """
        prefixes = self._get_prefixes_in_pattern(pattern)
        if not prefixes:
            return [pattern]  # No substitution needed
        
        # Check all required params exist
        param_lists = []
        for prefix in prefixes:
            values = self.params.get(prefix, [])
            if not values:
                logger.warning(f"No values for {prefix}, skipping pattern: {pattern}")
                return []
            param_lists.append((prefix, values))
        
        # Calculate total combinations
        total = 1
        for _, values in param_lists:
            total *= len(values)
        
        dorks = []
        
        if total <= max_per_pattern:
            # Generate all combinations
            value_lists = [values for _, values in param_lists]
            for combo in itertools.product(*value_lists):
                dork = pattern
                for i, (prefix, _) in enumerate(param_lists):
                    dork = dork.replace(prefix, combo[i], 1)
                dorks.append(dork)
        else:
            # Random sampling to stay within limit
            seen = set()
            attempts = 0
            while len(dorks) < max_per_pattern and attempts < max_per_pattern * 3:
                combo = tuple(random.choice(values) for _, values in param_lists)
                if combo not in seen:
                    seen.add(combo)
                    dork = pattern
                    for i, (prefix, _) in enumerate(param_lists):
                        dork = dork.replace(prefix, combo[i], 1)
                    dorks.append(dork)
                attempts += 1
        
        return dorks

    def generate_all(self, max_total: int = 1500000, max_per_pattern: int = 500,
                     priority_ratio: float = 0.0) -> List[str]:
        """Generate all dorks from all patterns + static dorks.
        
        v3.6.4: Priority dorks are INTERLEAVED throughout the entire pool,
        not just placed at the front. This ensures every cycle slice contains
        a healthy mix of high-quality priority dorks.
        
        Args:
            max_total: Maximum total dorks to generate
            max_per_pattern: Maximum dorks per pattern
            priority_ratio: If > 0, interleave priority dorks at this ratio
                           (e.g. 0.6 = 60% priority, 40% other)
            
        Returns:
            Deduplicated list of dork queries with priority dorks interleaved
        """
        seen: Set[str] = set()
        priority_list: list = []
        other_list: list = []
        
        def _add_priority(dork: str) -> bool:
            if dork not in seen:
                seen.add(dork)
                priority_list.append(dork)
                return True
            return False
        
        def _add_other(dork: str) -> bool:
            if dork not in seen and len(seen) < max_total:
                seen.add(dork)
                other_list.append(dork)
                return True
            return False
        
        # 0. PRIORITY dorks (SQLi-focused, proven patterns)
        priority_pool = self.priority_dorks.copy()
        random.shuffle(priority_pool)
        for dork in priority_pool:
            _add_priority(dork)
        
        if priority_list:
            logger.info(f"Added {len(priority_list):,} PRIORITY dorks")
        
        # 1. Custom dorks (user-supplied pool)
        custom_pool = self.custom_dorks.copy()
        random.shuffle(custom_pool)
        for dork in custom_pool:
            if len(seen) >= max_total:
                break
            _add_other(dork)
        
        custom_count = len(other_list)
        logger.info(f"Added {custom_count:,} custom dorks (from {len(self.custom_dorks):,} loaded)")
        
        # 2. Static dorks as supplement (operator-rich, hand-crafted)
        for dork in self.STATIC_DORKS:
            _add_other(dork)
        
        static_added = len(other_list) - custom_count
        logger.info(f"Added {static_added} static dorks")
        
        # 3. Pattern-generated dorks as fallback (fill remaining capacity)
        for pattern in self.patterns:
            if len(seen) >= max_total:
                break
            generated = self.generate_from_pattern(pattern, max_per_pattern)
            for dork in generated:
                if len(seen) >= max_total:
                    break
                _add_other(dork)
        
        # v3.6.4: INTERLEAVE priority dorks throughout the final list
        # Instead of all-priority-first (which gets consumed in cycle 1),
        # distribute them evenly so EVERY cycle slice gets priority dorks.
        if priority_ratio > 0 and priority_list and other_list:
            ordered = []
            pi, oi = 0, 0
            p_len, o_len = len(priority_list), len(other_list)
            
            # Calculate how many priority vs other per "block"
            # E.g. ratio 0.6 → for every 10 dorks, 6 priority + 4 other
            block_size = 10
            p_per_block = max(1, int(block_size * priority_ratio))
            o_per_block = block_size - p_per_block
            
            while pi < p_len or oi < o_len:
                # Add priority dorks
                for _ in range(p_per_block):
                    if pi < p_len:
                        ordered.append(priority_list[pi])
                        pi += 1
                # Add other dorks
                for _ in range(o_per_block):
                    if oi < o_len:
                        ordered.append(other_list[oi])
                        oi += 1
            
            # Append any remaining
            ordered.extend(priority_list[pi:])
            ordered.extend(other_list[oi:])
            
            logger.info(f"INTERLEAVED {len(priority_list):,} priority dorks at {priority_ratio:.0%} ratio "
                        f"throughout {len(ordered):,} total dorks")
        else:
            # No ratio specified — priority first, then others (legacy behavior)
            ordered = priority_list + other_list
        
        logger.info(f"Generated {len(ordered):,} total unique dorks "
                    f"({len(priority_list):,} priority + {custom_count:,} custom + "
                    f"{static_added} static + {len(other_list) - custom_count - static_added:,} dynamic)")
        
        return ordered

    def generate_targeted(self, category: str, max_count: int = 500) -> List[str]:
        """Generate dorks targeting a specific category.
        
        Args:
            category: One of 'cards', 'gateways', 'secrets', 'sqli', 'databases', 'cloud'
            max_count: Maximum dorks to generate
            
        Returns:
            List of category-specific dorks
        """
        category_patterns = {
            "cards": [
                'intext:"card_number" "expiry" "cvv" site:*(DE)',
                'filetype:sql "credit_card" OR "cc_number"',
                'filetype:csv "card" "number" "expiry"',
                'intext:"4[0-9]{15}" OR "5[1-5][0-9]{14}" filetype:sql',
                '"cardNumber" "expiryDate" "securityCode" site:*(DE)',
                'intext:"pan_number" "expiration" site:*(DE)',
                '"INSERT INTO" "card" "number" filetype:sql',
                'intitle:"index of" "cards" ext:csv',
            ],
            "gateways": [
                'intext:"pk_live_" "(KW)" -github -docs',
                'intext:"stripe" checkout "(KW)" -captcha',
                'intext:"braintree" payment "(KW)" -github',
                'intext:"paypal" checkout "(KW)" -github',
                '"(KW)" donate intext:"stripe" site:*.org',
                '"(KW)" checkout intext:"pk_live_"',
            ],
            "secrets": [
                'filetype:env "(KW)" -github',
                '"(KW)" intext:"sk_live_" -github',
                '"(KW)" intext:"api_key" -github',
                '"(KW)" intext:"secret_key" -github',
                '"(KW)" intext:"AKIA" -github',
                '"(KW)" intext:"password" filetype:log',
                'intitle:"index of" "(KW)" ".env"',
            ],
            "sqli": [
                'inurl:"(KW)(PT)?(PP)="',
                'inurl:"(PP)=" "(KW)" ext:php',
                'inurl:"(PP)=" "(KW)" ext:asp',
                'site:*(DE) inurl:"(PT)?(PP)=" (KW)',
                'inurl:"(KW)" "sql syntax" OR "mysql_fetch"',
            ],
            "databases": [
                '"(KW)" site:s3.amazonaws.com',
                '"(KW)" intitle:"phpMyAdmin"',
                '"(KW)" intitle:"Adminer"',
                'intitle:"index of" "(KW)" "sql"',
                'intitle:"index of" "(KW)" "backup"',
                '"(KW)" inurl:phpmyadmin',
                '"(KW)" site:firebaseio.com',
            ],
            "cloud": [
                'site:s3.amazonaws.com "(KW)"',
                'site:blob.core.windows.net "(KW)"',
                'site:storage.googleapis.com "(KW)"',
                'site:firebaseio.com "(KW)"',
                '"(KW)" inurl:"amazonaws.com" -docs',
            ],
        }
        
        patterns = category_patterns.get(category, [])
        if not patterns:
            logger.warning(f"Unknown category: {category}")
            return []
        
        all_dorks: Set[str] = set()
        per_pattern = max(max_count // len(patterns), 10)
        
        for pattern in patterns:
            generated = self.generate_from_pattern(pattern, per_pattern)
            for dork in generated:
                if len(all_dorks) >= max_count:
                    break
                all_dorks.add(dork)
        
        result = list(all_dorks)
        random.shuffle(result)
        logger.info(f"Generated {len(result)} dorks for category '{category}'")
        return result

    def get_stats(self) -> Dict:
        """Get generator statistics."""
        total_possible = 1
        for prefix, values in self.params.items():
            if values:
                total_possible *= len(values)
        
        return {
            "patterns": len(self.patterns),
            "static_dorks": len(self.STATIC_DORKS),
            "param_counts": {k: len(v) for k, v in self.params.items()},
            "total_possible_combinations": total_possible,
            "categories": ["cards", "gateways", "secrets", "sqli", "databases", "cloud"],
        }
