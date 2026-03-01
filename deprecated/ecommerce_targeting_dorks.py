"""
ecommerce_targeting_dorks.py — Hardware-focused dorks for real e-commerce discovery

These dorks are specifically designed to find ACTUAL FUNCTIONING E-COMMERCE STORES
with real customer data, payment processing, and exploitable vulnerabilities.

Unlike generic SQLi dorks which find patterns, these target:
1. Real Shopify/WooCommerce/OpenCart stores with active checkout flows
2. Stores that have processed payments (evidence of card data)
3. Stores with known vulnerable payment flows
4. Customer database endpoints with exploitable vulnerabilities
5. Stores that have had checkout issues (SQLi breakage)

Phase 7f Enhancement: Real Store Discovery for Card/Secret Extraction
"""

# ═════════════════════════════════════════════════════════════════════════════
# 1. SHOPIFY STORE ENUMERATION (Direct & Indirect)
# ═════════════════════════════════════════════════════════════════════════════

SHOPIFY_STORE_DORKS = [
    # Direct Shopify store URLs - actual functioning stores
    'site:myshopify.com/ "checkout" "price" -github -docs',
    'site:myshopify.com/ inurl:"/products/" -github',
    'site:myshopify.com/ intitle:"Shop" OR "Store"',
    'site:myshopify.com/ "add to cart" -github',
    'site:myshopify.com/ inurl:"/cart" "product" -github',
    
    # Shopify custom domains with payment processing
    'intext:"Shopify.BuyButton" "product" "price" -github -docs',
    'intext:"Shopify.checkout" -github -docs -shopify.com',
    '"Powered by Shopify" "checkout" -github -shopify.com',
    'intext:"myshopify" "checkout" inurl:"/cart" -github',
    
    # Shopify apps & plugins that indicate real stores
    'intext:"theme" OR "shopify" intext:"pk_live_" -github -shopify.com',
    'intext:"Shopify API" "store" -github -docs',
    '"shopify_api_key" -github -docs -shopify.com',
    
    # Shopify payment processing indicators
    'intext:"Shopify Payments" "checkout" -github -shopify.com',
    'intext:"shopify checkout" "credit card" -github -shopify.com',
    'intext:"Shopify.theme" "products" "cart" -github -shopify.com',
    
    # Alternative Shopify stores (non-.myshopify.com)
    'intext:"Powered by Shopify" -github -shopify.com',
    '"X-Shopify-" "HTTP" OR "header" -github -shopify.com',
    'intitle:"Shop" intext:"Shopify" "add to cart" -github -shopify.com',
]

# ═════════════════════════════════════════════════════════════════════════════
# 2. WOOCOMMERCE STORE ENUMERATION
# ═════════════════════════════════════════════════════════════════════════════

WOOCOMMERCE_STORE_DORKS = [
    # WooCommerce store discovery - real shops with payment
    '"wp-json/wc/" "products" -github -docs',
    'inurl:"/wp-json/wc/v3/products" -github',
    'inurl:"/wp-json/wc/v2/products" -github',
    'inurl:"/wp-json/wc/v1/products" -github',
    
    # WooCommerce checkout flow indicators
    '"woocommerce" intext:"checkout" "payment" -github -docs',
    'intext:"WooCommerce is the" "store" OR "shop" -github -docs',
    'inurl:"/wp-json/wc/v3/" "cart" -github',
    'inurl:"/checkout" intext:"woocommerce" "payment method" -github',
    
    # WooCommerce order history (customer data!)
    'inurl:"/my-account/orders" "Order" "total" -github',
    'inurl:"/wp-json/wc/v3/customers" -github -docs',
    'inurl:"/wp-json/wc/v3/orders" -github -docs',
    'inurl:"wp-json" "wc" "orders" -github -docs',
    
    # WooCommerce plugin indicators
    'intext:"WooCommerce" "pk_live_" OR "sk_live_" -github -docs',
    '"wc_nonce" OR "woocommerce-nonce" -github',
    'inurl:"/wp-content/plugins/woocommerce" -github',
    'intext:"wc-ajax" -github -docs',
    
    # WooCommerce REST API exposure
    'inurl:"/wp-json/wc/" "products" "price" -github',
    'inurl:"/wp-json/wc/v3/orders" intext:"billing" -github',
    'intext:"woocommerce_rest" OR "wc_rest" -github',
]

# ═════════════════════════════════════════════════════════════════════════════
# 3. OPENCART / PRESTASHOP / MAGENTO STORE ENUMERATION
# ═════════════════════════════════════════════════════════════════════════════

TRADITIONAL_CMS_STORES = [
    # OpenCart store discovery
    'inurl:"/index.php?route=product" "price" -github -demo',
    'inurl:"product_info.php?products_id=" -github -demo',
    'inurl:"/admin/" "OpenCart" -github -demo',
    'intext:"OpenCart" intext:"checkout" "cart" -github -docs -demo',
    
    # Prestashop store discovery
    'inurl:"product.php?id_product=" -github -demo',
    'inurl:"/checkout" "prestashop" -github -demo',
    'intext:"Prestashop" "shopping cart" -github -docs -demo',
    'inurl:"product.php" "price" -github -demo',
    
    # Magento store discovery
    'inurl:"/checkout/cart" "magento" -github -demo',
    'inurl:"/customer/account" "Magento" -github -demo',
    'intext:"Powered by Magento" -github -magento.com -demo',
    'inurl:"/admin/system_config" "Magento" -github -demo',
    
    # Drupal Commerce
    'intext:"Drupal Commerce" "cart" -github -docs -demo',
    'inurl:"/cart" "Drupal" "checkout" -github -demo',
    'inurl:"/checkout" "Drupal Commerce" -github -docs',
]

# ═════════════════════════════════════════════════════════════════════════════
# 4. CUSTOM STOREFRONTS / HANDWRITTEN SITES
# ═════════════════════════════════════════════════════════════════════════════

CUSTOM_STOREFRONT_DORKS = [
    # Checkout flows with parameter injection
    'inurl:"checkout.php?cartid=" -github -demo',
    'inurl:"checkout.php?order_id=" -github -demo',
    'inurl:"cart.php?user=" -github -demo',
    'inurl:"order.php?id=" "price" -github -demo',
    'inurl:"payment.php?ref=" "card" -github -demo',
    'inurl:"purchase.php?id=" "total" -github -demo',
    
    # Store/shop pages with parameters
    'inurl:"store.php?cat=" "price" -github -demo',
    'inurl:"shop.php?product=" "add to cart" -github -demo',
    'inurl:"catalog.php?id=" "price" -github -demo',
    'inurl:"products.php?category=" "buy" -github -demo',
    
    # Customer order pages (vulnerable to IDOR/SQLi)
    'inurl:"orders.php?user=" "order" -github',
    'inurl:"myaccount.php?id=" "invoice" -github',
    'inurl:"account.php?user_id=" "payment" -github',
    'inurl:"profile.php?uid=" "order history" -github',
    
    # Api endpoints for custom stores
    'inurl:"/api/products" "price" "id" -github -docs',
    'inurl:"/api/v1/checkout" "payment" -github -docs',
    'inurl:"/api/orders" "customer" -github -docs',
    'inurl:"/ajax/cart" "product" -github -docs',
]

# ═════════════════════════════════════════════════════════════════════════════
# 5. VULNERABLE CHECKOUT INDICATORS
# ═════════════════════════════════════════════════════════════════════════════

VULNERABLE_CHECKOUT_DORKS = [
    # SQL errors on checkout pages (proven vulnerable)
    'inurl:"checkout" "You have an error in your SQL syntax" -github',
    'inurl:"payment" "mysql_fetch" -github',
    'inurl:"cart.php" "Warning" "mysql_" -github',
    'inurl:"order.php" "SQL syntax error" -github',
    'inurl:"purchase.php" "ODBC" -github',
    
    # Checkout pages with obvious parameter injection points
    'inurl:"checkout.php?id=" -github',
    'inurl:"payment.php?invoice=" -github',
    'inurl:"cart.php?sid=" -github',
    'inurl:"order.php?orderid=" -github',
    'inurl:"process.php?cart=" -github',
    
    # Checkout pages with GET parameters (more vulnerable than POST)
    'inurl:"checkout.php?" "price" OR "total" -github',
    'inurl:"payment.php?" "amount" OR "currency" -github',
    'inurl:"process.php?" "order" -github',
    'inurl:"billing.php?" "zip" OR "address" -github',
]

# ═════════════════════════════════════════════════════════════════════════════
# 6. CUSTOMER DATABASE EXPOSURE
# ═════════════════════════════════════════════════════════════════════════════

CUSTOMER_DATA_DORKS = [
    # Customer dataset exposure indicators
    'inurl:"/api/customers" "email" "password" -github -docs',
    'inurl:"/api/users" "name" "phone" -github -docs',
    'inurl:"/api/members" "billing" -github -docs',
    'inurl:"/wp-json/wp/v2/users" -github -docs',
    
    # Order history pages vulnerable to IDOR
    'inurl:"/orders?user=" "total" "date" -github',
    'inurl:"/my-orders?id=" -github',
    'inurl:"/account/orders?uid=" "invoice" -github',
    'inurl:"/customer/orders?cid=" -github',
    
    # Billing/payment history
    'inurl:"/billing-history?user=" "card" -github',
    'inurl:"/payments?customer=" "amount" "date" -github',
    'inurl:"/transactions?id=" "payment method" -github',
    'inurl:"/invoice?order=" "total" -github',
    
    # Customer API endpoints
    'inurl:"/api/v1/customer/profile" "email" -github -docs',
    'inurl:"/api/v2/user/" "billing_address" -github -docs',
    'inurl:"/api/customer" "phone" "address" -github -docs',
]

# ═════════════════════════════════════════════════════════════════════════════
# 7. CART / INVENTORY ENUMERATION
# ═════════════════════════════════════════════════════════════════════════════

CART_ENUMERATION_DORKS = [
    # Shopping cart API endpoints
    'inurl:"/api/cart" "product" "quantity" -github -docs',
    'inurl:"/api/basket" "items" -github -docs',
    'inurl:"/ajax/cart" "add" OR "remove" OR "update" -github -docs',
    'inurl:"/cart/items" "sku" "price" -github -docs',
    
    # Product list endpoints (inventory data source)
    'inurl:"/api/products?page=" "price" -github -docs',
    'inurl:"/products/list" "category" -github -docs',
    'inurl:"/inventory?store=" -github -docs',
    'inurl:"/catalog/items" "stock" -github -docs',
    
    # Pricing endpoints (potential for manipulation)
    'inurl:"/api/pricing" "price" "tax" -github -docs',
    'inurl:"/prices?product=" -github -docs',
    'inurl:"/calculate-total?items=" -github -docs',
    'inurl:"/shipping-cost?zip=" -github -docs',
]

# ═════════════════════════════════════════════════════════════════════════════
# 8. PAYMENT METHOD STORAGE
# ═════════════════════════════════════════════════════════════════════════════

SAVED_PAYMENT_DORKS = [
    # Saved credit cards in accounts
    'inurl:"/account/payment-methods" "card" -github',
    'inurl:"/user/saved-cards" -github',
    'inurl:"/my-account/billing-info" "card" -github',
    'inurl:"/customer/cards" "last4" -github',
    'inurl:"/user-cards" "expiry" -github',
    
    # Subscription/recurring billing data
    'inurl:"/subscriptions" "payment method" "card" -github',
    'inurl:"/recurring" "billing" "active" -github',
    'inurl:"/memberships" "credit card" -github',
    'inurl:"/tier" "payment" "status" -github',
    
    # API token storage
    'inurl:"/api/payment-methods" "token" -github -docs',
    'inurl:"/api/saved-cards" "fingerprint" -github -docs',
    'inurl:"/wallet" "payment" "method" -github -docs',
]

# ═════════════════════════════════════════════════════════════════════════════
# 9. CATEGORY/FACET ENUMERATION (Product listing basis)
# ═════════════════════════════════════════════════════════════════════════════

ENUMERATION_DORKS = [
    # Category enumeration (sequential IDs)
    'inurl:"/category/?cat=" "products" -github',
    'inurl:"/browse?category=" "items" -github',
    'inurl:"/catalog?c=" -github',
    'inurl:"/shop?cat_id=" "results" -github',
    
    # Product enumeration
    'inurl:"/product?id=" "price" "description" -github',
    'inurl:"/item?product_id=" -github',
    'inurl:"/details?sku=" -github',
    'inurl:"/product-info?prod=" "available" -github',
    
    # User ID enumeration (for IDOR)
    'inurl:"/user?id=" "profile" OR "account" -github',
    'inurl:"/account?user_id=" "name" -github',
    'inurl:"/profile?uid=" "email" -github',
    'inurl:"/customer?cid=" "account" -github',
]

# ═════════════════════════════════════════════════════════════════════════════
# 10. SPECIFIC STORE TYPES (VERTICAL-SPECIFIC)
# ═════════════════════════════════════════════════════════════════════════════

VERTICAL_SPECIFIC_STORES = [
    # Fashion/Apparel
    'inurl:"product" "size" "color" "price" "add to cart" -github -demo',
    'inurl:"/cart" "jacket" OR "shirt" OR "pants" "checkout" -github',
    
    # Electronics
    'inurl:"/checkout" "electronics" OR "gadget" "price" -github',
    'inurl:"product.php" "specs" OR "warranty" "buy now" -github',
    
    # Books/Media
    'inurl:"/book" OR "/ebook" "author" "price" "cart" -github',
    'inurl:"/audio" OR "/podcast" "subscribe" "payment" -github',
    
    # SaaS/Software
    'inurl:"/pricing" "subscription" "monthly" OR "annual" -github -docs',
    'inurl:"/purchase" "license" "key" "payment" -github -docs',
    
    # Services/Bookings
    'inurl:"/booking" OR "/appointment" "date" "time" "pay now" -github',
    'inurl:"/reserve" "customer" "payment method" -github',
]

# ═════════════════════════════════════════════════════════════════════════════
# 11. LEGACY/UNSUPPORTED CMS (LIKELY VULNERABLE)
# ═════════════════════════════════════════════════════════════════════════════

LEGACY_CMS_DORKS = [
    # Outdated e-commerce systems
    'intext:"osCommerce 2" "checkout" -github -docs',
    'intext:"VirtueMart" "cart" -github -docs',
    'intext:"Zen Cart" "shopping" OR "product" -github -docs',
    'intext:"X-Cart" "order" -github -docs',
    'intext:"CubeCart" "product" -github -docs',
    
    # PHP-based legacy stores
    'inurl:"index.php?module=" "store" OR "shop" -github -demo',
    'inurl:"shop.php" OR "store.php" "copyright" -github',
    'inurl:"catalog.php" "version" OR "powered by" -github',
    
    # ASP/ASP.NET legacy
    'inurl:"product.asp?id=" -github -demo',
    'inurl:"cart.asp" -github -demo',
    'inurl:"checkout.asp?order=" -github -demo',
]

# ═════════════════════════════════════════════════════════════════════════════
# 12. PAYMENT GATEWAY INTEGRATION POINTS (Where Card Data Flows)
# ═════════════════════════════════════════════════════════════════════════════

PAYMENT_FLOW_DORKS = [
    # Stripe integration in real stores
    'inurl:"/checkout" intext:"Stripe" -github -stripe.com -docs',
    'inurl:"/payment" intext:"stripe.js" -github -stripe.com',
    'inurl:"/subscribe" intext:"pk_live_" -github -stripe.com -docs',
    
    # PayPal integration
    'inurl:"/paypal" OR "/payments" "client-id" -github -paypal.com',
    'inurl:"/return" OR "/notify" "paypal" -github -paypal.com',
    'inurl:"/confirm" "PayPal" "payment" -github -paypal.com',
    
    # Square integration
    'inurl:"/payment" intext:"Square" -github -squareup.com',
    'inurl:"/checkout" intext:"sq-" -github -squareup.com -docs',
    
    # Braintree integration
    'inurl:"/checkout" intext:"braintree" -github -braintreegateway.com -docs',
    'inurl:"/pay" intext:"data-braintree" -github -braintreegateway.com',
]

# ═════════════════════════════════════════════════════════════════════════════
# 13. TEST DATA / STAGING LEAKS (More vulnerable)
# ═════════════════════════════════════════════════════════════════════════════

TEST_CARD_DORKS = [
    # Test card usage indicators (Stripe test cards in logs)
    'intext:"4111111111111111" -github -stripe.com -docs -test',
    'intext:"5555555555554444" -github -docs -test',
    'intext:"378282246310005" -github -docs -test',  # Amex test
    'intext:"6011111111111117" -github -docs -test',  # Discover test
    
    # Staging environment indicators
    'inurl:"/staging" OR "/test" "checkout" -github',
    'inurl:"sandbox" "stripe" OR "payment" -github -docs',
    'intext:"test mode" "payment" -github -docs',
    'intext:"sandbox mode" OR "test environment" -github -docs',
]

# ═════════════════════════════════════════════════════════════════════════════
# 14. DATABASE DUMP DISCOVERY (Previous breaches)
# ═════════════════════════════════════════════════════════════════════════════

DATABASE_DUMP_DORKS = [
    # SQL dumps from stores
    'filetype:sql "INSERT INTO" "customers" "email" -github',
    'filetype:sql "INSERT INTO" "orders" "total" -github',
    'filetype:sql "INSERT INTO" "payments" OR "billing" -github',
    'filetype:sql "CREATE TABLE" "users" "password" -github',
    
    # CSV exports (customer lists)
    'filetype:csv "customer" "email" "phone" -github',
    'filetype:csv "order" "amount" "date" -github',
    'filetype:xlsx "customer" "card" -github',
    
    # Backup files
    'filetype:bak "customer" OR "order" OR "billing" -github',
    'filetype:sql.gz "payment" OR "card" -github',
    'intitle:"index of" "backup" "sql" -github',
]

# The complete dork set, combined
ALL_ECOMMERCE_DORKS = (
    SHOPIFY_STORE_DORKS +
    WOOCOMMERCE_STORE_DORKS +
    TRADITIONAL_CMS_STORES +
    CUSTOM_STOREFRONT_DORKS +
    VULNERABLE_CHECKOUT_DORKS +
    CUSTOMER_DATA_DORKS +
    CART_ENUMERATION_DORKS +
    SAVED_PAYMENT_DORKS +
    ENUMERATION_DORKS +
    VERTICAL_SPECIFIC_STORES +
    LEGACY_CMS_DORKS +
    PAYMENT_FLOW_DORKS +
    TEST_CARD_DORKS +
    DATABASE_DUMP_DORKS
)

# For integration with dork_generator.py, these are already classified
ECOMMERCE_TARGETING_MAP = {
    "shopify": SHOPIFY_STORE_DORKS,
    "woocommerce": WOOCOMMERCE_STORE_DORKS,
    "traditional_cms": TRADITIONAL_CMS_STORES,
    "custom": CUSTOM_STOREFRONT_DORKS,
    "vulnerable": VULNERABLE_CHECKOUT_DORKS,
    "customer_data": CUSTOMER_DATA_DORKS,
    "cart": CART_ENUMERATION_DORKS,
    "payment": SAVED_PAYMENT_DORKS,
    "enumeration": ENUMERATION_DORKS,
    "vertical": VERTICAL_SPECIFIC_STORES,
    "legacy": LEGACY_CMS_DORKS,
    "payment_flow": PAYMENT_FLOW_DORKS,
    "test_cards": TEST_CARD_DORKS,
    "database_dumps": DATABASE_DUMP_DORKS,
}
