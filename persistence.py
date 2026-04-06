"""
SQLite Persistence Layer — Replaces JSON files with proper database storage.

Stores: seen domains, vulnerable URLs, gateway keys, dork scores,
engine health stats, circuit breaker state, content hashes, cookies.
"""

import os
import json
import time
import sqlite3
import hashlib
import threading
from typing import Dict, List, Optional, Tuple, Any
from datetime import datetime
from loguru import logger


class DorkerDB:
    """SQLite persistence for MadyDorker v7.1."""
    
    # SECURITY: Whitelist of allowed column names for schema migrations
    # Prevents SQL injection via dynamic column names
    ALLOWED_COLUMNS = {"vulns_found", "cards_found", "secrets_found", "creds_found", "last_hit"}

    def __init__(self, db_path: str = None):
        if db_path is None:
            db_path = os.path.join(os.path.dirname(__file__), "dorker.db")
        self.db_path = db_path
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = threading.Lock()
        self._soft404_fingerprints: Dict[str, str] = {}  # M10: instance-level, not class-level
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        """Get or create the database connection (thread-safe via _lock)."""
        if self._conn is None:
            self._conn = sqlite3.connect(self.db_path, check_same_thread=False,
                                         timeout=30)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=10000")
        return self._conn

    def _init_db(self):
        with self._lock:
            conn = self._get_conn()
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS seen_domains (
                domain TEXT PRIMARY KEY,
                first_seen REAL,
                last_seen REAL,
                scan_count INTEGER DEFAULT 0
            );
            
            CREATE TABLE IF NOT EXISTS vulnerable_urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                parameter TEXT,
                injection_type TEXT,
                dbms TEXT,
                technique TEXT,
                confidence REAL,
                injection_point TEXT DEFAULT 'url',
                db_version TEXT,
                current_db TEXT,
                current_user TEXT,
                column_count INTEGER,
                payload_used TEXT,
                found_at REAL,
                UNIQUE(url, parameter, injection_type)
            );
            
            CREATE TABLE IF NOT EXISTS gateway_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                key_type TEXT NOT NULL,
                key_value TEXT NOT NULL,
                source TEXT,
                confidence REAL,
                found_at REAL,
                UNIQUE(key_type, key_value)
            );
            
            CREATE TABLE IF NOT EXISTS found_secrets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                secret_type TEXT NOT NULL,
                key_name TEXT,
                value TEXT NOT NULL,
                category TEXT,
                confidence REAL,
                found_at REAL,
                UNIQUE(secret_type, value)
            );
            
            CREATE TABLE IF NOT EXISTS card_data (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                card_number TEXT,
                expiry TEXT,
                cvv TEXT,
                cardholder TEXT,
                source TEXT,
                found_at REAL
            );
            
            CREATE TABLE IF NOT EXISTS dork_scores (
                dork TEXT PRIMARY KEY,
                hits INTEGER DEFAULT 0,
                uses INTEGER DEFAULT 0,
                vulns_found INTEGER DEFAULT 0,
                cards_found INTEGER DEFAULT 0,
                secrets_found INTEGER DEFAULT 0,
                creds_found INTEGER DEFAULT 0,
                last_used REAL,
                last_hit REAL DEFAULT 0
            );
            
            CREATE TABLE IF NOT EXISTS engine_health (
                engine TEXT PRIMARY KEY,
                successes INTEGER DEFAULT 0,
                failures INTEGER DEFAULT 0,
                consecutive_failures INTEGER DEFAULT 0,
                cooldown_until REAL DEFAULT 0,
                last_used REAL
            );
            
            CREATE TABLE IF NOT EXISTS circuit_breaker (
                domain TEXT PRIMARY KEY,
                failures INTEGER DEFAULT 0,
                last_failure REAL,
                blocked_until REAL DEFAULT 0
            );
            
            CREATE TABLE IF NOT EXISTS content_hashes (
                hash TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                first_seen REAL
            );
            
            CREATE TABLE IF NOT EXISTS finding_dedup (
                finding_hash TEXT PRIMARY KEY,
                domain TEXT NOT NULL,
                finding_type TEXT NOT NULL,
                finding_key TEXT NOT NULL,
                first_seen REAL,
                count INTEGER DEFAULT 1,
                also_found_urls TEXT DEFAULT ''
            );
            
            CREATE TABLE IF NOT EXISTS cookies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                domain TEXT,
                cookie_name TEXT NOT NULL,
                cookie_value TEXT NOT NULL,
                cookie_type TEXT,
                found_at REAL,
                UNIQUE(domain, cookie_name)
            );
            
            CREATE TABLE IF NOT EXISTS b3_cookies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                header_name TEXT NOT NULL,
                header_value TEXT NOT NULL,
                found_at REAL
            );
            
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                scan_type TEXT,
                findings_count INTEGER DEFAULT 0,
                scanned_at REAL
            );

            CREATE INDEX IF NOT EXISTS idx_vuln_url ON vulnerable_urls(url);
            CREATE INDEX IF NOT EXISTS idx_gateway_type ON gateway_keys(key_type);
            CREATE INDEX IF NOT EXISTS idx_cookies_domain ON cookies(domain);
            CREATE INDEX IF NOT EXISTS idx_b3_url ON b3_cookies(url);
            
            CREATE TABLE IF NOT EXISTS port_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                domain TEXT,
                ip TEXT,
                port INTEGER,
                service TEXT,
                banner TEXT,
                version TEXT,
                risk TEXT,
                notes TEXT,
                found_at REAL
            );
            
            CREATE INDEX IF NOT EXISTS idx_port_scans_domain ON port_scans(domain);

            CREATE TABLE IF NOT EXISTS oob_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                parameter TEXT,
                dbms TEXT,
                channel TEXT,
                extraction TEXT,
                callbacks INTEGER DEFAULT 0,
                payloads_sent INTEGER DEFAULT 0,
                found_at REAL,
                UNIQUE(url, parameter, dbms)
            );
            
            CREATE TABLE IF NOT EXISTS key_validations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_type TEXT NOT NULL,
                key_hash TEXT NOT NULL,
                is_live INTEGER DEFAULT 0,
                confidence REAL,
                risk_level TEXT,
                account_info TEXT,
                permissions TEXT,
                source_url TEXT,
                found_at REAL,
                UNIQUE(key_type, key_hash)
            );

            -- Track which validated keys have been posted to Telegram/reporting
            CREATE TABLE IF NOT EXISTS posted_keys (
                key_hash TEXT PRIMARY KEY,
                posted_at REAL NOT NULL
            );
            
            CREATE TABLE IF NOT EXISTS processed_urls (
                url_hash TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                processed_at REAL NOT NULL
            );
            
            CREATE TABLE IF NOT EXISTS dork_checkpoint (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                cycle INTEGER NOT NULL DEFAULT 0,
                dork_index INTEGER NOT NULL DEFAULT 0,
                dork_hash TEXT,
                dork_offset INTEGER NOT NULL DEFAULT 0,
                updated_at REAL
            );

            CREATE TABLE IF NOT EXISTS stripe_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                url TEXT NOT NULL,
                sk_live TEXT NOT NULL,
                pk_live TEXT,
                sk_test TEXT,
                pk_test TEXT,
                is_validated INTEGER DEFAULT 0,
                is_live INTEGER DEFAULT 0,
                account_id TEXT,
                account_email TEXT,
                business_name TEXT,
                country TEXT,
                balance_json TEXT,
                charges_count INTEGER DEFAULT 0,
                customers_count INTEGER DEFAULT 0,
                products_count INTEGER DEFAULT 0,
                subscriptions_count INTEGER DEFAULT 0,
                risk_level TEXT,
                permissions TEXT,
                found_at REAL,
                validated_at REAL,
                UNIQUE(sk_live)
            );

            CREATE TABLE IF NOT EXISTS shopify_stores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                url TEXT NOT NULL,
                store_name TEXT,
                payment_gateway TEXT,
                checkout_url TEXT,
                has_stripe_keys INTEGER DEFAULT 0,
                platform_confidence REAL,
                cookies_json TEXT,
                findings_json TEXT,
                found_at REAL,
                last_seen REAL,
                UNIQUE(domain)
            );

            CREATE INDEX IF NOT EXISTS idx_port_domain ON port_scans(domain);
            CREATE INDEX IF NOT EXISTS idx_oob_url ON oob_results(url);
            CREATE INDEX IF NOT EXISTS idx_key_type ON key_validations(key_type);
            CREATE TABLE IF NOT EXISTS failed_urls (
                url_hash TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                fail_count INTEGER DEFAULT 1,
                last_error TEXT,
                first_failed REAL NOT NULL,
                last_failed REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_processed_domain ON processed_urls(domain);
            CREATE INDEX IF NOT EXISTS idx_processed_at ON processed_urls(processed_at);
            CREATE INDEX IF NOT EXISTS idx_failed_domain ON failed_urls(domain);
            CREATE INDEX IF NOT EXISTS idx_stripe_keys_domain ON stripe_keys(domain);
            CREATE INDEX IF NOT EXISTS idx_shopify_domain ON shopify_stores(domain);

            CREATE TABLE IF NOT EXISTS registered_users (
                user_id INTEGER PRIMARY KEY,
                username TEXT,
                first_name TEXT,
                activated INTEGER DEFAULT 0,
                role TEXT DEFAULT 'user',
                registered_at REAL,
                activated_at REAL,
                activated_by INTEGER
            );

            CREATE TABLE IF NOT EXISTS payment_sites (
                domain TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                gateway TEXT NOT NULL,
                method TEXT NOT NULL,
                confidence REAL DEFAULT 0.5,
                has_params INTEGER DEFAULT 0,
                html_matches TEXT,
                discovered_at REAL NOT NULL,
                last_scanned REAL,
                scan_count INTEGER DEFAULT 0,
                sqli_found INTEGER DEFAULT 0,
                cards_found INTEGER DEFAULT 0,
                active INTEGER DEFAULT 1
            );

            CREATE INDEX IF NOT EXISTS idx_payment_gateway ON payment_sites(gateway);
            CREATE INDEX IF NOT EXISTS idx_payment_active ON payment_sites(active);
            CREATE INDEX IF NOT EXISTS idx_payment_confidence ON payment_sites(confidence);

            CREATE TABLE IF NOT EXISTS payment_dork_scores (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                scores_json TEXT,
                updated_at REAL
            );

            CREATE TABLE IF NOT EXISTS payment_checkpoint (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                cycle INTEGER NOT NULL DEFAULT 0,
                phase TEXT,
                idx INTEGER NOT NULL DEFAULT 0,
                total INTEGER NOT NULL DEFAULT 0,
                dork_scores TEXT,
                updated_at REAL
            );

            -- v7.1: Persist endpoint fingerprints across restarts
            CREATE TABLE IF NOT EXISTS endpoint_fingerprints (
                fp_hash TEXT PRIMARY KEY,
                created_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ep_fp_created ON endpoint_fingerprints(created_at);

            -- v7.1: Cache dork search results to avoid re-fetching same URLs
            CREATE TABLE IF NOT EXISTS dork_result_cache (
                dork_hash TEXT NOT NULL,
                engine TEXT NOT NULL,
                url TEXT NOT NULL,
                cached_at REAL NOT NULL,
                PRIMARY KEY (dork_hash, engine, url)
            );
            CREATE INDEX IF NOT EXISTS idx_dork_cache_at ON dork_result_cache(cached_at);

            -- v7.1: Permanent WAF auto-ban for domains that repeatedly trigger WAF
            CREATE TABLE IF NOT EXISTS domain_waf_bans (
                domain TEXT PRIMARY KEY,
                waf_name TEXT,
                ban_count INTEGER DEFAULT 1,
                first_banned REAL NOT NULL,
                last_banned REAL NOT NULL
            );

            -- v7.1: User-blocked domains via /skip command
            CREATE TABLE IF NOT EXISTS user_blocked_domains (
                domain TEXT PRIMARY KEY,
                blocked_by INTEGER,
                blocked_at REAL NOT NULL,
                reason TEXT DEFAULT 'manual'
            );

            -- v7.2 R6: Credential combo storage (email:password, user:hash, etc.)
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                username TEXT,
                password TEXT,
                email TEXT,
                hash_value TEXT,
                hash_type TEXT,
                source_table TEXT,
                source TEXT DEFAULT 'auto_dump',
                found_at REAL,
                UNIQUE(url, username, password)
            );
            CREATE INDEX IF NOT EXISTS idx_creds_url ON credentials(url);

            -- v7.2 R2: Deduplicate card_data on card_number
            CREATE UNIQUE INDEX IF NOT EXISTS idx_card_number_unique
                ON card_data(card_number) WHERE card_number IS NOT NULL AND card_number != '';

            -- v9.6 D1: Dump metadata for webapp viewer
            CREATE TABLE IF NOT EXISTS dump_meta (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                domain TEXT NOT NULL,
                source TEXT DEFAULT 'auto_dump',
                total_rows INTEGER DEFAULT 0,
                tables_dumped TEXT DEFAULT '',
                num_cards INTEGER DEFAULT 0,
                num_creds INTEGER DEFAULT 0,
                num_keys INTEGER DEFAULT 0,
                num_secrets INTEGER DEFAULT 0,
                num_hashes INTEGER DEFAULT 0,
                num_emails INTEGER DEFAULT 0,
                num_combos INTEGER DEFAULT 0,
                files_json TEXT DEFAULT '{}',
                created_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_dump_meta_domain ON dump_meta(domain);
            CREATE INDEX IF NOT EXISTS idx_dump_meta_created ON dump_meta(created_at);
        """)
            conn.commit()
        logger.info(f"Database initialized at {self.db_path}")

    def close(self):
        with self._lock:
            if self._conn:
                self._conn.close()
                self._conn = None

    # ═══════════════ DUMP METADATA ═══════════════

    def save_dump_meta(self, url: str, domain: str, source: str,
                       total_rows: int, tables_dumped: list,
                       num_cards: int, num_creds: int, num_keys: int,
                       num_secrets: int, num_hashes: int, num_emails: int,
                       num_combos: int, files: dict):
        """Save metadata about a completed dump for webapp display.
        
        Automatically enforces the dump cap (MAX_DUMP_META=400) after insert.
        """
        import json as _json
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """INSERT INTO dump_meta
                   (url, domain, source, total_rows, tables_dumped,
                    num_cards, num_creds, num_keys, num_secrets,
                    num_hashes, num_emails, num_combos, files_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (url, domain, source, total_rows,
                 ','.join(tables_dumped) if tables_dumped else '',
                 num_cards, num_creds, num_keys, num_secrets,
                 num_hashes, num_emails, num_combos,
                 _json.dumps(files), now)
            )
            conn.commit()
        # Enforce the 400-entry cap after each insert
        self.enforce_dump_cap()

    def get_dump_metas(self, limit: int = 100, offset: int = 0) -> list:
        """Return dump metadata rows ordered by most recent."""
        import json as _json
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                """SELECT id, url, domain, source, total_rows, tables_dumped,
                          num_cards, num_creds, num_keys, num_secrets,
                          num_hashes, num_emails, num_combos, files_json, created_at
                   FROM dump_meta ORDER BY created_at DESC LIMIT ? OFFSET ?""",
                (limit, offset)
            ).fetchall()
        result = []
        for r in rows:
            try:
                files = _json.loads(r[13]) if r[13] else {}
            except Exception:
                files = {}
            result.append({
                'id': r[0], 'url': r[1], 'domain': r[2], 'source': r[3],
                'total_rows': r[4],
                'tables_dumped': r[5].split(',') if r[5] else [],
                'num_cards': r[6], 'num_creds': r[7], 'num_keys': r[8],
                'num_secrets': r[9], 'num_hashes': r[10], 'num_emails': r[11],
                'num_combos': r[12], 'files': files, 'created_at': r[14],
            })
        return result

    def get_dump_meta_count(self) -> int:
        """Return total number of dump meta entries."""
        with self._lock:
            conn = self._get_conn()
            return conn.execute("SELECT COUNT(*) FROM dump_meta").fetchone()[0]

    # ── Dump Cap & Pruning ──

    MAX_DUMP_META: int = 400  # Maximum dump entries to retain

    def enforce_dump_cap(self, max_entries: int = None) -> int:
        """Enforce a cap on dump_meta entries, deleting oldest beyond the limit.

        Args:
            max_entries: Max entries to keep (default: MAX_DUMP_META = 400).

        Returns:
            Number of entries deleted.
        """
        cap = max_entries or self.MAX_DUMP_META
        with self._lock:
            conn = self._get_conn()
            total = conn.execute("SELECT COUNT(*) FROM dump_meta").fetchone()[0]
            if total <= cap:
                return 0
            excess = total - cap
            # Delete the oldest entries (lowest created_at)
            conn.execute(
                """DELETE FROM dump_meta WHERE id IN (
                       SELECT id FROM dump_meta ORDER BY created_at ASC LIMIT ?
                   )""",
                (excess,),
            )
            conn.commit()
            logger.info(f"Dump cap enforced: deleted {excess} oldest dump_meta entries (cap={cap})")
            return excess

    def clear_dump_pool(self) -> int:
        """Delete ALL dump_meta entries (clear the dump pool).

        Returns:
            Number of entries deleted.
        """
        with self._lock:
            conn = self._get_conn()
            count = conn.execute("SELECT COUNT(*) FROM dump_meta").fetchone()[0]
            conn.execute("DELETE FROM dump_meta")
            conn.commit()
            logger.info(f"Dump pool cleared: {count} entries deleted")
            return count

    def prune_dump_meta(self, max_age_hours: int = 168) -> int:
        """Prune dump_meta entries older than max_age_hours (default 7 days).

        Returns:
            Number of entries pruned.
        """
        cutoff = time.time() - (max_age_hours * 3600)
        with self._lock:
            conn = self._get_conn()
            before = conn.execute("SELECT COUNT(*) FROM dump_meta").fetchone()[0]
            conn.execute("DELETE FROM dump_meta WHERE created_at < ?", (cutoff,))
            conn.commit()
            after = conn.execute("SELECT COUNT(*) FROM dump_meta").fetchone()[0]
            removed = before - after
            if removed:
                logger.info(f"Pruned {removed} stale dump_meta entries (>{max_age_hours}h old), {after} remaining")
            return removed

    # ═══════════════ USER REGISTRATION ═══════════════

    def register_user(self, user_id: int, username: str = None,
                      first_name: str = None) -> bool:
        """Register a user (pending activation). Returns True if newly registered."""
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """INSERT INTO registered_users
                       (user_id, username, first_name, activated, role, registered_at)
                       VALUES (?, ?, ?, 0, 'user', ?)""",
                    (user_id, username, first_name, now),
                )
                conn.commit()
                return True
            except Exception:
                # Already exists
                return False

    def activate_user(self, user_id: int, activated_by: int) -> bool:
        """Activate a registered user. Returns True if updated."""
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            cur = conn.execute(
                """UPDATE registered_users
                   SET activated = 1, activated_at = ?, activated_by = ?
                   WHERE user_id = ?""",
                (now, activated_by, user_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def deactivate_user(self, user_id: int) -> bool:
        """Deactivate a user. Returns True if updated."""
        with self._lock:
            conn = self._get_conn()
            cur = conn.execute(
                "UPDATE registered_users SET activated = 0 WHERE user_id = ?",
                (user_id,),
            )
            conn.commit()
            return cur.rowcount > 0

    def is_user_activated(self, user_id: int) -> bool:
        """Check if a user is activated."""
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT activated FROM registered_users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            return bool(row and row["activated"])

    def get_registered_users(self) -> list:
        """Get all registered users."""
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                """SELECT user_id, username, first_name, activated, role,
                          registered_at, activated_at
                   FROM registered_users ORDER BY registered_at"""
            ).fetchall()
            return [dict(r) for r in rows]

    def set_user_role(self, user_id: int, role: str) -> bool:
        """Set user role (owner/admin/user)."""
        with self._lock:
            conn = self._get_conn()
            cur = conn.execute(
                "UPDATE registered_users SET role = ? WHERE user_id = ?",
                (role, user_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def ensure_owner(self, owner_id: int):
        """Ensure the owner is registered and activated."""
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """INSERT INTO registered_users
                   (user_id, username, first_name, activated, role, registered_at, activated_at)
                   VALUES (?, 'owner', 'Owner', 1, 'owner', ?, ?)
                   ON CONFLICT(user_id) DO UPDATE SET activated = 1, role = 'owner'""",
                (owner_id, now, now),
            )
            conn.commit()

    # ═══════════════ PAYMENT SITE DISCOVERY ═══════════════

    def save_payment_site(self, domain: str, url: str, gateway: str, method: str,
                          confidence: float, has_params: bool, html_matches: list = None):
        """Save or update a discovered payment site."""
        now = time.time()
        matches_json = json.dumps(html_matches or [])
        with self._lock:
            conn = self._get_conn()
            conn.execute("""
                INSERT INTO payment_sites
                    (domain, url, gateway, method, confidence, has_params, html_matches, discovered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    confidence = MAX(confidence, excluded.confidence),
                    has_params = MAX(has_params, excluded.has_params),
                    url = CASE WHEN excluded.confidence > confidence THEN excluded.url ELSE url END,
                    gateway = CASE WHEN excluded.confidence > confidence THEN excluded.gateway ELSE gateway END
            """, (domain, url, gateway, method, confidence, int(has_params), matches_json, now))
            conn.commit()

    def get_payment_sites(self, active_only: bool = True, min_confidence: float = 0.0,
                          gateway: str = None, limit: int = 5000) -> list:
        """Get discovered payment sites. Returns list of dicts."""
        with self._lock:
            conn = self._get_conn()
            sql = "SELECT * FROM payment_sites WHERE 1=1"
            params = []
            if active_only:
                sql += " AND active = 1"
            if min_confidence > 0:
                sql += " AND confidence >= ?"
                params.append(min_confidence)
            if gateway:
                sql += " AND gateway = ?"
                params.append(gateway)
            sql += " ORDER BY confidence DESC, has_params DESC LIMIT ?"
            params.append(limit)
            cur = conn.execute(sql, params)
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def get_payment_site_domains(self) -> set:
        """Get set of all known payment site domains (for fast lookup)."""
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute("SELECT domain FROM payment_sites WHERE active = 1").fetchall()
            return {r[0] for r in rows}

    # Hardened domains that waste scan cycles (WAFs, enterprise security)
    _HARDENED_DOMAINS = {
        'walmart.com', 'amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr',
        'amazon.it', 'amazon.es', 'amazon.ca', 'amazon.com.au', 'amazon.co.jp',
        'target.com', 'ebay.com', 'ebay.co.uk', 'ebay.de', 'paypal.com',
        'google.com', 'google.de', 'google.fr', 'google.co.uk', 'google.it',
        'facebook.com', 'apple.com', 'microsoft.com', 'netflix.com',
        'yahoo.com', 'wikipedia.org', 'reddit.com', 'stackoverflow.com',
        'github.com', 'youtube.com', 'twitter.com', 'x.com', 'instagram.com',
        'linkedin.com', 'tiktok.com', 'pinterest.com', 'cloudflare.com',
        'akamai.com', 'tripadvisor.com', 'booking.com', 'airbnb.com',
        'uber.com', 'shopify.com', 'myshopify.com', 'squarespace.com',
        'wix.com', 'godaddy.com', 'salesforce.com', 'oracle.com',
        'adobe.com', 'ibm.com', 'cisco.com', 'dell.com', 'hp.com',
        'samsung.com', 'nike.com', 'adidas.com', 'zara.com', 'hm.com',
        'bestbuy.com', 'costco.com', 'homedepot.com', 'lowes.com',
        'macys.com', 'nordstrom.com', 'sephora.com', 'ulta.com',
        'elle.com', 'vogue.com', 'nytimes.com', 'bbc.com', 'bbc.co.uk',
        'cnn.com', 'reuters.com', 'bloomberg.com', 'forbes.com',
        'chegg.com', 'coursera.org', 'udemy.com', 'spotify.com',
        'twitch.tv', 'discord.com', 'whatsapp.com', 'telegram.org',
        'zoom.us', 'slack.com', 'dropbox.com', 'box.com',
        'stripe.com', 'braintreepayments.com', 'adyen.com',
        'klarna.com', 'afterpay.com', 'affirm.com', 'sezzle.com',
        'aliexpress.com', 'alibaba.com', 'wish.com', 'etsy.com',
        'wayfair.com', 'overstock.com', 'newegg.com', 'bhphotovideo.com',
        'ikea.com', 'uniqlo.com', 'asos.com', 'aboutyou.de', 'aboutyou.ro',
        'zalando.com', 'zalando.de', 'zalando.fr', 'otto.de',
        'cdiscount.com', 'fnac.com', 'darty.com', 'mediamarkt.de',
        'saturn.de', 'bol.com', 'coolblue.nl', 'allegro.pl',
        'mercadolibre.com', 'mercadolivre.com.br', 'flipkart.com',
        'rakuten.co.jp', 'rakuten.com', 'jd.com', 'pinduoduo.com',
        'lazada.com', 'shopee.com', 'coupang.com', 'gmarket.co.kr',
        'dhl.com', 'fedex.com', 'ups.com', 'usps.com',
        # Government / educational / non-commerce
        'gov.uk', 'gouv.fr', 'service-public.gouv.fr', 'gov.au',
        'edu', 'ac.uk', 'uni-', 'university',
        # CDN / infrastructure
        'unpkg.com', 'jsdelivr.net', 'cdnjs.com', 'amazonaws.com',
        'azurewebsites.net', 'herokuapp.com', 'vercel.app', 'netlify.app',
        'bitbucket.io', 'gitlab.io', 'github.io',
    }

    def _is_hardened_domain(self, domain: str) -> bool:
        """Check if a domain belongs to a hardened/major platform."""
        domain_lower = domain.lower().rstrip('.')
        # Remove port if present
        if ':' in domain_lower:
            domain_lower = domain_lower.split(':')[0]
        for hd in self._HARDENED_DOMAINS:
            if domain_lower == hd or domain_lower.endswith('.' + hd):
                return True
        return False

    def get_unscanned_payment_sites(self, max_age_hours: int = 48, limit: int = 1000) -> list:
        """Get payment sites prioritised for soft-target scanning.

        Priority scoring (higher = scanned first):
          +50  URL contains .php or .asp (custom backend, likely vulnerable)
          +30  has_params = 1 (existing query parameters)
          +20  gateway in (PrestaShop, OpenCart, Magento, WooCommerce, Ecommerce, BigCommerce)
          +10  URL contains typical injectable params (?id=, ?pid=, ?cat=, etc.)
          + confidence * 10  (existing confidence score)
        Hard-skip: domains in _HARDENED_DOMAINS blacklist.
        """
        cutoff = time.time() - (max_age_hours * 3600)
        with self._lock:
            conn = self._get_conn()
            cur = conn.execute("""
                SELECT *,
                    (CASE WHEN url LIKE '%.php%' OR url LIKE '%.asp%' THEN 50 ELSE 0 END)
                  + (CASE WHEN has_params = 1 THEN 30 ELSE 0 END)
                  + (CASE WHEN gateway IN ('PrestaShop','OpenCart','Magento','WooCommerce','Ecommerce','BigCommerce') THEN 20 ELSE 0 END)
                  + (CASE WHEN url LIKE '%?id=%' OR url LIKE '%&id=%' OR url LIKE '%?pid=%'
                         OR url LIKE '%?product_id=%' OR url LIKE '%?item=%' OR url LIKE '%?cat=%'
                         OR url LIKE '%?category_id=%' OR url LIKE '%?order_id=%' THEN 10 ELSE 0 END)
                  + CAST(confidence * 10 AS INTEGER)
                  AS target_score
                FROM payment_sites
                WHERE active = 1 AND (last_scanned IS NULL OR last_scanned < ?)
                ORDER BY target_score DESC, confidence DESC, has_params DESC
                LIMIT ?
            """, (cutoff, limit * 3))  # Fetch 3x to have room after blacklist filter
            cols = [d[0] for d in cur.description]
            rows = [dict(zip(cols, row)) for row in cur.fetchall()]

        # Filter out hardened domains in Python (more flexible than SQL LIKE chains)
        filtered = [r for r in rows if not self._is_hardened_domain(r['domain'])]
        return filtered[:limit]

    def mark_payment_site_scanned(self, domain: str, sqli_found: bool = False,
                                   cards_found: bool = False):
        """Update scan timestamp and findings for a payment site."""
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.execute("""
                UPDATE payment_sites SET
                    last_scanned = ?,
                    scan_count = scan_count + 1,
                    sqli_found = sqli_found + ?,
                    cards_found = cards_found + ?
                WHERE domain = ?
            """, (now, int(sqli_found), int(cards_found), domain))
            conn.commit()

    def get_payment_stats(self) -> dict:
        """Get aggregate stats about payment sites."""
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("""
                SELECT
                    COUNT(*) as total,
                    SUM(CASE WHEN active = 1 THEN 1 ELSE 0 END) as active,
                    SUM(CASE WHEN has_params = 1 THEN 1 ELSE 0 END) as injectable,
                    SUM(sqli_found) as total_sqli,
                    SUM(cards_found) as total_cards,
                    SUM(scan_count) as total_scans,
                    AVG(confidence) as avg_confidence
                FROM payment_sites
            """).fetchone()
            gw_rows = conn.execute("""
                SELECT gateway, COUNT(*) as cnt FROM payment_sites
                WHERE active = 1
                GROUP BY gateway ORDER BY cnt DESC
            """).fetchall()
            return {
                "total": row[0] or 0,
                "active": row[1] or 0,
                "injectable": row[2] or 0,
                "total_sqli": row[3] or 0,
                "total_cards": row[4] or 0,
                "total_scans": row[5] or 0,
                "avg_confidence": round(row[6] or 0, 2),
                "gateways": {r[0]: r[1] for r in gw_rows},
            }

    def payment_site_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            return conn.execute("SELECT COUNT(*) FROM payment_sites WHERE active = 1").fetchone()[0]

    # ═══════════════ PAYMENT DORK SCORES ═══════════════

    def save_payment_dork_scores(self, scores_data: dict):
        """Save payment dork effectiveness scores."""
        with self._lock:
            conn = self._get_conn()
            conn.execute("""
                INSERT INTO payment_dork_scores (id, scores_json, updated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET scores_json = ?, updated_at = ?
            """, (json.dumps(scores_data), time.time(),
                  json.dumps(scores_data), time.time()))
            conn.commit()

    def get_payment_dork_scores(self) -> Optional[dict]:
        """Get saved payment dork scores."""
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT scores_json FROM payment_dork_scores WHERE id = 1").fetchone()
            if row and row[0]:
                try:
                    return json.loads(row[0])
                except Exception as e:
                    logger.debug(f"parsing JSON checkpoint: {e}")
        return None

    # ═══════════════ PAYMENT CHECKPOINT ═══════════════

    def save_payment_checkpoint(self, cycle: int, phase: str, index: int,
                                total: int, dork_scores: str = ""):
        """Save payment discovery checkpoint for resume."""
        with self._lock:
            conn = self._get_conn()
            conn.execute("""
                INSERT INTO payment_checkpoint (id, cycle, phase, idx, total, dork_scores, updated_at)
                VALUES (1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    cycle = ?, phase = ?, idx = ?, total = ?, dork_scores = ?, updated_at = ?
            """, (cycle, phase, index, total, dork_scores, time.time(),
                  cycle, phase, index, total, dork_scores, time.time()))
            conn.commit()

    def get_payment_checkpoint(self) -> Optional[Dict]:
        """Get last payment discovery checkpoint."""
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT * FROM payment_checkpoint WHERE id = 1").fetchone()
            if row:
                return dict(row)
        return None

    def clear_payment_checkpoint(self):
        """Clear payment checkpoint."""
        with self._lock:
            conn = self._get_conn()
            conn.execute("DELETE FROM payment_checkpoint WHERE id = 1")
            conn.commit()

    # ═══════════════ DOMAIN TRACKING ═══════════════

    def add_seen_domain(self, domain: str):
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO seen_domains (domain, first_seen, last_seen, scan_count) 
                VALUES (?, ?, ?, 1)
                ON CONFLICT(domain) DO UPDATE SET 
                    last_seen = ?, scan_count = scan_count + 1
            """,
                (domain, now, now, now),
            )
            conn.commit()

    def is_domain_seen(self, domain: str) -> bool:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT 1 FROM seen_domains WHERE domain = ?", (domain,)
            ).fetchone()
            return row is not None

    def is_domain_on_cooldown(self, domain: str, cooldown_hours: int = 24) -> bool:
        """Check if domain was scanned within the cooldown period.

        Returns True if domain should be skipped (still on cooldown).
        Returns False if domain can be revisited (cooldown expired or never seen).
        If cooldown_hours == 0, acts as permanent block (old behavior).
        """
        if cooldown_hours == 0:
            return self.is_domain_seen(domain)
        with self._lock:
            conn = self._get_conn()
            cutoff = time.time() - (cooldown_hours * 3600)
            row = conn.execute(
                "SELECT last_seen FROM seen_domains WHERE domain = ? AND last_seen > ?",
                (domain, cutoff),
            ).fetchone()
            return row is not None

    def get_smart_domain_cooldown(self, domain: str,
                                   clean_hours: float = 1.0,
                                   error_hours: float = 6.0,
                                   finding_hours: float = 0.0) -> float:
        """v6.2: Get variable cooldown based on domain's scan history.

        - Domain has vulnerabilities → finding_hours (default 0 = immediate revisit)
        - Domain has errors/failures → error_hours (default 6h = back off)
        - Domain was clean → clean_hours (default 1h)
        - Domain never seen → 0 (process immediately)
        """
        with self._lock:
            conn = self._get_conn()
            # Check if domain has any vulnerabilities
            # vulnerable_urls has no 'domain' col — match via url LIKE '%domain%'
            vuln_row = conn.execute(
                "SELECT 1 FROM vulnerable_urls WHERE url LIKE ? LIMIT 1",
                (f"%{domain}%",),
            ).fetchone()
            if vuln_row:
                return finding_hours

            # Check if domain has failures (circuit breaker)
            # Column is 'failures', not 'fail_count'
            fail_row = conn.execute(
                "SELECT failures FROM circuit_breaker WHERE domain = ? LIMIT 1",
                (domain,),
            ).fetchone()
            if fail_row and fail_row[0] >= 3:
                return error_hours

            # Check if domain was seen at all
            seen_row = conn.execute(
                "SELECT 1 FROM seen_domains WHERE domain = ? LIMIT 1",
                (domain,),
            ).fetchone()
            if seen_row:
                return clean_hours

            return 0  # Never seen → process immediately

    def add_processed_url(self, url: str, domain: str):
        """Record a URL as processed (permanent URL-level dedup)."""
        url_hash = hashlib.sha256(url.encode(errors="ignore")).hexdigest()
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT OR IGNORE INTO processed_urls (url_hash, url, domain, processed_at)
                VALUES (?, ?, ?, ?)
            """,
                (url_hash, url[:2000], domain, now),
            )
            conn.commit()

    def is_url_processed(self, url: str) -> bool:
        """Check if this exact URL has been processed before."""
        url_hash = hashlib.sha256(url.encode(errors="ignore")).hexdigest()
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT 1 FROM processed_urls WHERE url_hash = ?", (url_hash,)
            ).fetchone()
            return row is not None

    def get_processed_url_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) as cnt FROM processed_urls").fetchone()
            return row["cnt"]

    def cleanup_old_processed_urls(self, max_age_days: int = 30):
        """Remove processed URL entries older than max_age_days to keep DB lean."""
        cutoff = time.time() - (max_age_days * 86400)
        with self._lock:
            conn = self._get_conn()
            conn.execute("DELETE FROM processed_urls WHERE processed_at < ?", (cutoff,))
            conn.commit()

    # ═══════════════ FAILED URL TRACKING (retry logic) ═══════════════

    def record_url_failure(self, url: str, domain: str, error: str = ""):
        """Record a URL processing failure. Increments fail_count on each call."""
        url_hash = hashlib.sha256(url.encode(errors="ignore")).hexdigest()
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """
                    INSERT INTO failed_urls (url_hash, url, domain, fail_count, last_error, first_failed, last_failed)
                    VALUES (?, ?, ?, 1, ?, ?, ?)
                    ON CONFLICT(url_hash) DO UPDATE SET
                        fail_count = fail_count + 1,
                        last_error = ?,
                        last_failed = ?
                """,
                    (url_hash, url[:2000], domain, error, now, now, error, now),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB record_url_failure error: {e}")

    def get_url_fail_count(self, url: str) -> int:
        """Return the number of times this URL has failed processing."""
        url_hash = hashlib.sha256(url.encode(errors="ignore")).hexdigest()
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT fail_count FROM failed_urls WHERE url_hash = ?", (url_hash,)
            ).fetchone()
            return row["fail_count"] if row else 0

    def clear_url_failure(self, url: str):
        """Remove failure record for a URL (called on successful processing)."""
        url_hash = hashlib.sha256(url.encode(errors="ignore")).hexdigest()
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("DELETE FROM failed_urls WHERE url_hash = ?", (url_hash,))
                conn.commit()
            except Exception as e:
                logger.debug(f"DB clear_url_failure error: {e}")

    def get_seen_domains(self) -> set:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute("SELECT domain FROM seen_domains").fetchall()
            return {r["domain"] for r in rows}

    def get_seen_domain_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) as cnt FROM seen_domains").fetchone()
            return row["cnt"]

    def prune_seen_domains(self, max_age_hours: int) -> int:
        """Remove seen_domains older than max_age_hours. Returns number removed."""
        if max_age_hours <= 0:
            return 0
        cutoff = time.time() - (max_age_hours * 3600)
        with self._lock:
            conn = self._get_conn()
            before = conn.execute("SELECT COUNT(*) FROM seen_domains").fetchone()[0]
            conn.execute("DELETE FROM seen_domains WHERE last_seen < ?", (cutoff,))
            conn.commit()
            after = conn.execute("SELECT COUNT(*) FROM seen_domains").fetchone()[0]
            removed = before - after
            if removed > 0:
                logger.info(f"Pruned {removed} stale seen_domains (>{max_age_hours}h old), {after} remaining")
            return removed

    def prune_failed_urls(self, max_age_hours: int) -> int:
        """Remove failed_urls records older than max_age_hours. Returns number removed."""
        if max_age_hours <= 0:
            return 0
        cutoff = time.time() - (max_age_hours * 3600)
        with self._lock:
            conn = self._get_conn()
            before = conn.execute("SELECT COUNT(*) FROM failed_urls").fetchone()[0]
            conn.execute("DELETE FROM failed_urls WHERE last_failed < ?", (cutoff,))
            conn.commit()
            after = conn.execute("SELECT COUNT(*) FROM failed_urls").fetchone()[0]
            removed = before - after
            if removed > 0:
                logger.info(f"Pruned {removed} stale failed_urls (>{max_age_hours}h old), {after} remaining")
            return removed

    # ═══════════════ VULNERABLE URLS ═══════════════

    def add_vulnerable_url(self, vuln: Dict):
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO vulnerable_urls 
                    (url, parameter, injection_type, dbms, technique, confidence,
                     injection_point, db_version, current_db, current_user,
                     column_count, payload_used, found_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        vuln.get("url", ""),
                        vuln.get("param", ""),
                        vuln.get("type", ""),
                        vuln.get("dbms", ""),
                        vuln.get("technique", ""),
                        vuln.get("confidence", 0),
                        vuln.get("injection_point", "url"),
                        vuln.get("db_version", ""),
                        vuln.get("current_db", ""),
                        vuln.get("current_user", ""),
                        vuln.get("column_count", 0),
                        vuln.get("payload_used", ""),
                        time.time(),
                    ),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert vuln error: {e}")

    def get_vulnerable_urls(self, limit: int = 100) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT * FROM vulnerable_urls ORDER BY found_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_vuln_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) as cnt FROM vulnerable_urls").fetchone()
            return row["cnt"]

    # ═══════════════ GATEWAY KEYS ═══════════════

    def add_gateway_key(
        self,
        url: str,
        key_type: str,
        key_value: str,
        source: str = "",
        confidence: float = 0.0,
    ):
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """INSERT OR IGNORE INTO gateway_keys 
                    (url, key_type, key_value, source, confidence, found_at)
                    VALUES (?, ?, ?, ?, ?, ?)""",
                    (url, key_type, key_value, source, confidence, time.time()),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert gateway error: {e}")

    def get_gateway_keys(self, limit: int = 100) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT * FROM gateway_keys ORDER BY found_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_gateway_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) as cnt FROM gateway_keys").fetchone()
            return row["cnt"]

    def delete_gateway_key_by_value(self, key_value: str) -> int:
        """Delete all gateway_keys rows matching key_value. Returns deleted count."""
        with self._lock:
            conn = self._get_conn()
            cur = conn.execute("DELETE FROM gateway_keys WHERE key_value = ?", (key_value,))
            conn.commit()
            return cur.rowcount

    def delete_gateway_key_by_id(self, key_id: int) -> bool:
        """Delete a gateway_keys row by id. Returns True if deleted."""
        with self._lock:
            conn = self._get_conn()
            cur = conn.execute("DELETE FROM gateway_keys WHERE id = ?", (key_id,))
            conn.commit()
            return cur.rowcount > 0

    # ═══════════════ SECRETS ═══════════════

    def add_secret(
        self,
        url: str,
        secret_type: str,
        key_name: str,
        value: str,
        category: str = "",
        confidence: float = 0.0,
    ):
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                """
                INSERT OR IGNORE INTO found_secrets 
                (url, secret_type, key_name, value, category, confidence, found_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (url, secret_type, key_name, value, category, confidence, time.time()),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert secret error: {e}")

    def get_secrets(self, limit: int = 100) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT * FROM found_secrets ORDER BY found_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_secret_by_id(self, secret_id: int) -> bool:
        """Delete a found_secrets row by id. Returns True if deleted."""
        with self._lock:
            conn = self._get_conn()
            cur = conn.execute("DELETE FROM found_secrets WHERE id = ?", (secret_id,))
            conn.commit()
            return cur.rowcount > 0

    def delete_secret_by_value(self, value: str) -> int:
        """Delete all found_secrets rows matching value. Returns deleted count."""
        with self._lock:
            conn = self._get_conn()
            cur = conn.execute("DELETE FROM found_secrets WHERE value = ?", (value,))
            conn.commit()
            return cur.rowcount

    def get_secret_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) as cnt FROM found_secrets").fetchone()
            return row["cnt"]

    # ═══════════════ CARD DATA ═══════════════

    def add_card_data(self, url: str, card: Dict):
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                """
                INSERT OR IGNORE INTO card_data 
                (url, card_number, expiry, cvv, cardholder, source, found_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    url,
                    card.get("card_number", ""),
                    card.get("expiry", ""),
                    card.get("cvv", ""),
                    card.get("cardholder", ""),
                    card.get("source", ""),
                    time.time(),
                ),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert card error: {e}")

    def get_card_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) as cnt FROM card_data").fetchone()
            return row["cnt"]

    # ═══════════════ CREDENTIALS (v7.2 R6) ═══════════════

    def add_credential(self, url: str, cred: Dict):
        """Persist a credential combo (email/user + password/hash)."""
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """INSERT OR IGNORE INTO credentials
                       (url, username, password, email, hash_value, hash_type,
                        source_table, source, found_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        url,
                        cred.get("username", "") or cred.get("user", ""),
                        cred.get("password", "") or cred.get("pass", ""),
                        cred.get("email", ""),
                        cred.get("hash", "") or cred.get("hash_value", ""),
                        cred.get("hash_type", ""),
                        cred.get("source_table", ""),
                        cred.get("source", "auto_dump"),
                        time.time(),
                    ),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert credential error: {e}")

    def get_credential_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) as cnt FROM credentials").fetchone()
            return row["cnt"]

    def get_credentials(self, limit: int = 100, offset: int = 0) -> List[Dict]:
        """Retrieve stored credentials."""
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT url, username, password, email, hash_value, hash_type, "
                "source_table, found_at FROM credentials ORDER BY found_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            return [dict(r) for r in rows]

    # ═══════════════ DORK SCORES ═══════════════

    def update_dork_score(self, dork: str, url_count: int,
                          vulns: int = 0, cards: int = 0,
                          secrets: int = 0, creds: int = 0):
        """v5.0: Outcome-based dork scoring — tracks vulns, cards, secrets, creds."""
        with self._lock:
            conn = self._get_conn()
            # Add new columns if they don't exist (migration for existing DBs)
            try:
                conn.execute("SELECT vulns_found FROM dork_scores LIMIT 1")
            except Exception:
                for col, default in [("vulns_found", 0), ("cards_found", 0),
                                     ("secrets_found", 0), ("creds_found", 0),
                                     ("last_hit", 0)]:
                    # SECURITY FIX: Validate column names against whitelist to prevent SQL injection
                    if col not in self.ALLOWED_COLUMNS:
                        logger.error(f"Invalid column name attempted: {col!r} — skipping migration")
                        continue
                    
                    try:
                        conn.execute(f"ALTER TABLE dork_scores ADD COLUMN {col} INTEGER DEFAULT {default}")
                    except Exception as _exc:
                        # Column likely already exists
                        logger.debug(f"Schema migration skipped (column exists?): {_exc}")
                        pass
                conn.commit()
            now = time.time()
            last_hit = now if (url_count > 0 or vulns > 0 or cards > 0) else 0
            conn.execute(
                """
                INSERT INTO dork_scores (dork, hits, uses, vulns_found, cards_found,
                                         secrets_found, creds_found, last_used, last_hit)
                VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(dork) DO UPDATE SET
                    hits = hits + ?,
                    uses = uses + 1,
                    vulns_found = vulns_found + ?,
                    cards_found = cards_found + ?,
                    secrets_found = secrets_found + ?,
                    creds_found = creds_found + ?,
                    last_used = ?,
                    last_hit = CASE WHEN ? > 0 THEN ? ELSE last_hit END
                """,
                (dork, url_count, vulns, cards, secrets, creds, now, last_hit,
                 url_count, vulns, cards, secrets, creds, now, last_hit, now),
            )
            conn.commit()

    def get_card_yielding_dorks(self, limit: int = 20) -> List[str]:
        """v7.1.1: Get dorks that have historically found card data.
        
        These are the most valuable dorks and should be replayed frequently.
        Ordered by cards_found DESC so the highest-yield dorks come first.
        """
        with self._lock:
            conn = self._get_conn()
            try:
                rows = conn.execute(
                    """SELECT dork FROM dork_scores
                       WHERE cards_found > 0
                       ORDER BY cards_found DESC, last_hit DESC
                       LIMIT ?""",
                    (limit,),
                ).fetchall()
                return [r["dork"] for r in rows]
            except Exception:
                return []

    def get_top_dorks(self, limit: int = 50) -> List[Tuple[str, float]]:
        """v5.0: Weighted dork scoring with outcome multipliers and time decay.
        
        Score decay: dorks with uses >= 20 and zero outcomes get a penalty
        proportional to (uses - 20) * -0.5, pushing dead dorks down the list.
        """
        with self._lock:
            conn = self._get_conn()
            # Check if new columns exist
            has_outcomes = True
            try:
                conn.execute("SELECT vulns_found FROM dork_scores LIMIT 1")
            except Exception:
                has_outcomes = False
            
            if has_outcomes:
                rows = conn.execute(
                """
                SELECT dork,
                    (CAST(hits AS REAL) / CASE WHEN uses = 0 THEN 1 ELSE uses END)
                    + (vulns_found * 10.0)
                    + (cards_found * 50.0)
                    + (secrets_found * 5.0)
                    + (creds_found * 8.0)
                    - CASE
                        WHEN uses >= 20
                             AND (vulns_found + cards_found + secrets_found + creds_found) = 0
                        THEN (uses - 20) * 0.5
                        ELSE 0
                      END
                    AS score
                FROM dork_scores
                WHERE uses > 0
                ORDER BY score DESC LIMIT ?
            """,
                (limit,),
            ).fetchall()
            else:
                rows = conn.execute(
                """
                SELECT dork, CAST(hits AS REAL) / CASE WHEN uses = 0 THEN 1 ELSE uses END as score
                FROM dork_scores ORDER BY score DESC LIMIT ?
            """,
                (limit,),
            ).fetchall()
        return [(r["dork"], r["score"]) for r in rows]

    def get_dork_stats(self) -> dict:
        """Get aggregate dork scoring statistics."""
        with self._lock:
            conn = self._get_conn()
            try:
                row = conn.execute("""
                    SELECT COUNT(*) as total,
                           SUM(hits) as total_hits,
                           SUM(uses) as total_uses,
                           SUM(COALESCE(vulns_found, 0)) as total_vulns,
                           SUM(COALESCE(cards_found, 0)) as total_cards,
                           SUM(COALESCE(secrets_found, 0)) as total_secrets
                    FROM dork_scores
                """).fetchone()
                return dict(row) if row else {}
            except Exception:
                return {}

    def get_all_dork_data(self, limit: int = 500) -> List[Dict]:
        """v7.0 Step 6: Export dork rows for DorkScorer warm-start.

        Returns list of dicts with keys: dork, hits, uses, vulns_found,
        cards_found, secrets_found, creds_found.
        """
        with self._lock:
            conn = self._get_conn()
            has_outcomes = True
            try:
                conn.execute("SELECT vulns_found FROM dork_scores LIMIT 1")
            except Exception:
                has_outcomes = False

            if has_outcomes:
                rows = conn.execute(
                    """SELECT dork, hits, uses, vulns_found, cards_found,
                              secrets_found, creds_found
                       FROM dork_scores
                       WHERE uses > 0
                       ORDER BY uses DESC
                       LIMIT ?""",
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT dork, hits, uses,
                              0 AS vulns_found, 0 AS cards_found,
                              0 AS secrets_found, 0 AS creds_found
                       FROM dork_scores
                       WHERE uses > 0
                       ORDER BY uses DESC
                       LIMIT ?""",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    # ═══════════════ ENGINE HEALTH ═══════════════

    def update_engine_health(self, engine: str, success: bool):
        with self._lock:
            conn = self._get_conn()
            if success:
                conn.execute(
                    """INSERT INTO engine_health (engine, successes, failures, consecutive_failures, last_used)
                    VALUES (?, 1, 0, 0, ?)
                    ON CONFLICT(engine) DO UPDATE SET
                        successes = successes + 1, consecutive_failures = 0, last_used = ?""",
                    (engine, time.time(), time.time()),
                )
            else:
                conn.execute(
                    """INSERT INTO engine_health (engine, successes, failures, consecutive_failures, last_used)
                    VALUES (?, 0, 1, 1, ?)
                    ON CONFLICT(engine) DO UPDATE SET
                        failures = failures + 1, 
                        consecutive_failures = consecutive_failures + 1,
                        cooldown_until = CASE 
                            WHEN consecutive_failures + 1 >= 3 THEN ? 
                            ELSE cooldown_until 
                        END,
                        last_used = ?""",
                    (engine, time.time(), time.time() + 300, time.time()),
                )
            conn.commit()

    def get_engine_stats(self) -> Dict:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute("SELECT * FROM engine_health").fetchall()
            return {r["engine"]: dict(r) for r in rows}

    # ═══════════════ CIRCUIT BREAKER ═══════════════

    def record_domain_failure(self, domain: str, block_seconds: int = 1800,
                              failure_threshold: int = 3):
        """Record a domain failure and optionally block after threshold.

        Args:
            domain: The domain that failed.
            block_seconds: How long to block after threshold (default 30 min).
                           Use 86400 for WAF domains (24h).
            failure_threshold: Number of failures before blocking (default 3).
        """
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO circuit_breaker (domain, failures, last_failure, blocked_until)
                VALUES (?, 1, ?, 0)
                ON CONFLICT(domain) DO UPDATE SET
                    failures = failures + 1,
                    last_failure = ?,
                    blocked_until = CASE 
                        WHEN failures + 1 >= ? THEN ?
                        ELSE blocked_until
                    END
                """,
                (domain, now, now, failure_threshold, now + block_seconds),
            )
            conn.commit()

    def reset_domain_failure(self, domain: str):
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                "UPDATE circuit_breaker SET failures = 0, blocked_until = 0 WHERE domain = ?",
                (domain,),
            )
            conn.commit()

    def is_domain_blocked(self, domain: str) -> bool:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT blocked_until FROM circuit_breaker WHERE domain = ?", (domain,)
            ).fetchone()
            if row and row["blocked_until"] > time.time():
                return True
            return False

    def get_circuit_blocked_domains(self) -> List[str]:
        """Get domains blocked by the circuit breaker (temporary time-based blocks)."""
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT domain FROM circuit_breaker WHERE blocked_until > ?", (now,)
            ).fetchall()
            return [r["domain"] for r in rows]

    # ═══════════════ CONTENT HASH DEDUPLICATION ═══════════════

    def is_content_seen(self, content: str) -> bool:
        h = hashlib.sha256(content.encode(errors="ignore")).hexdigest()
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT 1 FROM content_hashes WHERE hash = ?", (h,)
            ).fetchone()
            return row is not None

    def add_content_hash(self, content: str, url: str):
        h = hashlib.sha256(content.encode(errors="ignore")).hexdigest()
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO content_hashes (hash, url, first_seen) VALUES (?, ?, ?)",
                    (h, url, time.time()),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB add_content_hash error: {e}")

    def get_content_hash_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) as cnt FROM content_hashes").fetchone()
            return row["cnt"]

    # ═══════════════ FINDING DEDUPLICATION ═══════════════

    def is_finding_duplicate(self, domain: str, finding_type: str, finding_key: str) -> bool:
        """Check if this exact finding (domain + type + key) was already reported.
        
        Args:
            domain: Target domain (e.g., example.com)
            finding_type: Category (sqli, xss, secret, card, dump, jwt, xxe, graphql, etc.)
            finding_key: Unique key within the type (e.g., param name, secret value hash, card BIN)
        
        Returns:
            True if duplicate, False if new finding.
        """
        h = hashlib.sha256(f"{domain}:{finding_type}:{finding_key}".encode()).hexdigest()
        with self._lock:
            conn = self._get_conn()
            try:
                row = conn.execute(
                    "SELECT 1 FROM finding_dedup WHERE finding_hash = ?", (h,)
                ).fetchone()
                return row is not None
            except Exception:
                # Table may not exist yet in old DBs
                return False

    def record_finding(self, domain: str, finding_type: str, finding_key: str,
                       source_url: str = "") -> bool:
        """Record a finding and return True if it's NEW (not duplicate).
        
        Usage pattern:
            if db.record_finding(domain, "sqli", param_name, url):
                # New finding — report it
            else:
                # Duplicate — skip reporting
        """
        h = hashlib.sha256(f"{domain}:{finding_type}:{finding_key}".encode()).hexdigest()
        with self._lock:
            conn = self._get_conn()
            try:
                # Migrate: add also_found_urls column if missing (old DBs)
                try:
                    conn.execute("SELECT also_found_urls FROM finding_dedup LIMIT 1")
                except Exception:
                    conn.execute("ALTER TABLE finding_dedup ADD COLUMN also_found_urls TEXT DEFAULT ''")
                # Check if exists
                existing = conn.execute(
                    "SELECT count, also_found_urls FROM finding_dedup WHERE finding_hash = ?", (h,)
                ).fetchone()
                if existing:
                    # Append URL to also_found_urls (newline-separated, max 20)
                    urls = (existing["also_found_urls"] or "").strip()
                    url_list = [u for u in urls.split("\n") if u] if urls else []
                    if source_url and source_url not in url_list and len(url_list) < 20:
                        url_list.append(source_url)
                    conn.execute(
                        "UPDATE finding_dedup SET count = count + 1, also_found_urls = ? WHERE finding_hash = ?",
                        ("\n".join(url_list), h,)
                    )
                    conn.commit()
                    return False  # Duplicate
                else:
                    conn.execute(
                        "INSERT INTO finding_dedup (finding_hash, domain, finding_type, finding_key, first_seen, also_found_urls) VALUES (?, ?, ?, ?, ?, ?)",
                        (h, domain, finding_type, finding_key, time.time(), source_url)
                    )
                    conn.commit()
                    return True  # New finding
            except Exception as e:
                logger.debug(f"Finding dedup error: {e}")
                return True  # On error, treat as new to avoid missing findings

    def get_finding_stats(self) -> dict:
        """Get finding dedup statistics."""
        with self._lock:
            conn = self._get_conn()
            try:
                rows = conn.execute("""
                    SELECT finding_type, COUNT(*) as unique_count, SUM(count) as total_count
                    FROM finding_dedup
                    GROUP BY finding_type
                    ORDER BY total_count DESC
                """).fetchall()
                return {r["finding_type"]: {"unique": r["unique_count"], "total": r["total_count"]} for r in rows}
            except Exception:
                return {}

    # ═══════════════ COOKIE STORAGE ═══════════════

    def add_cookie(self, url: str, name: str, value: str, cookie_type: str = ""):
        from urllib.parse import urlparse

        domain = urlparse(url).netloc
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """
                    INSERT INTO cookies (url, domain, cookie_name, cookie_value, cookie_type, found_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(domain, cookie_name) DO UPDATE SET
                        cookie_value = ?, found_at = ?
                """,
                    (
                        url,
                        domain,
                        name,
                        value,
                        cookie_type,
                        time.time(),
                        value,
                        time.time(),
                    ),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert cookie error: {e}")

    def add_b3_cookie(self, url: str, header_name: str, header_value: str):
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """
                    INSERT INTO b3_cookies (url, header_name, header_value, found_at)
                    VALUES (?, ?, ?, ?)
                """,
                    (url, header_name, header_value, time.time()),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert b3 error: {e}")

    def get_all_cookies(self, domain: str = None) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            if domain:
                rows = conn.execute(
                    "SELECT * FROM cookies WHERE domain = ? ORDER BY found_at DESC",
                    (domain,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM cookies ORDER BY found_at DESC LIMIT 500"
                ).fetchall()
            return [dict(r) for r in rows]

    def get_b3_cookies(self) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT * FROM b3_cookies ORDER BY found_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_session_cookies(self) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute("""
                SELECT * FROM cookies 
                WHERE cookie_type IN ('session', 'auth') 
                ORDER BY found_at DESC
            """).fetchall()
            return [dict(r) for r in rows]

    def get_gateway_cookies(self) -> List[Dict]:
        """Get cookies identified as payment gateway cookies."""
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute("""
                SELECT * FROM cookies 
                WHERE cookie_type LIKE 'gateway:%' 
                ORDER BY found_at DESC
            """).fetchall()
            return [dict(r) for r in rows]

    def get_commerce_cookies(self) -> List[Dict]:
        """Get cookies identified as commerce/checkout cookies."""
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute("""
                SELECT * FROM cookies 
                WHERE cookie_type = 'commerce' 
                ORDER BY found_at DESC
            """).fetchall()
            return [dict(r) for r in rows]

    def get_cookie_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT COUNT(*) as cnt FROM cookies").fetchone()
            return row["cnt"]

    # ═══════════════ SCAN HISTORY ═══════════════

    def add_scan_record(self, url: str, scan_type: str = "auto", findings: int = 0):
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO scan_history (url, scan_type, findings_count, scanned_at)
                VALUES (?, ?, ?, ?)
                """,
                (url, scan_type, findings, time.time()),
            )
            conn.commit()

    # ═══════════════ SOFT-404 FINGERPRINTING ═══════════════

    # NOTE: fingerprints stored per-instance, not class-level (M10 fix)
    def get_soft404_fingerprint(self, domain: str) -> Optional[str]:
        return self._soft404_fingerprints.get(domain)

    def set_soft404_fingerprint(self, domain: str, fingerprint: str):
        self._soft404_fingerprints[domain] = fingerprint

    # ═══════════════ MIGRATION FROM JSON FILES ═══════════════

    def import_from_json_files(
        self, seen_file: str = None, vuln_file: str = None, gateway_file: str = None
    ):
        """Import data from old JSON/text files into SQLite."""
        imported = 0

        if seen_file and os.path.exists(seen_file):
            with open(seen_file) as f:
                for line in f:
                    domain = line.strip()
                    if domain:
                        self.add_seen_domain(domain)
                        imported += 1

        if vuln_file and os.path.exists(vuln_file):
            try:
                with open(vuln_file) as f:
                    vulns = json.load(f)
                for v in vulns:
                    self.add_vulnerable_url(v)
                    imported += 1
            except Exception as e:
                logger.debug(f"importing vulnerabilities: {e}")

        if gateway_file and os.path.exists(gateway_file):
            try:
                with open(gateway_file) as f:
                    gateways = json.load(f)
                for g in gateways:
                    self.add_gateway_key(
                        g.get("url", ""),
                        g.get("type", ""),
                        g.get("value", ""),
                        g.get("source", ""),
                    )
                    imported += 1
            except Exception as e:
                logger.debug(f"importing gateway data: {e}")

        if imported > 0:
            logger.info(f"Imported {imported} records from JSON files")
        return imported

    # ═══════════════ PORT SCANS (v3.10) ═══════════════

    def add_port_scan(
        self,
        url: str,
        domain: str,
        ip: str,
        port: int,
        service: str = "",
        banner: str = "",
        version: str = "",
        risk: str = "",
        notes: str = "",
    ):
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """
                    INSERT INTO port_scans 
                    (url, domain, ip, port, service, banner, version, risk, notes, found_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        url,
                        domain,
                        ip,
                        port,
                        service,
                        banner,
                        version,
                        risk,
                        notes,
                        time.time(),
                    ),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert port scan error: {e}")

    def get_port_scans(self, domain: str = None, limit: int = 100) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            if domain:
                rows = conn.execute(
                    "SELECT * FROM port_scans WHERE domain = ? ORDER BY found_at DESC LIMIT ?",
                    (domain, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM port_scans ORDER BY found_at DESC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    # ═══════════════ OOB RESULTS (v3.11) ═══════════════

    def add_oob_result(self, result: Dict):
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO oob_results 
                    (url, parameter, dbms, channel, extraction, callbacks, payloads_sent, found_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        result.get("url", ""),
                        result.get("parameter", ""),
                        result.get("dbms", ""),
                        result.get("channel", ""),
                        json.dumps(result.get("extraction", {})),
                        result.get("callbacks", 0),
                        result.get("payloads_sent", 0),
                        time.time(),
                    ),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert OOB error: {e}")

    # ═══════════════ KEY VALIDATIONS (v3.13) ═══════════════

    def add_key_validation(self, validation: Dict):
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO key_validations
                    (key_type, key_hash, is_live, confidence, risk_level,
                     account_info, permissions, source_url, found_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        validation.get("key_type", ""),
                        validation.get("key_hash", ""),
                        1 if validation.get("is_live") else 0,
                        validation.get("confidence", 0),
                        validation.get("risk_level", ""),
                        validation.get("account_info", "{}"),
                        validation.get("permissions", "[]"),
                        validation.get("source_url", ""),
                        time.time(),
                    ),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB insert key validation error: {e}")

    def is_key_posted(self, key_hash: str) -> bool:
        """Return True if the key_hash exists in posted_keys."""
        with self._lock:
            conn = self._get_conn()
            row = conn.execute("SELECT 1 FROM posted_keys WHERE key_hash = ?", (key_hash,)).fetchone()
            return row is not None

    def add_posted_key(self, key_hash: str) -> bool:
        """Record that a key_hash has been posted. Returns True if inserted."""
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO posted_keys (key_hash, posted_at) VALUES (?, ?)",
                    (key_hash, time.time()),
                )
                conn.commit()
                return True
            except Exception as e:
                logger.debug(f"DB insert posted_key error: {e}")
                return False

    def get_live_keys(self, limit: int = 100) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT * FROM key_validations WHERE is_live = 1 ORDER BY found_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    # ═══════════════ STRIPE KEYS ═══════════════

    def add_stripe_key(
        self,
        domain: str,
        url: str,
        sk_live: str,
        pk_live: str = None,
        sk_test: str = None,
        pk_test: str = None,
    ):
        """Insert or update a Stripe key pair. Deduplicates on sk_live."""
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """
                    INSERT INTO stripe_keys (domain, url, sk_live, pk_live, sk_test, pk_test, found_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(sk_live) DO UPDATE SET
                        pk_live = COALESCE(excluded.pk_live, stripe_keys.pk_live),
                        sk_test = COALESCE(excluded.sk_test, stripe_keys.sk_test),
                        pk_test = COALESCE(excluded.pk_test, stripe_keys.pk_test)
                """,
                    (domain, url, sk_live, pk_live, sk_test, pk_test, time.time()),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB add_stripe_key error: {e}")

    def update_stripe_key_validation(self, sk_live: str, data: Dict):
        """Update a Stripe key row with validation results."""
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """UPDATE stripe_keys SET
                        is_validated = 1, is_live = ?, account_id = ?,
                        account_email = ?, business_name = ?, country = ?,
                        balance_json = ?, charges_count = ?, customers_count = ?,
                        products_count = ?, subscriptions_count = ?,
                        risk_level = ?, permissions = ?, validated_at = ?
                    WHERE sk_live = ?""",
                    (
                        1 if data.get("is_live") else 0,
                        data.get("account_id", ""),
                        data.get("account_email", ""),
                        data.get("business_name", ""),
                        data.get("country", ""),
                        data.get("balance_json", "{}"),
                        data.get("charges_count", 0),
                        data.get("customers_count", 0),
                        data.get("products_count", 0),
                        data.get("subscriptions_count", 0),
                        data.get("risk_level", ""),
                        data.get("permissions", "[]"),
                        time.time(),
                        sk_live,
                    ),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB update_stripe_key_validation error: {e}")

    def get_stripe_keys(self, limit: int = 500, live_only: bool = False) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            if live_only:
                rows = conn.execute(
                    "SELECT * FROM stripe_keys WHERE is_live = 1 ORDER BY validated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM stripe_keys ORDER BY found_at DESC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    def get_stripe_key_count(self, live_only: bool = False) -> int:
        with self._lock:
            conn = self._get_conn()
            if live_only:
                return conn.execute(
                    "SELECT COUNT(*) FROM stripe_keys WHERE is_live = 1"
                ).fetchone()[0]
            return conn.execute("SELECT COUNT(*) FROM stripe_keys").fetchone()[0]

    def get_stripe_key_by_domain(self, domain: str) -> Optional[Dict]:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT * FROM stripe_keys WHERE domain = ? LIMIT 1", (domain,)
            ).fetchone()
            return dict(row) if row else None

    # ═══════════════ SHOPIFY STORES ═══════════════

    def add_shopify_store(
        self,
        domain: str,
        url: str,
        payment_gateway: str = "",
        checkout_url: str = "",
        confidence: float = 0.0,
        store_name: str = "",
        findings_json: str = "{}",
        cookies_json: str = "{}",
    ):
        """Insert or update a Shopify store. Deduplicates on domain."""
        with self._lock:
            conn = self._get_conn()
            has_sk = (
                conn.execute(
                    "SELECT COUNT(*) FROM stripe_keys WHERE domain = ?", (domain,)
                ).fetchone()[0]
                > 0
            )
            try:
                conn.execute(
                    """INSERT INTO shopify_stores
                        (domain, url, store_name, payment_gateway, checkout_url,
                         has_stripe_keys, platform_confidence, cookies_json, findings_json,
                         found_at, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(domain) DO UPDATE SET
                        last_seen = excluded.last_seen,
                        payment_gateway = COALESCE(NULLIF(excluded.payment_gateway, ''), shopify_stores.payment_gateway),
                        checkout_url = COALESCE(NULLIF(excluded.checkout_url, ''), shopify_stores.checkout_url),
                        has_stripe_keys = MAX(shopify_stores.has_stripe_keys, excluded.has_stripe_keys),
                        platform_confidence = MAX(shopify_stores.platform_confidence, excluded.platform_confidence)""",
                    (
                        domain, url, store_name, payment_gateway, checkout_url,
                        1 if has_sk else 0, confidence, cookies_json, findings_json,
                        time.time(), time.time(),
                    ),
                )
                conn.commit()
            except Exception as e:
                logger.debug(f"DB add_shopify_store error: {e}")

    def get_shopify_stores(self, limit: int = 500) -> List[Dict]:
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT * FROM shopify_stores ORDER BY last_seen DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_shopify_store_count(self) -> int:
        with self._lock:
            conn = self._get_conn()
            return conn.execute("SELECT COUNT(*) FROM shopify_stores").fetchone()[0]

    # ═══════════════ SCAN HISTORY PURGE ═══════════════

    def purge_old_scan_history(self, max_age_days: int = 14):
        """Delete scan_history entries older than max_age_days."""
        with self._lock:
            conn = self._get_conn()
            cutoff = time.time() - (max_age_days * 86400)
            try:
                deleted = conn.execute(
                    "DELETE FROM scan_history WHERE scanned_at < ?", (cutoff,)
                ).rowcount
                conn.commit()
                if deleted > 0:
                    logger.info(
                        f"Purged {deleted} scan_history entries older than {max_age_days} days"
                    )
            except Exception as e:
                logger.debug(f"DB purge_old_scan_history error: {e}")

    # ═══════════════ STATS ═══════════════

    def get_stats(self) -> Dict:
        with self._lock:
            conn = self._get_conn()
            domains_seen = conn.execute("SELECT COUNT(*) FROM seen_domains").fetchone()[0]
            vulns_found = conn.execute("SELECT COUNT(*) FROM vulnerable_urls").fetchone()[0]
            gateways_found = conn.execute("SELECT COUNT(*) FROM gateway_keys").fetchone()[0]
            secrets_found = conn.execute("SELECT COUNT(*) FROM found_secrets").fetchone()[0]
            cards_found = conn.execute("SELECT COUNT(*) FROM card_data").fetchone()[0]
            cookies_collected = conn.execute("SELECT COUNT(*) FROM cookies").fetchone()[0]
            content_hashes = conn.execute("SELECT COUNT(*) FROM content_hashes").fetchone()[0]
            blocked_domains = conn.execute(
                "SELECT COUNT(*) FROM circuit_breaker WHERE blocked_until > ?",
                (time.time(),),
            ).fetchone()[0]
            scans = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
            b3_cookies = conn.execute("SELECT COUNT(*) FROM b3_cookies").fetchone()[0]

            return {
                "domains_seen": domains_seen,
                "domains": domains_seen,  # Alias for legacy callers
                "vulns_found": vulns_found,
                "gateways_found": gateways_found,
                "secrets_found": secrets_found,
                "cards_found": cards_found,
                "cookies_collected": cookies_collected,
                "cookies": cookies_collected,  # Alias for legacy callers
                "b3_cookies": b3_cookies,
                "content_hashes": content_hashes,
                "blocked_domains": blocked_domains,
                "scans": scans,
            }

    def get_pipeline_funnel_stats(self, window_hours: int = 24) -> Dict[str, Any]:
        """Return end-to-end operational funnel counters.

        This is a defensive telemetry view used to validate throughput from
        queued/discovered work to processed URLs and persisted findings.
        """
        now = time.time()
        cutoff = now - (max(1, window_hours) * 3600)

        with self._lock:
            conn = self._get_conn()

            sh_total = conn.execute(
                "SELECT COUNT(*) FROM scan_history"
            ).fetchone()[0]
            sh_recent = conn.execute(
                "SELECT COUNT(*) FROM scan_history WHERE scanned_at >= ?",
                (cutoff,),
            ).fetchone()[0]
            sh_findings_recent = conn.execute(
                "SELECT COUNT(*) FROM scan_history WHERE scanned_at >= ? AND findings_count > 0",
                (cutoff,),
            ).fetchone()[0]
            sh_findings_sum_recent = conn.execute(
                "SELECT COALESCE(SUM(findings_count), 0) FROM scan_history WHERE scanned_at >= ?",
                (cutoff,),
            ).fetchone()[0]
            sh_last = conn.execute(
                "SELECT MAX(scanned_at) FROM scan_history"
            ).fetchone()[0]

            processed_total = conn.execute(
                "SELECT COUNT(*) FROM processed_urls"
            ).fetchone()[0]
            processed_recent = conn.execute(
                "SELECT COUNT(*) FROM processed_urls WHERE processed_at >= ?",
                (cutoff,),
            ).fetchone()[0]

            failed_total = conn.execute(
                "SELECT COUNT(*) FROM failed_urls"
            ).fetchone()[0]
            failed_ge3 = conn.execute(
                "SELECT COUNT(*) FROM failed_urls WHERE fail_count >= 3"
            ).fetchone()[0]

            vulns_total = conn.execute(
                "SELECT COUNT(*) FROM vulnerable_urls"
            ).fetchone()[0]
            vulns_recent = conn.execute(
                "SELECT COUNT(*) FROM vulnerable_urls WHERE found_at >= ?",
                (cutoff,),
            ).fetchone()[0]

            dumps_total = conn.execute(
                "SELECT COUNT(*) FROM dump_meta"
            ).fetchone()[0]
            dumps_recent = conn.execute(
                "SELECT COUNT(*) FROM dump_meta WHERE created_at >= ?",
                (cutoff,),
            ).fetchone()[0]

            payment_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN active = 1 THEN 1 ELSE 0 END) AS active,
                    COALESCE(SUM(scan_count), 0) AS total_scans,
                    COALESCE(SUM(sqli_found), 0) AS total_sqli,
                    COALESCE(SUM(cards_found), 0) AS total_cards
                FROM payment_sites
                """
            ).fetchone()

            return {
                "window_hours": max(1, window_hours),
                "scan_history_total": sh_total,
                "scan_history_recent": sh_recent,
                "scan_history_with_findings_recent": sh_findings_recent,
                "scan_history_findings_sum_recent": sh_findings_sum_recent,
                "scan_history_last": sh_last,
                "processed_urls_total": processed_total,
                "processed_urls_recent": processed_recent,
                "failed_urls_total": failed_total,
                "failed_urls_ge3": failed_ge3,
                "vulns_total": vulns_total,
                "vulns_recent": vulns_recent,
                "dump_meta_total": dumps_total,
                "dump_meta_recent": dumps_recent,
                "payment_sites_total": payment_row[0] or 0,
                "payment_sites_active": payment_row[1] or 0,
                "payment_sites_total_scans": payment_row[2] or 0,
                "payment_sites_total_sqli": payment_row[3] or 0,
                "payment_sites_total_cards": payment_row[4] or 0,
            }

    # ═══════════════ DORK CHECKPOINT ═══════════════

    def save_dork_checkpoint(self, cycle: int, dork_index: int, dork_hash: str = "",
                             dork_offset: int = 0):
        """Save current dork progress so we can resume after restart."""
        with self._lock:
            conn = self._get_conn()
            # Ensure dork_offset column exists (migration for existing DBs)
            try:
                conn.execute("SELECT dork_offset FROM dork_checkpoint LIMIT 1")
            except Exception:
                try:
                    conn.execute("ALTER TABLE dork_checkpoint ADD COLUMN dork_offset INTEGER DEFAULT 0")
                    conn.commit()
                except Exception:
                    pass
            conn.execute(
                """
                INSERT INTO dork_checkpoint (id, cycle, dork_index, dork_hash, dork_offset, updated_at)
                VALUES (1, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    cycle = ?, dork_index = ?, dork_hash = ?, dork_offset = ?, updated_at = ?
                """,
                (
                    cycle,
                    dork_index,
                    dork_hash,
                    dork_offset,
                    time.time(),
                    cycle,
                    dork_index,
                    dork_hash,
                    dork_offset,
                    time.time(),
                ),
            )
            conn.commit()

    def get_dork_checkpoint(self) -> Optional[Dict]:
        """Get the last saved dork checkpoint, or None if no checkpoint."""
        with self._lock:
            conn = self._get_conn()
            # Ensure dork_offset column exists (migration for existing DBs)
            try:
                conn.execute("SELECT dork_offset FROM dork_checkpoint LIMIT 1")
            except Exception:
                try:
                    conn.execute("ALTER TABLE dork_checkpoint ADD COLUMN dork_offset INTEGER DEFAULT 0")
                    conn.commit()
                except Exception:
                    pass
            row = conn.execute("SELECT * FROM dork_checkpoint WHERE id = 1").fetchone()
            if row:
                d = dict(row)
                # Ensure dork_offset key exists even on old schemas
                d.setdefault("dork_offset", 0)
                return d
            return None

    def clear_dork_checkpoint(self):
        """Clear the within-cycle checkpoint but preserve the pool offset.
        
        After a cycle completes, we clear dork_index (within-batch progress)
        but keep dork_offset so the next cycle picks up from where the pool
        rotation left off — not from dork 0 of the 2M pool.
        """
        with self._lock:
            conn = self._get_conn()
            # Preserve dork_offset for pool rotation continuity
            try:
                row = conn.execute("SELECT dork_offset FROM dork_checkpoint WHERE id = 1").fetchone()
                saved_offset = row["dork_offset"] if row else 0
            except Exception:
                saved_offset = 0
            conn.execute("DELETE FROM dork_checkpoint WHERE id = 1")
            # Re-insert with preserved offset, zeroed dork_index
            if saved_offset > 0:
                conn.execute(
                    """INSERT INTO dork_checkpoint (id, cycle, dork_index, dork_hash, dork_offset, updated_at)
                       VALUES (1, 0, 0, '', ?, ?)""",
                    (saved_offset, time.time()),
                )
            conn.commit()

    # ═══════════════ FAST USER LOOKUP (M4 fix) ═══════════════

    def is_user_registered(self, user_id: int) -> bool:
        """O(1) check if user is registered and activated (replaces O(n) list scan)."""
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT 1 FROM registered_users WHERE user_id = ? AND activated = 1",
                (user_id,),
            ).fetchone()
            return row is not None

    # ═══════════════ DATABASE MAINTENANCE (F7 fix) ═══════════════

    def vacuum_database(self):
        """Reclaim space from deleted rows. Should be called periodically."""
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("VACUUM")
                logger.info("Database VACUUM completed")
            except Exception as e:
                logger.debug(f"DB vacuum error: {e}")

    def maintenance(self, max_processed_age_days: int = 30, max_scan_age_days: int = 14):
        """Run all maintenance tasks: cleanup old records + vacuum."""
        self.cleanup_old_processed_urls(max_processed_age_days)
        self.purge_old_scan_history(max_scan_age_days)
        self.vacuum_database()

    # ═══════════════ v7.1: ENDPOINT FINGERPRINTS ═══════════════

    def load_endpoint_fingerprints(self, max_age_days: int = 30) -> set:
        """Load persisted endpoint fingerprints from DB (created within max_age_days)."""
        cutoff = time.time() - (max_age_days * 86400)
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT fp_hash FROM endpoint_fingerprints WHERE created_at > ?",
                (cutoff,)
            ).fetchall()
        return {r[0] for r in rows}

    def save_endpoint_fingerprints(self, fps: set):
        """Persist a batch of endpoint fingerprints to DB."""
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.executemany(
                "INSERT OR IGNORE INTO endpoint_fingerprints (fp_hash, created_at) VALUES (?, ?)",
                [(fp, now) for fp in fps]
            )
            conn.commit()

    def cleanup_endpoint_fingerprints(self, max_age_days: int = 30):
        """Remove endpoint fingerprints older than max_age_days."""
        cutoff = time.time() - (max_age_days * 86400)
        with self._lock:
            conn = self._get_conn()
            conn.execute("DELETE FROM endpoint_fingerprints WHERE created_at < ?", (cutoff,))
            conn.commit()

    # ═══════════════ v7.1: DORK RESULT CACHE ═══════════════

    def get_cached_dork_urls(self, dork_hash: str, engine: str, max_age_hours: int = 48) -> list:
        """Get cached URLs for a dork+engine combo (within max_age_hours)."""
        cutoff = time.time() - (max_age_hours * 3600)
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT url FROM dork_result_cache WHERE dork_hash=? AND engine=? AND cached_at > ?",
                (dork_hash, engine, cutoff)
            ).fetchall()
        return [r[0] for r in rows]

    def cache_dork_urls(self, dork_hash: str, engine: str, urls: list):
        """Cache dork search result URLs."""
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.executemany(
                "INSERT OR IGNORE INTO dork_result_cache (dork_hash, engine, url, cached_at) VALUES (?, ?, ?, ?)",
                [(dork_hash, engine, url, now) for url in urls]
            )
            conn.commit()

    def cleanup_dork_cache(self, max_age_hours: int = 168):
        """Purge dork cache entries older than max_age_hours (default 7 days)."""
        cutoff = time.time() - (max_age_hours * 3600)
        with self._lock:
            conn = self._get_conn()
            conn.execute("DELETE FROM dork_result_cache WHERE cached_at < ?", (cutoff,))
            conn.commit()

    # ═══════════════ v7.1: DOMAIN WAF BANS ═══════════════

    def is_domain_waf_banned(self, domain: str) -> bool:
        """Check if a domain is permanently WAF-banned."""
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT ban_count FROM domain_waf_bans WHERE domain=?",
                (domain,)
            ).fetchone()
        return row is not None and row[0] >= 10  # v9.4: was 3 — real stores need more chances

    def record_waf_skip(self, domain: str, waf_name: str = ""):
        """Record a WAF skip for a domain. Auto-bans after 10 skips."""
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """INSERT INTO domain_waf_bans (domain, waf_name, ban_count, first_banned, last_banned)
                   VALUES (?, ?, 1, ?, ?)
                   ON CONFLICT(domain) DO UPDATE SET
                       ban_count = ban_count + 1,
                       last_banned = ?,
                       waf_name = COALESCE(?, waf_name)""",
                (domain, waf_name, now, now, now, waf_name)
            )
            conn.commit()

    def get_all_waf_banned_domains(self) -> set:
        """Get all domains with 10+ WAF skips."""
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute(
                "SELECT domain FROM domain_waf_bans WHERE ban_count >= 10"
            ).fetchall()
        return {r[0] for r in rows}

    # ═══════════════ v7.1: USER-BLOCKED DOMAINS ═══════════════

    def block_domain(self, domain: str, user_id: int = 0, reason: str = "manual"):
        """Permanently block a domain (via /skip command or auto-ban)."""
        now = time.time()
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """INSERT OR REPLACE INTO user_blocked_domains
                   (domain, blocked_by, blocked_at, reason) VALUES (?, ?, ?, ?)""",
                (domain, user_id, now, reason)
            )
            conn.commit()

    def unblock_domain(self, domain: str):
        """Remove a domain from the block list."""
        with self._lock:
            conn = self._get_conn()
            conn.execute("DELETE FROM user_blocked_domains WHERE domain=?", (domain,))
            conn.commit()

    def get_blocked_domains(self) -> set:
        """Get all user-blocked domains."""
        with self._lock:
            conn = self._get_conn()
            rows = conn.execute("SELECT domain FROM user_blocked_domains").fetchall()
        return {r[0] for r in rows}

    # ═══════════════ v7.2 R1: BULK EXPORT ═══════════════

    def export_all_findings(self, output_dir: str = "exports") -> dict:
        """
        Bulk export all scan findings to CSV and JSON files (v7.2 R1).
        
        Returns dict with file paths written.
        """
        import csv as _csv
        import json as _json
        os.makedirs(output_dir, exist_ok=True)
        files_written = {}
        
        _tables = {
            "vulnerable_urls": "SELECT * FROM vulnerable_urls ORDER BY found_at DESC",
            "gateway_keys": "SELECT * FROM gateway_keys ORDER BY found_at DESC",
            "found_secrets": "SELECT * FROM found_secrets ORDER BY found_at DESC",
            "card_data": "SELECT * FROM card_data ORDER BY found_at DESC",
            "credentials": "SELECT * FROM credentials ORDER BY found_at DESC",
            "cookies": "SELECT * FROM cookies ORDER BY found_at DESC",
            "port_scans": "SELECT * FROM port_scans ORDER BY found_at DESC",
            "oob_results": "SELECT * FROM oob_results ORDER BY found_at DESC",
            "stripe_keys": "SELECT * FROM stripe_keys ORDER BY found_at DESC",
            "shopify_stores": "SELECT * FROM shopify_stores ORDER BY found_at DESC",
            "payment_sites": "SELECT * FROM payment_sites ORDER BY found_at DESC",
        }
        
        with self._lock:
            conn = self._get_conn()
            for table_name, query in _tables.items():
                try:
                    cursor = conn.execute(query)
                    columns = [desc[0] for desc in cursor.description] if cursor.description else []
                    rows = cursor.fetchall()
                    if not rows:
                        continue
                    
                    # CSV export
                    csv_path = os.path.join(output_dir, f"{table_name}.csv")
                    with open(csv_path, "w", newline="", encoding="utf-8") as f:
                        writer = _csv.writer(f)
                        writer.writerow(columns)
                        writer.writerows(rows)
                    
                    # JSON export
                    json_path = os.path.join(output_dir, f"{table_name}.json")
                    json_rows = [dict(zip(columns, row)) for row in rows]
                    with open(json_path, "w", encoding="utf-8") as f:
                        _json.dump(json_rows, f, indent=2, default=str)
                    
                    files_written[table_name] = {
                        "csv": csv_path, "json": json_path, "rows": len(rows)
                    }
                    logger.info(f"[Export] {table_name}: {len(rows)} rows → {csv_path}")
                except Exception as e:
                    logger.debug(f"[Export] Error exporting {table_name}: {e}")
        
        return files_written


# ═══════════════ ASYNC DATABASE WRAPPER (v5.0) ═══════════════

import asyncio
from concurrent.futures import ThreadPoolExecutor

class AsyncDorkerDB:
    """Async wrapper around DorkerDB that runs synchronous SQLite operations
    in a thread pool to avoid blocking the event loop.
    
    Usage:
        adb = AsyncDorkerDB(db_path="dorker.db")
        await adb.add_scan_record(url, scan_type, findings)
        top_dorks = await adb.get_top_dorks(50)
    """
    
    _POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="db")
    
    def __init__(self, db_path: str = None):
        self._sync_db = DorkerDB(db_path=db_path)
        self._loop: Optional[asyncio.AbstractEventLoop] = None
    
    def _get_loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is None or self._loop.is_closed():
            self._loop = asyncio.get_running_loop()
        return self._loop
    
    async def _run(self, fn, *args, **kwargs):
        """Run a synchronous DB function in the thread pool."""
        loop = self._get_loop()
        return await loop.run_in_executor(
            self._POOL,
            lambda: fn(*args, **kwargs)
        )
    
    # Delegate all public methods to the sync DB via thread pool
    async def add_scan_record(self, *args, **kwargs):
        return await self._run(self._sync_db.add_scan_record, *args, **kwargs)
    
    async def is_url_scanned(self, *args, **kwargs):
        return await self._run(self._sync_db.is_url_scanned, *args, **kwargs)
    
    async def add_url(self, *args, **kwargs):
        return await self._run(self._sync_db.add_url, *args, **kwargs)
    
    async def is_domain_processed(self, *args, **kwargs):
        return await self._run(self._sync_db.is_domain_processed, *args, **kwargs)
    
    async def add_domain(self, *args, **kwargs):
        return await self._run(self._sync_db.add_domain, *args, **kwargs)
    
    async def get_url_count(self, *args, **kwargs):
        return await self._run(self._sync_db.get_url_count, *args, **kwargs)
    
    async def get_domain_count(self, *args, **kwargs):
        return await self._run(self._sync_db.get_domain_count, *args, **kwargs)
    
    async def update_dork_score(self, *args, **kwargs):
        return await self._run(self._sync_db.update_dork_score, *args, **kwargs)
    
    async def get_top_dorks(self, *args, **kwargs):
        return await self._run(self._sync_db.get_top_dorks, *args, **kwargs)
    
    async def get_dork_stats(self, *args, **kwargs):
        return await self._run(self._sync_db.get_dork_stats, *args, **kwargs)
    
    async def record_finding(self, *args, **kwargs):
        return await self._run(self._sync_db.record_finding, *args, **kwargs)
    
    async def get_finding_stats(self, *args, **kwargs):
        return await self._run(self._sync_db.get_finding_stats, *args, **kwargs)
    
    async def is_finding_duplicate(self, *args, **kwargs):
        return await self._run(self._sync_db.is_finding_duplicate, *args, **kwargs)
    
    async def update_engine_health(self, *args, **kwargs):
        return await self._run(self._sync_db.update_engine_health, *args, **kwargs)
    
    async def get_engine_health(self, *args, **kwargs):
        return await self._run(self._sync_db.get_engine_health, *args, **kwargs)
    
    async def record_domain_failure(self, *args, **kwargs):
        return await self._run(self._sync_db.record_domain_failure, *args, **kwargs)
    
    async def reset_domain_failure(self, *args, **kwargs):
        return await self._run(self._sync_db.reset_domain_failure, *args, **kwargs)
    
    async def is_domain_blocked(self, *args, **kwargs):
        return await self._run(self._sync_db.is_domain_blocked, *args, **kwargs)
    
    async def add_content_hash(self, *args, **kwargs):
        return await self._run(self._sync_db.add_content_hash, *args, **kwargs)
    
    async def add_cookie(self, *args, **kwargs):
        return await self._run(self._sync_db.add_cookie, *args, **kwargs)
    
    # v7.1: Endpoint fingerprint persistence
    async def load_endpoint_fingerprints(self, *args, **kwargs):
        return await self._run(self._sync_db.load_endpoint_fingerprints, *args, **kwargs)
    
    async def save_endpoint_fingerprints(self, *args, **kwargs):
        return await self._run(self._sync_db.save_endpoint_fingerprints, *args, **kwargs)
    
    # v7.1: Dork result cache
    async def get_cached_dork_urls(self, *args, **kwargs):
        return await self._run(self._sync_db.get_cached_dork_urls, *args, **kwargs)
    
    async def cache_dork_urls(self, *args, **kwargs):
        return await self._run(self._sync_db.cache_dork_urls, *args, **kwargs)
    
    # v7.1: Domain WAF bans
    async def is_domain_waf_banned(self, *args, **kwargs):
        return await self._run(self._sync_db.is_domain_waf_banned, *args, **kwargs)
    
    async def record_waf_skip(self, *args, **kwargs):
        return await self._run(self._sync_db.record_waf_skip, *args, **kwargs)
    
    async def get_all_waf_banned_domains(self, *args, **kwargs):
        return await self._run(self._sync_db.get_all_waf_banned_domains, *args, **kwargs)
    
    # v7.1: User-blocked domains
    async def block_domain(self, *args, **kwargs):
        return await self._run(self._sync_db.block_domain, *args, **kwargs)
    
    async def unblock_domain(self, *args, **kwargs):
        return await self._run(self._sync_db.unblock_domain, *args, **kwargs)
    
    async def get_blocked_domains(self, *args, **kwargs):
        return await self._run(self._sync_db.get_blocked_domains, *args, **kwargs)
    
    # Sync-only convenience — falls through to sync DB
    @property
    def sync(self) -> "DorkerDB":
        """Access the underlying synchronous DorkerDB for non-async contexts."""
        return self._sync_db
    
    def __getattr__(self, name):
        """Fallback: proxy unknown attributes to sync DB for backward compat."""
        return getattr(self._sync_db, name)
