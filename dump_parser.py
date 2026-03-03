"""
Dump Parser v2.0 — Post-Dump Intelligence Extraction

Standalone module that can:
1. Parse CSV/JSON/SQL dump files from sqlmap, ghauri, or our own dumper
2. Extract high-value data: cards, creds, keys, PII, hashes, crypto wallets
3. Generate combo lists (user:pass, email:pass)
4. Identify hash types with cracking hints (30+ hash formats)
5. Detect IBAN/SWIFT/BIC banking data
6. Extract crypto wallet addresses (BTC, ETH, XMR, LTC, etc.)
7. Parse raw SQL INSERT statements and CREATE TABLE schemas
8. Generate formatted reports
9. Can be used standalone or integrated into the pipeline

Usage standalone:
    python dump_parser.py /path/to/dump.csv
    python dump_parser.py /path/to/dump.sql
    python dump_parser.py /path/to/sqlmap/output/target/dump/
"""

import re
import os
import sys
import csv
import json
import glob
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field
from datetime import datetime
from loguru import logger


# Import hash patterns and value patterns from auto_dumper
try:
    from auto_dumper import (
        HASH_PATTERNS, DEEP_VALUE_PATTERNS, EMAIL_PATTERN, PHONE_PATTERN,
        SSN_PATTERN, PASSWORD_COLUMNS, USERNAME_COLUMNS, EMAIL_COLUMNS,
        ALL_CC_PATTERNS, ALL_TRACK_PATTERNS, _luhn_check as luhn_check,
        IBAN_PATTERN, EIN_PATTERN, NINO_PATTERN, PASSPORT_PATTERN,
    )
    _HAS_AUTO_DUMPER = True
except ImportError:
    _HAS_AUTO_DUMPER = False
    # Fallback definitions if running standalone
    EMAIL_PATTERN = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
    PHONE_PATTERN = re.compile(r'(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}')
    SSN_PATTERN = re.compile(r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b')
    IBAN_PATTERN = re.compile(r'\b[A-Z]{2}\d{2}\s?[A-Z0-9]{4}\s?\d{4}\s?\d{4}\s?\d{0,4}\s?\d{0,4}\b')
    EIN_PATTERN = re.compile(r'\b\d{2}-\d{7}\b')
    NINO_PATTERN = re.compile(r'\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b', re.I)
    PASSPORT_PATTERN = re.compile(r'\b[A-Z]{1,2}\d{6,9}\b')
    PASSWORD_COLUMNS = {
        'password', 'passwd', 'pass', 'pwd', 'user_pass', 'user_password',
        'hashed_password', 'password_hash', 'hash', 'passhash', 'encrypted_password',
        'password_digest', 'auth_key', 'secret', 'passphrase',
        'login_password', 'pin', 'passcode', 'password_salt', 'salt',
        'secret_key', 'access_key', 'private_key', 'credential',
        'totp_secret', 'mfa_secret', 'two_factor_secret', 'recovery_key',
    }
    USERNAME_COLUMNS = {
        'username', 'user', 'login', 'user_login', 'user_name', 'name', 'account',
    }
    EMAIL_COLUMNS = {
        'email', 'user_email', 'mail', 'email_address', 'e_mail',
    }
    HASH_PATTERNS = [
        (re.compile(r'^\$2[aby]?\$\d{2}\$[A-Za-z0-9./]{53}$'), "bcrypt", 192, "hashcat -m 3200"),
        (re.compile(r'^\$P\$[A-Za-z0-9./]{31}$'), "phpass/WordPress", 128, "hashcat -m 400"),
        (re.compile(r'^\$H\$[A-Za-z0-9./]{31}$'), "phpass/phpBB", 128, "hashcat -m 400"),
        (re.compile(r'^\$1\$[A-Za-z0-9./]{8}\$[A-Za-z0-9./]{22}$'), "md5crypt", 128, "hashcat -m 500"),
        (re.compile(r'^\$5\$[A-Za-z0-9./]+\$[A-Za-z0-9./]{43}$'), "sha256crypt", 256, "hashcat -m 7400"),
        (re.compile(r'^\$6\$[A-Za-z0-9./]+\$[A-Za-z0-9./]{86}$'), "sha512crypt", 512, "hashcat -m 1800"),
        (re.compile(r'^[a-f0-9]{32}$'), "MD5", 128, "hashcat -m 0"),
        (re.compile(r'^[a-f0-9]{40}$'), "SHA1", 160, "hashcat -m 100"),
        (re.compile(r'^[a-f0-9]{64}$'), "SHA256", 256, "hashcat -m 1400"),
        (re.compile(r'^[a-f0-9]{128}$'), "SHA512", 512, "hashcat -m 1700"),
        (re.compile(r'^[a-f0-9]{32}:[a-f0-9]{1,32}$'), "MD5:salt", 128, "hashcat -m 10"),
        (re.compile(r'^[a-f0-9]{40}:[a-f0-9]{1,40}$'), "SHA1:salt", 160, "hashcat -m 110"),
        (re.compile(r'^\{SHA\}[A-Za-z0-9+/]{28}={0,2}$'), "LDAP SHA", 160, "hashcat -m 101"),
        (re.compile(r'^\{SSHA\}[A-Za-z0-9+/]{28,64}={0,2}$'), "LDAP SSHA", 160, "hashcat -m 111"),
        (re.compile(r'^pbkdf2[\-_]sha256\$\d+\$[A-Za-z0-9+/]+=*\$[A-Za-z0-9+/]+=*$'), "Django PBKDF2", 256, "hashcat -m 10000"),
        (re.compile(r'^sha1\$[a-z0-9]+\$[a-f0-9]{40}$'), "Django SHA1", 160, "hashcat -m 124"),
        (re.compile(r'^\*[A-F0-9]{40}$', re.I), "MySQL 4.1+", 160, "hashcat -m 300"),
        (re.compile(r'^[a-f0-9]{16}$'), "MySQL 3.x (old)", 64, "hashcat -m 200"),
        (re.compile(r'^\$argon2(?:i|d|id)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+=*\$[A-Za-z0-9+/]+=*$'), "Argon2", 256, "hashcat -m 13000"),
        (re.compile(r'^\$S\$[A-Za-z0-9./]{52}$'), "Drupal 7+", 512, "hashcat -m 7900"),
        (re.compile(r'^0x0100[A-F0-9]{48}$', re.I), "MSSQL 2005", 160, "hashcat -m 132"),
        (re.compile(r'^0x0200[A-F0-9]{128}$', re.I), "MSSQL 2012+", 512, "hashcat -m 1731"),
        (re.compile(r'^\$apr1\$[A-Za-z0-9./]{1,8}\$[A-Za-z0-9./]{22}$'), "Apache MD5", 128, "hashcat -m 1600"),
    ]
    DEEP_VALUE_PATTERNS = [
        (re.compile(r'sk_live_[A-Za-z0-9]{20,}'), "stripe_secret_key"),
        (re.compile(r'pk_live_[A-Za-z0-9]{20,}'), "stripe_publishable_key"),
        (re.compile(r'AKIA[0-9A-Z]{16}'), "aws_access_key"),
        (re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'), "jwt_token"),
        (re.compile(r'mongodb(?:\+srv)?://[^\s"\'<>]{10,}'), "mongodb_uri"),
        (re.compile(r'postgres(?:ql)?://[^\s"\'<>]{10,}'), "postgresql_uri"),
        (re.compile(r'mysql://[^\s"\'<>]{10,}'), "mysql_uri"),
        (re.compile(r'redis://[^\s"\'<>]{10,}'), "redis_uri"),
        (re.compile(r'ghp_[A-Za-z0-9]{36}'), "github_pat"),
        (re.compile(r'sq0atp-[A-Za-z0-9_-]{22}'), "square_access_token"),
        (re.compile(r'rzp_live_[A-Za-z0-9]{14,}'), "razorpay_live_key"),
        (re.compile(r'-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----'), "private_key"),
        (re.compile(r'AIza[0-9A-Za-z_-]{35}'), "google_api_key"),
        (re.compile(r'\d{8,10}:AA[A-Za-z0-9_-]{33}'), "telegram_bot_token"),
    ]
    ALL_CC_PATTERNS = [
        (re.compile(r'\b4\d{3}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b'), 'Visa'),
        (re.compile(r'\b(?:5[1-5]\d{2}|2(?:2[2-9]\d|2[3-9]\d|[3-6]\d{2}|7[01]\d|720))[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b'), 'MasterCard'),
        (re.compile(r'\b3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5}\b'), 'Amex'),
        (re.compile(r'\b(?:6011|64[4-9]\d|65\d{2})[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b'), 'Discover'),
        (re.compile(r'\b35(?:2[89]|[3-8]\d)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b'), 'JCB'),
        (re.compile(r'\b62\d{2}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4,7}\b'), 'UnionPay'),
        # Maestro: 5018/5020/5038/5893/6304/6759/6761-6763, 12-19 digits
        (re.compile(r'\b(?:5018|5020|5038|5893|6304|6759|676[123])\d{8,15}\b'), 'Maestro'),
        # Mir (Russia): 2200-2204, 16 digits
        (re.compile(r'\b220[0-4]\d{12}\b'), 'Mir'),
        # ELO (Brazil): common BIN ranges, 16 digits
        (re.compile(r'\b(?:4011|4312|4389|4514|4576|5041|5066|5067|6277|6362|6363|6516|6550)\d{12}\b'), 'ELO'),
        # Troy (Turkey): 9792 prefix, 16 digits
        (re.compile(r'\b9792\d{12}\b'), 'Troy'),
    ]
    ALL_TRACK_PATTERNS = [
        # Standard Track1: %B<PAN>^<NAME>^<YYMM><SVC><DISC>?
        (re.compile(r'%B\d{13,19}\^[A-Z\s/]{2,26}\^\d{4}\d{3}\d*\?', re.I), 'Track1'),
        # Standard Track2: ;<PAN>=<YYMM><SVC><DISC>?
        (re.compile(r';\d{13,19}=\d{4}\d{3}\d*\?'), 'Track2'),
        # Raw Track2 (no sentinels): <PAN>=<YYMM><SVC>
        (re.compile(r'\b\d{13,19}[=D]\d{4}\d{3}\d{0,13}\b'), 'Track2Raw'),
        # Pipe-delimited dump format common in plaintext DB exports: PAN|YYMM|CVV
        (re.compile(r'\b\d{13,19}\|\d{4}\|\d{3,4}\b'), 'PipeDump'),
        # Colon-delimited: PAN:YYMM:CVV (some CRM exports)
        (re.compile(r'\b\d{13,19}:\d{4}:\d{3,4}\b'), 'ColonDump'),
        # Full plaintext row: PAN YYMM CVV HOLDER (space-separated, e.g. from CSV)
        (re.compile(r'\b(4\d{15}|5[1-5]\d{14}|3[47]\d{13}|6(?:011|5\d{2})\d{12})\s+\d{4}\s+\d{3,4}\b'), 'SpaceDump'),
    ]

    def luhn_check(number: str) -> bool:
        """Validate a card number using the Luhn algorithm."""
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


# ── Crypto wallet patterns ──
CRYPTO_PATTERNS = {
    'btc': re.compile(r'\b(?:1[1-9A-HJ-NP-Za-km-z]{25,34}|3[1-9A-HJ-NP-Za-km-z]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{25,90})\b'),
    'eth': re.compile(r'\b0x[a-fA-F0-9]{40}\b'),
    'xmr': re.compile(r'\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b'),
    'ltc': re.compile(r'\b[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}\b'),
    'doge': re.compile(r'\bD[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}\b'),
    'bch': re.compile(r'\bbitcoincash:q[a-z0-9]{41}\b'),
    'trx': re.compile(r'\bT[A-Za-z1-9]{33}\b'),
    'sol': re.compile(r'\b[1-9A-HJ-NP-Za-km-z]{32,44}\b'),  # Very broad — only match in crypto-context columns
}
CRYPTO_COLUMNS = {
    'wallet', 'wallet_address', 'btc_address', 'eth_address', 'crypto_address',
    'bitcoin_address', 'ethereum_address', 'xmr_address', 'ltc_address',
    'payout_address', 'deposit_address', 'withdraw_address', 'receive_address',
}

# ── SWIFT/BIC pattern ──
SWIFT_PATTERN = re.compile(r'\b[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b')
SWIFT_COLUMNS = {'swift', 'swift_code', 'bic', 'bic_code', 'bank_swift', 'routing_swift'}

# ── IBAN columns  ──
IBAN_COLUMNS = {'iban', 'iban_number', 'bank_iban', 'account_iban'}

# ── SQL INSERT parsing regex ──
RE_INSERT = re.compile(
    r"INSERT\s+(?:INTO\s+)?[`'\"]?(\w+)[`'\"]?\s*"
    r"(?:\(([^)]+)\)\s*)?"
    r"VALUES\s*(.+?)(?:;|\Z)",
    re.IGNORECASE | re.DOTALL,
)
RE_SQL_VALUES = re.compile(r"\(([^)]+)\)")
RE_CREATE_TABLE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`'\"]?(\w+)[`'\"]?\s*\((.+?)\)\s*(?:ENGINE|;|\Z)",
    re.IGNORECASE | re.DOTALL,
)
RE_SQL_COLUMN_DEF = re.compile(r"[`'\"]?(\w+)[`'\"]?\s+\w+", re.IGNORECASE)


@dataclass
class ParseReport:
    """Results from parsing dump files."""
    source_files: List[str] = field(default_factory=list)
    total_rows: int = 0
    
    # High-value data
    cards: List[Dict] = field(default_factory=list)
    credentials: List[Dict] = field(default_factory=list)
    secrets: List[Dict] = field(default_factory=list)
    tracks: List[Dict] = field(default_factory=list)
    
    # Financial / banking
    ibans: Set[str] = field(default_factory=set)
    swifts: Set[str] = field(default_factory=set)
    
    # Crypto wallets
    crypto_wallets: List[Dict] = field(default_factory=list)
    
    # PII
    emails: Set[str] = field(default_factory=set)
    phones: Set[str] = field(default_factory=set)
    ssns: Set[str] = field(default_factory=set)
    eins: Set[str] = field(default_factory=set)
    ninos: Set[str] = field(default_factory=set)
    passports: Set[str] = field(default_factory=set)
    
    # Hashes
    hashes: List[Dict] = field(default_factory=list)
    
    # Combos
    combos_user_pass: List[str] = field(default_factory=list)
    combos_email_pass: List[str] = field(default_factory=list)
    
    # SQL schema info
    tables_found: List[str] = field(default_factory=list)


# Card number columns
CARD_COLUMNS = {
    'card', 'card_number', 'cardnumber', 'cc', 'cc_number', 'pan',
    'credit_card', 'creditcard', 'card_num', 'ccnum', 'account_number',
    'card_no', 'cardno', 'cc_no', 'debit_card', 'debitcard', 'payment_card',
    'primary_account_number', 'card_pan', 'payment_pan',
}
CVV_COLUMNS = {'cvv', 'cvc', 'cvv2', 'csc', 'security_code', 'card_code', 'card_cvv', 'card_cvc'}
EXPIRY_COLUMNS = {'expiry', 'exp', 'expiration', 'exp_date', 'card_exp', 'exp_month', 'exp_year', 'card_expiry', 'card_exp_date'}

# Name columns for card holder association
NAME_COLUMNS = {'name', 'cardholder', 'card_holder', 'holder_name', 'full_name', 'first_name', 'billing_name'}


class DumpParser:
    """Parse external dump files and extract intelligence."""

    def __init__(self):
        pass

    def parse_file(self, filepath: str) -> ParseReport:
        """Parse a single dump file (CSV, JSON, SQL, or txt)."""
        report = ParseReport()
        filepath = str(filepath)
        
        if not os.path.exists(filepath):
            logger.error(f"File not found: {filepath}")
            return report
        
        report.source_files.append(filepath)
        ext = os.path.splitext(filepath)[1].lower()
        
        if ext == '.csv':
            rows = self._read_csv(filepath)
        elif ext == '.json':
            rows = self._read_json(filepath)
        elif ext == '.sql':
            rows = self._read_sql(filepath)
        elif ext == '.xml':
            rows = self._read_xml(filepath)
        else:
            # Try CSV first, then SQL, then JSON — ghauri often writes plain .txt
            rows = self._read_csv(filepath)
            if not rows:
                rows = self._read_sql(filepath)
            if not rows:
                rows = self._read_json(filepath)
            if not rows:
                # Try raw line-by-line for ghauri-style output
                rows = self._read_ghauri_txt(filepath)
        
        report.total_rows = len(rows)
        self._extract_from_rows(rows, report)
        return report

    async def parse_file_async(self, filepath: str) -> "ParseReport":
        """Async variant of parse_file — runs LLM column reclassification."""
        report = self.parse_file(filepath)  # Do standard sync parse first

        # Re-read rows for LLM reclassification, then re-extract
        ext = os.path.splitext(filepath)[1].lower()
        rows = []
        if ext == '.csv':
            rows = self._read_csv(filepath)
        elif ext == '.json':
            rows = self._read_json(filepath)
        elif ext == '.sql':
            rows = self._read_sql(filepath)
        elif ext == '.xml':
            rows = self._read_xml(filepath)
        else:
            rows = self._read_csv(filepath) or self._read_sql(filepath) or self._read_json(filepath) or self._read_ghauri_txt(filepath) or []

        if rows:
            columns = list({col for row in rows for col in row.keys()})
            sample_vals = {}
            for row in rows[:10]:
                for col, val in row.items():
                    if col not in sample_vals:
                        sample_vals[col] = []
                    if val and str(val).lower() not in ("null", "none", "") and len(sample_vals[col]) < 3:
                        sample_vals[col].append(str(val)[:50])

            mapping = await self.llm_classify_columns(columns, sample_vals)
            if mapping:
                rows = self._apply_column_mapping(rows, mapping)
                # Re-extract with enriched rows
                report.total_rows = len(rows)
                self._extract_from_rows(rows, report)

        return report

    def parse_directory(self, dirpath: str) -> ParseReport:
        """
        Parse all dump files in a directory.
        Handles sqlmap output structure: dump/database_name/table.csv
        """
        report = ParseReport()
        dirpath = str(dirpath)
        
        # Find all parseable files
        patterns = ['**/*.csv', '**/*.json', '**/*.txt', '**/*.sql', '**/*.xml']
        files = []
        for pattern in patterns:
            files.extend(glob.glob(os.path.join(dirpath, pattern), recursive=True))
        
        if not files:
            logger.warning(f"No dump files found in {dirpath}")
            return report
        
        logger.info(f"Found {len(files)} dump files in {dirpath}")
        
        for filepath in sorted(files):
            if os.path.getsize(filepath) == 0:
                continue
            
            file_report = self.parse_file(filepath)
            
            # Merge into main report
            report.source_files.extend(file_report.source_files)
            report.total_rows += file_report.total_rows
            report.cards.extend(file_report.cards)
            report.tracks.extend(file_report.tracks)
            report.credentials.extend(file_report.credentials)
            report.secrets.extend(file_report.secrets)
            report.ibans.update(file_report.ibans)
            report.swifts.update(file_report.swifts)
            report.crypto_wallets.extend(file_report.crypto_wallets)
            report.emails.update(file_report.emails)
            report.phones.update(file_report.phones)
            report.ssns.update(file_report.ssns)
            report.eins.update(file_report.eins)
            report.ninos.update(file_report.ninos)
            report.passports.update(file_report.passports)
            report.hashes.extend(file_report.hashes)
            report.combos_user_pass.extend(file_report.combos_user_pass)
            report.combos_email_pass.extend(file_report.combos_email_pass)
            report.tables_found.extend(file_report.tables_found)
        
        return report

    def parse_sqlmap_output(self, sqlmap_dir: str) -> ParseReport:
        """
        Parse sqlmap output directory structure:
        ~/.sqlmap/output/target.com/dump/database_name/table.csv
        """
        dump_dir = os.path.join(sqlmap_dir, 'dump')
        if os.path.exists(dump_dir):
            return self.parse_directory(dump_dir)
        return self.parse_directory(sqlmap_dir)

    # ──────────────────────────────────────────────────────────
    # File readers
    # ──────────────────────────────────────────────────────────

    def _read_csv(self, filepath: str) -> List[Dict]:
        """Read CSV file into list of dicts."""
        rows = []
        try:
            with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                # Detect delimiter
                sample = f.read(4096)
                f.seek(0)
                
                if '\t' in sample and ',' not in sample:
                    delimiter = '\t'
                elif ';' in sample and ',' not in sample:
                    delimiter = ';'
                else:
                    delimiter = ','
                
                reader = csv.DictReader(f, delimiter=delimiter)
                for row in reader:
                    rows.append(dict(row))
        except Exception as e:
            logger.debug(f"CSV read error {filepath}: {e}")
        return rows

    def _read_json(self, filepath: str) -> List[Dict]:
        """Read JSON file into list of dicts."""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                data = json.load(f)
            
            if isinstance(data, list):
                return [d for d in data if isinstance(d, dict)]
            elif isinstance(data, dict):
                # Check for nested data structures
                for key in ('data', 'rows', 'results', 'entries', 'cards',
                           'credentials', 'users', 'records'):
                    if key in data and isinstance(data[key], list):
                        return [d for d in data[key] if isinstance(d, dict)]
                return [data]
        except Exception as e:
            logger.debug(f"JSON read error {filepath}: {e}")
        return []

    def _read_sql(self, filepath: str) -> List[Dict]:
        """Parse SQL dump files — extracts data from INSERT INTO statements."""
        rows = []
        schema_columns: Dict[str, List[str]] = {}  # table -> [col names]
        try:
            with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read()

            # First pass: collect CREATE TABLE schemas for column names
            for m in RE_CREATE_TABLE.finditer(content):
                table_name = m.group(1).lower()
                col_defs = m.group(2)
                cols = []
                for line in col_defs.split(','):
                    line = line.strip()
                    if line.upper().startswith(('PRIMARY', 'KEY', 'INDEX', 'UNIQUE', 'CONSTRAINT', 'FOREIGN')):
                        continue
                    cm = RE_SQL_COLUMN_DEF.match(line)
                    if cm:
                        cols.append(cm.group(1).lower())
                if cols:
                    schema_columns[table_name] = cols
                    logger.debug(f"SQL schema: {table_name} → {cols}")

            # Second pass: extract INSERT INTO rows
            for m in RE_INSERT.finditer(content):
                table_name = m.group(1).lower()
                inline_cols_str = m.group(2)
                values_blob = m.group(3)

                # Determine column names
                if inline_cols_str:
                    cols = [c.strip().strip('`"\'').lower() for c in inline_cols_str.split(',')]
                elif table_name in schema_columns:
                    cols = schema_columns[table_name]
                else:
                    cols = None  # will use col0, col1, ...

                for vm in RE_SQL_VALUES.finditer(values_blob):
                    raw_vals = self._parse_sql_values(vm.group(1))
                    if cols:
                        row = {cols[i] if i < len(cols) else f"col{i}": v for i, v in enumerate(raw_vals)}
                    else:
                        row = {f"col{i}": v for i, v in enumerate(raw_vals)}
                    row['_table'] = table_name
                    rows.append(row)

        except Exception as e:
            logger.debug(f"SQL read error {filepath}: {e}")
        return rows

    @staticmethod
    def _parse_sql_values(raw: str) -> List[str]:
        """Parse the inside of a VALUES(...) clause, handling quoted strings."""
        values = []
        current = []
        in_quote = None
        escaped = False
        for ch in raw:
            if escaped:
                current.append(ch)
                escaped = False
                continue
            if ch == '\\':
                escaped = True
                continue
            if ch in ("'", '"') and in_quote is None:
                in_quote = ch
                continue
            if ch == in_quote:
                in_quote = None
                continue
            if ch == ',' and in_quote is None:
                val = ''.join(current).strip()
                values.append('NULL' if val.upper() == 'NULL' else val)
                current = []
                continue
            current.append(ch)
        if current:
            val = ''.join(current).strip()
            values.append('NULL' if val.upper() == 'NULL' else val)
        return values

    def _read_xml(self, filepath: str) -> List[Dict]:
        """Parse XML dump files (sqlmap XML output format)."""
        rows = []
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(filepath)
            root = tree.getroot()

            # Handle sqlmap-style: <database><table><column><item>
            for table in root.iter('table'):
                table_name = table.get('name', 'unknown')
                columns = {}
                for col_elem in table.findall('column'):
                    col_name = col_elem.get('name', 'unknown')
                    items = [item.text or '' for item in col_elem.findall('item')]
                    columns[col_name.lower()] = items

                if columns:
                    num_rows = max(len(v) for v in columns.values())
                    for i in range(num_rows):
                        row = {'_table': table_name}
                        for col_name, items in columns.items():
                            row[col_name] = items[i] if i < len(items) else ''
                        rows.append(row)

            # If no sqlmap structure, try generic row-based XML
            if not rows:
                for elem in root.iter():
                    if len(elem) == 0 and elem.text:
                        continue
                    child_tags = [child.tag for child in elem]
                    if child_tags and all(len(child) == 0 for child in elem):
                        row = {}
                        for child in elem:
                            row[child.tag.lower()] = child.text or ''
                        if row:
                            rows.append(row)
        except Exception as e:
            logger.debug(f"XML read error {filepath}: {e}")
        return rows

    def _read_ghauri_txt(self, filepath: str) -> List[Dict]:
        """
        Parse ghauri-style text output.
        Ghauri often writes columnar output like:
            [*] admin | password123 | admin@site.com
        or table format with dashes.
        """
        rows = []
        try:
            with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                lines = f.readlines()

            # Detect pipe-delimited rows (ghauri table output)
            header = None
            for line in lines:
                line = line.strip()
                if not line or line.startswith(('#', '--', '/*', '[INFO]', '[WARNING]')):
                    continue

                # Skip separator lines
                if set(line) <= {'-', '+', '|', ' '}:
                    continue

                # Pipe-delimited
                if '|' in line:
                    parts = [p.strip() for p in line.split('|')]
                    parts = [p for p in parts if p]  # Remove empty from leading/trailing |
                    if not header:
                        # First pipe row is likely the header
                        header = [p.lower().replace(' ', '_') for p in parts]
                    else:
                        row = {header[i] if i < len(header) else f"col{i}": v
                               for i, v in enumerate(parts)}
                        rows.append(row)

                # Colon-delimited key-value (ghauri single row output)
                elif ':' in line and line.startswith('[*]'):
                    line = line[3:].lstrip() if line.startswith('[*]') else line
                    line = line.lstrip(' ').strip()
                    if ':' in line:
                        k, _, v = line.partition(':')
                        rows.append({k.strip().lower(): v.strip()})

        except Exception as e:
            logger.debug(f"Ghauri txt read error {filepath}: {e}")
        return rows

    # ──────────────────────────────────────────────────────────
    # Extraction
    # ──────────────────────────────────────────────────────────

    def _extract_from_rows(self, rows: List[Dict], report: ParseReport):
        """Extract all intelligence from rows."""
        seen_wallets: Set[str] = set()  # Dedup crypto wallets

        for row in rows:
            card_entry = {}
            cred_entry = {}
            username = None
            email = None
            password = None

            # Track table name for report
            table_name = row.pop('_table', None)
            if table_name and table_name not in report.tables_found:
                report.tables_found.append(table_name)

            for col, val in row.items():
                if not val or not col:
                    continue
                val_str = str(val).strip()
                if val_str.lower() in ('null', 'none', '', 'n/a'):
                    continue

                col_lower = (col or '').lower().strip()

                # ── Card data (improved: accepts formatted numbers) ──
                if col_lower in CARD_COLUMNS:
                    clean = re.sub(r'[\s\-.]', '', val_str)
                    if re.match(r'^[3-6]\d{12,18}$', clean) and luhn_check(clean):
                        card_entry['number'] = clean
                        card_entry['number_raw'] = val_str
                elif col_lower in CVV_COLUMNS:
                    if re.match(r'^\d{3,4}$', val_str):
                        card_entry['cvv'] = val_str
                elif col_lower in EXPIRY_COLUMNS:
                    card_entry['expiry'] = val_str
                elif col_lower in NAME_COLUMNS:
                    card_entry['holder'] = val_str

                # ── Also scan non-card columns for raw card patterns ──
                if col_lower not in CARD_COLUMNS:
                    for pat, brand in ALL_CC_PATTERNS:
                        m = pat.search(val_str)
                        if m:
                            num = re.sub(r'[\s\-.]', '', m.group())
                            if luhn_check(num) and num not in {c.get('number') for c in report.cards}:
                                report.cards.append({
                                    'number': num,
                                    'brand': brand,
                                    'column': col,
                                })
                                break

                # ── Track data ──
                if _HAS_AUTO_DUMPER:
                    for tpat, track_type in ALL_TRACK_PATTERNS:
                        tm = tpat.search(val_str)
                        if tm:
                            report.tracks.append({
                                'type': track_type,
                                'data': tm.group(),
                                'column': col,
                            })

                # ── Credentials ──
                if col_lower in USERNAME_COLUMNS:
                    username = val_str
                    cred_entry['username'] = val_str
                if col_lower in EMAIL_COLUMNS:
                    email = val_str
                    cred_entry['email'] = val_str
                if col_lower in PASSWORD_COLUMNS:
                    password = val_str
                    cred_entry['password'] = val_str

                    # Hash identification
                    hash_type = self._identify_hash(val_str)
                    if hash_type:
                        report.hashes.append({
                            "hash": val_str[:80],
                            "type": hash_type[0],
                            "crack_hint": hash_type[1],
                            "column": col,
                        })

                # ── Deep secret scan on cell values ──
                for pattern, secret_type in DEEP_VALUE_PATTERNS:
                    match = pattern.search(val_str)
                    if match:
                        report.secrets.append({
                            "type": secret_type,
                            "value": match.group(),
                            "column": col,
                        })

                # ── IBAN detection ──
                if col_lower in IBAN_COLUMNS or IBAN_PATTERN.search(val_str):
                    for iban_m in IBAN_PATTERN.finditer(val_str):
                        iban_val = iban_m.group().replace(' ', '')
                        if len(iban_val) >= 15:
                            report.ibans.add(iban_val)

                # ── SWIFT/BIC detection ──
                if col_lower in SWIFT_COLUMNS:
                    clean_sw = val_str.strip().upper()
                    if SWIFT_PATTERN.match(clean_sw) and 8 <= len(clean_sw) <= 11:
                        report.swifts.add(clean_sw)

                # ── Crypto wallet detection ──
                if col_lower in CRYPTO_COLUMNS:
                    for ctype, cpat in CRYPTO_PATTERNS.items():
                        for cm in cpat.finditer(val_str):
                            addr = cm.group()
                            if addr not in seen_wallets:
                                seen_wallets.add(addr)
                                report.crypto_wallets.append({
                                    'type': ctype,
                                    'address': addr,
                                    'column': col,
                                })
                else:
                    # Only check BTC/ETH in non-crypto columns (less false positives)
                    for ctype in ('btc', 'eth'):
                        for cm in CRYPTO_PATTERNS[ctype].finditer(val_str):
                            addr = cm.group()
                            if addr not in seen_wallets and len(addr) >= 26:
                                seen_wallets.add(addr)
                                report.crypto_wallets.append({
                                    'type': ctype,
                                    'address': addr,
                                    'column': col,
                                })

                # ── PII ──
                for em in EMAIL_PATTERN.findall(val_str):
                    if not em.endswith(('.png', '.jpg', '.gif', '.css', '.js')):
                        report.emails.add(em.lower())
                for phone in PHONE_PATTERN.findall(val_str):
                    digits = re.sub(r'\D', '', phone)
                    if 10 <= len(digits) <= 11:
                        report.phones.add(phone)
                for ssn in SSN_PATTERN.findall(val_str):
                    digits = re.sub(r'\D', '', ssn)
                    if len(digits) == 9 and not digits.startswith('000') and not digits.startswith('666') and digits[0] != '9':
                        report.ssns.add(ssn)

                # ── Additional PII: EIN, NINO, Passport ──
                for ein in EIN_PATTERN.findall(val_str):
                    report.eins.add(ein)
                for nino in NINO_PATTERN.findall(val_str):
                    report.ninos.add(nino)
                for passport in PASSPORT_PATTERN.findall(val_str):
                    # Only flag in passport-like columns to reduce false positives
                    if col_lower in ('passport', 'passport_number', 'passport_no', 'document_number', 'id_number'):
                        report.passports.add(passport)

            if card_entry.get('number'):
                report.cards.append(card_entry)
            if cred_entry.get('password') or (cred_entry.get('username') and cred_entry.get('email')):
                report.credentials.append(cred_entry)

            # Combo list generation
            if password:
                if username:
                    report.combos_user_pass.append(f"{username}:{password}")
                if email:
                    report.combos_email_pass.append(f"{email}:{password}")

    def _identify_hash(self, value: str) -> Optional[Tuple[str, str]]:
        """Identify hash type."""
        value = value.strip()
        if len(value) < 8 or len(value) > 200:
            return None
        for pattern, hash_type, _, crack_hint in HASH_PATTERNS:
            if pattern.match(value):
                return (hash_type, crack_hint)
        return None

    # ──────────────────────────────────────────────────────────
    # Report generation
    # ──────────────────────────────────────────────────────────

    def generate_report(self, report: ParseReport) -> str:
        """Generate formatted text report."""
        lines = [
            "=" * 60,
            "📦 DUMP PARSER INTELLIGENCE REPORT v2.0",
            f"⏰ {datetime.now().isoformat()}",
            f"📂 Sources: {len(report.source_files)} files, {report.total_rows} rows",
        ]
        if report.tables_found:
            lines.append(f"📋 Tables: {', '.join(report.tables_found[:20])}")
        lines.extend(["=" * 60, ""])

        if report.cards:
            lines.append(f"💳 CARDS: {len(report.cards)}")
            for c in report.cards[:10]:
                num = c.get('number', '?')
                brand = c.get('brand', '')
                lines.append(f"  {num} | CVV: {c.get('cvv', '?')} | "
                           f"Exp: {c.get('expiry', '?')}"
                           + (f" | {brand}" if brand else "")
                           + (f" | Holder: {c.get('holder', '')}" if c.get('holder') else ""))
            if len(report.cards) > 10:
                lines.append(f"  ... +{len(report.cards) - 10} more")
            lines.append("")

        if report.tracks:
            lines.append(f"🏧 TRACK DATA: {len(report.tracks)}")
            for t in report.tracks[:5]:
                lines.append(f"  [{t['type']}] {t['data'][:60]}...")
            lines.append("")

        if report.credentials:
            lines.append(f"🔓 CREDENTIALS: {len(report.credentials)}")
            for c in report.credentials[:10]:
                lines.append(f"  {c.get('username', c.get('email', '?'))}:{c.get('password', '?')}")
            if len(report.credentials) > 10:
                lines.append(f"  ... +{len(report.credentials) - 10} more")
            lines.append("")

        if report.secrets:
            lines.append(f"🔐 EMBEDDED SECRETS: {len(report.secrets)}")
            by_type = {}
            for s in report.secrets:
                t = s['type']
                by_type[t] = by_type.get(t, 0) + 1
            for t, n in sorted(by_type.items(), key=lambda x: -x[1]):
                lines.append(f"  {t}: {n}")
            lines.append("")

        if report.hashes:
            lines.append(f"#️⃣ PASSWORD HASHES: {len(report.hashes)}")
            by_type = {}
            for h in report.hashes:
                t = h['type']
                if t not in by_type:
                    by_type[t] = {"count": 0, "hint": h['crack_hint']}
                by_type[t]["count"] += 1
            for t, info in by_type.items():
                lines.append(f"  {t}: {info['count']} → {info['hint']}")
            lines.append("")

        # Financial
        if report.ibans:
            lines.append(f"🏦 IBANs: {len(report.ibans)}")
            for ib in sorted(report.ibans)[:5]:
                lines.append(f"  {ib}")
            if len(report.ibans) > 5:
                lines.append(f"  ... +{len(report.ibans) - 5} more")
            lines.append("")
        if report.swifts:
            lines.append(f"🏦 SWIFT/BIC codes: {len(report.swifts)}")
            for sw in sorted(report.swifts)[:5]:
                lines.append(f"  {sw}")
            lines.append("")

        # Crypto
        if report.crypto_wallets:
            lines.append(f"₿ CRYPTO WALLETS: {len(report.crypto_wallets)}")
            by_type = {}
            for w in report.crypto_wallets:
                by_type[w['type']] = by_type.get(w['type'], 0) + 1
            for t, n in sorted(by_type.items(), key=lambda x: -x[1]):
                lines.append(f"  {t.upper()}: {n}")
            lines.append("")

        if report.emails:
            lines.append(f"📧 EMAILS: {len(report.emails)}")
        if report.phones:
            lines.append(f"📱 PHONES: {len(report.phones)}")
        if report.ssns:
            lines.append(f"🆔 SSNs: {len(report.ssns)}")
        if report.eins:
            lines.append(f"🆔 EINs: {len(report.eins)}")
        if report.ninos:
            lines.append(f"🆔 NINOs: {len(report.ninos)}")
        if report.passports:
            lines.append(f"🛂 PASSPORTS: {len(report.passports)}")

        if report.combos_email_pass:
            lines.append(f"\n📝 EMAIL:PASS COMBOS: {len(report.combos_email_pass)}")
            for c in report.combos_email_pass[:5]:
                lines.append(f"  {c}")
        if report.combos_user_pass:
            lines.append(f"📝 USER:PASS COMBOS: {len(report.combos_user_pass)}")

        lines.append("\n" + "=" * 60)
        return "\n".join(lines)

    def save_outputs(self, report: ParseReport, output_dir: str):
        """Save parsed outputs to files."""
        os.makedirs(output_dir, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")

        if report.combos_email_pass:
            with open(os.path.join(output_dir, f"combo_emailpass_{ts}.txt"), 'w') as f:
                f.write('\n'.join(sorted(set(report.combos_email_pass))))

        if report.combos_user_pass:
            with open(os.path.join(output_dir, f"combo_userpass_{ts}.txt"), 'w') as f:
                f.write('\n'.join(sorted(set(report.combos_user_pass))))

        if report.hashes:
            with open(os.path.join(output_dir, f"hashes_{ts}.txt"), 'w') as f:
                by_type = {}
                for h in report.hashes:
                    t = h['type']
                    if t not in by_type:
                        by_type[t] = []
                    by_type[t].append(h['hash'])
                for ht, hashes in by_type.items():
                    f.write(f"# {ht} ({len(hashes)} hashes)\n")
                    f.write('\n'.join(hashes) + '\n\n')

        if report.emails:
            with open(os.path.join(output_dir, f"emails_{ts}.txt"), 'w') as f:
                f.write('\n'.join(sorted(report.emails)))

        if report.cards:
            with open(os.path.join(output_dir, f"cards_{ts}.json"), 'w') as f:
                json.dump(report.cards, f, indent=2)

        if report.secrets:
            with open(os.path.join(output_dir, f"secrets_{ts}.json"), 'w') as f:
                json.dump(report.secrets, f, indent=2)

        if report.tracks:
            with open(os.path.join(output_dir, f"tracks_{ts}.json"), 'w') as f:
                json.dump(report.tracks, f, indent=2)

        if report.ibans or report.swifts:
            with open(os.path.join(output_dir, f"banking_{ts}.txt"), 'w') as f:
                if report.ibans:
                    f.write("# IBANs\n")
                    f.write('\n'.join(sorted(report.ibans)) + '\n\n')
                if report.swifts:
                    f.write("# SWIFT/BIC\n")
                    f.write('\n'.join(sorted(report.swifts)) + '\n')

        if report.crypto_wallets:
            with open(os.path.join(output_dir, f"crypto_wallets_{ts}.json"), 'w') as f:
                json.dump(report.crypto_wallets, f, indent=2)

        # Full JSON report
        with open(os.path.join(output_dir, f"full_report_{ts}.json"), 'w') as f:
            json.dump({
                "timestamp": datetime.now().isoformat(),
                "total_rows": report.total_rows,
                "tables_found": report.tables_found,
                "cards": report.cards,
                "tracks": report.tracks,
                "credentials": report.credentials,
                "secrets": report.secrets,
                "ibans": sorted(report.ibans),
                "swifts": sorted(report.swifts),
                "crypto_wallets": report.crypto_wallets,
                "emails": sorted(report.emails),
                "phones": sorted(report.phones),
                "ssns": sorted(report.ssns),
                "eins": sorted(report.eins),
                "ninos": sorted(report.ninos),
                "passports": sorted(report.passports),
                "hashes": report.hashes,
                "combos_user_pass": len(report.combos_user_pass),
                "combos_email_pass": len(report.combos_email_pass),
            }, f, indent=2)

        logger.info(f"[DumpParser] Saved outputs to {output_dir}")

    # ═══════════════════════════════════════════════════════════════
    #  v9.6: LLM-POWERED COLUMN NAME UNDERSTANDING
    # ═══════════════════════════════════════════════════════════════

    _KNOWN_COLUMNS = (
        CARD_COLUMNS | CVV_COLUMNS | EXPIRY_COLUMNS | NAME_COLUMNS
        | USERNAME_COLUMNS | EMAIL_COLUMNS | PASSWORD_COLUMNS
    )

    async def llm_classify_columns(
        self, columns: list[str], sample_values: dict[str, list[str]] | None = None,
    ) -> dict[str, str]:
        """Use the LLM to classify ambiguous database column names.

        Columns already in the known sets are skipped. Only unknown columns
        are sent to the LLM with optional sample values for context.

        Args:
            columns:       List of column names from the table.
            sample_values: Optional {col: [val1, val2, val3]} for context.

        Returns:
            Mapping of original column name → canonical category:
            "card_number", "cvv", "expiry", "name", "username",
            "email", "password", "hash", "phone", "ssn", "iban",
            "address", "unknown".
        """
        try:
            import llm_client
        except ImportError:
            return {}

        unknown_cols = [c for c in columns if c.lower().strip() not in self._KNOWN_COLUMNS]
        if not unknown_cols:
            return {}

        if not await llm_client.is_available():
            return {}

        _SYS = (
            "You are a database schema analyst. Classify column names into "
            "standard categories for a security data extraction pipeline."
        )

        lines = []
        for col in unknown_cols[:30]:  # Cap at 30 columns
            line = f"- {col}"
            if sample_values and col in sample_values:
                samples = [str(v)[:50] for v in sample_values[col][:3]]
                line += f"  (samples: {', '.join(samples)})"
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
            return {}

        mapping: dict[str, str] = {}
        valid_categories = {
            "card_number", "cvv", "expiry", "name", "username",
            "email", "password", "hash", "phone", "ssn", "iban",
            "address", "unknown",
        }

        for line in raw.strip().splitlines():
            line = line.strip()
            while line and line[0] in '-•':
                line = line[1:]
            line = line.strip()
            if ":" in line:
                parts = line.split(":", 1)
                col_name = parts[0].strip()
                category = parts[1].strip().lower().replace(" ", "_")
                if category in valid_categories and category != "unknown":
                    mapping[col_name] = category

        if mapping:
            logger.info(f"[LLM] Column classification: {len(mapping)} columns mapped")
        return mapping

    def _apply_column_mapping(
        self, rows: list[dict], mapping: dict[str, str],
    ) -> list[dict]:
        """Apply LLM column mapping — add virtual column aliases to rows.

        For each mapped column, if the canonical category maps to a known
        column set (e.g. 'password' → PASSWORD_COLUMNS), add the value
        under a standardised key so _extract_from_rows picks it up.
        """
        _CAT_TO_COL = {
            "card_number": "card_number",
            "cvv": "cvv",
            "expiry": "expiry",
            "name": "full_name",
            "username": "username",
            "email": "email",
            "password": "password",
            "hash": "password",  # Treat as password for hash identification
            "phone": "phone",
            "ssn": "ssn",
            "iban": "iban",
            "address": "address",
        }

        if not mapping:
            return rows

        for row in rows:
            for orig_col, category in mapping.items():
                if orig_col in row and category in _CAT_TO_COL:
                    canonical = _CAT_TO_COL[category]
                    if canonical not in row:
                        row[canonical] = row[orig_col]

        return rows


# ──────────────────────────────────────────────────────────────
# CLI usage
# ──────────────────────────────────────────────────────────────

def main():
    """CLI entry point for standalone dump parsing."""
    if len(sys.argv) < 2:
        print("Usage: python dump_parser.py <file_or_directory> [output_dir]")
        print("  Parses CSV/JSON/SQL/XML dump files and extracts:")
        print("    cards, creds, keys, hashes, PII, crypto wallets, IBANs, tracks")
        print("\nExamples:")
        print("  python dump_parser.py dump.csv")
        print("  python dump_parser.py database.sql")
        print("  python dump_parser.py ~/.sqlmap/output/target.com/")
        print("  python dump_parser.py /path/to/dumps/ /path/to/output/")
        sys.exit(1)
    
    target = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "parsed_output"
    
    parser = DumpParser()
    
    if os.path.isfile(target):
        report = parser.parse_file(target)
    elif os.path.isdir(target):
        # Check if it's sqlmap output
        if os.path.exists(os.path.join(target, 'dump')):
            report = parser.parse_sqlmap_output(target)
        else:
            report = parser.parse_directory(target)
    else:
        print(f"Error: {target} not found")
        sys.exit(1)
    
    # Print report
    print(parser.generate_report(report))
    
    # Save outputs
    parser.save_outputs(report, output_dir)
    print(f"\nOutputs saved to: {output_dir}/")


if __name__ == "__main__":
    main()
