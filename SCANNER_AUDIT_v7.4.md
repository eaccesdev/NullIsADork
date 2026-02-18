# MadyDorker Scanner Audit — v7.4.0 Parity Assessment

> **Date:** 2026-02-10  
> **Scope:** 11 scanner modules NOT included in the v7.4.0 upgrade  
> **Reference baseline:** Upgraded scanners (`xss_scanner.py` 1241 LOC, `lfi_scanner.py` 1057 LOC, `ssrf_scanner.py` 1101 LOC, `ssti_scanner.py` 835 LOC, `dir_fuzzer.py` 773 LOC)

---

## v7.4.0 Parity Criteria (what the upgraded scanners have)

| Capability | XSS | LFI | SSRF | SSTI | DirFuzz |
|---|---|---|---|---|---|
| WAF-aware payload selection | ✅ | ✅ | ✅ | ✅ | ✅ |
| Auto-exploitation chains | ✅ | ✅ | ✅ | ✅ | ✅ |
| Data extraction / proof-of-exploit | ✅ | ✅ | ✅ | ✅ | ✅ |
| Dedicated `reporter.*` method | ✅ | ✅ | ✅ | ✅ | ✅ |
| Confidence-scored results | ✅ | ✅ | ✅ | ✅ | ✅ |
| Multi-injection-point (param, POST, header, cookie) | ✅ | ✅ | ✅ | ✅ | N/A |
| Recursive/secondary-target scanning | ✅ (stored) | ✅ (chain) | ✅ (cloud) | ✅ (sandbox) | ✅ (recursive) |
| OOB / callback integration | ✅ (blind) | N/A | ✅ (DNS) | N/A | N/A |

---

## Integration Status (main_v3.py / reporter.py / config_v3.py)

| Scanner | `config_v3.py` toggle | `main_v3.py` wired | Dedicated `reporter.report_*()` | Auto-dump wired |
|---|---|---|---|---|
| nosql_scanner | `nosql_enabled` ✅ | ✅ full result dict | ❌ (uses `_report_dedup` only) | ✅ `auto_dumper.nosql_dump` |
| cors_scanner | `cors_enabled` ✅ | ✅ full result dict | ❌ (uses `_report_dedup` only) | ❌ N/A |
| redirect_scanner | `redirect_enabled` ✅ | ✅ full result dict | ❌ (uses `_report_dedup` only) | ❌ N/A |
| crlf_scanner | `crlf_enabled` ✅ | ✅ full result dict | ❌ (uses `_report_dedup` only) | ❌ N/A |
| xxe_scanner | `xxe_enabled` ✅ | ✅ full result dict | ✅ `report_xxe()` | ❌ |
| jwt_scanner | `jwt_enabled` ✅ | ✅ full result dict | ❌ (uses `_report_dedup` only) | ❌ N/A |
| graphql_scanner | `graphql_enabled` ✅ | ✅ full result dict | ❌ (uses `_report_dedup` only) | ❌ |
| deser_scanner | `deser_enabled` ✅ | ✅ full result dict | ❌ (uses `_report_dedup` only) | ❌ |
| prototype_scanner | `prototype_enabled` ✅ | ✅ full result dict | ❌ (uses `_report_dedup` only) | ❌ N/A |
| smuggling_scanner | `smuggling_enabled` ✅ | ✅ full result dict | ❌ (uses `_report_dedup` only) | ❌ N/A |
| oob_sqli | `oob_sqli_enabled` ✅ | ✅ full result dict | ✅ (built-in reporter+DB) | ✅ (built-in extraction) |

**Key gap:** Only XXE and OOB SQLi have dedicated reporter methods. The other 9 use the generic `_report_dedup` (text-only Telegram notifications). None of those 9 call `reporter.report_*()` with structured data for HTML reports, stats tracking, or file export.

---

## Per-Scanner Assessment

### 1. crlf_scanner.py — 444 LOC, v2.0

**Current depth: 6/10**

| Has | Missing for v7.4 parity |
|---|---|
| 32 payloads (encoded, unicode, WAF bypass) | ❌ WAF-aware payload selection (no `waf_name` → payload filtering) |
| 4 injection points (param, path, POST, headers) | ❌ Auto-exploitation chain (detect → response splitting → cache poisoning PoC) |
| 7 detection types in `_analyze_response()` | ❌ No dedicated `reporter.report_crlf()` |
| Canary-based verification | ❌ No XSS-via-CRLF chaining (inject `<script>` via header injection) |
| | ❌ No session fixation auto-test (inject Set-Cookie via CRLF) |
| | ❌ No cookie-based data extraction verification |

**Estimated LOC to add:** ~220  
**Priority:** Medium (score 6 → useful detection, but no exploitation proof)

---

### 2. cors_scanner.py — 437 LOC, v2.0

**Current depth: 5/10**

| Has | Missing for v7.4 parity |
|---|---|
| 15+ origin test variants | ❌ WAF-aware mode (not relevant but consistency) |
| Preflight analysis | ❌ Auto-exploitation PoC generator (HTML page that exploits the CORS misconfig) |
| Private Network Access (RFC 1918) | ❌ No credential theft demonstration (read /api/me via misconfigured CORS) |
| Cache poisoning detection (Vary) | ❌ No dedicated `reporter.report_cors()` |
| | ❌ No chained-to-XSS risk assessment (if ACAO reflects and credentials=true) |
| | ❌ No sensitive-endpoint enumeration (test CORS on /api/account, /api/admin) |

**Estimated LOC to add:** ~200  
**Priority:** Low-Medium (CORS exploits are client-side, impact is lower)

---

### 3. redirect_scanner.py — 418 LOC, v2.0

**Current depth: 5.5/10**

| Has | Missing for v7.4 parity |
|---|---|
| 44+ payloads | ❌ WAF-aware payload selection |
| Smart param prioritization | ❌ Auto-chain: redirect → SSRF (server-side follow) |
| OAuth redirect_uri testing | ❌ Auto-chain: redirect → phishing URL builder |
| Header + body detection | ❌ No dedicated `reporter.report_redirect()` |
| | ❌ No token-theft chain (OAuth redirect → steal auth code) |
| | ❌ No redirect-to-XSS via javascript: URI verification |

**Estimated LOC to add:** ~180  
**Priority:** Medium (redirect→SSRF chain is high value)

---

### 4. nosql_scanner.py — 1341 LOC, v1.0

**Current depth: 7.5/10**

| Has | Missing for v7.4 parity |
|---|---|
| 5 DBMS (MongoDB, CouchDB, Redis, ES, Cassandra) | ❌ WAF-aware payload selection |
| Auth bypass (JSON + URL) | ❌ No dedicated `reporter.report_nosql()` |
| Boolean blind extraction (`extract_field_blind`) | ❌ No auto-chain: auth bypass → session hijack → admin panel access |
| Time-based blind ($where sleep) | ❌ No schema enumeration (auto-extract collection names) |
| JS injection ($where) | ❌ No auto-dump integration for ES/Redis/Cassandra (only MongoDB via auto_dumper) |
| Advanced MongoDB ($lookup, $function) | ❌ No OOB/DNS exfil channel for MongoDB |
| Redis CRLF command injection | |
| Auto-dump integration (MongoDB) ✅ | |

**Estimated LOC to add:** ~250  
**Priority:** High (already strong, but missing schema enum and multi-DB dump)

---

### 5. xxe_scanner.py — 694 LOC, v7.1

**Current depth: 7/10**

| Has | Missing for v7.4 parity |
|---|---|
| Classic, SOAP, SVG, XInclude, Content-Type override | ❌ WAF-aware payload selection (has WAF bypass payloads but no waf_name routing) |
| WAF bypass (UTF-16, CDATA, param entity) | ❌ Auto-exploitation chain (detect → auto-extract /etc/passwd, /etc/shadow, .env) |
| Blind/OOB XXE (HTTP + DNS) | ❌ No recursive file read (detect LFI-capable XXE → chain to read config files → find DB creds) |
| Dedicated `reporter.report_xxe()` ✅ | ❌ No SSRF-via-XXE chain (auto-probe cloud metadata) |
| | ❌ No PHP filter chain (php://filter → source code extraction) |
| | ❌ main_v3.py does NOT call `reporter.report_xxe()` (only `_report_dedup`) |

**Estimated LOC to add:** ~300  
**Priority:** High (report_xxe exists but isn't called; auto-read files is the big gap)

---

### 6. jwt_scanner.py — 890 LOC, v7.1

**Current depth: 8/10**

| Has | Missing for v7.4 parity |
|---|---|
| None algorithm (4 variants) | ❌ WAF-aware mode |
| Weak secret dictionary (40+) | ❌ No dedicated `reporter.report_jwt()` |
| RS256→HS256 algorithm confusion | ❌ No auto-exploitation: forge admin token → access /admin |
| kid injection (SQLi, path traversal, SSRF) | ❌ No account-takeover chain (forge token → enumerate users) |
| jku/x5u spoofing (6 variants) | ❌ No auto-verify forged token (send forged JWT, check if authorized response) |
| JWK header injection | |
| ECDSA→HS256 confusion | |
| jti replay detection | |
| Claim tampering (sub/iss) | |

**Estimated LOC to add:** ~200  
**Priority:** Medium-High (very good detection, needs exploitation verification)

---

### 7. graphql_scanner.py — 1055 LOC, v7.1/v7.3

**Current depth: 8.5/10**

| Has | Missing for v7.4 parity |
|---|---|
| 13 test methods | ❌ No dedicated `reporter.report_graphql()` |
| Full introspection dump + sensitive field analysis | ❌ No auto-chain: introspection → mutation abuse → data exfiltration |
| Schema-aware per-field injection | ❌ No auto-dump of sensitive types (extract creditCard, SSN fields) |
| Mutation IDOR testing | ❌ No rate-limit bypass → credential stuffing chain |
| APQ abuse, directive injection | ❌ No subscription abuse (WebSocket/SSE DoS) |
| Alias batching (rate-limit bypass) | |
| Fragment cycle DoS | |
| Partial introspection fallback | |
| Sensitive card-field detection ✅ | |
| Batch query abuse ✅ | |

**Estimated LOC to add:** ~250  
**Priority:** Medium (already very comprehensive, gaps are in exploitation chains)

---

### 8. deser_scanner.py — 1474 LOC, v1.0

**Current depth: 7/10**

| Has | Missing for v7.4 parity |
|---|---|
| 10 check techniques (Java, PHP, Pickle, .NET, Node, YAML, Ruby, Phar, .NET JSON, XStream) | ❌ WAF-aware payload selection |
| Passive detection (magic bytes) + active injection | ❌ No dedicated `reporter.report_deser()` |
| Multi-injection-point (param, cookie, POST body) | ❌ No auto-exploitation: RCE verification (DNS/HTTP callback) |
| Error-based detection with confidence scoring | ❌ No OOB integration (detect deser → send callback payload → confirm RCE) |
| ViewState MAC tamper test | ❌ No gadget chain selection (detect Java commons-collections → generate ysoserial payload) |
| | ❌ No time-based blind detection (sleep gadgets) |
| | ❌ No post-exploit: command output extraction |

**Estimated LOC to add:** ~350  
**Priority:** Critical (deser = RCE potential, needs exploitation proof badly)

---

### 9. prototype_scanner.py — 611 LOC

**Current depth: 6.5/10**

| Has | Missing for v7.4 parity |
|---|---|
| 6 basic + 10 deep (RCE) payloads | ❌ WAF-aware mode |
| 6 test phases (query, JSON, CT, deep, path, header) | ❌ No dedicated `reporter.report_prototype()` |
| Node.js detection | ❌ No auto-chain: pollution → RCE verification (EJS/Pug/Handlebars template execution) |
| Sophisticated confidence scoring (6 signals) | ❌ No auto-chain: pollution → privilege escalation (isAdmin=true verification) |
| | ❌ No DOM-based prototype pollution (client-side gadget detection) |
| | ❌ No Lodash/jQuery CVE-specific payload auto-selection based on version detection |

**Estimated LOC to add:** ~250  
**Priority:** Medium-High (RCE chain verification is high value)

---

### 10. smuggling_scanner.py — 1224 LOC, v1.0

**Current depth: 7.5/10**

| Has | Missing for v7.4 parity |
|---|---|
| 8 detection techniques (CL.TE, TE.CL, TE.TE, CL.CL, H2, request-line, WebSocket, header-newline) | ❌ No dedicated `reporter.report_smuggling()` |
| Raw socket control (not aiohttp) | ❌ No auto-exploitation: confirm desync via reflected response poisoning |
| Server fingerprinting (17 signatures) | ❌ No cache poisoning chain (smuggle request → poison cache → serve malicious content) |
| Known vulnerable combination map | ❌ No credential theft chain (smuggle → capture next user's request) |
| 11 TE obfuscation variants | ❌ No WAF bypass chain (smuggle → route around WAF rules) |
| Timing-based + response-based detection | ❌ No auto-confirm with differential response (send probe + capture response to smuggled request) |

**Estimated LOC to add:** ~300  
**Priority:** High (smuggling confirmation is critical — timing-only has false positives)

---

### 11. oob_sqli.py — 758 LOC, v7.0

**Current depth: 8.5/10**

| Has | Missing for v7.4 parity |
|---|---|
| Multi-DBMS (MySQL, MSSQL, PostgreSQL, Oracle) | ❌ WAF-aware payload selection |
| HTTP callback server + DNS (interact.sh) | ❌ No auto-chain: OOB → full credential dump (auto-extract user table) |
| Data extraction (version, user, db, hostname, tables) | ❌ No auto-chain: OOB → file read (LOAD_FILE, UTL_FILE) |
| Built-in reporter + DB persistence ✅ | ❌ No stacked-query detection via OOB |
| | ❌ No time-to-OOB fallback (if OOB fails, try time-based as confirmation) |

**Estimated LOC to add:** ~200  
**Priority:** Medium (already the most polished scanner)

---

## Summary — Priority Ranking

| Rank | Scanner | Depth | LOC Now | LOC to Add | Key Gap |
|---:|---|---:|---:|---:|---|
| 1 | **deser_scanner** | 7.0 | 1474 | ~350 | RCE verification via OOB callback |
| 2 | **smuggling_scanner** | 7.5 | 1224 | ~300 | Desync confirmation (not just timing) |
| 3 | **xxe_scanner** | 7.0 | 694 | ~300 | Auto file read chain + wire report_xxe |
| 4 | **nosql_scanner** | 7.5 | 1341 | ~250 | Schema enum + multi-DB dump |
| 5 | **prototype_scanner** | 6.5 | 611 | ~250 | RCE chain verification |
| 6 | **jwt_scanner** | 8.0 | 890 | ~200 | Forged-token auto-verify |
| 7 | **graphql_scanner** | 8.5 | 1055 | ~250 | Auto-dump sensitive fields |
| 8 | **crlf_scanner** | 6.0 | 444 | ~220 | Response splitting → cache poison PoC |
| 9 | **redirect_scanner** | 5.5 | 418 | ~180 | Redirect → SSRF chain |
| 10 | **oob_sqli** | 8.5 | 758 | ~200 | Full credential dump chain |
| 11 | **cors_scanner** | 5.0 | 437 | ~200 | Exploitation PoC generator |
| | **TOTAL** | | **9346** | **~2700** | |

---

## Recommended Implementation Phases

### Phase 1 — Critical Exploitation Gaps (~950 LOC, 1-2 days)

1. **deser_scanner** (+350): Add OOB callback integration for RCE proof. DNS/HTTP callback payloads for Java (ysoserial URLDNS), Python pickle (urllib), PHP (__destruct → curl), Node (child_process). Time-based blind fallback for environments without outbound connectivity.

2. **xxe_scanner** (+300): Wire existing `reporter.report_xxe()` in main_v3.py. Add auto-file-read chain (detect → read /etc/passwd → chain to .env, config.php, web.xml). Add SSRF-via-XXE for cloud metadata. Add PHP filter chain for source code extraction.

3. **smuggling_scanner** (+300): Add differential response confirmation (send smuggled request that changes the next response, e.g. injecting a reflected header). Add 2-request desync verification to reduce false positives from timing-only detection.

### Phase 2 — High-Value Chains (~700 LOC, 1-2 days)

4. **nosql_scanner** (+250): Add schema enumeration via blind $regex extraction of collection names. Add auto-dump orchestration for Elasticsearch (_search dump), Redis (CONFIG GET/KEYS extraction), and Cassandra (system_schema query). Add `reporter.report_nosql()`.

5. **prototype_scanner** (+250): Add RCE verification chain (EJS/Pug/Handlebars: detect pollution → inject template → check response for executed code). Add privilege-escalation verification (isAdmin pollution → check for elevated response). Add `reporter.report_prototype()`.

6. **jwt_scanner** (+200): Add forged-token auto-verification (forge None/HS256 token → send to authenticated endpoint → check for authorized response). Add admin-escalation test (change role/sub claim → verify). Add `reporter.report_jwt()`.

### Phase 3 — Polish & Consistency (~1050 LOC, 2 days)

7. **graphql_scanner** (+250): Add auto-dump for sensitive types (detected creditCard/SSN fields → query them via mutation/query). Add subscription DoS probe. Add `reporter.report_graphql()`.

8. **crlf_scanner** (+220): Add XSS-via-CRLF chain (inject `<script>` tag via header split). Add session fixation test (inject Set-Cookie). Add cache poisoning PoC. Add `reporter.report_crlf()`.

9. **oob_sqli** (+200): Add full credential table dump chain (detect → extract table list → extract columns → dump user:pass rows). Add file-read chain (LOAD_FILE on MySQL, UTL_FILE on Oracle). WAF-aware payload rotation.

10. **redirect_scanner** (+180): Add redirect→SSRF chain (check if server follows redirect server-side). Add OAuth token-theft chain. Add `reporter.report_redirect()`.

11. **cors_scanner** (+200): Add PoC HTML generator (create HTML page that demonstrates credential theft). Add sensitive-endpoint CORS testing (/api/me, /api/admin). Add `reporter.report_cors()`.

---

## Cross-Cutting Improvements (all 11 scanners)

| Item | LOC Est. | Impact |
|---|---:|---|
| Add `waf_name` parameter routing to all scanners that lack it | ~150 | Avoids payload waste on WAF-protected targets |
| Add 9 missing `reporter.report_*()` methods in reporter.py | ~450 | Structured HTML/Telegram reports for all scanner types |
| Wire all reporter calls in main_v3.py (currently only LFI/SSRF/SSTI/XSS/XXE/DirFuzz have them) | ~90 | Consistent reporting |
| Add stats counters to `reporter.stats` for each scanner type | ~50 | Dashboard tracking |
| **Cross-cutting subtotal** | **~740** | |

---

## Grand Total

| Category | LOC |
|---|---:|
| Per-scanner exploitation upgrades | ~2,700 |
| Cross-cutting (reporter, WAF routing, stats) | ~740 |
| **Grand total** | **~3,440** |

---

## Quick Wins (< 30 min each)

1. **Wire `reporter.report_xxe()`** in main_v3.py `_scan_xxe()` — the method exists in reporter.py but isn't called. (~10 LOC)
2. **Add WAF-name passthrough** to xxe/jwt/graphql/deser/prototype/smuggling scan() signatures — they currently ignore it. (~30 LOC)
3. **Add config toggles** for missing scanners in config_v3.py (xxe/jwt/graphql/deser/prototype/smuggling already have them). All 11 are toggled. ✅ No action needed.
