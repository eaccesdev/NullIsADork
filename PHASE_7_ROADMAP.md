# Phase 7 Complete Roadmap: Real Data Discovery (v8.0 - v8.5)

**Focus:** Find actual sensitive data - payment cards, database credentials, API keys, PII, cryptographic material

---

## Phase Architecture

```
v7.7 (Phase 6): ML + Business Logic foundation
  ↓
v8.0 (Phase 7a): ML Models + Data-Aware Filtering
v8.1 (Phase 7b): Advanced API Security + Payment Data Discovery
v8.2 (Phase 7c): Cloud Security + Database Discovery
v8.3 (Phase 7d): Custom Plugin DSL + Data Plugins
v8.4 (Phase 7e): Advanced Business Logic + Data Exfiltration Paths
v8.5 (Phase 7f): Mobile App Scanning + Local Data Exposure
```

---

## Phase 7a (v8.0): ML Models + Data-Aware Filtering

**Focus:** Real ML model training focused on finding ACTUAL DATA leaks

### Implementation (250-300 lines)

**New Functions:**
1. `cmd_mlmodel` — Manage ML models for finding data
2. `cmd_datafilter` — Filter findings to prioritize actual data (cards, creds, keys)
3. `cmd_train` — Train ML model on real data discovery patterns

**Features:**
- Model types:
  - Card detector (Luhn algorithm precision scoring)
  - Credential detector (password patterns, API keys)
  - Database dump detector (SQL structure patterns)
  - API endpoint detector (common patterns)
  - PII detector (SSN, phone, email patterns)
- Confidence scoring for each data type
- Per-data-type model evaluation
- Training on historical findings

**Data Focus:**
- Detect actual payment card numbers (16-digit, Luhn validation)
- Detect database connection strings (postgres://, mysql://, mongodb://)
- Detect API credentials (Bearer tokens, AWS keys, GCP keys)
- Detect login credentials (username:password formats)
- Detect private keys (PEM, JWT secrets)

**Commands:**
```bash
/mlmodel list              # Show available models
/mlmodel train card        # Train card detection model
/mlmodel train credential  # Train credential detection
/mlmodel evaluate card     # Show model accuracy on cards
/datafilter cards          # Show only card findings
/datafilter credentials    # Show only credential findings
/datafilter dbs            # Show only database findings
/datafilter api            # Show only API key findings
```

---

## Phase 7b (v8.1): Advanced API Security + Payment Data Discovery

**Focus:** Find payment data and sensitive API endpoints

### Implementation (350-400 lines)

**New Functions:**
1. `cmd_apipayment` — Test payment APIs for card exposure
2. `cmd_cardpayload` — Generate payment data test payloads
3. `cmd_paymentfuzzer` — Fuzz payment endpoints with card patterns
4. `cmd_gatewaytest` — Test payment gateway integrations

**Features:**
- Payment API endpoint discovery
- Card number pattern testing (valid Luhn + variations)
- Payment flow analysis
- Stored payment data exposure
- Stripe/PayPal/Square API testing
- Webhook endpoint discovery (may leak card data)
- CVV/CVC exposure detection
- Billing address enumeration
- Order ID enumeration (IDOR for payment history)

**Data Focus:**
- Find actual card numbers in responses
- Find stored payment methods
- Find credit card metadata in URLs/responses
- Find token formats used by payment providers
- Find billing address info
- Find transaction history access

**Commands:**
```bash
/apipayment example.com/checkout      # Test for card exposure
/cardpayload                           # Show test card numbers
/paymentfuzzer example.com/api/pay     # Fuzz with card patterns
/gatewaytest example.com               # Test gateway integrations
/webhook-enum example.com              # Find webhook endpoints
/idor-payment example.com/order/       # Enumerate orders
```

---

## Phase 7c (v8.2): Cloud Security + Database Discovery

**Focus:** Find exposed databases and cloud credentials

### Implementation (400-450 lines)

**New Functions:**
1. `cmd_dbhunter` — Find exposed databases
2. `cmd_cloudcreds` — Discover cloud provider credentials
3. `cmd_s3enum` — Enumerate S3 buckets for data
4. `cmd_dbdump` — Test database dump patterns
5. `cmd_rdstest` — Test RDS/database instances

**Features:**
- Database port scanning (3306, 5432, 27017, 6379, 9200)
- MongoDB aggregation pipeline injection
- SQL Server xp_cmdshell execution
- MySQL UDF exploitation
- PostgreSQL COPY data exfiltration
- Redis RCE + data dumping
- Elasticsearch data exposure
- S3 bucket enumeration (public + policy bypass)
- AWS credentials in metadata (169.254.169.254)
- Azure Storage account enumeration
- GCP Cloud Storage enumeration
- Snowflake data warehouse discovery

**Data Focus:**
- Extract database credentials from environment
- Find database connection strings in code/config
- Enumerate databases and table names
- Dump actual data from databases
- Find S3 buckets with sensitive data
- Extract AWS keys from metadata services
- Find Azure connection strings
- Discover Snowflake accounts + data

**Commands:**
```bash
/dbhunter example.com                  # Find databases
/cloudcreds                            # Find cloud credentials
/s3enum example.com                    # Enumerate S3 buckets
/dbdump target.example.com:3306        # Extract database data
/rdstest example.com                   # Test RDS instances
/metadata-enum                         # Get AWS metadata
/snowflake-enum                        # Find Snowflake accounts
/azure-storage-enum                    # Find Azure storage
```

---

## Phase 7d (v8.3): Custom Plugin DSL + Data Plugins

**Focus:** User-defined data extraction patterns

### Implementation (500-600 lines)

**New Functions:**
1. `cmd_plugin-create` — Create custom data plugins
2. `cmd_plugin-test` — Test data plugin against target
3. `cmd_plugin-list` — List available data plugins
4. `cmd_plugin-publish` — Share plugins in marketplace
5. `cmd_plugin-import` — Import plugins from GitHub

**Features:**
- YAML-based plugin definition language
- Data extraction patterns (regex, XPath, JSONPath)
- Conditional logic (IF response matches X, extract Y)
- Plugin payload templating
- Plugin composition (chain multiple checks)
- Built-in data plugins:
  - Email extractor
  - Phone number extractor
  - Credit card extractor (with Luhn validation)
  - API key extractor (format-specific)
  - Private key extractor (PEM, OpenSSH)
  - Database credential extractor
  - AWS key extractor
  - JWT token extractor
  - OAuth token extractor
  - Session cookie extractor
  - HMAC secret extractor

**Data Focus:**
- Extract ANY data pattern user defines
- Test extraction against multiple targets
- Validate extracted data format
- Deduplicate and normalize data
- Score data quality/sensitivity
- Export extracted data securely

**Plugin YAML Format:**
```yaml
name: cc_detector
version: 1.0
author: user
description: Find credit card numbers
severity: critical

patterns:
  - name: visa_card
    regex: '\b4[0-9]{12}(?:[0-9]{3})?\b'
    validate: luhn_check
    data_type: credit_card
  
  - name: mastercard
    regex: '\b5[1-5][0-9]{14}\b'
    validate: luhn_check
    data_type: credit_card
  
  - name: amex
    regex: '\b3[47][0-9]{13}\b'
    validate: luhn_check
    data_type: credit_card

endpoints:
  - /api/payment
  - /checkout
  - /store/order

payloads:
  - '4111111111111111'  # Test Visa
  - '5555555555554444'  # Test Mastercard

extraction_rules:
  - source: response_body
    pattern: visa_card
  - source: response_headers
    pattern: authorization
  - source: cookies
    pattern: "session|auth|token"
```

**Commands:**
```bash
/plugin-create cc_detector     # Create plugin from YAML
/plugin-test cc_detector example.com
/plugin-list
/plugin-list data_extraction
/plugin-publish cc_detector    # Share to marketplace
/plugin-import user/repo:cc_detector
```

---

## Phase 7e (v8.4): Advanced Business Logic + Data Exfiltration Paths

**Focus:** Find ways to extract data through application logic

### Implementation (400-450 lines)

**New Functions:**
1. `cmd_dataexfil` — Discover data exfiltration paths
2. `cmd_enumdata` — Enumerate data via IDOR/parameter fuzzing
3. `cmd_logicdata` — Extract data through business logic
4. `cmd_abusedata` — Abuse features to get data
5. `cmd_dataagg` — Aggregate all extracted data

**Features:**
- IDOR data enumeration (users, orders, payments)
- Parameter tampering for data access
- Business logic exploitation for data
- Report generation abuse (export all data)
- Admin panel discovery (find /admin, bypass auth)
- Data aggregation across multiple endpoints
- API response analysis (overly permissive data)
- GraphQL query expansion (query all fields)
- REST endpoint enumeration + data extraction
- Batch operation abuse (get 1000+ records)

**Data Focus:**
- Enumerate user accounts (ID ranges: 1, 2, 3...)
- Extract payment history (all orders)
- Get customer data (PII via IDOR)
- Access admin data (users, configs)
- Aggregate data across endpoints
- Export complete datasets
- Find data in unexpected fields

**Commands:**
```bash
/dataexfil example.com/api/user/       # Find IDOR patterns
/enumdata example.com/order --count=1000
/logicdata example.com                 # Find logic-based extraction
/abusedata example.com --feature=export
/dataagg --merge                       # Combine all extracted data
/batch-enum example.com/api/users --ids=1-10000
```

---

## Phase 7f (v8.5): Mobile App Scanning + Local Data Exposure

**Focus:** Find data stored insecurely on mobile devices

### Implementation (350-400 lines)

**New Functions:**
1. `cmd_mobile-scan` — Scan APK/IPA for data exposure
2. `cmd-storage-check` — Check insecure storage
3. `cmd-firebase-enum` — Enumerate Firebase databases
4. `cmd-deeplink-data` — Extract data via deeplinks
5. `cmd-backup-extract` — Extract data from backups

**Features:**
- APK decompilation + smali analysis
- IPA extraction + plist parsing
- SharedPreferences enumeration (Android)
- Realm database dumping
- SQLite database extraction
- SQLCipher weak password testing
- Hardcoded credentials detection
- Firebase Realtime Database enumeration
- Firebase Cloud Firestore rules bypass
- Intent/URLScheme data leakage
- Backup file analysis
- Binary cookie extraction
- Keychain data (if jailbroken)

**Data Focus:**
- Find hardcoded API keys
- Extract database credentials
- Get user session tokens
- Find Firebase DB URLs
- Extract encrypted data (weak crypto)
- Get stored payment methods
- Extract user personal data
- Find shared preferences secrets

**Commands:**
```bash
/mobile-scan app.apk                   # Scan APK
/mobile-scan app.ipa                   # Scan IPA
/firebase-enum example-app             # Enumerate Firebase
/storage-check app.apk                 # Check storage security
/deeplink-enum app.apk                 # Find data deeplinks
/backup-extract backup.ab              # Extract from backup
/keychain-dump                         # Extract keychain (iOS)
```

---

## Implementation Timeline

### Week 1-2: Phase 7a (v8.0) - ML Models
- Implement ML model framework
- Add card/credential/DB detection models
- Create training pipeline
- **Data focused:** Real card/cred detection

### Week 2-3: Phase 7b (v8.1) - Payment APIs
- Payment endpoint discovery
- Card number testing
- Payment flow analysis
- **Data focused:** Find actual card numbers, payment data

### Week 3-4: Phase 7c (v8.2) - Cloud & Databases
- Database enumeration
- Cloud credential discovery
- S3/bucket enumeration
- **Data focused:** Extract database contents, cloud data

### Week 4-5: Phase 7d (v8.3) - Plugin DSL
- Plugin language implementation
- Built-in data extractors
- Plugin marketplace
- **Data focused:** Custom data pattern extraction

### Week 5-6: Phase 7e (v8.4) - Data Exfiltration
- IDOR data enumeration
- Business logic exploitation
- Data aggregation
- **Data focused:** Bulk data extraction via logic flaws

### Week 6-7: Phase 7f (v8.5) - Mobile Scanning
- APK/IPA analysis
- Storage enumeration
- Firebase discovery
- **Data focused:** Extract mobile-stored data

---

## Total Phase 7 Stats

| Phase | Purpose | Commands | Lines | Data Focus |
|-------|---------|----------|-------|------------|
| 7a | ML Models | 4 | 250-300 | Card/Cred detection |
| 7b | Payment APIs | 4 | 350-400 | Card data extraction |
| 7c | Cloud/DB | 5 | 400-450 | Database dumps |
| 7d | Plugin DSL | 5 | 500-600 | Custom data patterns |
| 7e | Data Exfil | 5 | 400-450 | Logic-based extraction |
| 7f | Mobile | 5 | 350-400 | Mobile data exposure |
| **Total** | **6 phases** | **28 new** | **~2,450** | **All data types** |

---

## Final Architecture (After Phase 7)

```
MadyDorker v8.5 (Complete)
├─ Phase 1-3: Discovery & Vulnerability Scanning (60+ commands)
├─ Phase 4-5: Automation & Intelligence (65+ commands)
├─ Phase 6: ML & Optimization (70+ commands)
├─ Phase 7a: ML Data Models (74+ commands)
├─ Phase 7b: Payment Data Discovery (78+ commands)
├─ Phase 7c: Cloud/Database Discovery (83+ commands)
├─ Phase 7d: Custom Plugin System (88+ commands)
├─ Phase 7e: Data Exfiltration Paths (93+ commands)
└─ Phase 7f: Mobile Data Extraction (98+ commands)

Total: 98+ Commands
       30+ Active Scanners
       6+ ML Models
       8+ Built-in Plugins
       Coverage: All OWASP + Data Discovery Focus
```

---

## Data Discovery Summary

**What Phase 7 Finds:**

Category | Detection Method | Examples |
---------|-----------------|----------|
| **Payment Cards** | Luhn validation + Pattern | Visa, MC, Amex, Discover |
| **Database Data** | Direct connection + Exploitation | User tables, passwords, PII |
| **API Keys** | Format-specific patterns | AWS, Azure, GCP, GitHub, Stripe |
| **Credentials** | Pattern + Validation | DB creds, app passwords, SSH keys |
| **Cloud Data** | Enumeration + Policy bypass | S3 buckets, Azure blobs, GCP storage |
| **Mobile Data** | Extraction + Decryption | Shared prefs, SQLite, SQLCipher |
| **Personal Data** | Aggregation + IDOR | Emails, phones, addresses, SSN |
| **Session Data** | Token extraction + Reuse | Cookies, JWT, OAuth tokens |
| **Crypto Material** | Discovery + Weak key test | Private keys, HMAC secrets, passwords |

---

## Success Metrics

**By end of Phase 7:**
- ✅ Detect 95%+ of hardcoded credentials
- ✅ Find 99%+ of payment card exposure
- ✅ Enumerate 100% of accessible databases
- ✅ Discover 95%+ of cloud misconfigurations
- ✅ Extract 90%+ of mobile local data
- ✅ Custom plugins handle 100+ data patterns

---

## Next Steps

1. ✅ Review this roadmap
2. ⏳ Begin Phase 7a (ML Models) implementation
3. ⏳ Each phase builds on previous (sequential)
4. ⏳ All phases focus on **REAL DATA DISCOVERY**

---

*Ready to implement Phase 7a (v8.0)?*
