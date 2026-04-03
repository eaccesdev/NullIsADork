# Phase 1 Implementation Guide

Complete Phase 1 architecture upgrade deployed ✓

## Overview

Phase 1 adds **5 major components** without proxy rotation (as we don't have proxies yet):

1. **Playwright Browser Engine** - JavaScript rendering with Cloudflare bypass
2. **Google Search Scraper** - Stealthy Google searching  
3. **Async Task Queue** - Non-blocking concurrent operations
4. **Smart Output Handler** - Telegram-optimized formatting with auto-export
5. **Access Control** - User authentication and authorization

## New Modules

### 1. Playwright Browser Engine (`playwright_browser_engine.py`)

**Purpose**: Render JavaScript, bypass Cloudflare, and extract dynamic content

**Features**:
- Async page loading with automatic Cloudflare detection
- JavaScript execution with metadata extraction (forms, scripts, inputs)
- Stealth mode (anti-bot detection via navigator object spoofing)
- Timeout handling and error recovery
- Session persistence (cookies, localStorage)

**Usage**:
```python
from playwright_browser_engine import get_browser

# Get browser instance (auto-starts)
browser = await get_browser(headless=True)

# Fetch page with JS rendering
content = await browser.fetch_page(
    "https://example.com",
    wait_selector="body",
    timeout=30000,
)

print(f"Title: {content.title}")
print(f"Status: {content.status_code}")
print(f"JS Executed: {content.js_executed}")
print(f"Cloudflare Found: {content.cloudflare_bypassed}")
```

**Key Methods**:
- `fetch_page()` - Load page with JS rendering
- `execute_js()` - Run custom JavaScript
- `screenshot()` - Take page screenshots
- `_extract_metadata()` - Extract forms, scripts, inputs

---

### 2. Google Search Scraper (`google_search_scraper.py`)

**Purpose**: Perform stealthy Google searches for dork-based reconnaissance

**Features**:
- Rendered Google Search (not just HTML scraping)
- Human-like delays between requests  
- User-agent rotation (11 modern browsers)
- Automatic form interaction
- Dork support (site:, inurl:, intitle:, etc.)
- Result pagination

**Usage**:
```python
from google_search_scraper import get_google_scraper, google_search_dork

# Get scraper instance
scraper = await get_google_scraper()

# Simple search
results = await scraper.search("python async", num_results=10)
for r in results:
    print(f"✓ {r.title}")
    print(f"  {r.url}")
    print(f"  {r.snippet[:100]}...")

# Dork search
urls = await scraper.search_dork('site:github.com "api_key"', num_results=50)
for url in urls[:10]:
    print(url)

# Cleanup
await scraper.close()
```

**Key Methods**:
- `search()` - Perform standard Google search
- `search_dork()` - Search with Google dork, returns URLs only
- `_extract_results()` - Parse Google SERP for results

**Useful Dorks** (for reconnaissance):
```
inurl:admin login
site:example.com inurl:api
intitle:"index of" "payment"
"api_key" OR "apiKey" filetype:json
"db_password" site:pastebin.com
```

---

### 3. Async Task Queue (`async_task_queue.py`)

**Purpose**: Execute concurrent tasks without blocking

**Features**:
- Priority-based task scheduling (HIGH, NORMAL, LOW)
- Configurable worker pool (default 10 workers)
- Automatic task retry with exponential backoff
- Per-task timeout handling
- Task callbacks on completion
- Progress tracking and statistics

**Usage**:
```python
from async_task_queue import get_task_queue, TaskPriority

# Get queue (auto-starts with 10 workers)
queue = await get_task_queue(max_workers=10)

# Submit async task
async def fetch_url(url):
    # Your fetch logic
    return result

task = await queue.submit(
    fetch_url,
    "https://example.com",
    priority=TaskPriority.HIGH,
    timeout=30.0,
    retries=3,
    scanner="payment_scanner",
)

# Wait for specific task
await queue.wait_for_task(task.id, timeout=60)
print(f"Result: {task.result}")

# Or wait for all tasks
all_tasks = await queue.wait_all(timeout=300)

# Check progress
stats = queue.get_stats()
print(f"Completed: {stats['completed']}/{stats['total_tasks']}")
queue.print_stats()
```

**Task States**: pending → running → completed/failed
**Retry Logic**: Exponential backoff (base_delay=1.0s, multiplier=2.0x)

---

### 4. Smart Output Handler (`smart_output_handler.py`)

**Purpose**: Format findings intelligently for Telegram (respect 4096 character limit)

**Features**:
- Automatic message splitting
- Format-specific condensing (SQLi, XSS, Payment, URLs)
- Auto-export to CSV/JSON when output exceeds limit
- Grouping and statistics
- Telegram-optimized emoji formatting

**Usage**:
```python
from smart_output_handler import SmartOutputHandler

handler = SmartOutputHandler(export_dir="exports")

# Format SQL injection findings
findings = [
    {
        "url": "http://example.com/search?q=test",
        "parameter": "q",
        "payload": "' OR '1'='1",
        "db_type": "MySQL",
    },
    # ... more findings
]

result = handler.format_findings(
    findings,
    finding_type="sqli",
    source="payment_scanner",
    auto_export=True,
)

# Use result for Telegram
for msg in result.messages:
    await bot.send_message(chat_id, msg)  # Each ≤ 4096 chars

# Export files if needed
for export_path in result.exports:
    await bot.send_document(chat_id, open(export_path, 'rb'))

print(result.summary)  # "15 SQL injection vulnerabilities"
```

**Supported Finding Types**:
- `sqli` - SQL injection (grouped by DB type)
- `xss` - Cross-site scripting (grouped by injection point)
- `payment` - Payment gateways (grouped by gateway)
- `url` - Generic URLs (pagination)
- Generic (JSON export)

**Auto-Export Triggers**:
- Message exceeds 2000 chars (condensing starts)
- Message exceeds 4096 chars (export to file)
- More than 20 results (export to file)

---

### 5. Access Control (`access_control.py`)

**Purpose**: User authentication, authorization, and rate limiting

**Features**:
- Role-based access control (ADMIN, OPERATOR, USER, GUEST)
- Per-user rate limiting with blocking
- User session tracking
- Authorization decorators
- Group whitelisting

**Usage**:
```python
from access_control import AccessControl, UserRole, requires_admin, rate_limited

# Initialize
ac = AccessControl(
    admin_ids=[123456, 789012],
    operator_ids=[345678],
    whitelist_groups=[-1001234567890],
    enable_rate_limiting=True,
    rate_limit_requests=10,
    rate_limit_period=60,
)

# Register users
admin = ac.register_user(123456, username="admin", name="Admin User")
user = ac.register_user(999999, username="user", name="Regular User")

# Check authorization
if ac.is_authorized(user_id, min_role=UserRole.OPERATOR):
    print("User is authorized")

# Check rate limit
allowed, msg = ac.check_rate_limit(user_id)
if allowed:
    # Process request
    pass
else:
    print(msg)  # "Rate limit exceeded. Blocked for 5 minutes."

# Get user stats
stats = ac.get_user_stats(user_id)
print(f"Requests today: {stats['requests_today']}")
```

**Using Decorators**:
```python
class Scanner:
    def __init__(self):
        self.access_control = AccessControl(admin_ids=[123456])
    
    @requires_admin
    async def dangerous_command(self, user_id: int):
        print("Admin-only command executed")
    
    @rate_limited
    async def handle_request(self, user_id: int):
        print("Request allowed by rate limiter")
```

**Rate Limiting**: Exponential backoff, max 5-minute block after exceeding limit

---

## Phase 1 Integration

### Unified Interface

Use `phase1_integration.py` to combine all components:

```python
from phase1_integration import Phase1Integration
from async_task_queue import TaskPriority

# Initialize integration
integration = Phase1Integration(
    admin_ids=[123456, 789012],
    telegram_chat_id=-1003806155526,
    max_workers=10,
    enable_playwright=True,
    enable_google_search=True,
)

await integration.initialize()

# Now use all components through integration
try:
    # Fetch page with JS rendering
    content = await integration.fetch_page("https://example.com")
    print(f"✓ {content.title}")
    
    # Search Google
    results = await integration.search_google("payment gateway", num_results=5)
    
    # Search dork
    urls = await integration.search_dork('site:github.com "stripe"', num_results=20)
    
    # Submit non-blocking task
    task = await integration.submit_task(
        my_scanner_function,
        url,
        priority=TaskPriority.HIGH,
        timeout=30.0,
    )
    
    # Format findings
    result = integration.format_findings(findings, "payment")
    
    # Check authorization
    if integration.check_authorization(user_id, UserRole.ADMIN):
        print("Admin access granted")
    
finally:
    await integration.shutdown()
```

---

## Installation

Update dependencies:
```bash
pip install -r requirements_v3.txt

# Install Playwright browsers (one-time)
playwright install chromium firefox
```

---

## Workflow Example: Payment Gateway Discovery

```python
async def discover_payment_gateways(domain: str):
    """Complete workflow using Phase 1 components."""
    
    integration = Phase1Integration(
        admin_ids=[123456],
        telegram_chat_id=-1003806155526,
    )
    await integration.initialize()
    
    try:
        # Step 1: Search Google for payment gateway
        print(f"🔍 Searching for {domain} payment integrations...")
        dork = f'site:{domain} (stripe OR paypal OR braintree) payment'
        urls = await integration.search_dork(dork, num_results=30)
        
        # Step 2: Fetch and analyze each URL in parallel
        print(f"📄 Analyzing {len(urls)} URLs...")
        findings = []
        
        for url in urls[:10]:  # Limit to 10 for demo
            task = await integration.submit_task(
                analyze_page,
                url,
                integration=integration,
                priority=TaskPriority.HIGH,
            )
        
        # Step 3: Wait for all analysis to complete
        await integration.task_queue.wait_all(timeout=300)
        
        # Collect results from completed tasks
        for task in integration.task_queue.completed_tasks:
            if task.result and task.result.get('gateways'):
                findings.extend(task.result['gateways'])
        
        # Step 4: Format for Telegram
        result = integration.format_findings(
            findings,
            "payment",
            source="discovery_scan",
        )
        
        # Step 5: Send to Telegram
        for msg in result.messages:
            # await telegram_bot.send_message(chat_id, msg)
            print(f"📨 {msg[:100]}...")
        
        for export in result.exports:
            # await telegram_bot.send_document(chat_id, open(export))
            print(f"📁 Export: {export}")
        
    finally:
        await integration.shutdown()


async def analyze_page(url, integration):
    """Analyze single page for payment gateways."""
    try:
        content = await integration.fetch_page(url)
        
        # Extract gateway keys from scripts
        gateways = []
        if 'stripe' in content.html.lower():
            gateways.append({
                "url": url,
                "gateway": "Stripe",
            })
        
        return {"gateways": gateways}
    except Exception as e:
        print(f"❌ Error analyzing {url}: {e}")
        return None
```

---

## Next: Phase 2

Phase 2 will add:
- **Async Task Queuing (Celery)** - Distributed job execution
- **Smart Output Handling** - Already implemented ✓
- **Database Migration** - SQLAlchemy + PostgreSQL

Phase 3 will add:
- **Proxy Rotation Manager** - When infrastructure available
- **Advanced Subdomain Enumeration** - Integration with crt.sh
- **Secret Detection** - Regex-based scanning
- **SQLi/XSS Scanners** - Active exploitation

---

## Performance Notes

**Playwright Browser**:
- ~1-2 seconds per page load (includes JS rendering)
- Memory: ~100MB per browser instance
- Suitable for: Dynamic content, JavaScript-heavy sites, Cloudflare bypass

**Google Search**:
- ~0.5-1 second per search
- Stealth delays to avoid blocking (human-like)
- Suitable for: Dork-based reconnaissance, surface reconnaissance

**Task Queue**:
- ~10 concurrent workers by default (configurable)
- Retry backoff: 1s → 2s → 4s → 8s (exponential)
- Perfect for: Multi-URL scanning, parallel analysis

**Output Handler**:
- Automatic compression when >2000 chars
- Auto-export when >4096 chars
- Supports CSV, JSON, TXT formats

---

## Troubleshooting

### Playwright issues:
```bash
# Reinstall browsers
playwright install chromium

# Check installation
python -c "from playwright.async_api import async_playwright; print('OK')"
```

### Google Search rate limiting:
- Scraper implements human-like delays (1-3 seconds)
- Use `delay_min` and `delay_max` parameters to adjust
- If blocked: IP will be temporarily unable to access Google

### Task queue hanging:
```python
# Check queue status
stats = integration.task_queue.get_stats()
print(f"Pending: {stats['pending']}, Running: {stats['running']}")

# Force shutdown
await integration.task_queue.stop()
```

---

## Files Changed

**New Files**:
- `playwright_browser_engine.py` (590 lines) - Browser async engine
- `google_search_scraper.py` (350 lines) - Google search integration
- `async_task_queue.py` (450 lines) - Task queue with priority
- `smart_output_handler.py` (480 lines) - Output formatting
- `access_control.py` (380 lines) - User auth & rate limiting
- `phase1_integration.py` (420 lines) - Unified interface

**Updated Files**:
- `requirements_v3.txt` - Added Playwright, SQLAlchemy, Celery, Redis

**Commit**: `0c5ffe1` (Phase 1 Implementation)

---

## Ready for Integration

Phase 1 is now ready to integrate into `main_v3.py`:

1. Replace basic HTTP fetching with `playwright_browser_engine`
2. Add Google search to engine rotation
3. Use `async_task_queue` for scanner workflows
4. Format all findings with `smart_output_handler`
5. Protect Telegram commands with `access_control`

**No proxy rotation** - Placeholder for when infrastructure available.
