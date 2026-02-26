"""
EXCEPTION HIERARCHY USAGE GUIDE - CRITICAL FIX #6

This guide explains how to use the new custom exception hierarchy throughout
the MadyDorker codebase.

PROBLEM SOLVED:
- Scattered 'except Exception:' patterns that catch too broadly
- Difficulty debugging - all errors look the same
- Poor error recovery - no way to distinguish permanent from transient failures
- Silent failures where exceptions are caught but not handled

SOLUTION:
- 50+ custom exception types organized in hierarchy
- Specific exception catching per module
- Built-in categorization and recoverability classification
"""

# ===========================================================================
# EXAMPLE 1: Basic Exception Usage
# ===========================================================================

from exceptions import URLValidationError, DorkerException

async def validate_and_fetch(url: str):
    """
    Basic exception handling pattern.
    
    BEFORE (Old Pattern):
    ====================
    try:
        # validation and fetch
    except Exception as e:  # TOO BROAD!
        logger.error(f"Error: {e}")
    
    AFTER (New Pattern):
    ====================
    """
    try:
        # Validate URL first
        if 'javascript:' in url.lower():
            raise URLValidationError(
                "URL contains javascript: protocol",
                code="VAL_PROTOCOL",
                context={"url": url}
            )
        # Fetch with validated URL
        return await fetch(url)
    
    except URLValidationError as e:
        # Handle validation error specifically
        logger.warning(f"Validation failed: {e}")
        return None
    
    except DorkerException as e:
        # Catch any other dorker-specific error
        logger.error(f"Dorker error: {e}")
        raise


# ===========================================================================
# EXAMPLE 2: Network Error Handling with Retry
# ===========================================================================

from exceptions import NetworkError, TimeoutError, RateLimitError
import asyncio

async def search_with_retry(query: str, max_retries: int = 3):
    """
    Network error handling with automatic retry for transient failures.
    """
    from exceptions import is_recoverable
    
    for attempt in range(max_retries):
        try:
            return await search_engine.query(query)
        
        except TimeoutError as e:
            # Timeout is recoverable - retry with backoff
            wait_time = 2 ** attempt  # Exponential backoff
            logger.warning(f"Timeout on attempt {attempt+1}, retrying in {wait_time}s...")
            await asyncio.sleep(wait_time)
        
        except RateLimitError as e:
            # Rate limit is recoverable but needs longer wait
            logger.warning(f"Rate limited: {e}, waiting 60s...")
            await asyncio.sleep(60)
        
        except NetworkError as e:
            # Other network errors might be recoverable
            if is_recoverable(e):
                logger.warning(f"Network error (recoverable): {e}")
                await asyncio.sleep(2 ** attempt)
            else:
                logger.error(f"Network error (not recoverable): {e}")
                raise
    
    raise TimeoutError("Max retries exceeded")


# ===========================================================================
# EXAMPLE 3: Multi-Level Exception Handling
# ===========================================================================

from exceptions import (
    ValidationError, NetworkError, ScannerError, DorkerException
)

async def full_scan(url: str):
    """
    Multi-level exception handling for validation -> network -> scan.
    """
    try:
        # Stage 1: Validate
        validate_url(url)
        
    except ValidationError as e:
        logger.error(f"URL validation failed: {e.code}")
        return {"error": "validation", "code": e.code}
    
    try:
        # Stage 2: Fetch
        content = await fetch_url(url)
        
    except NetworkError as e:
        logger.error(f"Network error fetching {url}: {e}")
        return {"error": "network", "code": e.code}
    
    try:
        # Stage 3: Scan
        results = await scan_content(content)
        
    except ScannerError as e:
        logger.warning(f"Scanner error: {e.code}")
        return {"error": "scanner", "code": e.code}
    
    return {"success": True, "results": results}


# ===========================================================================
# EXAMPLE 4: Browser/Playwright Error Handling
# ===========================================================================

from exceptions import (
    BrowserError, PlaywrightError, BrowserTimeoutError, JavaScriptExecutionError
)

async def extract_with_browser(url: str):
    """
    Browser automation error handling.
    """
    browser = None
    try:
        browser = await create_browser()
        page = await browser.new_page()
        
        try:
            await page.goto(url, timeout=30000)
        except BrowserTimeoutError as e:
            logger.warning(f"Page load timeout for {url}")
            raise
        
        try:
            data = await page.evaluate("() => document.body.innerText")
        except JavaScriptExecutionError as e:
            logger.error(f"JavaScript execution failed: {e}")
            raise
        
        return data
    
    except PlaywrightError as e:
        logger.error(f"Playwright error: {e}")
        raise
    
    finally:
        if browser:
            await browser.close()


# ===========================================================================
# EXAMPLE 5: Database Error Handling
# ===========================================================================

from exceptions import (
    DatabaseError, PersistenceError, QueryError, DataIntegrityError
)

async def save_finding(finding: dict):
    """
    Database operation with specific error handling.
    """
    try:
        await db.insert("findings", finding)
    
    except DataIntegrityError as e:
        # Unique constraint violation - likely duplicate
        logger.info(f"Duplicate finding: {e}")
        return {"status": "duplicate"}
    
    except PersistenceError as e:
        # General persistence error - retry might help
        logger.error(f"Failed to persist finding: {e}")
        raise
    
    except QueryError as e:
        # Query syntax error - probably a bug
        logger.critical(f"Query error (bug?): {e}")
        raise
    
    except DatabaseError as e:
        # Catch-all for any other DB error
        logger.error(f"Database error: {e}")
        raise
    
    return {"status": "saved"}


# ===========================================================================
# EXAMPLE 6: Scanner Error Handling
# ===========================================================================

from exceptions import (
    ScannerError, SQLiError, XSSError, LFIError,
    SQLiTimebasedTimeoutError
)

async def scan_all_vulnerabilities(url: str):
    """
    Vulnerability scanning with per-scanner error handling.
    """
    results = {}
    
    # SQLi scanning
    try:
        results["sqli"] = await sqli_scanner.scan(url)
    except SQLiTimebasedTimeoutError as e:
        logger.warning(f"SQLi time-based detection timed out: {e}")
        results["sqli"] = {"error": "timeout"}
    except SQLiError as e:
        logger.error(f"SQLi scanning failed: {e}")
        results["sqli"] = {"error": str(e)}
    
    # XSS scanning
    try:
        results["xss"] = await xss_scanner.scan(url)
    except XSSError as e:
        logger.error(f"XSS scanning failed: {e}")
        results["xss"] = {"error": str(e)}
    
    # LFI scanning
    try:
        results["lfi"] = await lfi_scanner.scan(url)
    except LFIError as e:
        logger.error(f"LFI scanning failed: {e}")
        results["lfi"] = {"error": str(e)}
    
    # Any other scanner error
    except ScannerError as e:
        logger.error(f"Generic scanner error: {e}")
    
    return results


# ===========================================================================
# EXAMPLE 7: WAF/Captcha Error Handling
# ===========================================================================

from exceptions import (
    WAFError, CaptchaError, SitekeyExtractionError,
    ChallengeTimeout
)

async def bypass_protection(url: str):
    """
    WAF/Captcha evasion with specific error handling.
    """
    try:
        # Attempt to extract captcha
        sitekey = await extract_sitekey(url)
    
    except SitekeyExtractionError as e:
        logger.warning(f"Couldn't extract sitekey: {e}")
        # Try other bypass methods
        return await try_javascript_bypass(url)
    
    try:
        # Attempt to solve captcha
        token = await solve_captcha(sitekey)
    
    except CaptchaError as e:
        logger.error(f"Captcha solving failed: {e.code}")
        return {"bypassed": False, "reason": "captcha", "code": e.code}
    
    try:
        # Submit with solved captcha
        response = await submit_with_token(url, token)
    
    except WAFError as e:
        logger.error(f"WAF evasion failed: {e}")
        return {"bypassed": False, "reason": "waf"}
    
    return response


# ===========================================================================
# EXAMPLE 8: Exception Categorization and Logging
# ===========================================================================

from exceptions import categorize_exception

async def operation_with_logging(operation_name: str, coro):
    """
    Generic wrapper that categorizes exceptions for monitoring.
    """
    try:
        return await coro
    except DorkerException as e:
        category = categorize_exception(e)
        
        # Log with category for metrics
        logger.bind(
            category=category,
            code=e.code,
            operation=operation_name
        ).error(f"Error in {operation_name}: {e}")
        
        # Send to monitoring system
        if category in ('validation', 'database'):
            alert_severity = 'warning'
        elif category in ('network', 'browser'):
            alert_severity = 'info'
        else:
            alert_severity = 'error'
        
        # await monitoring.send_alert(operation_name, e, severity=alert_severity)
        raise


# ===========================================================================
# EXAMPLE 9: Context Propagation in Exceptions
# ===========================================================================

from exceptions import HTTPError

async def fetch_with_context(url: str, headers: dict):
    """
    Pass debugging context with exceptions.
    """
    try:
        response = await session.get(url, headers=headers)
        if response.status == 404:
            raise HTTPError(
                "Resource not found",
                code="HTTP_404",
                context={
                    "url": url,
                    "status": 404,
                    "headers_sent": headers,
                    "response_headers": dict(response.headers)
                }
            )
        return response
    
    except Exception as e:
        # When catching, can access context for debugging
        raise HTTPError(
            f"Request failed: {e}",
            code="HTTP_ERROR",
            context={
                "url": url,
                "original_error": str(e),
                "headers_sent": headers
            }
        ) from e


# ===========================================================================
# INTEGRATION CHECKLIST
# ===========================================================================

"""
To integrate exception hierarchy into existing code:

PHASE 1: Update Main Modules
[ ] main_v3.py: Add import for all exception types
[ ] main_v3.py: Replace broad Exception catching with specific types
[ ] engines.py: Replace NetworkError catches
[ ] browser_engine.py: Replace BrowserError catches

PHASE 2: Update Scanner Modules
[ ] sqli_scanner.py: Add SQLiError, SQLiTimebasedTimeoutError
[ ] xss_scanner.py: Add XSSError
[ ] lfi_scanner.py: Add LFIError
[ ] idor_scanner.py: Add IDORError
[ ] All vulnerability scanners: Use ScannerError base

PHASE 3: Update Utility Modules
[ ] validators.py: Raise specific ValidationError subclasses
[ ] captcha_solver.py: Raise CaptchaError, SitekeyExtractionError
[ ] waf_detector.py: Raise WAFError subclasses
[ ] persistence.py: Raise DatabaseError subclasses
[ ] notifier.py: Raise TelegramError subclasses

PHASE 4: Testing
[ ] Run test_exceptions.py (should pass all 10 tests)
[ ] Test exception catching in main pipeline
[ ] Monitor logs for proper exception codes
[ ] Verify error metrics are accurate

PHASE 5: Monitoring
[ ] Setup alerting on non-recoverable errors
[ ] Track error categories per module
[ ] Monitor exception code distribution
[ ] Identify patterns in error types
"""

# ===========================================================================
# BENEFITS OF CRITICAL FIX #6
# ===========================================================================

"""
DEBUGGING:
✓ Specific error messages with codes
✓ Context dict for additional debugging info
✓ Stack traces lead to root cause
✓ Error classification helps identify patterns

ERROR RECOVERY:
✓ is_recoverable() helps decide retry strategy
✓ Transient errors (timeout) vs permanent (validation)
✓ Implement backoff for recoverable errors
✓ Fail fast on non-recoverable errors

CODE QUALITY:
✓ Clearer code - specific exception handling
✓ No silent failures or swallowed exceptions
✓ Easier to add new error types
✓ Hierarchical structure prevents duplication

MONITORING:
✓ Categorize exceptions for metrics
✓ Track error rates per category
✓ Alert on non-recoverable errors
✓ Correlate errors with features/modules

PRODUCTION:
✓ Better error messages for users
✓ Proper HTTP status codes on exceptions
✓ Detailed error logs for forensics
✓ Exception metrics for dashboards
"""

# ===========================================================================
# EXCEPTION QUICK REFERENCE
# ===========================================================================

"""
VALIDATION ERRORS:
- URLValidationError: URL format/injection issues
- DorkValidationError: Dork syntax invalid
- ConfigValidationError: Config bounds/format invalid
- ProxyValidationError: Proxy format invalid
- APIKeyValidationError: API key format invalid
- PayloadValidationError: Exploitation payload invalid
- UserInputError: User input failed basic validation

NETWORK ERRORS:
- HTTPError: HTTP request failed
- TimeoutError: Request timed out
- ConnectionError: Failed to connect
- ProxyError: Proxy connection failed
- DNSError: DNS resolution failed
- SSLError: SSL/TLS validation failed
- RateLimitError: Rate limited by target

BROWSER ERRORS:
- PlaywrightError: Playwright library error
- CamoufoxError: Camoufox browser error
- BrowserTimeoutError: Browser operation timed out
- BrowserCrashError: Browser process crashed
- SPAExtractionError: SPA content extraction failed
- JavaScriptExecutionError: JS execution in browser failed

DATABASE ERRORS:
- PersistenceError: Failed to save data
- QueryError: Database query failed
- TransactionError: Database transaction failed
- DataIntegrityError: Constraint violation

SCANNER ERRORS:
- SQLiError: SQL injection detection failed
- XSSError: XSS detection failed
- LFIError: LFI detection failed
- SSRFError: SSRF detection failed
- NoSQLiError: NoSQL injection failed
(+15 more scanner-specific errors)

WAF/SECURITY ERRORS:
- WAFError: WAF detection/evasion failed
- CaptchaError: Captcha solving failed
- SitekeyExtractionError: Failed to extract sitekey

SEARCH ENGINE ERRORS:
- DorkingError: Dorking operation failed
- SearchResultParsingError: Failed to parse results
- SearchEngineBlockedError: Search engine blocked request
- NucleiError: Nuclei scanner failed

EXPLOITATION ERRORS:
- PayloadError: Payload execution failed
- DumpError: Data dump extraction failed
- CredentialTestError: Credential testing failed

TELEGRAM/REPORTING:
- TelegramError: Bot communication failed
- TelegramSendError: Failed to send message
- ReportingError: Failed to generate report
"""
