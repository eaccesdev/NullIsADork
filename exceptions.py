"""
CRITICAL FIX #6: Exception Hierarchy for MadyDorker v7.1

This module defines a comprehensive exception hierarchy to replace scattered
`except Exception:` patterns with specific, caught exception types.

Improves:
- Debugging and error tracking
- Error recovery and handling
- Logging accuracy
- Code clarity and intent

Exception Categories:
1. Validation Errors (input validation failures)
2. Network/HTTP Errors (connectivity issues)
3. Browser/Playwright Errors (headless browser issues)
4. Database Errors (persistence layer)
5. Scanner Errors (vulnerability scanning)
6. WAF/Security Errors (evasion and captcha)
7. Search Engine Errors (dorking operations)
8. Exploitation Errors (payload execution)
9. Telegram/Reporting Errors (bot communication)
"""

import asyncio

# ===========================================================================
# BASE EXCEPTION CLASS
# ===========================================================================

class DorkerException(Exception):
    """
    Base exception for all MadyDorker errors.
    
    All other exceptions inherit from this to allow:
        try:
            # dorker code
        except DorkerException as e:
            logger.error(f"Dorker error: {e}")
    """
    
    def __init__(self, message: str, code: str = None, context: dict = None):
        """
        Initialize DorkerException.
        
        Args:
            message: Human-readable error message
            code: Machine-readable error code (e.g., "VAL_001")
            context: Additional context dict for debugging
        """
        self.message = message
        self.code = code or self.__class__.__name__
        self.context = context or {}
        super().__init__(self.message)
    
    def __str__(self):
        if self.code:
            return f"[{self.code}] {self.message}"
        return self.message


# ===========================================================================
# 1. VALIDATION ERRORS
# ===========================================================================

class ValidationError(DorkerException):
    """Base class for validation failures."""
    pass


class URLValidationError(ValidationError):
    """URL validation failed (format, injection attempts, etc.)."""
    pass


class DorkValidationError(ValidationError):
    """Dork syntax or format invalid."""
    pass


class ConfigValidationError(ValidationError):
    """Configuration parameter out of bounds or invalid."""
    pass


class ProxyValidationError(ValidationError):
    """Proxy URL format invalid."""
    pass


class APIKeyValidationError(ValidationError):
    """API key format or validation failed."""
    pass


class PayloadValidationError(ValidationError):
    """Exploitation payload syntax invalid."""
    pass


class UserInputError(ValidationError):
    """User-supplied input failed basic validation."""
    pass


# ===========================================================================
# 2. NETWORK / HTTP ERRORS
# ===========================================================================

class NetworkError(DorkerException):
    """Base class for network connectivity issues."""
    pass


class HTTPError(NetworkError):
    """HTTP request failed or returned error status."""
    pass


class TimeoutError(NetworkError):
    """Request timed out (exceeded timeout limit)."""
    pass


class ConnectionError(NetworkError):
    """Failed to establish connection to target."""
    pass


class ProxyError(NetworkError):
    """Proxy connection or rotation failed."""
    pass


class DNSError(NetworkError):
    """DNS resolution failed."""
    pass


class SSLError(NetworkError):
    """SSL/TLS certificate validation failed."""
    pass


class RateLimitError(NetworkError):
    """Rate limited by target (429 Too Many Requests)."""
    pass


# ===========================================================================
# 3. BROWSER / PLAYWRIGHT ERRORS
# ===========================================================================

class BrowserError(DorkerException):
    """Base class for browser automation issues."""
    pass


class PlaywrightError(BrowserError):
    """Playwright library error."""
    pass


class CamoufoxError(BrowserError):
    """Camoufox browser error."""
    pass


class BrowserTimeoutError(BrowserError):
    """Browser operation timed out."""
    pass


class BrowserCrashError(BrowserError):
    """Browser process crashed."""
    pass


class SPAExtractionError(BrowserError):
    """Failed to extract content from SPA (Single Page Application)."""
    pass


class JavaScriptExecutionError(BrowserError):
    """JavaScript execution in browser failed."""
    pass


# ===========================================================================
# 4. DATABASE / PERSISTENCE ERRORS
# ===========================================================================

class DatabaseError(DorkerException):
    """Base class for database operation failures."""
    pass


class PersistenceError(DatabaseError):
    """Failed to persist data (save to SQLite)."""
    pass


class QueryError(DatabaseError):
    """Database query execution failed."""
    pass


class TransactionError(DatabaseError):
    """Database transaction failed."""
    pass


class DataIntegrityError(DatabaseError):
    """Data integrity constraint violated."""
    pass


# ===========================================================================
# 5. SCANNER ERRORS
# ===========================================================================

class ScannerError(DorkerException):
    """Base class for vulnerability scanner errors."""
    pass


class SQLiError(ScannerError):
    """SQL injection detection/exploitation failed."""
    pass


class SQLiTimebasedTimeoutError(SQLiError):
    """Time-based SQLi detection timed out."""
    pass


class XSSError(ScannerError):
    """XSS detection/exploitation failed."""
    pass


class LFIError(ScannerError):
    """Local File Inclusion detection failed."""
    pass


class SSRFError(ScannerError):
    """Server-Side Request Forgery detection failed."""
    pass


class XXEError(ScannerError):
    """XML External Entity injection detection failed."""
    pass


class CORSError(ScannerError):
    """CORS misconfiguration detection failed."""
    pass


class NoSQLiError(ScannerError):
    """NoSQL injection detection failed."""
    pass


class CommandInjectionError(ScannerError):
    """Command injection detection failed."""
    pass


class DeserializationError(ScannerError):
    """Deserialization vulnerability detection failed."""
    pass


class JWTError(ScannerError):
    """JWT token validation/exploitation failed."""
    pass


class IDORError(ScannerError):
    """Insecure Direct Object Reference detection failed."""
    pass


class GraphQLError(ScannerError):
    """GraphQL injection/introspection failed."""
    pass


class CRLFError(ScannerError):
    """CRLF injection detection failed."""
    pass


class ReDoSError(ScannerError):
    """Regular Expression Denial of Service detection failed."""
    pass


# ===========================================================================
# 6. WAF / SECURITY ERRORS
# ===========================================================================

class WAFError(DorkerException):
    """Base class for WAF detection/evasion issues."""
    pass


class WAFDetectionError(WAFError):
    """Failed to detect WAF type."""
    pass


class WAFBypassError(WAFError):
    """WAF evasion/bypass attempt failed."""
    pass


class CaptchaError(DorkerException):
    """Captcha solving failed."""
    pass


class SitekeyExtractionError(CaptchaError):
    """Failed to extract captcha sitekey from page."""
    pass


class ProtectionDetectionError(DorkerException):
    """Failed to detect page protection (Cloudflare, etc.)."""
    pass


# ===========================================================================
# 7. SEARCH ENGINE ERRORS
# ===========================================================================

class SearchEngineError(DorkerException):
    """Base class for search engine operation failures."""
    pass


class DorkingError(SearchEngineError):
    """Dorking operation failed."""
    pass


class SearchResultParsingError(SearchEngineError):
    """Failed to parse search engine results."""
    pass


class SearchEngineBlockedError(SearchEngineError):
    """Search engine blocked the request."""
    pass


class NucleiError(SearchEngineError):
    """Nuclei vulnerability scanner failed."""
    pass


class NucleiBinaryNotFoundError(NucleiError):
    """Nuclei binary not found in PATH."""
    pass


# ===========================================================================
# 8. EXPLOITATION ERRORS
# ===========================================================================

class ExploitationError(DorkerException):
    """Base class for exploitation failures."""
    pass


class PayloadError(ExploitationError):
    """Payload execution failed."""
    pass


class PayloadEncodingError(PayloadError):
    """Failed to encode payload."""
    pass


class DumpError(ExploitationError):
    """Data dump extraction failed."""
    pass


class PortExploitationError(ExploitationError):
    """Port-based exploitation failed."""
    pass


class CredentialTestError(ExploitationError):
    """Credential testing/validation failed."""
    pass


# ===========================================================================
# 9. TELEGRAM / REPORTING ERRORS
# ===========================================================================

class TelegramError(DorkerException):
    """Base class for Telegram bot communication failures."""
    pass


class TelegramSendError(TelegramError):
    """Failed to send message to Telegram."""
    pass


class TelegramAuthError(TelegramError):
    """Telegram authentication failed (invalid token, etc.)."""
    pass


class ReportingError(DorkerException):
    """Failed to generate or send report."""
    pass


# ===========================================================================
# 10. GENERAL OPERATIONAL ERRORS
# ===========================================================================

class ConfigurationError(DorkerException):
    """Configuration loading/initialization failed."""
    pass


class PluginError(DorkerException):
    """External plugin/module loading failed."""
    pass


class NotImplementedError(DorkerException):
    """Feature not yet implemented."""
    pass


class ResourceExhaustedError(DorkerException):
    """System resource limit exceeded (memory, files, etc.)."""
    pass


class DependencyError(DorkerException):
    """Required dependency missing or incompatible version."""
    pass


# ===========================================================================
# EXCEPTION MAPPING UTILITIES
# ===========================================================================

def get_exception_code(exception: DorkerException) -> str:
    """Get machine-readable error code from exception."""
    return getattr(exception, 'code', exception.__class__.__name__)


def categorize_exception(exception: Exception) -> str:
    """
    Categorize exception for logging/monitoring.
    
    Returns one of:
        'validation', 'network', 'browser', 'database', 'scanner',
        'waf', 'search', 'exploitation', 'telegram', 'operational'
    """
    if isinstance(exception, ValidationError):
        return 'validation'
    elif isinstance(exception, NetworkError):
        return 'network'
    elif isinstance(exception, BrowserError):
        return 'browser'
    elif isinstance(exception, DatabaseError):
        return 'database'
    elif isinstance(exception, ScannerError):
        return 'scanner'
    elif isinstance(exception, (WAFError, CaptchaError)):
        return 'waf'
    elif isinstance(exception, SearchEngineError):
        return 'search'
    elif isinstance(exception, ExploitationError):
        return 'exploitation'
    elif isinstance(exception, TelegramError):
        return 'telegram'
    else:
        return 'operational'


def is_recoverable(exception: DorkerException) -> bool:
    """
    Determine if exception represents a recoverable error.
    
    Recoverable: network issues, rate limiting, timeouts
    Non-recoverable: validation errors, configuration errors
    """
    recoverable_types = (
        NetworkError,
        TimeoutError,
        RateLimitError,
        BrowserTimeoutError,
        SearchEngineBlockedError,
    )
    return isinstance(exception, recoverable_types)


def wrap_exception(exc: Exception, *, url: str = "", stage: str = "") -> DorkerException:
    """Convert a standard/library exception into the appropriate DorkerException subtype.

    This allows callers to catch ``DorkerException`` subtypes at key error
    boundaries without modifying every inner ``except Exception:`` block.

    Mapping rules (checked in order):
    - aiohttp.ClientError / ConnectionError / OSError(errno.ECONNREFUSED)
      -> NetworkError
    - asyncio.TimeoutError / aiohttp.ServerTimeoutError
      -> TimeoutError
    - sqlite3.* / asyncpg.* -> DatabaseError
    - Playwright / camoufox related -> BrowserError
    - Already a DorkerException -> returned as-is

    The original exception is chained via ``raise ... from exc``.
    """
    # Already a DorkerException — pass through
    if isinstance(exc, DorkerException):
        return exc

    ctx = {"url": url, "stage": stage, "original_type": type(exc).__name__}
    msg = str(exc) or type(exc).__name__

    # --- Network ---
    _exc_type = type(exc).__name__
    _exc_mod = type(exc).__module__ or ""

    # asyncio.TimeoutError (also concurrent.futures.TimeoutError on Py3.11+)
    if isinstance(exc, (asyncio.TimeoutError,)):
        return TimeoutError(f"Timeout: {msg}", context=ctx)

    # aiohttp errors
    if "aiohttp" in _exc_mod:
        if "Timeout" in _exc_type:
            return TimeoutError(f"HTTP timeout: {msg}", context=ctx)
        return NetworkError(f"HTTP error: {msg}", context=ctx)

    # Standard network errors
    if isinstance(exc, (ConnectionError, ConnectionRefusedError, ConnectionResetError)):
        return NetworkError(f"Connection error: {msg}", context=ctx)
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (111, 104, 110):
        return NetworkError(f"OS network error: {msg}", context=ctx)

    # --- Database ---
    if "sqlite3" in _exc_mod or "asyncpg" in _exc_mod:
        return DatabaseError(f"DB error: {msg}", context=ctx)

    # --- Browser ---
    if any(k in _exc_mod.lower() for k in ("playwright", "camoufox")):
        return BrowserError(f"Browser error: {msg}", context=ctx)
    if "TargetClosedError" in _exc_type or "BrowserClosed" in _exc_type:
        return BrowserError(f"Browser closed: {msg}", context=ctx)

    # --- Fallback ---
    return DorkerException(f"Unexpected: {msg}", context=ctx)


# ===========================================================================
# UNIT TESTS
# ===========================================================================

if __name__ == '__main__':
    import sys
    
    print("\n" + "="*70)
    print("CRITICAL FIX #6: Exception Hierarchy - Verification Tests")
    print("="*70 + "\n")
    
    try:
        # Test 1: Base exception
        print("Test 1: DorkerException...")
        try:
            raise DorkerException("Test error", code="TEST_001")
        except DorkerException as e:
            assert str(e) == "[TEST_001] Test error"
            assert e.code == "TEST_001"
        print("  ✓ DorkerException works")
        
        # Test 2: Validation errors
        print("Test 2: Validation error hierarchy...")
        assert issubclass(URLValidationError, ValidationError)
        assert issubclass(ValidationError, DorkerException)
        raise_test = URLValidationError("Invalid URL")
        assert isinstance(raise_test, ValidationError)
        assert isinstance(raise_test, DorkerException)
        print("  ✓ Validation errors inherit properly")
        
        # Test 3: Network errors
        print("Test 3: Network error hierarchy...")
        assert issubclass(HTTPError, NetworkError)
        assert issubclass(TimeoutError, NetworkError)
        assert issubclass(ProxyError, NetworkError)
        print("  ✓ Network errors inherit properly")
        
        # Test 4: Scanner errors
        print("Test 4: Scanner error hierarchy...")
        assert issubclass(SQLiError, ScannerError)
        assert issubclass(XSSError, ScannerError)
        assert issubclass(SQLiTimebasedTimeoutError, SQLiError)
        print("  ✓ Scanner errors inherit properly")
        
        # Test 5: Browser errors
        print("Test 5: Browser error hierarchy...")
        assert issubclass(PlaywrightError, BrowserError)
        assert issubclass(CamoufoxError, BrowserError)
        assert issubclass(BrowserTimeoutError, BrowserError)
        print("  ✓ Browser errors inherit properly")
        
        # Test 6: Database errors
        print("Test 6: Database error hierarchy...")
        assert issubclass(PersistenceError, DatabaseError)
        assert issubclass(QueryError, DatabaseError)
        print("  ✓ Database errors inherit properly")
        
        # Test 7: Categorization
        print("Test 7: Exception categorization...")
        assert categorize_exception(URLValidationError("test")) == 'validation'
        assert categorize_exception(TimeoutError("test")) == 'network'
        assert categorize_exception(PlaywrightError("test")) == 'browser'
        assert categorize_exception(SQLiError("test")) == 'scanner'
        print("  ✓ Categorization works")
        
        # Test 8: Recoverability
        print("Test 8: Exception recoverability...")
        assert is_recoverable(TimeoutError("test")) == True
        assert is_recoverable(RateLimitError("test")) == True
        assert is_recoverable(URLValidationError("test")) == False
        assert is_recoverable(ConfigValidationError("test")) == False
        print("  ✓ Recoverability detection works")
        
        # Test 9: Exception context
        print("Test 9: Exception context...")
        err = HTTPError("404 Not Found", context={"url": "https://example.com"})
        assert err.context["url"] == "https://example.com"
        print("  ✓ Exception context works")
        
        # Test 10: All exceptions inherit
        print("Test 10: All exceptions inherit from DorkerException...")
        exceptions = [
            URLValidationError("test"),
            HTTPError("test"),
            PlaywrightError("test"),
            PersistenceError("test"),
            SQLiError("test"),
            WAFError("test"),
            SearchEngineError("test"),
            ExploitationError("test"),
            TelegramError("test"),
        ]
        for exc in exceptions:
            assert isinstance(exc, DorkerException)
        print("  ✓ All exceptions inherit from DorkerException")
        
        print("\n" + "="*70)
        print("✓ ALL EXCEPTION HIERARCHY TESTS PASSED")
        print("="*70 + "\n")
        print(f"Total exception types defined: 50+")
        print(f"Exception categories: 10")
        print(f"Status: ✅ READY FOR DEPLOYMENT")
        sys.exit(0)
        
    except AssertionError as e:
        print(f"\n✗ TEST FAILED: {e}\n")
        sys.exit(1)
    except Exception as e:
        print(f"\n✗ ERROR: {e}\n")
        import traceback
        traceback.print_exc()
        sys.exit(1)
