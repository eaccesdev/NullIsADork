"""Tests for exceptions.py — hierarchy, categorisation, recoverability."""

import pytest

from exceptions import (
    DorkerException,
    ValidationError, URLValidationError, DorkValidationError,
    ConfigValidationError, ProxyValidationError, APIKeyValidationError,
    PayloadValidationError,
    NetworkError, HTTPError, TimeoutError, ConnectionError, ProxyError,
    BrowserError, PlaywrightError, CamoufoxError, BrowserTimeoutError,
    DatabaseError, PersistenceError, QueryError,
    ScannerError, SQLiError, XSSError, LFIError, NoSQLiError,
    WAFError, CaptchaError,
    SearchEngineError, DorkingError,
    ExploitationError, PayloadError,
    TelegramError, TelegramSendError,
    categorize_exception, is_recoverable, get_exception_code,
    wrap_exception,
)


# ── hierarchy ────────────────────────────────────────────────────────

class TestExceptionInheritance:
    def test_all_inherit_from_dorker(self):
        for cls in (URLValidationError, HTTPError, PlaywrightError,
                    PersistenceError, SQLiError, WAFError,
                    SearchEngineError, PayloadError, TelegramError):
            exc = cls("test")
            assert isinstance(exc, DorkerException)

    def test_multilevel_hierarchy(self):
        assert issubclass(URLValidationError, ValidationError)
        assert issubclass(ValidationError, DorkerException)
        assert issubclass(HTTPError, NetworkError)
        assert issubclass(NetworkError, DorkerException)

        from exceptions import SQLiTimebasedTimeoutError
        assert issubclass(SQLiTimebasedTimeoutError, SQLiError)
        assert issubclass(SQLiError, ScannerError)
        assert issubclass(ScannerError, DorkerException)

    def test_scanner_subtypes(self):
        from exceptions import (
            SSRFError, XXEError, CORSError, CommandInjectionError,
            JWTError, IDORError, GraphQLError, CRLFError,
        )
        for cls in (SQLiError, XSSError, LFIError, NoSQLiError,
                    SSRFError, XXEError, CORSError, CommandInjectionError,
                    JWTError, IDORError, GraphQLError, CRLFError):
            assert issubclass(cls, ScannerError)


# ── messages & context ───────────────────────────────────────────────

class TestExceptionMessages:
    def test_default_message_format(self):
        exc = URLValidationError("Invalid URL format")
        assert str(exc) == "[URLValidationError] Invalid URL format"

    def test_coded_message_format(self):
        exc = HTTPError("Server returned 500", code="HTTP_500")
        assert str(exc) == "[HTTP_500] Server returned 500"

    def test_context_storage(self):
        ctx = {"url": "https://example.com", "status": 404}
        exc = HTTPError("Not found", context=ctx)
        assert exc.context == ctx
        assert exc.context["url"] == "https://example.com"


# ── categorisation ───────────────────────────────────────────────────

_CATEGORISATION_CASES = [
    (URLValidationError, "validation"),
    (ConfigValidationError, "validation"),
    (TimeoutError, "network"),
    (HTTPError, "network"),
    (ProxyError, "network"),
    (PlaywrightError, "browser"),
    (CamoufoxError, "browser"),
    (PersistenceError, "database"),
    (QueryError, "database"),
    (SQLiError, "scanner"),
    (XSSError, "scanner"),
    (WAFError, "waf"),
    (CaptchaError, "waf"),
    (SearchEngineError, "search"),
    (DorkingError, "search"),
    (PayloadError, "exploitation"),
    (TelegramError, "telegram"),
]


@pytest.mark.parametrize("cls,expected", _CATEGORISATION_CASES,
                         ids=[c[0].__name__ for c in _CATEGORISATION_CASES])
def test_categorize_exception(cls, expected):
    assert categorize_exception(cls("test")) == expected


# ── recoverability ───────────────────────────────────────────────────

class TestRecoverability:
    @pytest.mark.parametrize("cls", [TimeoutError, ConnectionError, BrowserTimeoutError])
    def test_recoverable(self, cls):
        assert is_recoverable(cls("test"))

    @pytest.mark.parametrize("cls", [URLValidationError, ConfigValidationError,
                                      PayloadValidationError])
    def test_non_recoverable(self, cls):
        assert not is_recoverable(cls("test"))


# ── exception codes ──────────────────────────────────────────────────

class TestExceptionCodes:
    def test_explicit_code(self):
        assert get_exception_code(DorkerException("x", code="TEST_001")) == "TEST_001"

    def test_fallback_code(self):
        assert get_exception_code(URLValidationError("x")) == "URLValidationError"


# ── exception catching ──────────────────────────────────────────────

class TestExceptionCatching:
    def test_catch_base_category(self):
        with pytest.raises(ValidationError):
            raise URLValidationError("Invalid URL")

    def test_catch_dorker_base(self):
        with pytest.raises(DorkerException):
            raise HTTPError("Connection failed")

    def test_catch_specific(self):
        with pytest.raises(PlaywrightError):
            raise PlaywrightError("Browser error")

    def test_nested_chaining(self):
        with pytest.raises(NetworkError) as exc_info:
            try:
                raise URLValidationError("Invalid URL", code="VAL_001")
            except ValidationError as e:
                raise HTTPError("Fetch failed", code="NET_001") from e
        assert exc_info.value.__cause__.__class__.__name__ == "URLValidationError"


# ── wrap_exception ───────────────────────────────────────────────────

class TestWrapException:
    def test_passthrough_dorker(self):
        orig = HTTPError("already wrapped")
        assert wrap_exception(orig) is orig

    def test_asyncio_timeout(self):
        import asyncio
        de = wrap_exception(asyncio.TimeoutError("timed out"), url="http://x")
        assert isinstance(de, TimeoutError)
        assert de.context["url"] == "http://x"

    def test_connection_error(self):
        de = wrap_exception(ConnectionResetError("reset"), stage="fetch")
        assert isinstance(de, NetworkError)

    def test_os_network_error(self):
        err = OSError(111, "Connection refused")
        de = wrap_exception(err)
        assert isinstance(de, NetworkError)

    def test_fallback(self):
        de = wrap_exception(RuntimeError("something random"))
        assert isinstance(de, DorkerException)
        assert "Unexpected" in str(de)
