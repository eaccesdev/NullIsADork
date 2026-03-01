"""Tests for browser_context.py — context managers and cleanup."""

import asyncio
import pytest
from unittest.mock import AsyncMock, Mock, patch


class TestBrowserContextManager:
    @pytest.mark.asyncio
    async def test_aenter_starts_browser(self):
        mock_browser = Mock()
        mock_browser._started = False
        mock_browser.start = AsyncMock()
        mock_browser._cleanup = AsyncMock()
        mock_browser._engine_type = "chromium"

        from browser_context import BrowserContextManager
        ctx = BrowserContextManager(mock_browser)
        result = await ctx.__aenter__()

        assert result is mock_browser
        assert ctx._entered is True
        mock_browser.start.assert_called_once()

    @pytest.mark.asyncio
    async def test_aexit_normal_cleanup(self):
        mock_browser = Mock()
        mock_browser._cleanup = AsyncMock()

        from browser_context import BrowserContextManager
        ctx = BrowserContextManager(mock_browser)
        ctx._entered = True

        result = await ctx.__aexit__(None, None, None)
        assert result is False
        assert ctx._exited is True
        mock_browser._cleanup.assert_called_once()

    @pytest.mark.asyncio
    async def test_aexit_cleanup_on_exception(self):
        mock_browser = Mock()
        mock_browser._cleanup = AsyncMock()

        from browser_context import BrowserContextManager
        ctx = BrowserContextManager(mock_browser)
        ctx._entered = True

        exc = ValueError("test error")
        result = await ctx.__aexit__(ValueError, exc, None)

        assert result is False
        assert ctx._exited is True
        mock_browser._cleanup.assert_called_once()


class TestBrowserManagerContextProtocol:
    @pytest.mark.asyncio
    async def test_has_context_manager_methods(self):
        with patch("browser_engine._HAS_PLAYWRIGHT", False), \
             patch("browser_engine._HAS_CAMOUFOX", False):
            from browser_engine import BrowserManager
            browser = BrowserManager(headless=True)
            assert hasattr(browser, "__aenter__")
            assert hasattr(browser, "__aexit__")
            assert asyncio.iscoroutinefunction(browser.__aenter__)
            assert asyncio.iscoroutinefunction(browser.__aexit__)


class TestBrowserProcessMonitor:
    def test_monitor_methods_exist(self):
        from browser_context import BrowserProcessMonitor
        assert hasattr(BrowserProcessMonitor, "kill_orphan_browsers")
        assert callable(BrowserProcessMonitor.kill_orphan_browsers)
        assert asyncio.iscoroutinefunction(BrowserProcessMonitor.monitor_and_cleanup)


class TestSafeBrowserSearch:
    def test_search_is_async(self):
        from browser_context import SafeBrowserSearch
        assert hasattr(SafeBrowserSearch, "search")
        assert asyncio.iscoroutinefunction(SafeBrowserSearch.search)


class TestBrowserPoolWithCleanup:
    @pytest.mark.asyncio
    async def test_context_manager_lifecycle(self):
        from browser_context import BrowserPoolWithCleanup
        pool = BrowserPoolWithCleanup(max_browsers=2)

        assert len(pool._browsers) == 0
        assert pool._exited is False

        result = await pool.__aenter__()
        assert result is pool

        result = await pool.__aexit__(None, None, None)
        assert result is False
        assert pool._exited is True
