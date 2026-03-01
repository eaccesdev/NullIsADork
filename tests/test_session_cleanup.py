"""Tests for session_pool.py — singleton, lifecycle, cleanup."""

import asyncio
import pytest
import aiohttp
from unittest.mock import AsyncMock, MagicMock, patch

from session_pool import (
    SessionPool,
    SharedSessionContext,
    IsolatedSessionContext,
    cleanup_all_pools,
)


@pytest.fixture(autouse=True)
def _clear_pools():
    """Reset SessionPool singletons between tests."""
    SessionPool._instances.clear()
    yield
    # best-effort cleanup after test
    try:
        loop = asyncio.get_event_loop()
        if not loop.is_closed():
            loop.run_until_complete(cleanup_all_pools())
    except Exception:
        SessionPool._instances.clear()


class TestSingletonPattern:
    @pytest.mark.asyncio
    async def test_same_proxy_returns_same_pool(self):
        pool1 = await SessionPool.get_pool(proxy=None)
        pool2 = await SessionPool.get_pool(proxy=None)
        assert pool1 is pool2

    @pytest.mark.asyncio
    async def test_different_proxies_get_different_pools(self):
        pool1 = await SessionPool.get_pool(proxy="http://proxy1:8080")
        pool2 = await SessionPool.get_pool(proxy="http://proxy2:8080")
        assert pool1 is not pool2
        assert pool1.proxy != pool2.proxy


class TestSessionReuse:
    @pytest.mark.asyncio
    async def test_reuse_within_pool(self):
        pool = await SessionPool.get_pool()
        session1 = await pool.get_session()
        session2 = await pool.get_session()
        assert session1 is session2


class TestContextManagers:
    @pytest.mark.asyncio
    async def test_session_pool_context_manager(self):
        async with SessionPool() as pool:
            assert pool is not None
            assert hasattr(pool, "_session")

    @pytest.mark.asyncio
    async def test_shared_session_context(self):
        async with SharedSessionContext() as session:
            assert isinstance(session, aiohttp.ClientSession)

    @pytest.mark.asyncio
    async def test_isolated_session_context(self):
        async with IsolatedSessionContext() as session:
            assert isinstance(session, aiohttp.ClientSession)

    @pytest.mark.asyncio
    async def test_isolated_context_closes_session(self):
        session_ref = None
        async with IsolatedSessionContext() as session:
            session_ref = session
            assert not session.closed
        assert session_ref.closed


class TestCleanup:
    @pytest.mark.asyncio
    async def test_cleanup_on_exception(self):
        pool = SessionPool()
        session_before = await pool.get_session()
        assert not session_before.closed

        with pytest.raises(ValueError):
            async with pool:
                raise ValueError("Test exception")

        assert pool._closed

    @pytest.mark.asyncio
    async def test_multiple_pools_cleanup(self):
        pool1 = await SessionPool.get_pool(proxy="http://proxy1:8080")
        pool2 = await SessionPool.get_pool(proxy="http://proxy2:8080")
        pool3 = await SessionPool.get_pool(proxy=None)

        await pool1.get_session()
        await pool2.get_session()
        await pool3.get_session()

        await cleanup_all_pools()
        assert len(SessionPool._instances) == 0


class TestConfiguration:
    def test_request_counting(self):
        pool = SessionPool()
        assert pool.requests_made == 0
        assert pool.request_errors == 0
        pool.requests_made = 5
        pool.request_errors = 1
        assert pool.requests_made == 5
        assert pool.request_errors == 1

    def test_timeout_configuration(self):
        pool = SessionPool(timeout=10)
        assert pool.timeout.total == 10

    def test_connector_limits(self):
        pool = SessionPool(connector_limit=50, connector_limit_per_host=15)
        assert pool.connector_limit == 50
        assert pool.connector_limit_per_host == 15
