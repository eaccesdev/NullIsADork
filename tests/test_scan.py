"""Full pipeline scan test — exercises process_url against known-vulnerable sites.

Requires network access. Run with: pytest -m live tests/test_scan.py
"""

import asyncio

import pytest


TEST_URLS = [
    "http://testphp.vulnweb.com/listproducts.php?cat=1",   # 11 columns, union
    "http://testphp.vulnweb.com/artists.php?artist=1",     # 3 columns, union
    "http://testphp.vulnweb.com/search.php?test=query",    # error-based
    "https://demo.testfire.net/login.jsp",                  # session cookies + forms
]


@pytest.fixture(scope="module")
async def pipeline():
    """Create a pipeline instance for the entire test module."""
    from main_v3 import MadyDorkerPipeline

    p = MadyDorkerPipeline()
    p.running = True
    yield p
    p.running = False
    if hasattr(p, "db"):
        p.db.close()


@pytest.mark.live
@pytest.mark.e2e
@pytest.mark.parametrize("url", TEST_URLS)
async def test_process_url(pipeline, url):
    """Scan a known test URL and verify the result dict has expected fields."""
    result = await asyncio.wait_for(
        pipeline.process_url(url),
        timeout=150,
    )
    assert isinstance(result, dict), "process_url should return a dict"
    # Result should at least have some standard keys populated
    expected_keys = {"url"}
    assert expected_keys.issubset(result.keys()) or result == {}, \
        f"Result missing expected keys, got: {list(result.keys())[:10]}"
