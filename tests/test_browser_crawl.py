"""Browser crawl fallback test — FlareSolverr crawl on protected site.

Requires network access + browser engine. Run with: pytest -m live tests/test_browser_crawl.py
"""

import pytest


@pytest.mark.live
async def test_flaresolverr_crawl():
    """Test browser crawl on a Cloudflare-protected site."""
    from browser_engine import _HAS_PLAYWRIGHT, flaresolverr_crawl

    if not _HAS_PLAYWRIGHT:
        pytest.skip("Playwright not installed")

    url = "https://www.skagitregionalhealth.org/donate"
    result = await flaresolverr_crawl(
        seed_url=url,
        max_pages=15,
        max_depth=2,
        delay=1.0,
    )

    assert result.total_fetched > 0, "Should have fetched at least one page"
    assert len(result.all_urls) > 0, "Should have discovered URLs"
    assert result.elapsed > 0, "Elapsed time should be positive"
