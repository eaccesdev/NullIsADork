"""
MadyDorker v8.6 — End-to-End URL Pipeline Test (pytest)

Tests the full process_url pipeline on real URLs.
Requires network access. Run with: pytest -m e2e tests/test_e2e_urls.py
"""

import asyncio

import pytest

# ═══════════════════════════════════════════════════
# TEST URLs
# ═══════════════════════════════════════════════════

CHARITY_URLS = [
    "https://www.bestfriends.org/donate",
    "https://www.alz.org/donate",
    "https://www.cancer.org/donate",
]

DORKER_FOUND_URLS = [
    "https://developer.unigine.com/en/docs/future/api/library/common/class.log",
    "https://www.appbrain.com/app/whatslog-online-last-seen/com.whatslog.log",
]

VULN_LAB_URLS = [
    "http://testphp.vulnweb.com/listproducts.php?cat=1",
    "http://testphp.vulnweb.com/artists.php?artist=1",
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


@pytest.mark.e2e
@pytest.mark.live
@pytest.mark.parametrize("url", VULN_LAB_URLS, ids=lambda u: u.split("/")[-1][:40])
async def test_vuln_lab_urls(pipeline, url):
    """Scan known-vulnerable lab URLs — should return results dict."""
    result = await asyncio.wait_for(pipeline.process_url(url), timeout=120)
    assert isinstance(result, dict)


@pytest.mark.e2e
@pytest.mark.live
@pytest.mark.parametrize("url", CHARITY_URLS, ids=lambda u: u.split("//")[1].split("/")[0])
async def test_charity_urls(pipeline, url):
    """Scan charity donation pages — tests secret/payment key discovery."""
    result = await asyncio.wait_for(pipeline.process_url(url), timeout=120)
    assert isinstance(result, dict)


@pytest.mark.e2e
@pytest.mark.live
@pytest.mark.parametrize("url", DORKER_FOUND_URLS, ids=lambda u: u.split("//")[1].split("/")[0])
async def test_dorker_found_urls(pipeline, url):
    """Scan dorker-discovered URLs — tests full pipeline on varied targets."""
    result = await asyncio.wait_for(pipeline.process_url(url), timeout=120)
    assert isinstance(result, dict)
