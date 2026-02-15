#!/usr/bin/env python3
"""Quick benchmark: run 1 dork cycle with detailed per-stage timing."""
import asyncio, time, os, sys

os.environ["DORKER_BOT_TOKEN"] = "8187477232:AAFKPHOiLduYeYr5sqLf-0C5grtPI9OzXzE"

from config_v3 import DorkerConfig
from main_v3 import MadyDorkerPipeline
from urllib.parse import urlparse


async def bench():
    t0 = time.time()

    cfg = DorkerConfig()
    cfg.dorks_per_cycle = 10        # Just 10 dorks for benchmarking
    cfg.cycle_max_urls = 50         # Cap at 50 URLs
    cfg.concurrent_url_limit = 20   # 20 parallel
    cfg.url_process_timeout = 45    # 45s timeout (matches production)
    cfg.cycle_delay = 0
    cfg.cards_only_reporting = True
    cfg.mady_bot_feed = False       # Don't feed mady bot

    print(f"[{time.time()-t0:.1f}s] Initializing pipeline...")
    p = MadyDorkerPipeline(cfg)

    print(f"[{time.time()-t0:.1f}s] DB at {cfg.sqlite_db_path}")
    p.seen_domains = p.db.get_seen_domains()
    print(f"[{time.time()-t0:.1f}s] Loaded {len(p.seen_domains)} seen_domains")

    # Generate dorks
    print(f"[{time.time()-t0:.1f}s] Generating dorks...")
    t_dork = time.time()
    dorks = p.generator.generate_all()[:cfg.dorks_per_cycle]
    print(f"[{time.time()-t0:.1f}s] Generated {len(dorks)} dorks in {time.time()-t_dork:.2f}s")

    # Search phase
    print(f"\n{'='*60}")
    print(f"[{time.time()-t0:.1f}s] === SEARCH PHASE ===")
    all_urls = []
    search_times = []
    for i, dork in enumerate(dorks):
        t_search = time.time()
        urls = await p.searcher.search(dork, num_results=20)
        elapsed = time.time() - t_search
        search_times.append(elapsed)
        print(f"[{time.time()-t0:.1f}s] Dork {i+1}/{len(dorks)}: {len(urls)} URLs in {elapsed:.2f}s -- {dork[:60]}")
        all_urls.extend(urls)
        if len(all_urls) >= cfg.cycle_max_urls:
            break

    # Dedup
    unique = list(dict.fromkeys(all_urls))
    avg_search = sum(search_times) / len(search_times) if search_times else 0
    print(f"\n[{time.time()-t0:.1f}s] Search done: {len(all_urls)} raw -> {len(unique)} unique")
    print(f"  Avg search time: {avg_search:.2f}s per dork")

    # Filter phase
    print(f"\n{'='*60}")
    print(f"[{time.time()-t0:.1f}s] === FILTER PHASE ===")
    t_filter = time.time()
    filtered = []
    skip_reasons = {"blacklist": 0, "cooldown": 0, "dedup": 0, "non_store": 0}
    rejected_samples = {"blacklist": [], "non_store": []}
    for url in unique:
        if p._should_skip_url(url):
            skip_reasons["blacklist"] += 1
            if len(rejected_samples["blacklist"]) < 8:
                rejected_samples["blacklist"].append(url[:100])
            continue
        domain = urlparse(url).netloc
        if p.db.is_domain_on_cooldown(domain, cfg.domain_revisit_hours):
            skip_reasons["cooldown"] += 1
            continue
        if cfg.cards_only_reporting and not p._is_store_relevant(url):
            skip_reasons["non_store"] += 1
            if len(rejected_samples["non_store"]) < 8:
                rejected_samples["non_store"].append(url[:100])
            continue
        filtered.append(url)
    filter_time = time.time() - t_filter
    print(f"[{time.time()-t0:.1f}s] Filtered in {filter_time:.3f}s: {len(filtered)}/{len(unique)} passed")
    print(f"  Rejected: {skip_reasons}")
    for reason, samples in rejected_samples.items():
        if samples:
            print(f"  {reason} samples:")
            for s in samples:
                print(f"    {s}")
    if filtered:
        print(f"  Passed samples:")
        for u in filtered[:5]:
            print(f"    {u[:100]}")

    if not filtered:
        print(f"\n[{time.time()-t0:.1f}s] No URLs passed filter. Showing what was blocked:")
        for url in unique[:10]:
            bl = p._should_skip_url(url)
            sr = p._is_store_relevant(url) if not bl else "N/A"
            print(f"  blacklist={bl}, store_relevant={sr} -- {url[:80]}")
        return

    # Process phase -- take first 20
    to_process = filtered[:20]
    print(f"\n{'='*60}")
    print(f"[{time.time()-t0:.1f}s] === PROCESS PHASE ({len(to_process)} URLs) ===")

    url_times = []
    for i, url in enumerate(to_process):
        t_url = time.time()
        try:
            await asyncio.wait_for(p.process_url(url), timeout=cfg.url_process_timeout)
            elapsed = time.time() - t_url
            url_times.append(elapsed)
            print(f"[{time.time()-t0:.1f}s] URL {i+1}/{len(to_process)}: {elapsed:.2f}s -- {url[:80]}")
        except asyncio.TimeoutError:
            url_times.append(cfg.url_process_timeout)
            print(f"[{time.time()-t0:.1f}s] URL {i+1}/{len(to_process)}: TIMEOUT {cfg.url_process_timeout}s -- {url[:80]}")
        except Exception as e:
            elapsed = time.time() - t_url
            url_times.append(elapsed)
            print(f"[{time.time()-t0:.1f}s] URL {i+1}/{len(to_process)}: ERROR {elapsed:.2f}s -- {str(e)[:50]} -- {url[:60]}")

    total = time.time() - t0
    avg_url = sum(url_times) / len(url_times) if url_times else 0
    timeouts = sum(1 for t in url_times if t >= cfg.url_process_timeout - 0.5)

    print(f"\n{'='*60}")
    print(f"=== BENCHMARK RESULTS ===")
    print(f"Total wall time: {total:.1f}s")
    print(f"Search: {len(search_times)} dorks, avg {avg_search:.2f}s/dork, total {sum(search_times):.1f}s")
    print(f"Filter: {len(filtered)}/{len(unique)} passed ({filter_time:.3f}s)")
    print(f"Process: {len(to_process)} URLs, avg {avg_url:.2f}s/url")
    print(f"  Timeouts: {timeouts}/{len(to_process)}")
    print(f"  Fastest: {min(url_times):.2f}s")
    print(f"  Slowest: {max(url_times):.2f}s")
    print(f"Projected rate: {len(to_process)/total*3600:.0f} URLs/hour (sequential)")
    print(f"  With {cfg.concurrent_url_limit}x parallelism: ~{len(to_process)/total*3600*cfg.concurrent_url_limit:.0f} URLs/hour")


if __name__ == "__main__":
    asyncio.run(bench())
