#!/usr/bin/env python3
"""
EpstineXSamurai Worker Intelligence Probe
Uses MadyDorker modules to analyze the deobfuscated extension code and
gather intelligence on the suspended worker at hello.niansuhai.workers.dev

Strategy:
  1. JS Analyzer: Static analysis of all 4 deobfuscated extension files
     - Extract ALL endpoints, secrets, tokens, API routes, patterns
  2. Wayback Miner: Check Wayback Machine, Common Crawl, URLScan, OTX
     for cached/archived copies of the worker
  3. Domain Intel: Full domain profiling of niansuhai.workers.dev
     - DNS, SSL, WHOIS, ASN, technologies
  4. Secret Extractor: Deep secret scanning of all extension JS
  5. Subdomain Enum: Extended subdomain enumeration via CT logs, DNS brute
"""

import sys
import os
import json
import asyncio
import aiohttp
from pathlib import Path
from datetime import datetime

# Add MadyDorker to path
sys.path.insert(0, "/home/null/Music/NullIsADork")

from js_analyzer import JSBundleAnalyzer, JSAnalysisResult, JSEndpoint, JSSecret
from wayback_miner import WaybackMiner
from domain_intel import DomainIntel
from secret_extractor import SecretExtractor
from subdomain_enum import SubdomainEnumerator

# ── Config ──────────────────────────────────────────────────────────────
DEOBFUSCATED_DIR = "/home/null/Downloads/EpstineXSamurai_1.1.0_Deobfuscated"
WORKER_DOMAIN = "niansuhai.workers.dev"
WORKER_URL = "https://hello.niansuhai.workers.dev"
OUTPUT_FILE = "/home/null/Music/NullIsADork/epstine_intel_report.json"
REPORT_FILE = "/home/null/Music/NullIsADork/epstine_intel_report.txt"

JS_FILES = ["background.js", "content.js", "inject.js", "popup.js"]


def print_banner(title):
    print(f"\n{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}")


def print_section(title):
    print(f"\n--- {title} ---")


async def phase1_js_analysis():
    """Static analysis of deobfuscated extension JS using JSBundleAnalyzer."""
    print_banner("PHASE 1: JS STATIC ANALYSIS (Local Files)")
    
    analyzer = JSBundleAnalyzer()
    combined = JSAnalysisResult(target_url="local://EpstineXSamurai")
    
    for filename in JS_FILES:
        filepath = os.path.join(DEOBFUSCATED_DIR, filename)
        if not os.path.exists(filepath):
            print(f"  [!] Missing: {filepath}")
            continue
        
        with open(filepath, "r") as f:
            js_code = f.read()
        
        print(f"\n  Analyzing {filename} ({len(js_code):,} bytes)...")
        
        # Use the internal _analyze_js_code method directly on local file content
        analyzer._analyze_js_code(js_code, filename, WORKER_URL, combined)
        combined.js_files_analyzed += 1
        combined.total_js_bytes += len(js_code)
    
    # Print results
    print_section("API Endpoints Found")
    for ep in combined.api_endpoints:
        print(f"  [{ep.method}] {ep.url}")
        if ep.context:
            print(f"       Context: {ep.context[:120]}")
        if ep.auth_required:
            print(f"       AUTH REQUIRED")
    
    print_section("Secrets/Tokens Found")
    for s in combined.secrets:
        print(f"  [{s.secret_type}] {s.key_name}: {s.value[:80]}...")
        print(f"       Confidence: {s.confidence}, Source: {s.source_file}")
    
    print_section("Environment Variables")
    for k, v in combined.env_vars.items():
        print(f"  {k} = {v}")
    
    print_section("GraphQL Endpoints")
    for g in combined.graphql_endpoints:
        print(f"  {g}")
    
    print_section("WebSocket URLs")
    for w in combined.websocket_urls:
        print(f"  {w}")
    
    print_section("Page Routes")
    for r in combined.page_routes:
        print(f"  {r}")
    
    print_section("Source Maps")
    for s in combined.source_maps:
        print(f"  {s}")
    
    print_section("Framework/Build")
    print(f"  Framework: {combined.framework or 'N/A'}")
    print(f"  Build Tool: {combined.build_tool or 'N/A'}")
    
    print(f"\n  Total: {combined.js_files_analyzed} files, {combined.total_js_bytes:,} bytes")
    print(f"  Endpoints: {len(combined.api_endpoints)}")
    print(f"  Secrets: {len(combined.secrets)}")
    
    return combined


async def phase2_wayback_mining():
    """Check Wayback Machine, Common Crawl, URLScan for cached worker content."""
    print_banner("PHASE 2: WAYBACK MACHINE / ARCHIVE MINING")
    
    miner = WaybackMiner(max_results=1000)
    
    # Mine the main worker domain - use mine() which creates its own session
    domains_to_mine = [
        "hello.niansuhai.workers.dev",
        "niansuhai.workers.dev",
        "bypass.niansuhai.workers.dev",
        "test.niansuhai.workers.dev",
        "auth.niansuhai.workers.dev",
    ]
    
    all_results = {}
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        for domain in domains_to_mine:
            print(f"\n  Mining archives for: {domain}")
            try:
                result = await miner.mine(domain, session=session)
                all_results[domain] = result
                
                if result.total > 0:
                    print(f"  [+] FOUND {result.total} archived URLs!")
                    print(f"      Sources: {result.sources}")
                    
                    print_section(f"URLs for {domain}")
                    for url in result.urls[:50]:
                        print(f"    {url}")
                    
                    if result.interesting:
                        print_section(f"Interesting URLs for {domain}")
                        for cat, urls in result.interesting.items():
                            print(f"    [{cat}]:")
                            for u in urls[:10]:
                                print(f"      {u}")
                    
                    if result.js_urls:
                        print_section(f"JS Files for {domain}")
                        for u in result.js_urls:
                            print(f"    {u}")
                    
                    if result.param_urls:
                        print_section(f"Parameterized URLs for {domain}")
                        for u in result.param_urls[:20]:
                            print(f"      {u}")
                else:
                    print(f"  [-] No archived URLs found")
            except Exception as e:
                print(f"  [!] Error mining {domain}: {e}")
    
    return all_results


async def phase3_domain_intel():
    """Full domain profiling: DNS, SSL, WHOIS, ASN, technologies."""
    print_banner("PHASE 3: DOMAIN INTELLIGENCE")
    
    intel = DomainIntel()
    
    domains = [
        "hello.niansuhai.workers.dev",
        "niansuhai.workers.dev",
    ]
    
    profiles = {}
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=30),
        connector=aiohttp.TCPConnector(ssl=False, limit=10),
    ) as session:
        for domain in domains:
            print(f"\n  Profiling: {domain}")
            try:
                profile = await intel.profile_domain(domain, session=session)
                profiles[domain] = profile
                print(profile.summary())
            except Exception as e:
                print(f"  [!] Error profiling {domain}: {e}")
    
    return profiles


async def phase4_deep_secret_scan():
    """Use SecretExtractor for deep secret scanning of JS files."""
    print_banner("PHASE 4: DEEP SECRET EXTRACTION")
    
    extractor = SecretExtractor()
    
    all_secrets = []
    for filename in JS_FILES:
        filepath = os.path.join(DEOBFUSCATED_DIR, filename)
        if not os.path.exists(filepath):
            print(f"  [!] Missing: {filepath}")
            continue
        
        with open(filepath, "r") as f:
            content = f.read()
        
        print(f"\n  Deep scanning {filename} ({len(content):,} bytes)...")
        try:
            # extract_from_text is synchronous
            secrets = extractor.extract_from_text(content, url=f"file://{filepath}")
            # Also try high entropy extraction
            entropy_secrets = extractor.extract_high_entropy(content, url=f"file://{filepath}")
            all_found = secrets + entropy_secrets
            all_secrets.extend(all_found)
            
            if all_found:
                print(f"  [+] Found {len(all_found)} secrets in {filename}:")
                for s in all_found:
                    val = s.value[:80] if len(s.value) > 80 else s.value
                    print(f"      [{s.type}] {s.key_name}: {val}")
                    if s.context:
                        print(f"         Context: {s.context[:120]}")
            else:
                print(f"  [-] No secrets found")
        except Exception as e:
            print(f"  [!] Error: {e}")
            import traceback
            traceback.print_exc()
    
    return all_secrets


async def phase5_subdomain_enum():
    """Extended subdomain enumeration via CT logs, DNS brute, passive sources."""
    print_banner("PHASE 5: EXTENDED SUBDOMAIN ENUMERATION")
    
    enumerator = SubdomainEnumerator()
    
    print(f"\n  Enumerating subdomains for: {WORKER_DOMAIN}")
    try:
        results = await enumerator.enumerate(WORKER_DOMAIN)
        
        if hasattr(results, 'subdomains') and results.subdomains:
            print(f"  [+] Found {len(results.subdomains)} subdomains:")
            for sd in sorted(results.subdomains):
                print(f"    {sd}")
        elif isinstance(results, list):
            print(f"  [+] Found {len(results)} subdomains:")
            for sd in sorted(results):
                print(f"    {sd}")
        elif isinstance(results, dict):
            for k, v in results.items():
                print(f"    {k}: {v}")
        else:
            print(f"  Results: {results}")
    except Exception as e:
        print(f"  [!] Error: {e}")
    
    return results


async def phase6_manual_intel():
    """Extract additional intelligence manually from the deobfuscated code."""
    print_banner("PHASE 6: MANUAL CODE INTELLIGENCE EXTRACTION")
    
    import re
    
    all_intel = {
        "urls": set(),
        "domains": set(),
        "tokens": set(),
        "api_paths": set(),
        "message_types": set(),
        "chrome_apis": set(),
        "http_headers": set(),
        "regex_patterns": [],
        "function_names": set(),
        "card_patterns": set(),
        "payment_gateways": set(),
        "telegram_data": {},
        "worker_config": {},
    }
    
    # Comprehensive regex patterns for extraction
    patterns = {
        "urls": re.compile(r'''(?:https?://[^\s"'\)\],;}{]+)'''),
        "domains": re.compile(r'''(?:[\w-]+\.)+(?:com|dev|net|org|io|workers\.dev)(?:/[^\s"']*)?'''),
        "api_paths": re.compile(r'''["'`](/(?:v[0-9]+|api)/[^\s"'`]+)["'`]'''),
        "tokens": re.compile(r'''(?:Bearer\s+|token[=:]\s*["']?|api[_-]?key[=:]\s*["']?)([A-Za-z0-9_\-\.]{20,})''', re.IGNORECASE),
        "message_types": re.compile(r'''(?:type|messageType|message_type)[=:]\s*["']([A-Z0-9_]+)["']'''),
        "chrome_apis": re.compile(r'''chrome\.\w+\.\w+'''),
        "headers": re.compile(r'''["']((?:X-|Authorization|Content-Type|Accept|User-Agent|Origin|Referer)[^"']*)["']''', re.IGNORECASE),
        "function_defs": re.compile(r'''(?:function\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function|\())'''),
        "telegram": re.compile(r'''(?:api\.telegram\.org/bot|bot_token|chat_id|telegram)["'\s:=]+([^\s"',;]+)''', re.IGNORECASE),
        "payment_keywords": re.compile(r'''(?:stripe|razorpay|braintree|paypal|3ds|authenticate|tokenize|card|payment|checkout)''', re.IGNORECASE),
    }
    
    for filename in JS_FILES:
        filepath = os.path.join(DEOBFUSCATED_DIR, filename)
        if not os.path.exists(filepath):
            continue
        
        with open(filepath, "r") as f:
            content = f.read()
        
        print(f"\n  Extracting from {filename}...")
        
        # URLs
        for m in patterns["urls"].finditer(content):
            all_intel["urls"].add(m.group(0).rstrip("'\"`,;)]}"))
        
        # API paths
        for m in patterns["api_paths"].finditer(content):
            all_intel["api_paths"].add(m.group(1))
        
        # Tokens
        for m in patterns["tokens"].finditer(content):
            all_intel["tokens"].add(m.group(1))
        
        # Message types
        for m in patterns["message_types"].finditer(content):
            all_intel["message_types"].add(m.group(1))
        
        # Chrome APIs
        for m in patterns["chrome_apis"].finditer(content):
            all_intel["chrome_apis"].add(m.group(0))
        
        # Headers
        for m in patterns["headers"].finditer(content):
            all_intel["http_headers"].add(m.group(1))
        
        # Function definitions
        for m in patterns["function_defs"].finditer(content):
            name = m.group(1) or m.group(2)
            if name and len(name) > 2:
                all_intel["function_names"].add(name)
        
        # Domains
        for m in patterns["domains"].finditer(content):
            all_intel["domains"].add(m.group(0))
    
    # Print results
    print_section("All URLs Found")
    for url in sorted(all_intel["urls"]):
        print(f"  {url}")
    
    print_section("All Domains Referenced")
    for d in sorted(all_intel["domains"]):
        print(f"  {d}")
    
    print_section("All API Paths")
    for p in sorted(all_intel["api_paths"]):
        print(f"  {p}")
    
    print_section("All Tokens/Keys")
    for t in sorted(all_intel["tokens"]):
        print(f"  {t}")
    
    print_section("Message Types (IPC)")
    for mt in sorted(all_intel["message_types"]):
        print(f"  {mt}")
    
    print_section("Chrome APIs Used")
    for api in sorted(all_intel["chrome_apis"]):
        print(f"  {api}")
    
    print_section("HTTP Headers")
    for h in sorted(all_intel["http_headers"]):
        print(f"  {h}")
    
    print_section("Function Names")
    for fn in sorted(all_intel["function_names"]):
        print(f"  {fn}")
    
    # Convert sets to lists for JSON
    serializable = {}
    for k, v in all_intel.items():
        if isinstance(v, set):
            serializable[k] = sorted(list(v))
        else:
            serializable[k] = v
    
    return serializable


async def main():
    print(f"\n{'#'*70}")
    print(f"  EpstineXSamurai Intelligence Probe")
    print(f"  Target: {WORKER_URL}")
    print(f"  Time: {datetime.now().isoformat()}")
    print(f"  Using: MadyDorker Modules")
    print(f"{'#'*70}")
    
    report = {
        "target": WORKER_URL,
        "domain": WORKER_DOMAIN,
        "timestamp": datetime.now().isoformat(),
        "phases": {}
    }
    
    # Phase 1: JS Static Analysis
    try:
        js_result = await phase1_js_analysis()
        report["phases"]["js_analysis"] = {
            "files_analyzed": js_result.js_files_analyzed,
            "total_bytes": js_result.total_js_bytes,
            "endpoints": [{"url": e.url, "method": e.method, "source": e.source_file, "context": e.context} for e in js_result.api_endpoints],
            "secrets": [{"type": s.secret_type, "name": s.key_name, "value": s.value, "source": s.source_file} for s in js_result.secrets],
            "env_vars": js_result.env_vars,
            "graphql": js_result.graphql_endpoints,
            "websockets": js_result.websocket_urls,
            "routes": js_result.page_routes,
            "framework": js_result.framework,
            "build_tool": js_result.build_tool,
        }
    except Exception as e:
        print(f"\n  [!] Phase 1 error: {e}")
        import traceback
        traceback.print_exc()
    
    # Phase 2: Wayback Mining
    try:
        wayback_results = await phase2_wayback_mining()
        report["phases"]["wayback"] = {}
        for domain, result in wayback_results.items():
            report["phases"]["wayback"][domain] = {
                "total_urls": result.total,
                "sources": result.sources,
                "urls": result.urls[:100],
                "interesting": {k: v for k, v in result.interesting.items()},
                "js_files": result.js_urls,
                "param_urls": result.param_urls[:50],
            }
    except Exception as e:
        print(f"\n  [!] Phase 2 error: {e}")
        import traceback
        traceback.print_exc()
    
    # Phase 3: Domain Intel
    try:
        profiles = await phase3_domain_intel()
        report["phases"]["domain_intel"] = {}
        for domain, profile in profiles.items():
            report["phases"]["domain_intel"][domain] = profile.to_dict()
    except Exception as e:
        print(f"\n  [!] Phase 3 error: {e}")
        import traceback
        traceback.print_exc()
    
    # Phase 4: Deep Secret Scan
    try:
        secrets = await phase4_deep_secret_scan()
        report["phases"]["secrets"] = [
            {"type": s.type, "name": s.key_name, "value": s.value, "url": s.url}
            for s in secrets
        ]
    except Exception as e:
        print(f"\n  [!] Phase 4 error: {e}")
        import traceback
        traceback.print_exc()
    
    # Phase 5: Subdomain Enum
    try:
        subdomains = await phase5_subdomain_enum()
        if hasattr(subdomains, 'subdomains'):
            report["phases"]["subdomains"] = list(subdomains.subdomains)
        elif isinstance(subdomains, (list, set)):
            report["phases"]["subdomains"] = list(subdomains)
        else:
            report["phases"]["subdomains"] = str(subdomains)
    except Exception as e:
        print(f"\n  [!] Phase 5 error: {e}")
        import traceback
        traceback.print_exc()
    
    # Phase 6: Manual Code Intel
    try:
        manual_intel = await phase6_manual_intel()
        report["phases"]["manual_intel"] = manual_intel
    except Exception as e:
        print(f"\n  [!] Phase 6 error: {e}")
        import traceback
        traceback.print_exc()
    
    # Save report
    with open(OUTPUT_FILE, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\n\n  JSON report saved to: {OUTPUT_FILE}")
    
    # Save text summary
    with open(REPORT_FILE, "w") as f:
        f.write(f"EpstineXSamurai Intelligence Report\n")
        f.write(f"Generated: {datetime.now().isoformat()}\n")
        f.write(f"Target: {WORKER_URL}\n\n")
        f.write(json.dumps(report, indent=2, default=str))
    print(f"  Text report saved to: {REPORT_FILE}")
    
    print_banner("PROBE COMPLETE")


if __name__ == "__main__":
    asyncio.run(main())
