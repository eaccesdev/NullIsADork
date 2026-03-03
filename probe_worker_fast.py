#!/usr/bin/env python3
"""
Fast probe of hello.niansuhai.workers.dev using MadyDorker modules.
Optimized: skip slow bruteforce (everything is 429), focus on intel + cache + web archive.
"""

import asyncio
import json
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

import aiohttp
from loguru import logger

from domain_intel import DomainIntel

# ── Known intelligence ──
WORKER_BASE = "https://hello.niansuhai.workers.dev"
WORKER_DOMAIN = "hello.niansuhai.workers.dev"
AUTH_TOKEN = os.getenv("WORKER_AUTH_TOKEN", "nai-bypass-token-change-me-2026")
AUTH_HEADER = {"Authorization": f"Bearer {AUTH_TOKEN}"}

ALTERNATE_DOMAINS = [
    "bypass.niansuhai.workers.dev",
    "test.niansuhai.workers.dev", 
    "auth.niansuhai.workers.dev",
]


async def run_domain_intel(session: aiohttp.ClientSession):
    """Full domain intelligence on all known workers."""
    print("\n" + "="*80)
    print("PHASE 1: DOMAIN INTELLIGENCE")
    print("="*80)
    
    intel = DomainIntel()
    
    for domain in [WORKER_DOMAIN] + ALTERNATE_DOMAINS:
        print(f"\n--- {domain} ---")
        try:
            profile = await intel.profile_domain(domain, session)
            print(f"  IPs (A):      {profile.dns_a}")
            print(f"  IPs (AAAA):   {profile.dns_aaaa}")
            print(f"  NS:           {profile.dns_ns}")
            print(f"  TXT:          {profile.dns_txt}")
            print(f"  MX:           {profile.dns_mx}")
            print(f"  Server:       {profile.server}")
            print(f"  CDN:          {profile.cdn_provider}")
            print(f"  WAF:          {profile.waf}")
            print(f"  CMS:          {profile.cms}")
            print(f"  Technologies: {profile.technologies}")
            print(f"  SSL:          {json.dumps(profile.ssl_info, indent=2, default=str)[:400]}")
            print(f"  Hosting:      {profile.hosting}")
            print(f"  Risk Score:   {profile.risk_score}")
            print(f"  Headers:      {profile.security_headers}")
        except Exception as e:
            print(f"  ERROR: {e}")
            import traceback; traceback.print_exc()


async def check_web_archives(session: aiohttp.ClientSession):
    """Check Wayback Machine and Google Cache for worker snapshots."""
    print("\n" + "="*80)
    print("PHASE 2: WEB ARCHIVE / CACHE LOOKUP")
    print("="*80)
    
    domains = [WORKER_DOMAIN] + ALTERNATE_DOMAINS
    
    for domain in domains:
        # Wayback Machine CDX API
        print(f"\n--- Wayback Machine: {domain} ---")
        try:
            cdx_url = f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&limit=50&fl=timestamp,original,statuscode,mimetype,length"
            async with session.get(cdx_url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data and len(data) > 1:
                        print(f"  Found {len(data)-1} snapshots!")
                        for row in data[1:]:  # skip header
                            ts, url, status, mime, length = row
                            print(f"    [{ts}] {status} {mime} ({length}b) {url}")
                    else:
                        print(f"  No snapshots found")
                else:
                    print(f"  CDX returned {resp.status}")
        except Exception as e:
            print(f"  ERROR: {e}")
        
        # Also check for the specific endpoint snapshots
        for path in ["/v1/3ds2/authenticate", "/x7k9m2", "/q3p8v5"]:
            try:
                cdx_url = f"https://web.archive.org/cdx/search/cdx?url={domain}{path}&output=json&limit=10"
                async with session.get(cdx_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data and len(data) > 1:
                            print(f"  Archive hits for {path}: {len(data)-1}")
                            for row in data[1:]:
                                print(f"    {row}")
            except Exception:
                pass
    
    # Check Google Cache
    print(f"\n--- Google Cache ---")
    for domain in domains:
        try:
            cache_url = f"https://webcache.googleusercontent.com/search?q=cache:{domain}"
            async with session.get(cache_url, timeout=aiohttp.ClientTimeout(total=10), 
                                   allow_redirects=True) as resp:
                if resp.status == 200:
                    body = await resp.text(errors="replace")
                    print(f"  {domain}: CACHE HIT! ({len(body)} bytes)")
                    print(f"    Preview: {body[:300]}")
                else:
                    print(f"  {domain}: {resp.status}")
        except Exception as e:
            print(f"  {domain}: {e}")


async def check_cf_worker_metadata(session: aiohttp.ClientSession):
    """Try various Cloudflare-specific probes."""
    print("\n" + "="*80)
    print("PHASE 3: CLOUDFLARE WORKER METADATA PROBES")
    print("="*80)
    
    # cdn-cgi/trace gives us CF ray info
    probes = [
        ("cdn-cgi/trace", "GET", {}),
        ("cdn-cgi/trace", "GET", AUTH_HEADER),
        # Try the parent domain
    ]
    
    for path, method, extra in probes:
        url = f"https://{WORKER_DOMAIN}/{path}"
        headers = {"User-Agent": "Mozilla/5.0"} | extra
        try:
            async with session.request(method, url, headers=headers,
                                       timeout=aiohttp.ClientTimeout(total=10),
                                       ssl=False) as resp:
                body = await resp.text(errors="replace")
                print(f"  [{method}] /{path} → {resp.status}")
                if resp.status != 429:
                    print(f"    Body: {body[:500]}")
        except Exception as e:
            print(f"  [{method}] /{path} → ERROR: {e}")
    
    # Check parent domain niansuhai.workers.dev
    print(f"\n--- Parent domain: niansuhai.workers.dev ---")
    for path in ["", "/", "/cdn-cgi/trace"]:
        url = f"https://niansuhai.workers.dev{path}"
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                                   ssl=False) as resp:
                body = await resp.text(errors="replace")
                print(f"  GET {path or '/'} → {resp.status}")
                if "1027" not in body:
                    print(f"    Body: {body[:300]}")
        except Exception as e:
            print(f"  GET {path or '/'} → ERROR: {e}")

    # Try HTTP (non-SSL) to see if different behavior
    print(f"\n--- HTTP (non-SSL) probes ---")
    for domain in [WORKER_DOMAIN] + ALTERNATE_DOMAINS[:1]:
        url = f"http://{domain}/"
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                                   allow_redirects=False) as resp:
                body = await resp.text(errors="replace")
                print(f"  HTTP {domain} → {resp.status}")
                hdrs = dict(resp.headers)
                if "location" in {k.lower() for k in hdrs}:
                    print(f"    Redirect: {hdrs.get('Location', hdrs.get('location', ''))}")
                if resp.status != 429:
                    print(f"    Body: {body[:200]}")
        except Exception as e:
            print(f"  HTTP {domain} → ERROR: {e}")


async def check_related_repos(session: aiohttp.ClientSession):
    """Search GitHub for niansuhai worker source code."""
    print("\n" + "="*80)
    print("PHASE 4: SOURCE CODE SEARCH (GitHub)")
    print("="*80)
    
    queries = [
        "niansuhai",
        "nai-bypass-token",
        "hello.niansuhai.workers",
        "EAGLE_FLY EAGLE_LAND",
        "x7k9m2 q3p8v5",
    ]
    
    for q in queries:
        url = f"https://api.github.com/search/code?q={q}"
        try:
            _gh_headers = {
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "MadyDorker/8.6",
            }
            _gh_token = os.getenv("GITHUB_TOKEN", "")
            if _gh_token:
                _gh_headers["Authorization"] = f"token {_gh_token}"
            async with session.get(url, 
                                   headers=_gh_headers,
                                   timeout=aiohttp.ClientTimeout(total=10)) as resp:
                data = await resp.json()
                count = data.get("total_count", 0)
                print(f"  GitHub code search '{q}': {count} results")
                if count > 0:
                    for item in data.get("items", [])[:5]:
                        print(f"    {item.get('repository',{}).get('full_name','?')} / {item.get('name','?')}")
                        print(f"      {item.get('html_url','')}")
        except Exception as e:
            print(f"  '{q}': {e}")
        
        await asyncio.sleep(2)  # GitHub rate limit
    
    # Also search GitHub repos
    print(f"\n--- GitHub repo search ---")
    for q in ["niansuhai", "epstine samurai stripe"]:
        url = f"https://api.github.com/search/repositories?q={q}"
        try:
            _gh_headers2 = {
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "MadyDorker/8.6",
            }
            _gh_token2 = os.getenv("GITHUB_TOKEN", "")
            if _gh_token2:
                _gh_headers2["Authorization"] = f"token {_gh_token2}"
            async with session.get(url,
                                   headers=_gh_headers2,
                                   timeout=aiohttp.ClientTimeout(total=10)) as resp:
                data = await resp.json()
                count = data.get("total_count", 0)
                print(f"  GitHub repo search '{q}': {count} results")
                for item in data.get("items", [])[:5]:
                    print(f"    {item.get('full_name','')} - {item.get('description','')}")
                    print(f"      {item.get('html_url','')}")
        except Exception as e:
            print(f"  '{q}': {e}")
        await asyncio.sleep(2)


async def check_subdomain_sweep(session: aiohttp.ClientSession):
    """Extended subdomain sweep with wider set."""
    print("\n" + "="*80)
    print("PHASE 5: EXTENDED SUBDOMAIN SWEEP")
    print("="*80)
    
    subs = [
        "hello", "bypass", "test", "auth", "api", "proxy", "stripe", "3ds",
        "main", "prod", "dev", "staging", "v1", "v2", "worker", "pay", "payment",
        "checkout", "gateway", "razor", "bt", "braintree", "cards", "data",
        "collect", "log", "exfil", "nai", "samurai", "epstine", "eagle",
        "hello2", "hello-v2", "hello-dev", "hello-staging", "hello-prod",
        "hello-test", "new", "old", "backup", "stripe-bypass", "3ds-bypass",
        "authenticate", "verify", "confirm", "pi", "pm", "src", "tok",
        "demo", "debug", "admin", "panel", "dashboard", "webhook",
        # Number variants
        "hello1", "hello3", "bypass1", "bypass2", "test1", "test2",
        "worker1", "worker2", "api1", "api2", "v3", "v4",
    ]
    
    alive = []
    suspended = []
    
    for sub in subs:
        domain = f"{sub}.niansuhai.workers.dev"
        try:
            async with session.get(
                f"https://{domain}/",
                headers={"User-Agent": "Mozilla/5.0"},
                timeout=aiohttp.ClientTimeout(total=5),
                ssl=False,
                allow_redirects=False,
            ) as resp:
                body = await resp.text(errors="replace")
                status = resp.status
                
                if status == 429 and "1027" in body:
                    suspended.append(sub)
                    marker = " [SUSPENDED]"
                elif status == 404 and not body.strip():
                    marker = ""  # doesn't exist, skip
                    continue
                else:
                    alive.append({"sub": sub, "status": status, "body": body[:200]})
                    marker = f" *** ALIVE: {body[:100]} ***"
                
                print(f"  {domain:50s} → {status}{marker}")
                
        except Exception as e:
            pass  # DNS failure = doesn't exist
        
        await asyncio.sleep(0.05)
    
    print(f"\n  Summary: {len(alive)} alive, {len(suspended)} suspended")
    if alive:
        print(f"  ALIVE workers:")
        for a in alive:
            print(f"    {a['sub']}.niansuhai.workers.dev → {a['status']}: {a['body'][:100]}")
    if suspended:
        print(f"  Suspended: {', '.join(suspended)}")


async def try_direct_ip_bypass(session: aiohttp.ClientSession):
    """Try hitting the CF IPs directly with Host header to bypass suspension."""
    print("\n" + "="*80)
    print("PHASE 6: DIRECT IP + HOST HEADER BYPASS")
    print("="*80)
    
    # Known Cloudflare IPs for this domain
    ips = ["104.21.16.242", "172.67.217.23"]
    
    for ip in ips:
        for domain in [WORKER_DOMAIN, "bypass.niansuhai.workers.dev"]:
            url = f"https://{ip}/v1/3ds2/authenticate"
            headers = {
                "Host": domain,
                **AUTH_HEADER,
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Site": "https://checkout.stripe.com",
                "User-Agent": "Mozilla/5.0",
            }
            try:
                async with session.post(
                    url, headers=headers,
                    data="source=src_test",
                    timeout=aiohttp.ClientTimeout(total=10),
                    ssl=False,
                ) as resp:
                    body = await resp.text(errors="replace")
                    print(f"  {ip} (Host: {domain}) → {resp.status}")
                    if resp.status != 429:
                        print(f"    Body: {body[:300]}")
            except Exception as e:
                print(f"  {ip} (Host: {domain}) → ERROR: {str(e)[:80]}")


async def dns_enumeration():
    """DNS enumeration using dig/nslookup."""
    print("\n" + "="*80)
    print("PHASE 7: DNS DEEP DIVE")
    print("="*80)
    
    domain = "niansuhai.workers.dev"
    for rtype in ["A", "AAAA", "CNAME", "NS", "TXT", "MX", "SOA", "SRV", "ANY"]:
        try:
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", rtype, domain,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            output = stdout.decode().strip()
            if output:
                print(f"  {rtype:6s} {domain}: {output}")
        except Exception:
            pass
    
    # Also check the hello subdomain
    for rtype in ["A", "AAAA", "CNAME", "TXT"]:
        try:
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", rtype, f"hello.{domain}",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            output = stdout.decode().strip()
            if output:
                print(f"  {rtype:6s} hello.{domain}: {output}")
        except Exception:
            pass
    
    # Reverse DNS on known IPs
    print(f"\n--- Reverse DNS ---")
    for ip in ["104.21.16.242", "172.67.217.23"]:
        try:
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", "-x", ip,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            rdns = stdout.decode().strip() or "(none)"
            print(f"  {ip} → {rdns}")
        except Exception:
            pass


async def main():
    print("="*80)
    print("MadyDorker Fast Probe — hello.niansuhai.workers.dev")
    print("="*80)
    
    connector = aiohttp.TCPConnector(limit=10, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        await run_domain_intel(session)
        await check_web_archives(session)
        await check_cf_worker_metadata(session)
        await check_related_repos(session)
        await check_subdomain_sweep(session)
        await try_direct_ip_bypass(session)
    
    await dns_enumeration()
    
    print("\n" + "="*80)
    print("PROBE COMPLETE")
    print("="*80)


if __name__ == "__main__":
    asyncio.run(main())
