"""
JS Bundle Analyzer — Extract API routes, secrets, and endpoints from JavaScript bundles

Targets modern SPA/SSR frameworks (Next.js, React, Vue, Angular, Nuxt) where:
  - All API routes are hidden in webpack/turbopack bundles
  - No traditional <form> or URL params exist in the HTML
  - Endpoints are only discoverable by parsing bundled JavaScript

Features:
  - Next.js _next/static/chunks/*.js analysis
  - API route extraction (/api/*, fetch(), axios calls)
  - Hardcoded secret/token extraction from JS bundles
  - GraphQL endpoint and query extraction
  - WebSocket URL extraction
  - React Router / Next.js page route extraction
  - Environment variable leaks (process.env.*, NEXT_PUBLIC_*)
  - Source map detection and parsing

v3.16 — Phase: SPA/API Intelligence
"""

import asyncio
import base64
import re
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, urljoin

import aiohttp
from loguru import logger


# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass
class JSEndpoint:
    """An API endpoint extracted from JavaScript."""
    url: str
    method: str = "GET"           # GET, POST, PUT, DELETE, PATCH
    source_file: str = ""         # Which JS file it was found in
    context: str = ""             # Surrounding code snippet
    auth_required: bool = False   # If auth headers detected nearby
    content_type: str = ""        # Expected content-type (json, form, etc.)


@dataclass
class JSSecret:
    """A secret/token/key found in JavaScript bundles."""
    key_name: str
    value: str
    secret_type: str              # api_key, token, password, env_var, etc.
    source_file: str = ""
    confidence: float = 0.8       # 0.0 - 1.0


@dataclass
class JSAnalysisResult:
    """Complete analysis result from JS bundle scanning."""
    target_url: str
    js_files_analyzed: int = 0
    total_js_bytes: int = 0

    # Discovered endpoints
    api_endpoints: List[JSEndpoint] = field(default_factory=list)
    graphql_endpoints: List[str] = field(default_factory=list)
    websocket_urls: List[str] = field(default_factory=list)

    # Page routes (React Router, Next.js pages)
    page_routes: List[str] = field(default_factory=list)

    # Secrets and env vars
    secrets: List[JSSecret] = field(default_factory=list)
    env_vars: Dict[str, str] = field(default_factory=dict)

    # Framework detection
    framework: str = ""           # next.js, react, vue, angular, nuxt, svelte
    build_tool: str = ""          # webpack, vite, turbopack, esbuild

    # Source maps
    source_maps: List[str] = field(default_factory=list)

    # Raw script URLs found
    script_urls: List[str] = field(default_factory=list)


# ── Regex patterns ────────────────────────────────────────────────────────────

# API endpoint patterns in JS code
API_PATTERNS = [
    # fetch() calls
    re.compile(r'''fetch\s*\(\s*["'`]([^"'`]+?)["'`]''', re.IGNORECASE),
    re.compile(r'''fetch\s*\(\s*["'`]([^"'`]*?/api/[^"'`]+?)["'`]''', re.IGNORECASE),
    # axios calls
    re.compile(r'''axios\s*\.\s*(get|post|put|delete|patch)\s*\(\s*["'`]([^"'`]+?)["'`]''', re.IGNORECASE),
    re.compile(r'''axios\s*\(\s*\{[^}]*url\s*:\s*["'`]([^"'`]+?)["'`]''', re.IGNORECASE),
    # XMLHttpRequest
    re.compile(r'''\.open\s*\(\s*["'`](GET|POST|PUT|DELETE|PATCH)["'`]\s*,\s*["'`]([^"'`]+?)["'`]''', re.IGNORECASE),
    # Generic URL patterns that look like API endpoints
    re.compile(r'''["'`](/api/[a-zA-Z0-9_/.-]+)["'`]'''),
    re.compile(r'''["'`](/v[0-9]+/[a-zA-Z0-9_/.-]+)["'`]'''),
    re.compile(r'''["'`](https?://[^"'`\s]+/api/[^"'`\s]+)["'`]'''),
    # Template literals with API paths
    re.compile(r'''`([^`]*?/api/[^`]*?)`'''),
    # baseURL / apiUrl / endpoint assignments
    re.compile(r'''(?:baseURL|apiUrl|apiBase|endpoint|API_URL|BASE_URL)\s*[:=]\s*["'`]([^"'`]+?)["'`]''', re.IGNORECASE),
    # Swagger / OpenAPI spec URLs
    re.compile(r'''SwaggerUIBundle\s*\(\s*\{[^}]*?url\s*:\s*["'`]([^"'`]+?)["'`]''', re.DOTALL | re.IGNORECASE),
    re.compile(r'''(?:spec[_-]?[Uu]rl|specUrl|configUrl|swaggerUrl)\s*[:=]\s*["'`]([^"'`]+?)["'`]''', re.IGNORECASE),
    re.compile(r'''["'`]([^"'`]*(?:swagger|openapi|api-docs)[^"'`]*\.(?:json|yaml|yml))["'`]''', re.IGNORECASE),
]

# GraphQL patterns
GRAPHQL_PATTERNS = [
    re.compile(r'''["'`](/graphql[^"'`]*)["'`]''', re.IGNORECASE),
    re.compile(r'''["'`](https?://[^"'`]+/graphql[^"'`]*)["'`]''', re.IGNORECASE),
    re.compile(r'''["'`](/__graphql[^"'`]*)["'`]''', re.IGNORECASE),
    re.compile(r'''query\s+(\w+)\s*(?:\([^)]*\))?\s*\{''', re.IGNORECASE),
    re.compile(r'''mutation\s+(\w+)\s*(?:\([^)]*\))?\s*\{''', re.IGNORECASE),
]

# WebSocket patterns
WS_PATTERNS = [
    re.compile(r'''["'`](wss?://[^"'`\s]+)["'`]''', re.IGNORECASE),
    re.compile(r'''new\s+WebSocket\s*\(\s*["'`]([^"'`]+)["'`]''', re.IGNORECASE),
]

# Secret/token patterns in JS
JS_SECRET_PATTERNS = [
    # API Keys (generic)
    (re.compile(r'''(?:api[_-]?key|apikey|api_token)\s*[:=]\s*["'`]([a-zA-Z0-9_\-]{20,})["'`]''', re.IGNORECASE), "api_key"),
    # Bearer tokens
    (re.compile(r'''["'`]Bearer\s+([a-zA-Z0-9_\-\.]{20,})["'`]'''), "bearer_token"),
    # AWS keys
    (re.compile(r'''["'`](AKIA[A-Z0-9]{16})["'`]'''), "aws_access_key"),
    # Stripe keys
    (re.compile(r'''["'`](sk_(?:live|test)_[a-zA-Z0-9_-]{24,})["'`]'''), "stripe_secret"),
    (re.compile(r'''["'`](pk_(?:live|test)_[a-zA-Z0-9_-]{24,})["'`]'''), "stripe_publishable"),
    # Stripe restricted/webhook keys
    (re.compile(r'''["'`](rk_live_[a-zA-Z0-9_-]{24,})["'`]'''), "stripe_restricted"),
    (re.compile(r'''["'`](whsec_[a-zA-Z0-9_-]{24,})["'`]'''), "stripe_webhook_secret"),
    # Checkout.com keys — require environment prefix (sbox_/test_/live_)
    (re.compile(r'''["'`](sk_(?:sbox_|test_|live_)[a-zA-Z0-9_-]{20,})["'`]'''), "checkout_secret"),
    (re.compile(r'''["'`](pk_(?:sbox_|test_|live_)[a-zA-Z0-9_-]{20,})["'`]'''), "checkout_publishable"),
    # Square keys
    (re.compile(r'''["'`](sq0atp-[a-zA-Z0-9_-]{22,})["'`]'''), "square_access_token"),
    (re.compile(r'''["'`](sq0csp-[a-zA-Z0-9_-]{40,})["'`]'''), "square_oauth_secret"),
    # Firebase
    (re.compile(r'''["'`](AIza[a-zA-Z0-9_\-]{35})["'`]'''), "firebase_api_key"),
    # JWT tokens
    (re.compile(r'''["'`](eyJ[a-zA-Z0-9_\-]{20,}\.[a-zA-Z0-9_\-]{20,}\.[a-zA-Z0-9_\-]{20,})["'`]'''), "jwt_token"),
    # Generic secrets
    (re.compile(r'''(?:secret|password|passwd|token|private[_-]?key)\s*[:=]\s*["'`]([^"'`]{8,})["'`]''', re.IGNORECASE), "generic_secret"),
    # Telegram bot tokens
    (re.compile(r'''["'`](\d{8,10}:[A-Za-z0-9_-]{35})["'`]'''), "telegram_bot_token"),
    # GitHub tokens (all 5 prefixes)
    (re.compile(r'''["'`](gh[posur]_[A-Za-z0-9_]{36,})["'`]'''), "github_token"),
    # Google API keys
    (re.compile(r'''["'`](AIzaSy[a-zA-Z0-9_\-]{33})["'`]'''), "google_api_key"),
    # SendGrid
    (re.compile(r'''["'`](SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43})["'`]'''), "sendgrid_api_key"),
    # Twilio
    (re.compile(r'''["'`](SK[a-f0-9]{32})["'`]'''), "twilio_api_key"),
    # Slack tokens
    (re.compile(r'''["'`](xox[bpas]-[a-zA-Z0-9\-]+)["'`]'''), "slack_token"),
    # Discord tokens
    (re.compile(r'''["'`]([MN][A-Za-z\d]{23,28}\.[A-Za-z\d\-_]{6}\.[A-Za-z\d\-_]{27,})["'`]'''), "discord_token"),
    # Supabase
    (re.compile(r'''["'`](eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+)["'`]'''), "supabase_anon_key"),
    # Razorpay
    (re.compile(r'''["'`](rzp_(?:live|test)_[A-Za-z0-9]{14,40})["'`]'''), "razorpay_key"),
    # Flutterwave
    (re.compile(r'''["'`](FLWSECK-[a-f0-9]{32}-X)["'`]'''), "flutterwave_secret_key"),
    (re.compile(r'''["'`](FLWPUBK-[a-f0-9]{32}-X)["'`]'''), "flutterwave_public_key"),
    # OpenAI
    (re.compile(r'''["'`](sk-proj-[A-Za-z0-9_\-]{40,200})["'`]'''), "openai_api_key"),
    (re.compile(r'''["'`](sk-[A-Za-z0-9]{48})["'`]'''), "openai_api_key_legacy"),
    # Anthropic
    (re.compile(r'''["'`](sk-ant-[A-Za-z0-9_\-]{40,200})["'`]'''), "anthropic_api_key"),
    # Shopify
    (re.compile(r'''["'`](shpat_[a-fA-F0-9]{32})["'`]'''), "shopify_access_token"),
    (re.compile(r'''["'`](shpka_[a-fA-F0-9]{32})["'`]'''), "shopify_api_key"),
    # Private keys (partial)
    (re.compile(r'''-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----'''), "private_key_header"),
]

# Environment variable leaks
ENV_VAR_PATTERNS = [
    re.compile(r'''process\.env\.([A-Z_][A-Z0-9_]+)'''),
    re.compile(r'''NEXT_PUBLIC_([A-Z0-9_]+)\s*[:=]\s*["'`]([^"'`]+)["'`]'''),
    re.compile(r'''import\.meta\.env\.([A-Z_][A-Z0-9_]+)'''),
    re.compile(r'''__ENV__\.([A-Z_][A-Z0-9_]+)'''),
    # Inline env values (NEXT_PUBLIC_ are public, but may reveal architecture)
    re.compile(r'''["'`](NEXT_PUBLIC_[A-Z0-9_]+)["'`]\s*:\s*["'`]([^"'`]+)["'`]'''),
]

# Framework detection
FRAMEWORK_SIGNATURES = {
    "next.js": [
        re.compile(r'''_next/static'''),
        re.compile(r'''__NEXT_DATA__'''),
        re.compile(r'''next/router'''),
        re.compile(r'''next/link'''),
        re.compile(r'''nextjs''', re.IGNORECASE),
    ],
    "react": [
        re.compile(r'''react(?:\.production|\.development)'''),
        re.compile(r'''ReactDOM'''),
        re.compile(r'''__REACT_DEVTOOLS'''),
        re.compile(r'''jsx|createElement'''),
    ],
    "vue": [
        re.compile(r'''__VUE__'''),
        re.compile(r'''vue(?:\.runtime|\.esm)'''),
        re.compile(r'''v-(?:if|for|bind|on|model)'''),
    ],
    "angular": [
        re.compile(r'''@angular/core'''),
        re.compile(r'''ng-version'''),
        re.compile(r'''NgModule'''),
    ],
    "nuxt": [
        re.compile(r'''__NUXT__'''),
        re.compile(r'''nuxt(?:\.js|\.config)''', re.IGNORECASE),
    ],
    "svelte": [
        re.compile(r'''svelte/internal'''),
        re.compile(r'''__svelte'''),
    ],
}

BUILD_TOOL_SIGNATURES = {
    "webpack": [re.compile(r'''webpackChunk|__webpack_require__|webpack/runtime''')],
    "vite": [re.compile(r'''@vite/client|import\.meta\.hot''')],
    "turbopack": [re.compile(r'''turbopack|__turbopack''')],
    "esbuild": [re.compile(r'''esbuild''')],
    "rollup": [re.compile(r'''rollup''')],
}

# Next.js specific route extraction
NEXTJS_ROUTE_PATTERNS = [
    re.compile(r'''(?:pages|app)/([a-zA-Z0-9_\-\[\]/]+)'''),
    re.compile(r'''"page"\s*:\s*"([^"]+)"'''),
    re.compile(r'''"route"\s*:\s*"([^"]+)"'''),
    re.compile(r'''pathname\s*[:=]\s*["'`]([^"'`]+)["'`]'''),
    re.compile(r'''router\.push\s*\(\s*["'`]([^"'`]+)["'`]'''),
    re.compile(r'''router\.replace\s*\(\s*["'`]([^"'`]+)["'`]'''),
    re.compile(r'''Link\s+href\s*=\s*["'`]([^"'`]+)["'`]'''),
    re.compile(r'''href\s*:\s*["'`]([^"'`]+)["'`]'''),
]

# Source map detection
SOURCE_MAP_PATTERN = re.compile(r'''//[#@]\s*sourceMappingURL=([^\s]+)''')

# Skip patterns — not real endpoints
SKIP_ENDPOINT_PATTERNS = [
    re.compile(r'''^(https?://)?(cdn\.|fonts\.|static\.|assets\.)''', re.IGNORECASE),
    re.compile(r'''\.(css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|map)(\?|$)''', re.IGNORECASE),
    re.compile(r'''^(data:|blob:|javascript:|#|mailto:)''', re.IGNORECASE),
    re.compile(r'''^https?://(www\.)?(google|facebook|twitter|github|cloudflare|gstatic|googleapis)\.(com|net|org)''', re.IGNORECASE),
    re.compile(r'''webpack|__webpack|hot-update|hmr''', re.IGNORECASE),
]


# ── Analyzer class ────────────────────────────────────────────────────────────

class JSBundleAnalyzer:
    """Analyze JavaScript bundles from SPA/SSR websites to extract hidden attack surface."""

    def __init__(
        self,
        timeout: int = 30,
        max_js_files: int = 30,
        max_js_size_mb: float = 5.0,
        user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    ):
        self.timeout = timeout
        self.max_js_files = max_js_files
        self.max_js_size = int(max_js_size_mb * 1024 * 1024)
        self.user_agent = user_agent

    # ── Main entry ────────────────────────────────────────────────────────

    async def analyze(
        self,
        url: str,
        extra_headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        html_content: Optional[str] = None,
    ) -> JSAnalysisResult:
        """
        Analyze a URL's JavaScript bundles.

        1. Fetch the main HTML page
        2. Extract all <script> src URLs
        3. Download each JS file
        4. Parse each for endpoints, secrets, env vars, routes
        5. Return consolidated JSAnalysisResult
        """
        result = JSAnalysisResult(target_url=url)
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate, br",
            "DNT": "1",
        }
        if extra_headers:
            headers.update(extra_headers)

        jar = aiohttp.CookieJar(unsafe=True)
        conn = aiohttp.TCPConnector(ssl=False, limit=10)
        timeout_cfg = aiohttp.ClientTimeout(total=self.timeout)

        async with aiohttp.ClientSession(
            headers=headers, cookie_jar=jar, connector=conn, timeout=timeout_cfg
        ) as session:
            # Inject cookies
            if cookies:
                for name, value in cookies.items():
                    from yarl import URL as YarlURL
                    jar.update_cookies({name: value}, response_url=YarlURL(url))

            # Step 1: Fetch HTML (or use provided)
            if html_content is None:
                html_content = await self._fetch_page(session, url)
                if not html_content:
                    logger.debug(f"[JSAnalyzer] Failed to fetch {url}")
                    return result

            # Step 2: Extract script URLs from HTML
            script_urls = self._extract_script_urls(html_content, base_url, url)
            result.script_urls = script_urls
            if script_urls:
                logger.debug(f"[JSAnalyzer] Found {len(script_urls)} JS files on {parsed.netloc}")

            # Also check for inline __NEXT_DATA__ JSON
            self._parse_next_data(html_content, result)

            # Also check HTML for initial framework detection
            self._detect_framework_from_html(html_content, result)

            # Step 3: Download and analyze each JS file
            js_contents: List[Tuple[str, str]] = []
            tasks = []
            for js_url in script_urls[:self.max_js_files]:
                tasks.append(self._fetch_js(session, js_url))

            fetched = await asyncio.gather(*tasks, return_exceptions=True)
            for js_url, resp in zip(script_urls[:self.max_js_files], fetched):
                if isinstance(resp, Exception) or resp is None:
                    continue
                js_contents.append((js_url, resp))
                result.js_files_analyzed += 1
                result.total_js_bytes += len(resp)

            if result.js_files_analyzed:
                logger.debug(
                    f"[JSAnalyzer] Downloaded {result.js_files_analyzed} JS files "
                    f"({result.total_js_bytes / 1024:.0f} KB) from {parsed.netloc}"
                )

            # Step 4: Analyze each JS file (offload sync regex to thread pool)
            for js_url, js_code in js_contents:
                await asyncio.to_thread(self._analyze_js_code, js_code, js_url, base_url, result)

            # Deduplicate
            self._deduplicate(result)

        total_findings = (len(result.api_endpoints) + len(result.secrets) +
                         len(result.page_routes) + len(result.graphql_endpoints) +
                         len(result.websocket_urls) + len(result.env_vars))
        if total_findings > 0:
            logger.info(
                f"[JSAnalyzer] {parsed.netloc}: "
                f"{len(result.api_endpoints)} endpoints, "
                f"{len(result.secrets)} secrets, "
                f"{len(result.page_routes)} routes"
            )
        else:
            logger.debug(
                f"[JSAnalyzer] Analysis complete for {parsed.netloc}: nothing found"
            )
        return result

    # ── HTTP helpers ──────────────────────────────────────────────────────

    async def _fetch_page(self, session: aiohttp.ClientSession, url: str) -> Optional[str]:
        """Fetch HTML page content."""
        try:
            async with session.get(url, allow_redirects=True) as resp:
                if resp.status == 200:
                    ct = resp.headers.get("Content-Type", "")
                    if "text/html" in ct or "application/xhtml" in ct:
                        return await resp.text(errors="replace")
        except Exception as e:
            logger.debug(f"[JSAnalyzer] Fetch HTML failed: {e}")
        return None

    async def _fetch_js(self, session: aiohttp.ClientSession, url: str) -> Optional[str]:
        """Fetch a JavaScript file."""
        try:
            async with session.get(url, allow_redirects=True) as resp:
                if resp.status != 200:
                    return None
                size = int(resp.headers.get("Content-Length", 0))
                if size > self.max_js_size:
                    logger.debug(f"[JSAnalyzer] Skipping oversized JS: {url} ({size} bytes)")
                    return None
                text = await resp.text(errors="replace")
                if len(text) > self.max_js_size:
                    return None
                return text
        except Exception as e:
            logger.debug(f"[JSAnalyzer] Fetch JS failed {url}: {e}")
        return None

    # ── HTML parsing ──────────────────────────────────────────────────────

    def _extract_script_urls(self, html: str, base_url: str, page_url: str) -> List[str]:
        """Extract all <script src="..."> URLs from HTML."""
        urls = []
        seen = set()

        # <script src="...">
        for m in re.finditer(r'''<script[^>]+src\s*=\s*["']([^"']+)["']''', html, re.IGNORECASE):
            src = m.group(1)
            full_url = self._resolve_url(src, base_url, page_url)
            if full_url and full_url not in seen:
                seen.add(full_url)
                urls.append(full_url)

        # Also look for preload/prefetch links to JS
        for m in re.finditer(
            r'''<link[^>]+href\s*=\s*["']([^"']+\.js[^"']*)["'][^>]*(?:rel\s*=\s*["'](?:preload|prefetch|modulepreload)["'])''',
            html, re.IGNORECASE
        ):
            src = m.group(1)
            full_url = self._resolve_url(src, base_url, page_url)
            if full_url and full_url not in seen:
                seen.add(full_url)
                urls.append(full_url)

        # Next.js buildManifest / _ssgManifest
        for m in re.finditer(r'''["'](_next/static/[^"']+\.js)["']''', html):
            src = m.group(1)
            full_url = self._resolve_url(src, base_url, page_url)
            if full_url and full_url not in seen:
                seen.add(full_url)
                urls.append(full_url)

        return urls

    def _resolve_url(self, src: str, base_url: str, page_url: str) -> Optional[str]:
        """Resolve a script src to absolute URL."""
        if src.startswith("data:") or src.startswith("blob:"):
            return None
        if src.startswith("//"):
            return "https:" + src
        if src.startswith("http"):
            return src
        if src.startswith("/"):
            return base_url + src
        return urljoin(page_url, src)

    def _parse_next_data(self, html: str, result: JSAnalysisResult):
        """Extract routes and data from __NEXT_DATA__ JSON blob."""
        m = re.search(r'''<script\s+id="__NEXT_DATA__"\s+type="application/json"[^>]*>(.*?)</script>''', html, re.DOTALL)
        if not m:
            return

        try:
            data = json.loads(m.group(1))
        except (json.JSONDecodeError, ValueError):
            return

        result.framework = "next.js"

        # Extract page route
        if "page" in data:
            result.page_routes.append(data["page"])

        # Extract buildId (fingerprint)
        build_id = data.get("buildId", "")

        # Look for API routes in props
        self._extract_from_nested(data, result)

    def _extract_from_nested(self, obj, result: JSAnalysisResult, depth: int = 0):
        """Recursively extract URLs/secrets from nested JSON data."""
        if depth > 10:
            return

        if isinstance(obj, str):
            # Check for API endpoints
            if "/api/" in obj or obj.startswith("http"):
                if self._is_valid_endpoint(obj):
                    result.api_endpoints.append(JSEndpoint(url=obj, source_file="__NEXT_DATA__"))
            return

        if isinstance(obj, dict):
            for k, v in obj.items():
                # Key names that suggest secrets
                lower_k = k.lower()
                if any(s in lower_k for s in ("key", "token", "secret", "password", "api_key")):
                    if isinstance(v, str) and len(v) > 8:
                        result.secrets.append(JSSecret(
                            key_name=k, value=v, secret_type="nested_json_secret",
                            source_file="__NEXT_DATA__", confidence=0.6
                        ))
                self._extract_from_nested(v, result, depth + 1)
            return

        if isinstance(obj, list):
            for item in obj[:100]:  # limit
                self._extract_from_nested(item, result, depth + 1)

    def _detect_framework_from_html(self, html: str, result: JSAnalysisResult):
        """Detect framework from HTML meta tags and script patterns."""
        if "__NEXT_DATA__" in html or "_next/static" in html:
            result.framework = result.framework or "next.js"
        elif "__NUXT__" in html or "_nuxt/" in html:
            result.framework = result.framework or "nuxt"
        elif "ng-version" in html:
            result.framework = result.framework or "angular"

        # x-powered-by header would have been nice but we only have HTML here
        # Check for meta generator
        m = re.search(r'''<meta\s+name="generator"\s+content="([^"]+)"''', html, re.IGNORECASE)
        if m:
            gen = m.group(1).lower()
            if "next" in gen:
                result.framework = "next.js"
            elif "nuxt" in gen:
                result.framework = "nuxt"
            elif "gatsby" in gen:
                result.framework = "gatsby"

    # ── JS code analysis ──────────────────────────────────────────────────

    def _analyze_js_code(self, js_code: str, js_url: str, base_url: str, result: JSAnalysisResult):
        """Analyze a single JS file for endpoints, secrets, routes, etc."""
        # Framework detection
        self._detect_framework_from_js(js_code, result)
        self._detect_build_tool(js_code, result)

        # API endpoints
        self._extract_api_endpoints(js_code, js_url, base_url, result)

        # GraphQL
        self._extract_graphql(js_code, js_url, base_url, result)

        # WebSockets
        self._extract_websockets(js_code, js_url, result)

        # Secrets/tokens
        self._extract_secrets(js_code, js_url, result)

        # Environment variables
        self._extract_env_vars(js_code, js_url, result)

        # Page routes
        self._extract_routes(js_code, js_url, result)

        # Source maps
        self._check_source_maps(js_code, js_url, base_url, result)

        # Deep analysis — AST-like patterns, hidden keys, sink/source, webpack chunks
        self._analyze_ast_patterns(js_code, js_url, result)
        self._extract_hidden_api_keys(js_code, js_url, result)
        self._detect_sink_source(js_code, js_url, result)
        self._extract_webpack_chunks(js_code, js_url, base_url, result)

    def _detect_framework_from_js(self, js_code: str, result: JSAnalysisResult):
        """Detect framework from JS code patterns."""
        if result.framework:
            return  # Already detected
        for framework, patterns in FRAMEWORK_SIGNATURES.items():
            for pattern in patterns:
                if pattern.search(js_code):
                    result.framework = framework
                    return

    def _detect_build_tool(self, js_code: str, result: JSAnalysisResult):
        """Detect build tool from JS code patterns."""
        if result.build_tool:
            return
        for tool, patterns in BUILD_TOOL_SIGNATURES.items():
            for pattern in patterns:
                if pattern.search(js_code):
                    result.build_tool = tool
                    return

    def _extract_api_endpoints(self, js_code: str, js_url: str, base_url: str, result: JSAnalysisResult):
        """Extract API endpoints from fetch/axios/XHR calls."""
        for pattern in API_PATTERNS:
            for m in pattern.finditer(js_code):
                groups = m.groups()
                method = "GET"
                endpoint = ""

                if len(groups) == 2:
                    # axios.get/post or XHR .open("METHOD", "url")
                    method = groups[0].upper()
                    endpoint = groups[1]
                elif len(groups) == 1:
                    endpoint = groups[0]

                if not endpoint or not self._is_valid_endpoint(endpoint):
                    continue

                # Resolve relative URLs
                if endpoint.startswith("/"):
                    full_url = base_url + endpoint
                elif not endpoint.startswith("http"):
                    full_url = base_url + "/" + endpoint
                else:
                    full_url = endpoint

                # Extract context (surrounding code)
                start = max(0, m.start() - 100)
                end = min(len(js_code), m.end() + 100)
                context = js_code[start:end].strip()

                # Detect if auth is nearby
                auth_required = bool(re.search(
                    r'''(?:auth|bearer|token|cookie|session|credential|header)''',
                    context, re.IGNORECASE
                ))

                # Detect content type
                content_type = ""
                ct_match = re.search(r'''['" ](?:Content-Type|content-type)['" ]\s*[:=]\s*["']([^"']+)["']''', context)
                if ct_match:
                    content_type = ct_match.group(1)

                result.api_endpoints.append(JSEndpoint(
                    url=full_url,
                    method=method,
                    source_file=js_url,
                    context=context[:200],
                    auth_required=auth_required,
                    content_type=content_type,
                ))

    def _extract_graphql(self, js_code: str, js_url: str, base_url: str, result: JSAnalysisResult):
        """Extract GraphQL endpoints and query names."""
        for pattern in GRAPHQL_PATTERNS:
            for m in pattern.finditer(js_code):
                endpoint = m.group(1)
                if endpoint.startswith("/"):
                    endpoint = base_url + endpoint
                if endpoint not in result.graphql_endpoints:
                    result.graphql_endpoints.append(endpoint)

    def _extract_websockets(self, js_code: str, js_url: str, result: JSAnalysisResult):
        """Extract WebSocket URLs."""
        for pattern in WS_PATTERNS:
            for m in pattern.finditer(js_code):
                ws_url = m.group(1)
                if ws_url not in result.websocket_urls:
                    result.websocket_urls.append(ws_url)

    def _extract_secrets(self, js_code: str, js_url: str, result: JSAnalysisResult):
        """Extract hardcoded secrets and tokens from JS."""
        for pattern, secret_type in JS_SECRET_PATTERNS:
            for m in pattern.finditer(js_code):
                value = m.group(1) if m.lastindex else m.group(0)

                # Skip obviously fake/placeholder values
                if self._is_placeholder(value):
                    continue

                # Confidence scoring
                confidence = 0.7
                if secret_type in ("aws_access_key", "stripe_secret", "telegram_bot_token", "github_token"):
                    confidence = 0.95
                elif secret_type in ("firebase_api_key", "google_api_key", "sendgrid_api_key"):
                    confidence = 0.9
                elif secret_type == "generic_secret":
                    confidence = 0.4
                elif secret_type == "possible_aws_secret":
                    confidence = 0.3

                result.secrets.append(JSSecret(
                    key_name=secret_type,
                    value=value[:500],  # allow full key length for long tokens
                    secret_type=secret_type,
                    source_file=js_url,
                    confidence=confidence,
                ))

    def _extract_env_vars(self, js_code: str, js_url: str, result: JSAnalysisResult):
        """Extract environment variable references and values."""
        for pattern in ENV_VAR_PATTERNS:
            for m in pattern.finditer(js_code):
                groups = m.groups()
                if len(groups) == 2:
                    # Name + value
                    result.env_vars[groups[0]] = groups[1]
                elif len(groups) == 1:
                    # Just the name
                    result.env_vars.setdefault(groups[0], "")

    def _extract_routes(self, js_code: str, js_url: str, result: JSAnalysisResult):
        """Extract page routes from React Router / Next.js patterns."""
        for pattern in NEXTJS_ROUTE_PATTERNS:
            for m in pattern.finditer(js_code):
                route = m.group(1)
                # Validate that it looks like a route
                if (
                    route.startswith("/")
                    and not route.endswith((".js", ".css", ".png", ".jpg", ".svg", ".ico"))
                    and not any(p.search(route) for p in SKIP_ENDPOINT_PATTERNS)
                    and len(route) < 200
                    and route not in result.page_routes
                ):
                    result.page_routes.append(route)

    def _check_source_maps(self, js_code: str, js_url: str, base_url: str, result: JSAnalysisResult):
        """Check for source map references."""
        m = SOURCE_MAP_PATTERN.search(js_code)
        if m:
            map_url = m.group(1)
            if map_url.startswith("/"):
                map_url = base_url + map_url
            elif not map_url.startswith("http"):
                # Relative to JS file
                js_dir = js_url.rsplit("/", 1)[0]
                map_url = js_dir + "/" + map_url
            if map_url not in result.source_maps:
                result.source_maps.append(map_url)


    # -- Deep analysis methods -------------------------------------------------

    def _analyze_ast_patterns(self, js_code: str, js_url: str, result: JSAnalysisResult):
        """Detect dangerous JavaScript patterns (structured regex, AST-like)."""
        dangerous = [
            # Code execution sinks
            (re.compile(r'\beval\s*\(', re.IGNORECASE), "eval() call", 0.9),
            (re.compile(r'\bnew\s+Function\s*\(', re.IGNORECASE), "Function() constructor", 0.9),
            (re.compile(r"\bsetTimeout\s*\(\s*[\x22\x27]", re.IGNORECASE), "setTimeout with string argument", 0.8),
            (re.compile(r"\bsetInterval\s*\(\s*[\x22\x27]", re.IGNORECASE), "setInterval with string argument", 0.8),
            # DOM manipulation sinks
            (re.compile(r'\bdocument\.write\s*\('), "document.write()", 0.85),
            (re.compile(r'\bdocument\.writeln\s*\('), "document.writeln()", 0.85),
            (re.compile(r'\.innerHTML\s*='), "innerHTML assignment", 0.8),
            (re.compile(r'\.outerHTML\s*='), "outerHTML assignment", 0.8),
            (re.compile(r'\.html\s*\('), "jQuery .html() call", 0.6),
            # postMessage without origin check
            (re.compile(r"addEventListener\s*\(\s*[\x22\x27]message[\x22\x27]"), "postMessage handler", 0.7),
            # DOM XSS sources
            (re.compile(r'\blocation\.(href|replace|assign)\s*='), "location redirect assignment", 0.75),
            (re.compile(r'\bwindow\.open\s*\('), "window.open()", 0.6),
            # Storage access
            (re.compile(r'\blocalStorage\s*\.\s*(getItem|setItem|removeItem|clear|\w+\s*=)'), "localStorage access", 0.5),
            (re.compile(r'\bsessionStorage\s*\.\s*(getItem|setItem|removeItem|clear|\w+\s*=)'), "sessionStorage access", 0.5),
            # Network calls with hardcoded URLs
            (re.compile(r"\bfetch\s*\(\s*[\x22\x27]https?://[^\x22\x27]+(api|admin|internal|private|staging|dev)[^\x22\x27 ]*[\x22\x27]", re.IGNORECASE), "fetch() with hardcoded sensitive URL", 0.8),
            (re.compile(r'new\s+XMLHttpRequest', re.IGNORECASE), "XMLHttpRequest usage", 0.4),
            # WebSocket with exposed endpoints
            (re.compile(r"new\s+WebSocket\s*\(\s*[\x22\x27]wss?://[^\x22\x27]+(api|admin|internal|private)[^\x22\x27 ]*[\x22\x27]", re.IGNORECASE), "WebSocket to sensitive endpoint", 0.8),
        ]

        MAX_DANGEROUS_PER_FILE = 5
        dangerous_count = 0
        for pattern, label, confidence in dangerous:
            if dangerous_count >= MAX_DANGEROUS_PER_FILE:
                break
            for m in pattern.finditer(js_code):
                if dangerous_count >= MAX_DANGEROUS_PER_FILE:
                    break
                start = max(0, m.start() - 80)
                end = min(len(js_code), m.end() + 80)
                context = js_code[start:end].strip()

                # For postMessage, check if origin is verified nearby
                if "postMessage handler" in label:
                    nearby = js_code[max(0, m.start() - 300):min(len(js_code), m.end() + 500)]
                    if re.search(r'origin\s*[!=]==?', nearby):
                        continue  # origin check present, less interesting

                result.secrets.append(JSSecret(
                    key_name=label,
                    value=context[:300],
                    secret_type="dangerous_pattern",
                    source_file=js_url,
                    confidence=confidence,
                ))
                dangerous_count += 1


    def _extract_hidden_api_keys(self, js_code: str, js_url: str, result: JSAnalysisResult):
        """Find obfuscated/encoded API keys hidden via Base64, hex, concatenation, etc."""
        key_prefixes = (
            'sk_live_', 'sk_test_', 'pk_live_', 'pk_test_',
            'AKIA', 'AIza', 'ghp_', 'gho_', 'ghs_', 'ghu_', 'ghr_',
            'sk-ant-', 'sk-proj-', 'SG.', 'xox', 'rzp_',
            'FLWSECK-', 'FLWPUBK-', 'shpat_', 'shpka_',
            'Bearer ', 'Basic ', 'eyJ',
        )

        # Base64-encoded strings that decode to key-like formats (cap matches)
        MAX_B64_CHECKS = 200
        b64_re = re.compile(r'["\x27]([A-Za-z0-9+/=]{20,})["\x27]')
        b64_checked = 0
        for m in b64_re.finditer(js_code):
            b64_checked += 1
            if b64_checked > MAX_B64_CHECKS:
                break
            raw = m.group(1)
            try:
                decoded = base64.b64decode(raw, validate=True).decode('utf-8', errors='ignore')
            except Exception as _exc:
                logger.debug(f"Suppressed Exception: {_exc}")
                continue
            if len(decoded) < 8:
                continue
            if any(decoded.startswith(p) for p in key_prefixes):
                result.secrets.append(JSSecret(
                    key_name="base64_encoded_key",
                    value=decoded[:300],
                    secret_type="hidden_api_key",
                    source_file=js_url,
                    confidence=0.85,
                ))

        # String concatenation building known key prefixes
        concat_re = re.compile(
            r'["\x27]'
            r'(sk_|pk_|AKIA|AIza|ghp_|gho_|sk-ant-|sk-proj-|SG\.|rzp_|xox[bpas]-|FLWSECK-|FLWPUBK-|shpat_|shpka_|whsec_)'
            r'["\x27]\s*\+\s*["\x27]([^"\x27 ]{4,})["\x27]',
            re.IGNORECASE,
        )
        for m in concat_re.finditer(js_code):
            prefix = m.group(1)
            rest = m.group(2)
            after_pos = m.end()
            extra = ""
            for cm in re.finditer(r'\s*\+\s*["\x27]([^"\x27 ]+)["\x27]', js_code[after_pos:after_pos + 300]):
                extra += cm.group(1)
            assembled = prefix + rest + extra
            if len(assembled) > len(prefix) + 4:
                result.secrets.append(JSSecret(
                    key_name="concatenated_key",
                    value=assembled[:300],
                    secret_type="hidden_api_key",
                    source_file=js_url,
                    confidence=0.8,
                ))

        # Array charCode construction
        charcode_re = re.compile(
            r'\[\s*(\d{2,3}(?:\s*,\s*\d{2,3}){5,})\s*\]'
            r'\s*\.\s*map\s*\([^)]*(?:fromCharCode|String\.fromCharCode|charCodeAt|chr)',
            re.IGNORECASE,
        )
        for m in charcode_re.finditer(js_code):
            try:
                nums = [int(x.strip()) for x in m.group(1).split(',')]
                decoded = ''.join(chr(n) for n in nums if 32 <= n < 127)
            except (ValueError, OverflowError):
                continue
            if len(decoded) >= 8 and any(decoded.startswith(p) for p in key_prefixes):
                result.secrets.append(JSSecret(
                    key_name="charcode_constructed_key",
                    value=decoded[:300],
                    secret_type="hidden_api_key",
                    source_file=js_url,
                    confidence=0.85,
                ))

        # Hex-encoded strings to key prefixes
        hex_re = re.compile(r'["\x27]([0-9a-fA-F]{24,})["\x27]')
        for m in hex_re.finditer(js_code):
            raw_hex = m.group(1)
            if len(raw_hex) % 2 != 0:
                continue
            try:
                decoded = bytes.fromhex(raw_hex).decode('utf-8', errors='ignore')
            except (ValueError, UnicodeDecodeError):
                continue
            if len(decoded) >= 8 and any(decoded.startswith(p) for p in key_prefixes):
                result.secrets.append(JSSecret(
                    key_name="hex_encoded_key",
                    value=decoded[:300],
                    secret_type="hidden_api_key",
                    source_file=js_url,
                    confidence=0.85,
                ))

        # Reversed strings
        reverse_re = re.compile(
            r'["\x27]([^"\x27 ]{20,})["\x27]\s*\.\s*split\s*\(\s*["\x27]["\x27]\s*\)\s*\.\s*reverse\s*\(\s*\)\s*\.\s*join\s*\(',
            re.IGNORECASE,
        )
        for m in reverse_re.finditer(js_code):
            raw = m.group(1)
            reversed_str = raw[::-1]
            if any(reversed_str.startswith(p) for p in key_prefixes):
                result.secrets.append(JSSecret(
                    key_name="reversed_key",
                    value=reversed_str[:300],
                    secret_type="hidden_api_key",
                    source_file=js_url,
                    confidence=0.8,
                ))

        # Keys split across variables
        split_re = re.compile(
            r'(?:var|let|const)\s+(\w+)\s*=\s*["\x27]'
            r'(sk_|pk_|AKIA|AIza|ghp_|gho_|sk-ant-|sk-proj-|rzp_|xox[bpas]-|FLWSECK-|FLWPUBK-|shpat_|shpka_|whsec_)'
            r'["\x27]',
            re.IGNORECASE,
        )
        for m in split_re.finditer(js_code):
            var_name = m.group(1)
            prefix = m.group(2)
            usage_re = re.compile(
                re.escape(var_name) + r'\s*\+\s*["\x27]([^"\x27 ]+)["\x27]'
                r'|' + re.escape(var_name) + r'\s*\+\s*(\w+)',
            )
            window = js_code[m.end():m.end() + 600]
            parts = [prefix]
            for um in usage_re.finditer(window):
                if um.group(1):
                    parts.append(um.group(1))
                elif um.group(2):
                    vn = um.group(2)
                    vr = re.search(
                        r'(?:var|let|const)\s+' + re.escape(vn) + r'\s*=\s*["\x27]([^"\x27 ]+)["\x27]',
                        js_code[max(0, m.start() - 400):m.end() + 600],
                    )
                    if vr:
                        parts.append(vr.group(1))
            assembled = ''.join(parts)
            if len(assembled) > len(prefix) + 4:
                result.secrets.append(JSSecret(
                    key_name="split_variable_key",
                    value=assembled[:300],
                    secret_type="hidden_api_key",
                    source_file=js_url,
                    confidence=0.75,
                ))


    # -- DOM XSS source-to-sink detection --

    _DOM_XSS_SOURCES = [
        re.compile(r'\blocation\s*\.\s*hash\b'),
        re.compile(r'\blocation\s*\.\s*search\b'),
        re.compile(r'\blocation\s*\.\s*href\b'),
        re.compile(r'\bdocument\s*\.\s*referrer\b'),
        re.compile(r'\bdocument\s*\.\s*URL\b'),
        re.compile(r'\bdocument\s*\.\s*cookie\b'),
        re.compile(r'\bwindow\s*\.\s*name\b'),
        re.compile(r'\bpostMessage\b'),
        re.compile(r'\bURL\s*\.\s*searchParams\b'),
        re.compile(r'\bURLSearchParams\b'),
    ]

    _DOM_XSS_SINKS = [
        re.compile(r'\beval\s*\('),
        re.compile(r'\.innerHTML\s*='),
        re.compile(r'\.outerHTML\s*='),
        re.compile(r'\bdocument\s*\.\s*write(?:ln)?\s*\('),
        re.compile(r'\bwindow\s*\.\s*open\s*\('),
        re.compile(r'\blocation\s*\.\s*assign\s*\('),
        re.compile(r'\blocation\s*\.\s*replace\s*\('),
        re.compile(r'\.html\s*\('),
        re.compile(r'\.insertAdjacentHTML\s*\('),
        re.compile(r'\bDOMParser\b'),
        re.compile(r'\bcreateContextualFragment\s*\('),
        re.compile(r'\bnew\s+Function\s*\('),
    ]

    def _detect_sink_source(self, js_code: str, js_url: str, result: JSAnalysisResult):
        """Detect DOM XSS by finding source-to-sink proximity in JS code."""
        CONTEXT_WINDOW = 800  # chars around a match to look for counterpart

        MAX_SINK_SOURCE_HITS = 50

        source_hits = []
        for pat in self._DOM_XSS_SOURCES:
            for m in pat.finditer(js_code):
                source_hits.append((pat.pattern, m))
                if len(source_hits) >= MAX_SINK_SOURCE_HITS:
                    break
            if len(source_hits) >= MAX_SINK_SOURCE_HITS:
                break

        if not source_hits:
            return

        sink_hits = []
        for pat in self._DOM_XSS_SINKS:
            for m in pat.finditer(js_code):
                sink_hits.append((pat.pattern, m))
                if len(sink_hits) >= MAX_SINK_SOURCE_HITS:
                    break
            if len(sink_hits) >= MAX_SINK_SOURCE_HITS:
                break

        if not sink_hits:
            return

        reported: set = set()
        for src_label, src_m in source_hits:
            for sink_label, sink_m in sink_hits:
                distance = abs(src_m.start() - sink_m.start())
                if distance > CONTEXT_WINDOW:
                    continue
                pair_key = (src_label, sink_label, src_m.start() // 200)
                if pair_key in reported:
                    continue
                reported.add(pair_key)

                lo = min(src_m.start(), sink_m.start())
                hi = max(src_m.end(), sink_m.end())
                snippet_start = max(0, lo - 60)
                snippet_end = min(len(js_code), hi + 60)
                snippet = js_code[snippet_start:snippet_end].strip()

                result.secrets.append(JSSecret(
                    key_name="DOM XSS: " + src_label + " -> " + sink_label,
                    value=snippet[:400],
                    secret_type="dom_xss_sink_source",
                    source_file=js_url,
                    confidence=0.7,
                ))

    def _extract_webpack_chunks(self, js_code: str, js_url: str, base_url: str, result: JSAnalysisResult):
        """Detect webpack chunk loading patterns and extract chunk URLs."""
        chunk_urls: Set[str] = set()

        # Pattern 1: path prefix + hash map  (Next.js / webpack 5)
        chunk_path_re = re.compile(
            r'["\x27]([^"\x27 ]*?/(?:chunks|static/chunks|static/js|js)/)["\x27]\s*\+.*?'
            r'\{([^}]{10,2000})\}',
            re.DOTALL,
        )
        for m in chunk_path_re.finditer(js_code):
            path_prefix = m.group(1)
            map_body = m.group(2)
            for hm in re.finditer(r'\d+\s*:\s*["\x27]([a-fA-F0-9]{6,32})["\x27]', map_body):
                chunk_hash = hm.group(1)
                chunk_file = path_prefix + chunk_hash + ".js"
                full = self._resolve_url(chunk_file, base_url, js_url)
                if full:
                    chunk_urls.add(full)

        # Pattern 2: Explicit chunk filenames
        explicit_chunk_re = re.compile(
            r'["\x27]([^"\x27 ]*?/(?:chunks|static/chunks|static/js|js)/[^"\x27 ]+\.js)["\x27]'
        )
        for m in explicit_chunk_re.finditer(js_code):
            chunk_path = m.group(1)
            full = self._resolve_url(chunk_path, base_url, js_url)
            if full:
                chunk_urls.add(full)

        # Pattern 3: webpackJsonp / self.webpackChunk push
        wp_jsonp_re = re.compile(
            r'(?:webpackJsonp|self\s*\.\s*webpackChunk\w*)\s*(?:\.|\s*=\s*\w+\s*\.\s*)push\s*\(',
            re.IGNORECASE,
        )
        if wp_jsonp_re.search(js_code):
            for cid_m in re.finditer(r'\[\s*(\d{1,6})\s*\]', js_code[:5000]):
                cid = cid_m.group(1)
                if re.search(r'/\d+[-.]', js_url):
                    candidate = re.sub(r'/\d+([-.])', '/' + cid + r'\1', js_url, count=1)
                    chunk_urls.add(candidate)

        # Pattern 4: __webpack_require__.u template
        wpr_u_re = re.compile(
            r'__webpack_require__\.u\s*=\s*function.*?return\s*["\x27]([^"\x27 ]+)["\x27]',
            re.DOTALL,
        )
        for m in wpr_u_re.finditer(js_code):
            prefix = m.group(1)
            if prefix and not prefix.startswith('http'):
                result.secrets.append(JSSecret(
                    key_name="webpack_chunk_prefix",
                    value=prefix,
                    secret_type="webpack_chunk_pattern",
                    source_file=js_url,
                    confidence=0.5,
                ))

        # Add discovered chunk URLs to script_urls for further analysis
        existing = set(result.script_urls)
        for curl in chunk_urls:
            if curl not in existing:
                result.script_urls.append(curl)
                existing.add(curl)

        if chunk_urls:
            logger.debug("[JSAnalyzer] Discovered {} webpack chunk URLs from {}", len(chunk_urls), js_url)

    # ── Validation helpers ────────────────────────────────────────────────

    def _is_valid_endpoint(self, endpoint: str) -> bool:
        """Check if an extracted string looks like a real API endpoint."""
        if not endpoint or len(endpoint) < 2 or len(endpoint) > 500:
            return False

        # Skip static assets, external CDNs, webpack internals
        for pattern in SKIP_ENDPOINT_PATTERNS:
            if pattern.search(endpoint):
                return False

        # Must have a path component or be a relative path
        if endpoint.startswith("http"):
            parsed = urlparse(endpoint)
            if not parsed.path or parsed.path == "/":
                return False

        return True

    def _is_placeholder(self, value: str) -> bool:
        """Check if a secret value is a placeholder/example or UI identifier."""
        lower = value.lower()
        placeholders = [
            "your_", "xxxx", "example", "demo", "placeholder",
            "change_me", "replace", "insert_", "todo", "fixme", "dummy",
            "sample", "0000000", "aaaaaaa", "123456",
            # OWASP / security doc headers
            "broken_", "authorization", "authentication",
            "injection", "exposure", "misconfiguration",
        ]
        # Note: "test_" removed — it would reject real sk_test_/pk_test_ Stripe keys
        if any(p in lower for p in placeholders):
            return True
        # CamelCase identifiers (UI components, not real keys)
        # Real payment keys are lowercase+digits; CamelCase = code symbol
        _prefixes = ('sk_', 'pk_', 'acct_', 'pi_')
        if lower.startswith(_prefixes):
            # Find the prefix end (after second underscore for sk_live_, sk_test_ etc.)
            parts = value.split('_', 2)
            suffix = parts[2] if len(parts) > 2 else parts[-1]
            if any(c.isupper() for c in suffix):
                return True
            if '-' in suffix:
                return True
        return False

    # ── Deduplication ─────────────────────────────────────────────────────

    def _deduplicate(self, result: JSAnalysisResult):
        """Remove duplicate endpoints and secrets."""
        # Deduplicate API endpoints by URL+method
        seen_endpoints = set()
        unique_endpoints = []
        for ep in result.api_endpoints:
            key = (ep.url, ep.method)
            if key not in seen_endpoints:
                seen_endpoints.add(key)
                unique_endpoints.append(ep)
        result.api_endpoints = unique_endpoints

        # Deduplicate secrets by value
        seen_secrets = set()
        unique_secrets = []
        for s in result.secrets:
            if s.value not in seen_secrets:
                seen_secrets.add(s.value)
                unique_secrets.append(s)
        result.secrets = unique_secrets

        # Deduplicate routes
        result.page_routes = list(dict.fromkeys(result.page_routes))

        # Deduplicate GraphQL
        result.graphql_endpoints = list(dict.fromkeys(result.graphql_endpoints))


# ── Convenience function ──────────────────────────────────────────────────────

async def analyze_js_bundles(
    url: str,
    cookies: Optional[Dict[str, str]] = None,
    extra_headers: Optional[Dict[str, str]] = None,
    html_content: Optional[str] = None,
) -> JSAnalysisResult:
    """Convenience wrapper — analyze JS bundles for a URL."""
    analyzer = JSBundleAnalyzer()
    return await analyzer.analyze(
        url=url,
        cookies=cookies,
        extra_headers=extra_headers,
        html_content=html_content,
    )
