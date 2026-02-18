"""
Directory Fuzzer v2.0 — File & Directory Discovery Engine

v7.4.0 Rebuild Features:
1. External wordlist support (SecLists, custom files)
2. Recursive directory discovery (found /admin/ → fuzz /admin/*)
3. Extension brute-forcing (.php, .bak, .old, .zip, .sql, .env, .git)
4. Technology-aware wordlists (WordPress, Laravel, Django, Rails, Spring, Node/Express)
5. Smart soft-404 calibration (multi-probe fingerprint)
6. Backup file permutation (config.php → config.php.bak, .old, ~, .save, .swp)
7. Response content analysis (grep found files for secrets/credentials)
8. API spec discovery (swagger.json/openapi.json → feed to API bruteforcer)
9. Improved categorization & severity scoring

Integrates with: SecretExtractor, APIBruteforcer, WAFDetector, main_v3 pipeline
"""

import asyncio
import os
import re
import hashlib
import aiohttp
from dataclasses import dataclass, field
from typing import List, Set, Optional, Dict, Tuple
from urllib.parse import urlparse, urljoin
from loguru import logger


@dataclass
class DirFuzzHit:
    """A discovered path."""
    url: str
    status: int
    size: int
    content_type: str = ""
    reason: str = ""
    severity: str = "info"       # critical, high, medium, low, info
    body_preview: str = ""       # First 500 chars for content analysis
    secrets_found: List[str] = field(default_factory=list)


@dataclass
class DirFuzzResult:
    """Result of directory fuzzing."""
    base_url: str
    hits: List[DirFuzzHit] = field(default_factory=list)
    sensitive_files: List[DirFuzzHit] = field(default_factory=list)
    backup_files: List[DirFuzzHit] = field(default_factory=list)
    config_files: List[DirFuzzHit] = field(default_factory=list)
    api_specs: List[DirFuzzHit] = field(default_factory=list)      # v7.4: API spec files
    directories: List[str] = field(default_factory=list)            # v7.4: discovered dirs
    total_probed: int = 0
    total_found: int = 0
    technology: str = ""         # v7.4: detected tech stack
    error: Optional[str] = None


# ──────────────────────────────────────────────────────────────────
# High-value sensitive paths to probe
# ──────────────────────────────────────────────────────────────────

SENSITIVE_PATHS = [
    # Version control
    ".git/HEAD", ".git/config", ".git/index", ".git/COMMIT_EDITMSG",
    ".svn/entries", ".svn/wc.db", ".hg/requires", ".hg/store/data",
    ".gitignore", ".env", ".env.local", ".env.production", ".env.backup",
    ".env.staging", ".env.development", ".env.test",

    # Config files
    "wp-config.php", "wp-config.php.bak", "wp-config.php.old", "wp-config.php.save",
    "config.php", "config.inc.php", "configuration.php", "local.xml",
    "settings.php", "settings.py", "config.py", "config.yml", "config.yaml",
    "config.json", "config.xml", "config.ini", "config.toml",
    "database.yml", "database.php", "db.php", "db.conf",
    "application.properties", "application.yml", "application.yaml",
    ".htaccess", ".htpasswd", "nginx.conf", "web.config",
    "appsettings.json", "appsettings.Development.json",

    # Backup & source
    "backup.zip", "backup.tar.gz", "backup.sql", "backup.sql.gz",
    "db.sql", "dump.sql", "database.sql", "mysql.sql",
    "site.zip", "www.zip", "html.zip", "public.zip",
    "web.zip", "source.zip", "src.zip", "code.zip",
    "backup.tar", "backup.rar", "backup.7z",
    "index.php.bak", "index.php.old", "index.php~",
    "1.zip", "archive.zip", "temp.zip", "old.zip",

    # Info disclosure
    "phpinfo.php", "info.php", "test.php", "debug.php", "i.php",
    "server-status", "server-info",
    "robots.txt", "sitemap.xml", "sitemap_index.xml",
    "crossdomain.xml", "clientaccesspolicy.xml",
    "humans.txt", "security.txt", ".well-known/security.txt",
    ".well-known/openid-configuration",

    # Package managers & build
    "package.json", "composer.json", "Gemfile", "Pipfile",
    "requirements.txt", "yarn.lock", "package-lock.json",
    "composer.lock", "Gemfile.lock", "Pipfile.lock",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "Makefile", "Rakefile", "Gruntfile.js", "gulpfile.js",
    "webpack.config.js", "tsconfig.json", "next.config.js",
    ".babelrc", ".npmrc", ".yarnrc",

    # Logs & errors
    "error.log", "errors.log", "debug.log", "access.log",
    "error_log", "php_errors.log", "laravel.log",
    "storage/logs/laravel.log", "logs/error.log", "log/production.log",
    "tmp/debug.log", "var/log/app.log",

    # Admin & management
    "admin/", "administrator/", "manager/", "manage/", "panel/",
    "dashboard/", "cp/", "controlpanel/", "backend/", "backoffice/",
    "phpmyadmin/", "pma/", "myadmin/", "mysql/",
    "adminer.php", "adminer/",
    "_admin/", "siteadmin/", "webadmin/", "useradmin/",

    # API docs
    "swagger.json", "swagger.yaml", "swagger/", "swagger-ui/",
    "openapi.json", "openapi.yaml", "api-docs/", "api/docs/",
    "api/swagger/", "api/v1/docs/", "api/v2/docs/",
    "graphql", "graphiql", "__graphql", "altair",
    "redoc/", "api/schema/",

    # Cloud & CI
    ".aws/credentials", ".docker/config.json",
    ".github/workflows/", ".gitlab-ci.yml", "Jenkinsfile",
    ".travis.yml", "circle.yml", "azure-pipelines.yml",
    "terraform.tfstate", "terraform.tfvars", ".terraform/",

    # Misc
    "readme.md", "README.md", "CHANGELOG.md", "LICENSE",
    "TODO.md", "INSTALL.md", "CONTRIBUTING.md",
    ".DS_Store", "Thumbs.db", "desktop.ini",
    "crossfire/", "cgi-bin/", "cgi/",
    "WEB-INF/web.xml", "META-INF/MANIFEST.MF",
    ".vscode/settings.json", ".idea/workspace.xml",
]

# ──────────────────────────────────────────────────────────────────
# Technology-specific wordlists
# ──────────────────────────────────────────────────────────────────

TECH_WORDLISTS: Dict[str, List[str]] = {
    "wordpress": [
        "wp-admin/", "wp-includes/", "wp-content/", "wp-content/uploads/",
        "wp-content/plugins/", "wp-content/themes/",
        "wp-login.php", "wp-signup.php", "wp-cron.php", "wp-mail.php",
        "xmlrpc.php", "wp-json/", "wp-json/wp/v2/users",
        "wp-content/debug.log", "wp-config.php.bak", "wp-config.old",
        "wp-content/uploads/wc-logs/", "wp-content/upgrade/",
        "readme.html", "license.txt", "wp-admin/install.php",
    ],
    "laravel": [
        "storage/", "storage/logs/", "storage/framework/",
        "artisan", ".env", ".env.backup", ".env.save",
        "storage/logs/laravel.log", "public/storage/",
        "vendor/", "bootstrap/cache/", "resources/views/",
        "_debugbar/open", "telescope/", "horizon/",
        "api/user", "sanctum/csrf-cookie",
    ],
    "django": [
        "admin/", "admin/login/", "static/", "media/",
        "api/", "api-auth/", "__debug__/", "django-admin/",
        "settings.py", "manage.py", "requirements.txt",
        "static/admin/", "static/rest_framework/",
        "api/schema/", "silk/",
    ],
    "rails": [
        "rails/info/", "rails/info/properties", "rails/info/routes",
        "config/database.yml", "config/secrets.yml", "config/master.key",
        "config/credentials.yml.enc", "public/assets/",
        "sidekiq/", "letter_opener/", "cable/",
        "rails/mailers/",
    ],
    "spring": [
        "actuator/", "actuator/env", "actuator/health", "actuator/info",
        "actuator/metrics", "actuator/beans", "actuator/configprops",
        "actuator/mappings", "actuator/trace", "actuator/heapdump",
        "actuator/threaddump", "actuator/loggers", "actuator/jolokia",
        "swagger-ui.html", "v2/api-docs", "v3/api-docs",
        "h2-console/", "druid/", "env", "health",
    ],
    "express": [
        "api/", "api/v1/", "api/v2/", "graphql/",
        ".env", "package.json", "node_modules/",
        "socket.io/", "webpack-dev-server/",
        "__coverage__/", "debug/", "status/",
    ],
    "aspnet": [
        "web.config", "elmah.axd", "trace.axd",
        "App_Data/", "bin/", "Content/", "Scripts/",
        "api/", "api/values", "swagger/",
        "hangfire/", "signalr/", "odata/",
        "appsettings.json", "appsettings.Development.json",
    ],
}

# ──────────────────────────────────────────────────────────────────
# Extension brute-force lists
# ──────────────────────────────────────────────────────────────────

BACKUP_EXTENSIONS = [
    ".bak", ".old", ".orig", ".save", ".swp", ".swo",
    "~", ".copy", ".tmp", ".temp", ".backup",
    ".1", ".2", ".dist", ".sample",
]

DISCOVERY_EXTENSIONS = [
    ".php", ".asp", ".aspx", ".jsp", ".py", ".rb",
    ".cgi", ".pl", ".sh", ".html", ".htm", ".txt",
    ".xml", ".json", ".yml", ".yaml", ".ini", ".cfg",
    ".conf", ".sql", ".log", ".env", ".zip", ".tar.gz",
]

# Status codes that indicate a real find (not error pages)
VALID_STATUS = {200, 201, 202, 203, 204, 301, 302, 307, 308, 401, 403}

# ──────────────────────────────────────────────────────────────────
# Sensitive file indicators + severity
# ──────────────────────────────────────────────────────────────────

SENSITIVE_INDICATORS: Dict[str, Tuple[str, str]] = {
    ".git/HEAD": ("Git repository exposed", "critical"),
    ".git/config": ("Git config exposed", "critical"),
    ".git/index": ("Git index exposed", "critical"),
    ".svn/entries": ("SVN repository exposed", "critical"),
    ".svn/wc.db": ("SVN database exposed", "critical"),
    ".env": ("Environment file exposed", "critical"),
    ".env.local": ("Local env file exposed", "critical"),
    ".env.production": ("Production env exposed", "critical"),
    ".env.backup": ("Env backup exposed", "critical"),
    ".env.staging": ("Staging env exposed", "critical"),
    ".htpasswd": ("Password file exposed", "critical"),
    ".aws/credentials": ("AWS credentials exposed", "critical"),
    "terraform.tfstate": ("Terraform state exposed", "critical"),
    "terraform.tfvars": ("Terraform variables exposed", "critical"),
    "phpinfo.php": ("PHP info exposed", "high"),
    "info.php": ("PHP info exposed", "high"),
    "wp-config.php": ("WordPress config exposed", "critical"),
    "wp-config.php.bak": ("WordPress config backup", "critical"),
    "config.json": ("Config file exposed", "high"),
    "config.yml": ("Config file exposed", "high"),
    "database.yml": ("Database config exposed", "critical"),
    "swagger.json": ("API spec exposed", "medium"),
    "openapi.json": ("API spec exposed", "medium"),
    "adminer.php": ("DB admin tool exposed", "critical"),
    "server-status": ("Apache status exposed", "high"),
    "backup.sql": ("SQL dump exposed", "critical"),
    "db.sql": ("SQL dump exposed", "critical"),
    "dump.sql": ("SQL dump exposed", "critical"),
    "xmlrpc.php": ("XML-RPC interface exposed", "medium"),
    "actuator/env": ("Spring Actuator env exposed", "critical"),
    "actuator/heapdump": ("Spring Actuator heap dump", "critical"),
    "WEB-INF/web.xml": ("Java web.xml exposed", "critical"),
    ".docker/config.json": ("Docker config exposed", "critical"),
    "debug.php": ("Debug endpoint exposed", "high"),
    "wp-content/debug.log": ("WordPress debug log", "high"),
    "storage/logs/laravel.log": ("Laravel log exposed", "high"),
    "actuator/health": ("Spring health endpoint", "low"),
}

# ──────────────────────────────────────────────────────────────────
# Content analysis patterns — secrets in discovered files
# ──────────────────────────────────────────────────────────────────

SECRET_PATTERNS = [
    (re.compile(r'(?:password|passwd|pwd)\s*[:=]\s*["\']?([^\s"\']{4,})', re.I), "password"),
    (re.compile(r'(?:api[_-]?key|apikey)\s*[:=]\s*["\']?([A-Za-z0-9_\-]{16,})', re.I), "api_key"),
    (re.compile(r'(?:secret[_-]?key|app[_-]?secret)\s*[:=]\s*["\']?([^\s"\']{8,})', re.I), "secret_key"),
    (re.compile(r'(?:access[_-]?token|auth[_-]?token)\s*[:=]\s*["\']?([A-Za-z0-9_\-\.]{16,})', re.I), "access_token"),
    (re.compile(r'(?:DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PASSWORD)\s*=\s*["\']?([^\s"\']+)', re.I), "db_password"),
    (re.compile(r'(?:sk_live|sk_test|pk_live|pk_test)_[A-Za-z0-9]{20,}', re.I), "stripe_key"),
    (re.compile(r'AKIA[0-9A-Z]{16}', re.I), "aws_access_key"),
    (re.compile(r'(?:private[_-]?key|rsa[_-]?private)', re.I), "private_key"),
    (re.compile(r'(?:mongodb|mysql|postgres|redis)://[^\s"\']+', re.I), "connection_string"),
    (re.compile(r'Bearer\s+[A-Za-z0-9_\-\.]{20,}', re.I), "bearer_token"),
    (re.compile(r'ghp_[A-Za-z0-9]{36}', re.I), "github_token"),
    (re.compile(r'xox[bpas]-[A-Za-z0-9\-]+', re.I), "slack_token"),
]


def _load_external_wordlist(path: str) -> List[str]:
    """Load paths from an external wordlist file."""
    paths = []
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    paths.append(line.lstrip('/'))
    except FileNotFoundError:
        logger.debug(f"[DirFuzz] Wordlist not found: {path}")
    except Exception as e:
        logger.debug(f"[DirFuzz] Wordlist load error: {e}")
    return paths


class DirectoryFuzzer:
    """Advanced directory/file fuzzer with recursive discovery and tech detection."""

    def __init__(self, timeout: float = 5.0, max_concurrent: int = 25,
                 wordlist_path: str = "", recursive: bool = True,
                 max_depth: int = 2, extensions: Optional[List[str]] = None):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self._sem = asyncio.Semaphore(max_concurrent)
        self.wordlist_path = wordlist_path
        self.recursive = recursive
        self.max_depth = max_depth
        self.extensions = extensions or [".php", ".bak", ".old", ".zip", ".sql", ".env"]
        self._fp_body_len = -1
        self._fp_body_hash = ""
        self._seen_paths: Set[str] = set()

    async def fuzz(self, url: str, session: Optional[aiohttp.ClientSession] = None) -> DirFuzzResult:
        """Full directory/file fuzzing with tech detection and recursive discovery.

        Steps:
        1. Soft-404 calibration (multi-probe fingerprint)
        2. Technology detection from initial response
        3. Core path probing (SENSITIVE_PATHS + external wordlist)
        4. Tech-specific path probing
        5. Backup file permutation on discovered files
        6. Extension brute-force on discovered dirs
        7. Recursive discovery (depth-limited)
        8. Content analysis for secrets in found files

        Args:
            url: Target base URL
            session: Optional existing aiohttp session

        Returns:
            DirFuzzResult with discovered paths, secrets, categories
        """
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        result = DirFuzzResult(base_url=base_url)
        self._seen_paths.clear()

        own_session = session is None
        if own_session:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            session = aiohttp.ClientSession(
                timeout=timeout,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
            )

        try:
            # Step 1: Multi-probe soft-404 calibration
            await self._calibrate_404(base_url, session)

            # Step 2: Technology detection
            tech = await self._detect_technology(base_url, session)
            result.technology = tech

            # Step 3: Core path probing
            all_paths = list(SENSITIVE_PATHS)

            # Step 3b: External wordlist
            if self.wordlist_path:
                ext_paths = _load_external_wordlist(self.wordlist_path)
                all_paths.extend(ext_paths[:500])  # Cap at 500 external paths

            # Step 4: Tech-specific paths
            if tech and tech in TECH_WORDLISTS:
                all_paths.extend(TECH_WORDLISTS[tech])
                logger.debug(f"[DirFuzz] Tech detected: {tech} — added {len(TECH_WORDLISTS[tech])} paths")

            # Deduplicate
            unique_paths = list(dict.fromkeys(all_paths))

            # Probe all paths
            tasks = [self._probe(base_url, p, session) for p in unique_paths]
            probe_results = await asyncio.gather(*tasks, return_exceptions=True)

            discovered_files: List[str] = []
            discovered_dirs: List[str] = []

            for r in probe_results:
                if isinstance(r, DirFuzzHit):
                    result.hits.append(r)
                    rel_path = r.url.replace(base_url, "").lstrip("/")

                    # Categorize
                    self._categorize_hit(r, rel_path, result)

                    # Track discovered paths for backup permutation and recursion
                    if rel_path.endswith('/') or r.status in {301, 302}:
                        discovered_dirs.append(rel_path.rstrip('/') + '/')
                    else:
                        discovered_files.append(rel_path)

            result.directories = discovered_dirs

            # Step 5: Backup file permutation on discovered files
            if discovered_files:
                backup_hits = await self._permute_backups(
                    base_url, discovered_files[:30], session,
                )
                for bh in backup_hits:
                    result.hits.append(bh)
                    result.backup_files.append(bh)

            # Step 6: Extension brute-force on discovered directories
            if discovered_dirs and self.extensions:
                ext_hits = await self._bruteforce_extensions(
                    base_url, discovered_dirs[:10], session,
                )
                for eh in ext_hits:
                    result.hits.append(eh)
                    self._categorize_hit(eh, eh.url.replace(base_url, "").lstrip("/"), result)

            # Step 7: Recursive discovery (depth 1 only for speed)
            if self.recursive and discovered_dirs:
                recursive_hits = await self._recursive_fuzz(
                    base_url, discovered_dirs[:8], session, depth=1,
                )
                for rh in recursive_hits:
                    result.hits.append(rh)
                    self._categorize_hit(rh, rh.url.replace(base_url, "").lstrip("/"), result)

            # Step 8: Content analysis for secrets
            await self._analyze_content(result, base_url, session)

            result.total_probed = len(unique_paths) + len(self._seen_paths)
            result.total_found = len(result.hits)

        except Exception as e:
            result.error = str(e)
            logger.error(f"Dir fuzz error for {base_url}: {e}")
        finally:
            if own_session:
                await session.close()

        if result.sensitive_files or result.backup_files or result.api_specs:
            logger.info(
                f"[DirFuzz] {base_url}: {result.total_found}/{result.total_probed} hits "
                f"({len(result.sensitive_files)} sensitive, {len(result.backup_files)} backups, "
                f"{len(result.api_specs)} API specs, tech={result.technology or 'unknown'})"
            )
        else:
            logger.debug(
                f"[DirFuzz] {base_url}: {result.total_found}/{result.total_probed} hits"
            )
        return result

    # ──────────────────────────────────────────────────────────
    # Soft-404 calibration
    # ──────────────────────────────────────────────────────────

    async def _calibrate_404(self, base_url: str, session: aiohttp.ClientSession):
        """Multi-probe 404 fingerprint — request 3 random nonexistent paths and hash body."""
        bodies = []
        for i in range(3):
            rand_path = f"nonexistent_{hashlib.md5(str(i).encode()).hexdigest()[:12]}"
            try:
                async with session.get(
                    f"{base_url}/{rand_path}", ssl=False, allow_redirects=True,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                ) as resp:
                    body = await resp.read()
                    bodies.append(body)
            except Exception:
                bodies.append(b"")

        if bodies:
            # Use the most common body length as fingerprint
            lengths = [len(b) for b in bodies]
            self._fp_body_len = max(set(lengths), key=lengths.count)
            # Also hash the most common body for exact match
            most_common_len = self._fp_body_len
            for b in bodies:
                if len(b) == most_common_len:
                    self._fp_body_hash = hashlib.md5(b).hexdigest()
                    break

    def _is_soft_404(self, body: bytes) -> bool:
        """Check if response matches the 404 fingerprint."""
        if self._fp_body_len < 0:
            return False
        body_len = len(body)
        # Length-based check with 5% tolerance
        tolerance = max(50, int(self._fp_body_len * 0.05))
        if abs(body_len - self._fp_body_len) < tolerance:
            # Exact hash check for bodies near the fingerprint length
            if self._fp_body_hash and hashlib.md5(body).hexdigest() == self._fp_body_hash:
                return True
            # Close enough in length
            if abs(body_len - self._fp_body_len) < 50:
                return True
        return False

    # ──────────────────────────────────────────────────────────
    # Technology detection
    # ──────────────────────────────────────────────────────────

    async def _detect_technology(self, base_url: str, session: aiohttp.ClientSession) -> str:
        """Detect web technology from headers and response body."""
        try:
            async with session.get(
                base_url, ssl=False, allow_redirects=True,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                headers = dict(resp.headers)
                body = (await resp.content.read(10000)).decode('utf-8', errors='replace')
        except Exception:
            return ""

        h_lower = {k.lower(): v for k, v in headers.items()}
        powered_by = h_lower.get('x-powered-by', '').lower()
        server = h_lower.get('server', '').lower()

        # Header-based detection
        if 'wp-' in body or 'wordpress' in body.lower() or '/wp-content/' in body:
            return "wordpress"
        if 'laravel' in powered_by or 'laravel_session' in h_lower.get('set-cookie', '').lower():
            return "laravel"
        if 'django' in powered_by or 'csrfmiddlewaretoken' in body:
            return "django"
        if 'phusion passenger' in server or 'x-rails' in h_lower or 'rails' in powered_by:
            return "rails"
        if 'spring' in powered_by or 'whitelabel error page' in body.lower():
            return "spring"
        if 'express' in powered_by:
            return "express"
        if 'asp.net' in powered_by or 'asp.net' in h_lower.get('x-aspnet-version', '').lower():
            return "aspnet"

        # Body-based detection
        if re.search(r'__next|_next/static', body):
            return "express"  # Next.js usually on Express
        if re.search(r'window\.__NUXT__', body):
            return "express"

        return ""

    # ──────────────────────────────────────────────────────────
    # Core probe
    # ──────────────────────────────────────────────────────────

    async def _probe(
        self, base_url: str, path: str, session: aiohttp.ClientSession,
    ) -> Optional[DirFuzzHit]:
        """Probe a single path with soft-404 filtering."""
        cache_key = f"{base_url}/{path}"
        if cache_key in self._seen_paths:
            return None
        self._seen_paths.add(cache_key)

        async with self._sem:
            target_url = f"{base_url}/{path}"
            try:
                async with session.get(
                    target_url, ssl=False, allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                ) as resp:
                    if resp.status not in VALID_STATUS:
                        return None

                    body = await resp.content.read(200_000)
                    body_len = len(body)

                    # Soft-404 filter
                    if self._is_soft_404(body):
                        return None

                    # Skip empty responses (except redirects and 401/403)
                    if body_len == 0 and resp.status not in {301, 302, 307, 308, 401, 403}:
                        return None

                    content_type = resp.headers.get("Content-Type", "")
                    body_text = body.decode('utf-8', errors='replace')[:500]

                    return DirFuzzHit(
                        url=target_url,
                        status=resp.status,
                        size=body_len,
                        content_type=content_type,
                        body_preview=body_text,
                    )
            except Exception:
                return None

    # ──────────────────────────────────────────────────────────
    # Hit categorization
    # ──────────────────────────────────────────────────────────

    def _categorize_hit(self, hit: DirFuzzHit, rel_path: str, result: DirFuzzResult):
        """Categorize a hit into sensitive/backup/config/api_spec."""
        path_lower = rel_path.lower()

        # Sensitive file
        if rel_path in SENSITIVE_INDICATORS:
            reason, severity = SENSITIVE_INDICATORS[rel_path]
            hit.reason = reason
            hit.severity = severity
            result.sensitive_files.append(hit)
            return

        # API spec files
        if any(kw in path_lower for kw in ('swagger', 'openapi', 'api-docs', 'api/docs')):
            if any(ext in path_lower for ext in ('.json', '.yaml', '.yml', '/')):
                hit.reason = "API specification file"
                hit.severity = "medium"
                result.api_specs.append(hit)
                return

        # Backup/archive
        if any(ext in path_lower for ext in
               ('.bak', '.old', '.orig', '.save', '.swp', '.swo', '.copy',
                '.zip', '.tar', '.gz', '.rar', '.7z', '.sql', '.dump', '~')):
            hit.reason = "Backup/archive file"
            hit.severity = "high"
            result.backup_files.append(hit)
            return

        # Config files
        if any(ext in path_lower for ext in ('.php', '.yml', '.yaml', '.json', '.xml', '.ini', '.toml', '.conf', '.config', '.properties')):
            if any(kw in path_lower for kw in ('config', 'database', 'settings', 'env', 'secret', 'credential', 'application')):
                hit.reason = "Configuration file"
                hit.severity = "high"
                result.config_files.append(hit)
                return

        # Log files
        if any(kw in path_lower for kw in ('.log', 'error_log', 'debug.log')):
            hit.reason = "Log file"
            hit.severity = "medium"
            result.sensitive_files.append(hit)
            return

        # Admin panels (401/403 also interesting — confirms existence)
        if any(kw in path_lower for kw in ('admin', 'manager', 'panel', 'dashboard', 'backend', 'phpmyadmin')):
            hit.reason = "Admin panel / management interface"
            hit.severity = "medium"

    # ──────────────────────────────────────────────────────────
    # Backup file permutation
    # ──────────────────────────────────────────────────────────

    async def _permute_backups(
        self, base_url: str, files: List[str], session: aiohttp.ClientSession,
    ) -> List[DirFuzzHit]:
        """For each discovered file, try backup extensions."""
        hits = []
        tasks = []
        for fpath in files:
            # Skip if already a backup extension
            if any(fpath.endswith(ext) for ext in BACKUP_EXTENSIONS):
                continue
            for ext in BACKUP_EXTENSIONS[:8]:
                backup_path = f"{fpath}{ext}"
                tasks.append(self._probe(base_url, backup_path, session))
            # Also try .filename.swp (vim swap)
            parts = fpath.rsplit('/', 1)
            if len(parts) == 2:
                tasks.append(self._probe(base_url, f"{parts[0]}/.{parts[1]}.swp", session))
            else:
                tasks.append(self._probe(base_url, f".{fpath}.swp", session))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, DirFuzzHit):
                r.reason = "Backup file (permutation)"
                r.severity = "high"
                hits.append(r)
        return hits

    # ──────────────────────────────────────────────────────────
    # Extension brute-force on discovered directories
    # ──────────────────────────────────────────────────────────

    async def _bruteforce_extensions(
        self, base_url: str, dirs: List[str], session: aiohttp.ClientSession,
    ) -> List[DirFuzzHit]:
        """For each discovered directory, try common filenames with extensions."""
        hits = []
        common_names = ["index", "config", "settings", "database", "admin", "login",
                        "test", "debug", "backup", "dump", "api", "main", "app"]
        tasks = []
        for d in dirs:
            for name in common_names[:6]:
                for ext in [".php", ".bak", ".json", ".yml", ".sql", ".env"]:
                    tasks.append(self._probe(base_url, f"{d}{name}{ext}", session))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, DirFuzzHit):
                hits.append(r)
        return hits

    # ──────────────────────────────────────────────────────────
    # Recursive directory discovery
    # ──────────────────────────────────────────────────────────

    async def _recursive_fuzz(
        self, base_url: str, dirs: List[str],
        session: aiohttp.ClientSession, depth: int = 1,
    ) -> List[DirFuzzHit]:
        """Recursively fuzz discovered directories."""
        if depth > self.max_depth:
            return []

        hits = []
        recursive_paths = [
            "index.php", "config.php", ".env", ".htaccess", ".git/HEAD",
            "backup.sql", "admin/", "api/", "config/", "test/",
            "login.php", "wp-config.php", "web.config",
        ]

        tasks = []
        for d in dirs:
            for rp in recursive_paths:
                tasks.append(self._probe(base_url, f"{d}{rp}", session))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, DirFuzzHit):
                hits.append(r)

        return hits

    # ──────────────────────────────────────────────────────────
    # Content analysis for secrets
    # ──────────────────────────────────────────────────────────

    async def _analyze_content(self, result: DirFuzzResult, base_url: str,
                               session: aiohttp.ClientSession):
        """Analyze body_preview of discovered files for secrets."""
        high_value = result.sensitive_files + result.config_files + result.backup_files
        for hit in high_value:
            if not hit.body_preview:
                continue
            for pattern, secret_type in SECRET_PATTERNS:
                match = pattern.search(hit.body_preview)
                if match:
                    hit.secrets_found.append(f"{secret_type}: {match.group()[:60]}")
                    hit.severity = "critical"

        # For .env files and config files with 200 status, fetch full body for deeper analysis
        for hit in result.sensitive_files[:10]:
            if hit.status == 200 and hit.size > 0 and hit.size < 50_000:
                rel = hit.url.replace(base_url, "").lstrip("/")
                if any(kw in rel.lower() for kw in ('.env', 'config', 'credential', 'secret')):
                    try:
                        async with session.get(
                            hit.url, ssl=False, allow_redirects=False,
                            timeout=aiohttp.ClientTimeout(total=self.timeout),
                        ) as resp:
                            full_body = (await resp.content.read(50_000)).decode('utf-8', errors='replace')
                        for pattern, secret_type in SECRET_PATTERNS:
                            for m in pattern.finditer(full_body):
                                secret_str = f"{secret_type}: {m.group()[:80]}"
                                if secret_str not in hit.secrets_found:
                                    hit.secrets_found.append(secret_str)
                                    hit.severity = "critical"
                    except Exception:
                        pass


# Convenience wrapper
async def fuzz_directories(
    url: str,
    session: Optional[aiohttp.ClientSession] = None,
    timeout: float = 5.0,
    wordlist_path: str = "",
    recursive: bool = True,
) -> DirFuzzResult:
    """Fuzz directories on a target URL."""
    fuzzer = DirectoryFuzzer(timeout=timeout, wordlist_path=wordlist_path,
                             recursive=recursive)
    return await fuzzer.fuzz(url, session)
