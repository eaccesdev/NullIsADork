"""
MadyDorker v7.1 — AI-Powered Dork Generation

Generates high-quality, context-aware Google dorks using LLM providers:
  - Ollama (local, free)
  - OpenAI API (GPT-4o/GPT-4o-mini)
  - Custom OpenAI-compatible endpoints

Features:
  - Technology-aware dork generation (based on domain intel)
  - Category-specific prompts (sqli, xss, secrets, gateways, etc.)
  - Evolutionary refinement (feed back top-scoring dorks for improvement)
  - Dork validation and quality filtering
  - Batch generation with deduplication
  - Integration with existing DorkGenerator pattern system
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import random
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

import aiohttp
from loguru import logger


# ────────────────── Configuration ─────────────────────────


@dataclass
class AIDorkConfig:
    """Configuration for the AI dork generator."""

    # Provider: "ollama", "openai", or "custom"
    provider: str = "ollama"

    # Ollama settings
    ollama_url: str = os.getenv("OLLAMA_URL", "http://localhost:11434")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "llama3.1:8b")

    # OpenAI settings
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    openai_base_url: str = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")

    # Generation settings
    temperature: float = 0.8
    max_tokens: int = 2048
    dorks_per_request: int = 30
    max_retries: int = 2
    request_timeout: float = 60.0

    # Quality settings
    min_dork_length: int = 15
    max_dork_length: int = 256
    require_operator: bool = True  # Must contain at least one Google operator

    @property
    def is_configured(self) -> bool:
        if self.provider == "ollama":
            return bool(self.ollama_url)
        elif self.provider == "openai":
            return bool(self.openai_api_key)
        elif self.provider == "custom":
            return bool(self.openai_base_url and self.openai_api_key)
        return False


# ────────────────── Prompt Templates ──────────────────────

# Base system prompt for dork generation
SYSTEM_PROMPT = """You are an expert Google dorking assistant for security research.
You generate precise, high-quality Google search dorks for penetration testing and bug bounty.

Rules:
1. Every dork MUST use Google operators: inurl:, intext:, intitle:, site:, filetype:, ext:, allinurl:, AROUND()
2. Dorks should find **injectable URLs** with query parameters (e.g. ?id=, ?page=, ?cat=)
3. Exclude noise: always add -github -stackoverflow -docs -tutorial unless specifically searching those
4. Focus on finding REAL vulnerable pages, not documentation
5. Use quotes around multi-word values
6. Return ONLY the dorks, one per line, no numbering, no explanations"""

# Category-specific prompts
CATEGORY_PROMPTS: Dict[str, str] = {
    "sqli": """Generate {n} Google dorks to find SQL injection vulnerable URLs.
Focus on:
- Pages with numeric ID parameters (id=, pid=, cat_id=, product_id=)
- PHP/ASP pages with query string parameters
- E-commerce sites with item/product lookup
- Login/authentication pages with username/password params
- Search pages with query parameters
- Error messages indicating SQL (mysql_fetch, syntax error, ODBC)
{context}""",

    "xss": """Generate {n} Google dorks to find XSS (Cross-Site Scripting) vulnerable URLs.
Focus on:
- Search forms that reflect user input (q=, search=, query=, keyword=)
- Error pages that echo parameters
- Comment/feedback forms
- URL shorteners and redirectors
- Pages with user-controllable output (name=, msg=, text=)
{context}""",

    "lfi": """Generate {n} Google dorks to find Local File Inclusion (LFI) vulnerable URLs.
Focus on:
- Parameters like file=, page=, include=, path=, template=, doc=, folder=
- PHP pages using include/require
- Pages with ../ sequences in parameters
- Download scripts (download.php?file=)
- Language/locale selectors (lang=, locale=)
{context}""",

    "ssrf": """Generate {n} Google dorks to find Server-Side Request Forgery (SSRF) vulnerable URLs.
Focus on:
- URL-fetching parameters (url=, uri=, src=, dest=, redirect=, site=)
- Image proxy/thumbnail services
- Webhook configuration pages
- PDF generators that accept URLs
- API endpoints with URL parameters
{context}""",

    "secrets": """Generate {n} Google dorks to find exposed secrets and API keys.
Focus on:
- Exposed .env files with API keys
- Configuration files (config.php, settings.py, web.config)
- Stripe keys (pk_live_, sk_live_)
- AWS keys (AKIA)
- GitHub tokens
- Database connection strings
- Backup files (.sql, .bak, .old)
{context}""",

    "gateways": """Generate {n} Google dorks to find payment gateway misconfigurations.
Focus on:
- Exposed Stripe publishable keys (pk_live_, pk_test_)
- PayPal checkout integrations
- Braintree client tokens
- Square payment forms
- Authorize.net transaction keys
- Cryptocurrency wallet addresses on payment pages
- Checkout pages with injectable forms
{context}""",

    "admin": """Generate {n} Google dorks to find exposed admin panels and dashboards.
Focus on:
- Login pages (wp-admin, admin/login, administrator, panel)
- phpMyAdmin, Adminer, pgAdmin exposed instances
- CMS admin panels (WordPress, Joomla, Drupal)
- Server status pages (server-status, server-info)
- Debug/development endpoints
- Default credential pages
{context}""",

    "cloud": """Generate {n} Google dorks to find exposed cloud storage and services.
Focus on:
- Open S3 buckets (s3.amazonaws.com)
- Azure blob storage (blob.core.windows.net)
- Google Cloud Storage (storage.googleapis.com)
- Firebase databases (firebaseio.com)
- Exposed Elasticsearch/Kibana instances
- Docker registries
- Jenkins/GitLab/CI-CD dashboards
{context}""",

    "general": """Generate {n} diverse Google dorks for web application security testing.
Mix of:
- SQL injection targets
- XSS reflection points
- Exposed admin panels
- API key leaks
- Misconfigured services
- File inclusion targets
- Authentication bypass opportunities
{context}""",
}

# Technology-specific context additions
TECH_CONTEXT: Dict[str, str] = {
    "wordpress": "Target WordPress sites specifically (wp-content, wp-admin, wp-includes, woocommerce plugins).",
    "joomla": "Target Joomla sites (components, com_content, com_users, Joomla admin panel).",
    "drupal": "Target Drupal sites (node/, views/, modules/, Drupal admin).",
    "laravel": "Target Laravel apps (debug mode, .env exposure, artisan, storage/logs).",
    "django": "Target Django apps (admin/, DEBUG=True, django.db, settings.py).",
    "magento": "Target Magento sites (downloader, admin, var/log, app/etc/local.xml).",
    "php": "Target PHP applications (.php extension, common PHP error messages).",
    "asp": "Target ASP.NET applications (.aspx, .asp, web.config, ViewState).",
    "java": "Target Java applications (.jsp, .do, struts, spring, web-inf).",
    "nodejs": "Target Node.js applications (package.json, node_modules, express, .js endpoints).",
    "apache": "Focus on Apache server misconfigurations (server-status, .htaccess, mod_status).",
    "nginx": "Focus on Nginx misconfigurations (nginx.conf exposure, alias traversal).",
    "iis": "Focus on IIS misconfigurations (web.config, aspx handler, trace.axd).",
}


# ────────────────── AI Dork Generator ─────────────────────


class AIDorkGenerator:
    """
    LLM-powered dork generation with technology awareness and quality filtering.

    Usage:
        gen = AIDorkGenerator(config=AIDorkConfig())
        dorks = await gen.generate(category="sqli", count=50)
        dorks = await gen.generate_for_tech(technologies=["wordpress", "apache"], count=30)
        dorks = await gen.evolve(top_performing_dorks=["inurl:..."], count=20)
    """

    # Google operator patterns for validation
    VALID_OPERATORS = re.compile(
        r'\b(inurl|intitle|intext|allinurl|allintitle|allintext|site|filetype|ext|cache|related|AROUND)\s*[:(\[]',
        re.IGNORECASE,
    )

    def __init__(self, config: Optional[AIDorkConfig] = None):
        self.config = config or AIDorkConfig()
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self.config.request_timeout)
            self._session = aiohttp.ClientSession(timeout=timeout)
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()

    # ────────── LLM Communication ──────────

    async def _call_ollama(self, prompt: str) -> str:
        """Call Ollama API for completion."""
        session = await self._get_session()
        url = f"{self.config.ollama_url.rstrip('/')}/api/generate"

        payload = {
            "model": self.config.ollama_model,
            "prompt": f"{SYSTEM_PROMPT}\n\n{prompt}",
            "stream": False,
            "options": {
                "temperature": self.config.temperature,
                "num_predict": self.config.max_tokens,
            },
        }

        for attempt in range(self.config.max_retries + 1):
            try:
                async with session.post(url, json=payload) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return data.get("response", "")
                    else:
                        error = await resp.text()
                        logger.warning(f"Ollama API error (attempt {attempt+1}): {resp.status} — {error[:200]}")
            except asyncio.TimeoutError:
                logger.warning(f"Ollama timeout (attempt {attempt+1})")
            except aiohttp.ClientError as e:
                logger.warning(f"Ollama connection error (attempt {attempt+1}): {e}")

            if attempt < self.config.max_retries:
                await asyncio.sleep(2 ** attempt)

        return ""

    async def _call_openai(self, prompt: str) -> str:
        """Call OpenAI-compatible API for completion."""
        session = await self._get_session()
        url = f"{self.config.openai_base_url.rstrip('/')}/chat/completions"

        headers = {
            "Authorization": f"Bearer {self.config.openai_api_key}",
            "Content-Type": "application/json",
        }

        payload = {
            "model": self.config.openai_model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }

        for attempt in range(self.config.max_retries + 1):
            try:
                async with session.post(url, json=payload, headers=headers) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        choices = data.get("choices", [])
                        if choices:
                            return choices[0].get("message", {}).get("content", "")
                        return ""
                    elif resp.status == 429:
                        # Rate limited
                        retry_after = int(resp.headers.get("Retry-After", 5))
                        logger.warning(f"OpenAI rate limited, waiting {retry_after}s")
                        await asyncio.sleep(retry_after)
                    else:
                        error = await resp.text()
                        logger.warning(f"OpenAI API error (attempt {attempt+1}): {resp.status} — {error[:200]}")
            except asyncio.TimeoutError:
                logger.warning(f"OpenAI timeout (attempt {attempt+1})")
            except aiohttp.ClientError as e:
                logger.warning(f"OpenAI connection error (attempt {attempt+1}): {e}")

            if attempt < self.config.max_retries:
                await asyncio.sleep(2 ** attempt)

        return ""

    async def _call_llm(self, prompt: str) -> str:
        """Route to the configured LLM provider."""
        if self.config.provider == "ollama":
            return await self._call_ollama(prompt)
        elif self.config.provider in ("openai", "custom"):
            return await self._call_openai(prompt)
        else:
            logger.error(f"Unknown AI provider: {self.config.provider}")
            return ""

    # ────────── Dork Extraction & Validation ──────────

    def _extract_dorks(self, raw_text: str) -> List[str]:
        """Extract and clean dorks from LLM output."""
        dorks: List[str] = []

        for line in raw_text.split("\n"):
            line = line.strip()

            # Skip empty, numbering, explanations
            if not line:
                continue
            if line.startswith("#") or line.startswith("//") or line.startswith("---"):
                continue

            # Remove leading numbering (1., 2., -, *)
            line = re.sub(r'^[\d]+[.)]\s*', '', line)
            line = re.sub(r'^[-*•]\s*', '', line)
            line = line.strip()

            # Remove markdown code fences
            if line.startswith("```") or line.startswith("`"):
                line = line.strip("`").strip()

            if not line:
                continue

            # Length check
            if len(line) < self.config.min_dork_length:
                continue
            if len(line) > self.config.max_dork_length:
                continue

            # Must contain at least one Google operator
            if self.config.require_operator and not self.VALID_OPERATORS.search(line):
                continue

            # Basic sanity: no full sentences disguised as dorks
            if line.count(" ") > 20:
                continue

            dorks.append(line)

        return dorks

    def _quality_score(self, dork: str) -> float:
        """Score a dork's quality (0.0 - 1.0)."""
        score = 0.0

        # Has Google operators (required)
        operators = self.VALID_OPERATORS.findall(dork)
        score += min(0.3, len(operators) * 0.1)

        # Has exclusions (reduces noise)
        if "-github" in dork.lower() or "-stackoverflow" in dork.lower():
            score += 0.1

        # Has injectable parameter patterns
        if re.search(r'\?\w+=', dork) or "inurl:" in dork.lower():
            score += 0.2

        # Has specific extension targeting
        if any(ext in dork.lower() for ext in ["ext:php", "ext:asp", "filetype:sql", "filetype:env"]):
            score += 0.1

        # Has site: restriction (more targeted)
        if "site:" in dork.lower():
            score += 0.1

        # Not too generic (more specific is better)
        if len(dork) > 30:
            score += 0.1

        # Penalize extremely long dorks
        if len(dork) > 200:
            score -= 0.1

        return min(1.0, max(0.0, score))

    # ────────── Generation Methods ──────────

    async def generate(
        self,
        category: str = "general",
        count: int = 30,
        technologies: Optional[List[str]] = None,
        context: str = "",
    ) -> List[str]:
        """
        Generate dorks for a specific category.

        Args:
            category: One of sqli, xss, lfi, ssrf, secrets, gateways, admin, cloud, general
            count: Number of dorks to generate
            technologies: Optional tech stack for context-aware generation
            context: Additional context to include in the prompt

        Returns:
            List of validated, quality-filtered dorks
        """
        if not self.config.is_configured:
            logger.warning(f"AI dork generator not configured (provider={self.config.provider})")
            return []

        # Build prompt
        prompt_template = CATEGORY_PROMPTS.get(category, CATEGORY_PROMPTS["general"])

        # Add technology context
        tech_context_parts = []
        if technologies:
            for tech in technologies:
                tech_lower = tech.lower()
                if tech_lower in TECH_CONTEXT:
                    tech_context_parts.append(TECH_CONTEXT[tech_lower])
                else:
                    tech_context_parts.append(f"Consider {tech} applications.")

        context_str = ""
        if tech_context_parts:
            context_str += "Technology context:\n" + "\n".join(tech_context_parts) + "\n"
        if context:
            context_str += f"Additional context: {context}\n"

        # May need multiple requests for large counts
        all_dorks: Set[str] = set()
        requests_needed = max(1, (count + self.config.dorks_per_request - 1) // self.config.dorks_per_request)

        for i in range(requests_needed):
            remaining = count - len(all_dorks)
            if remaining <= 0:
                break

            n = min(remaining + 10, self.config.dorks_per_request)  # +10 buffer for filtering
            prompt = prompt_template.format(n=n, context=context_str)

            raw = await self._call_llm(prompt)
            if not raw:
                logger.warning(f"AI dork generation returned empty (request {i+1}/{requests_needed})")
                continue

            dorks = self._extract_dorks(raw)
            for d in dorks:
                if len(all_dorks) >= count:
                    break
                all_dorks.add(d)

            logger.debug(f"AI dork request {i+1}: extracted {len(dorks)} dorks from response")

        result = sorted(all_dorks, key=lambda d: self._quality_score(d), reverse=True)
        logger.info(
            f"AI generated {len(result)} {category} dorks "
            f"(provider={self.config.provider}, model={self._model_name})"
        )
        return result

    async def generate_for_tech(
        self,
        technologies: List[str],
        count: int = 30,
        categories: Optional[List[str]] = None,
    ) -> List[str]:
        """
        Generate tech-aware dorks across multiple categories.

        Args:
            technologies: Detected technology stack
            count: Total dorks to generate
            categories: Categories to cover (default: sqli, secrets, admin)

        Returns:
            Combined list of dorks across categories
        """
        if categories is None:
            categories = ["sqli", "secrets", "admin"]

        per_category = max(10, count // len(categories))
        all_dorks: Set[str] = set()

        for cat in categories:
            cat_dorks = await self.generate(
                category=cat,
                count=per_category,
                technologies=technologies,
            )
            all_dorks.update(cat_dorks)

        result = sorted(all_dorks, key=lambda d: self._quality_score(d), reverse=True)[:count]
        logger.info(f"AI generated {len(result)} tech-aware dorks for {technologies}")
        return result

    async def evolve(
        self,
        top_performing_dorks: List[str],
        count: int = 20,
        category: str = "general",
    ) -> List[str]:
        """
        Evolutionary refinement: generate new dorks inspired by top performers.

        Takes the best-scoring dorks from past runs and asks the LLM to
        create similar but novel variations.

        Args:
            top_performing_dorks: List of high-yield dorks from past runs
            count: Number of new dorks to generate
            category: Category for additional context

        Returns:
            List of evolved dork variants
        """
        if not top_performing_dorks:
            return []
        if not self.config.is_configured:
            return []

        # Select up to 10 examples
        examples = top_performing_dorks[:10]
        examples_text = "\n".join(f"  {d}" for d in examples)

        prompt = f"""These Google dorks have the highest success rates in our security scans:

{examples_text}

Generate {count} NEW dorks that follow similar patterns but target different:
- Domains/TLDs
- Parameters/variables
- File extensions
- Error messages
- CMS platforms
- URL structures

Each dork should be unique and not a simple copy. Vary the Google operators used.
Focus on finding real vulnerable pages, not documentation.
Category focus: {category}"""

        raw = await self._call_llm(prompt)
        if not raw:
            return []

        dorks = self._extract_dorks(raw)

        # Remove any that are too similar to the examples
        existing_set = set(top_performing_dorks)
        novel = [d for d in dorks if d not in existing_set]

        result = sorted(novel, key=lambda d: self._quality_score(d), reverse=True)[:count]
        logger.info(f"AI evolved {len(result)} dorks from {len(examples)} top performers")
        return result

    async def generate_cve_dorks(
        self,
        cve_ids: Optional[List[str]] = None,
        technologies: Optional[List[str]] = None,
        count: int = 20,
    ) -> List[str]:
        """
        Generate dorks for finding systems vulnerable to specific CVEs.

        Args:
            cve_ids: Optional specific CVE IDs to target
            technologies: Technologies to focus on
            count: Number of dorks to generate

        Returns:
            List of CVE-targeting dorks
        """
        if not self.config.is_configured:
            return []

        context_parts = []
        if cve_ids:
            context_parts.append(f"Target these specific CVEs: {', '.join(cve_ids[:10])}")
        if technologies:
            context_parts.append(f"Technologies in scope: {', '.join(technologies[:10])}")

        prompt = f"""Generate {count} Google dorks to find systems vulnerable to known CVEs (Common Vulnerabilities and Exposures).

Focus on:
- Version-specific service banners (intitle:"Apache/2.4.49", "Server: nginx/1.18")
- Known vulnerable endpoints (e.g., /cgi-bin/ for ShellShock, /..;/ for Tomcat)
- Default installations revealing version info
- Error pages that disclose software versions
- Exposed management interfaces of vulnerable versions
- Known path patterns for CVE exploits

{chr(10).join(context_parts)}

Generate dorks that find REAL vulnerable instances, not security advisories."""

        raw = await self._call_llm(prompt)
        if not raw:
            return []

        dorks = self._extract_dorks(raw)
        result = sorted(dorks, key=lambda d: self._quality_score(d), reverse=True)[:count]
        logger.info(f"AI generated {len(result)} CVE-targeting dorks")
        return result

    # ────────── Provider Health Check ──────────

    async def health_check(self) -> Dict[str, Any]:
        """Check if the AI provider is reachable and responding."""
        result: Dict[str, Any] = {
            "provider": self.config.provider,
            "model": self._model_name,
            "configured": self.config.is_configured,
            "reachable": False,
            "error": "",
        }

        if not self.config.is_configured:
            result["error"] = "not configured"
            return result

        try:
            response = await self._call_llm("Generate 1 Google dork for testing: inurl:test.php?id=")
            result["reachable"] = bool(response)
            if not response:
                result["error"] = "empty response"
        except Exception as e:
            result["error"] = str(e)

        return result

    @property
    def _model_name(self) -> str:
        if self.config.provider == "ollama":
            return self.config.ollama_model
        return self.config.openai_model


# ────────────────── Integration Helper ────────────────────


async def generate_ai_dorks(
    category: str = "general",
    count: int = 30,
    technologies: Optional[List[str]] = None,
    provider: str = "ollama",
) -> List[str]:
    """
    One-shot convenience function for AI dork generation.

    Args:
        category: Dork category (sqli, xss, secrets, etc.)
        count: Number of dorks
        technologies: Optional tech stack context
        provider: LLM provider (ollama, openai)

    Returns:
        List of validated dorks
    """
    config = AIDorkConfig(provider=provider)
    gen = AIDorkGenerator(config=config)
    try:
        return await gen.generate(
            category=category,
            count=count,
            technologies=technologies,
        )
    finally:
        await gen.close()


def is_ai_dork_configured(provider: str = "ollama") -> bool:
    """Check if AI dork generation is configured for the given provider."""
    config = AIDorkConfig(provider=provider)
    return config.is_configured


# ═══════════════════════════════════════════════════════════════
#  v9.6: LLM DORK BATCH PRE-SCORING
# ═══════════════════════════════════════════════════════════════

async def llm_score_dork_batch(dorks: List[str], top_n: int = 50) -> List[str]:
    """Re-rank dorks using the LLM for quality assessment.

    Sends the top and bottom *top_n* dorks (by heuristic score) to the LLM
    and asks it to rank them by likely vulnerability discovery yield.

    Only called once per generation cycle (~100 dorks → 1 LLM call).

    Returns:
        Re-ordered list of dorks (best first).
    """
    if len(dorks) <= 5:
        return dorks

    try:
        import llm_client
    except ImportError:
        return dorks

    if not await llm_client.is_available():
        return dorks

    # Sample: take top_n best + top_n worst (by heuristic) for LLM review
    gen = AIDorkGenerator()
    scored = [(d, gen._quality_score(d)) for d in dorks]
    scored.sort(key=lambda x: x[1], reverse=True)

    sample_size = min(top_n, len(scored))
    top = scored[:sample_size]
    bottom = scored[-sample_size:] if len(scored) > sample_size else []

    # Build a compact list for the LLM
    combined = top + [b for b in bottom if b not in top]
    lines = [f"{i+1}. {d[:120]}" for i, (d, _) in enumerate(combined)]

    _SYS = (
        "You are a Google dorking expert. Score each dork by its likely effectiveness "
        "for discovering vulnerable web pages with injectable parameters."
    )
    prompt = (
        "Rate each dork's quality from 1 (poor) to 10 (excellent) for finding "
        "SQL injection and exposed secrets. Reply with ONLY the number and score, one per line.\n"
        "Example:\n1. 8\n2. 3\n\n" + "\n".join(lines)
    )

    raw = await llm_client.ask(prompt, system=_SYS, temperature=0.2, max_tokens=512)
    if not raw:
        return dorks

    # Parse scores
    llm_scores: dict[int, float] = {}
    for line in raw.strip().splitlines():
        line = line.strip().lstrip("-•").strip()
        parts = line.split(".", 1)
        if len(parts) == 2:
            try:
                idx = int(parts[0].strip())
                # Extract number from the rest
                score_part = parts[1].strip()
                # Handle "8" or "8/10" or "score: 8"
                nums = re.findall(r'(\d+(?:\.\d+)?)', score_part)
                if nums:
                    llm_scores[idx] = float(nums[0])
            except (ValueError, IndexError):
                continue

    if not llm_scores:
        return dorks

    # Re-rank the combined sample using LLM scores, keep unseen dorks in original order
    combined_reranked = []
    for i, (d, heuristic) in enumerate(combined):
        llm_sc = llm_scores.get(i + 1, heuristic * 10)  # fallback to heuristic
        combined_reranked.append((d, llm_sc))

    combined_reranked.sort(key=lambda x: x[1], reverse=True)
    reranked_dorks = [d for d, _ in combined_reranked]

    # Dorks not in the sample stay at their original relative position
    sample_set = {d for d, _ in combined}
    unseen = [d for d in dorks if d not in sample_set]
    result = reranked_dorks + unseen

    logger.info(f"[LLM] Dork batch scoring: ranked {len(combined)} dorks via LLM")
    return result


# ────────────────── CLI Runner ────────────────────────────


async def _cli_main() -> None:
    import sys

    if len(sys.argv) < 2:
        print("Usage: python ai_dorker.py <category> [--count N] [--provider ollama|openai] [--tech wordpress,apache]")
        print("Categories: sqli, xss, lfi, ssrf, secrets, gateways, admin, cloud, general")
        sys.exit(1)

    category = sys.argv[1]
    count = 30
    provider = "ollama"
    technologies: List[str] = []

    i = 2
    while i < len(sys.argv):
        if sys.argv[i] == "--count" and i + 1 < len(sys.argv):
            count = int(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == "--provider" and i + 1 < len(sys.argv):
            provider = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == "--tech" and i + 1 < len(sys.argv):
            technologies = [t.strip() for t in sys.argv[i + 1].split(",")]
            i += 2
        else:
            i += 1

    config = AIDorkConfig(provider=provider)
    gen = AIDorkGenerator(config=config)

    print(f"Generating {count} {category} dorks via {provider}...")

    # Health check
    health = await gen.health_check()
    if not health["reachable"]:
        print(f"Error: {provider} not reachable — {health.get('error', 'unknown')}")
        await gen.close()
        sys.exit(1)

    dorks = await gen.generate(
        category=category,
        count=count,
        technologies=technologies or None,
    )

    for d in dorks:
        print(d)

    print(f"\n--- Generated {len(dorks)} dorks ---")
    await gen.close()


if __name__ == "__main__":
    asyncio.run(_cli_main())
