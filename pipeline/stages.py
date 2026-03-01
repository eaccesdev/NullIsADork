"""
pipeline/stages.py - Processing stage helper functions

Each stage wraps one logical step of the dorking pipeline so that both
the orchestrator (pipeline/orchestrator.py) and main_v3.py's
process_url() can call the same code.

Stages:
1. validate_url_stage     - URL format + safety checks
2. waf_detection_stage    - WAF/protection fingerprinting
3. secret_extraction_stage - Extract API keys, tokens, credentials
4. cookie_extraction_stage - Extract and classify cookies
5. vulnerability_scan_stage - Run registered scanners
6. exploitation_stage     - Dump injectable parameters
7. result_formatting_stage - Format results for reporting

All stages are async, stateless, and accept explicit dependencies so
they can be tested in isolation.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from loguru import logger


# ---------------------------------------------------------------------------
# Lazy imports - avoid circular deps at module load time
# ---------------------------------------------------------------------------

def _lazy_validate_url():
    from validator import validate_url
    return validate_url


def _lazy_waf_detector():
    from waf_detector import WAFDetector
    return WAFDetector


def _lazy_secret_extractor():
    from secret_extractor import SecretExtractor
    return SecretExtractor


def _lazy_cookie_hunter():
    from cookie_hunter import CookieHunter
    return CookieHunter


__all__ = [
    "validate_url_stage",
    "waf_detection_stage",
    "secret_extraction_stage",
    "cookie_extraction_stage",
    "vulnerability_scan_stage",
    "exploitation_stage",
    "result_formatting_stage",
]


# ---- Stage 1: URL Validation ----

async def validate_url_stage(url: str, *, config: Any = None) -> Tuple[bool, str]:
    """Validate URL format and safety.

    Returns (is_valid, reason) - reason is empty on success.
    """
    validate_url = _lazy_validate_url()
    try:
        ok = validate_url(url)
        if not ok:
            return False, "Failed format/safety validation"
        return True, ""
    except Exception as exc:
        return False, f"Validation error: {exc}"


# ---- Stage 2: WAF Detection ----

async def waf_detection_stage(
    url: str,
    *,
    session: Any = None,
    body: str = "",
    headers: Optional[Dict[str, str]] = None,
    status: int = 200,
    waf_detector: Any = None,
    config: Any = None,
) -> Dict[str, Any]:
    """Detect WAF/protection mechanisms on a target.

    Returns dict with keys: detected, name, confidence, bypass_tips, raw.
    """
    if waf_detector is None:
        WAFDetector = _lazy_waf_detector()
        waf_detector = WAFDetector()

    result: Dict[str, Any] = {
        "detected": False,
        "name": "none",
        "confidence": 0.0,
        "bypass_tips": [],
        "raw": None,
    }

    try:
        waf_info = await waf_detector.detect(
            url,
            session=session,
            body=body,
            headers=headers or {},
            status_code=status,
        )
        if waf_info and getattr(waf_info, "detected", False):
            result.update(
                detected=True,
                name=getattr(waf_info, "name", "unknown"),
                confidence=getattr(waf_info, "confidence", 0.0),
                bypass_tips=getattr(waf_info, "bypass_tips", []),
                raw=waf_info,
            )
    except Exception as exc:
        logger.debug(f"[stage:waf] Error detecting WAF on {url}: {exc}")

    return result


# ---- Stage 3: Secret Extraction ----

async def secret_extraction_stage(
    url: str,
    body: str,
    *,
    extractor: Any = None,
    config: Any = None,
) -> List[Dict[str, Any]]:
    """Extract API keys, tokens, and credentials from response body."""
    if not body:
        return []

    if extractor is None:
        SecretExtractor = _lazy_secret_extractor()
        extractor = SecretExtractor()

    secrets: List[Dict[str, Any]] = []
    try:
        raw = extractor.extract(body, url=url)
        for s in raw:
            secrets.append({
                "type": getattr(s, "type", getattr(s, "secret_type", "unknown")),
                "value": getattr(s, "value", getattr(s, "secret", "")),
                "confidence": getattr(s, "confidence", 1.0),
                "url": url,
            })
    except Exception as exc:
        logger.debug(f"[stage:secrets] Error on {url}: {exc}")

    return secrets


# ---- Stage 4: Cookie Extraction ----

async def cookie_extraction_stage(
    url: str,
    *,
    session: Any = None,
    response_headers: Optional[Dict[str, str]] = None,
    cookie_hunter: Any = None,
    config: Any = None,
) -> Dict[str, Any]:
    """Extract and classify cookies (auth, session, tracking)."""
    result: Dict[str, Any] = {"cookies": {}, "classified": {}}

    if cookie_hunter is None:
        CookieHunter = _lazy_cookie_hunter()
        try:
            cookie_hunter = CookieHunter(config=config)
        except Exception:
            cookie_hunter = CookieHunter()

    try:
        cookies = await cookie_hunter.hunt(url, session=session, headers=response_headers)
        if cookies:
            for c in cookies:
                name = getattr(c, "name", None) or str(c)
                value = getattr(c, "value", "")
                category = getattr(c, "category", "other")
                result["cookies"][name] = value
                result["classified"].setdefault(category, []).append(name)
    except Exception as exc:
        logger.debug(f"[stage:cookies] Error on {url}: {exc}")

    return result


# ---- Stage 5: Vulnerability Scanning ----

async def vulnerability_scan_stage(
    url: str,
    *,
    pipeline: Any = None,
    body: str = "",
    headers: Optional[Dict[str, str]] = None,
    status: int = 200,
    waf_name: str = "none",
    guards: Optional[Dict[str, bool]] = None,
    config: Any = None,
    timeout: float = 600.0,
) -> Dict[str, List]:
    """Run all registered scanners against a URL.

    Delegates to scanner_registry.run_registered_scanners().
    """
    if pipeline is None:
        logger.warning("[stage:vuln_scan] No pipeline provided")
        return {}

    try:
        from scanner_registry import run_registered_scanners

        guards = guards or {
            "is_static_ext": False,
            "has_query_params": "?" in url,
            "is_api_path": any(
                p in url.lower() for p in ("/api/", "/v1/", "/v2/", "/graphql")
            ),
            "is_xml_path": url.lower().endswith((".xml", ".soap", ".wsdl")),
        }

        result: Dict[str, Any] = {}
        await run_registered_scanners(
            pipeline=pipeline,
            url=url,
            session=None,
            result=result,
            waf_name=waf_name,
            guards=guards,
            timeout=timeout,
        )
        return result
    except Exception as exc:
        logger.error(f"[stage:vuln_scan] Error on {url}: {exc}")
        return {}


# ---- Stage 6: Exploitation / Dumping ----

async def exploitation_stage(
    url: str,
    vulns: List[Dict],
    *,
    pipeline: Any = None,
    config: Any = None,
) -> List[Dict[str, Any]]:
    """Attempt exploitation (data dumping) for confirmed vulnerabilities."""
    dumps: List[Dict[str, Any]] = []

    if not vulns or pipeline is None:
        return dumps

    for vuln in vulns:
        vtype = vuln.get("type", "").lower()
        try:
            if "sqli" in vtype and hasattr(pipeline, "sqli_dumper"):
                dumper = pipeline.sqli_dumper
                if dumper:
                    dump = await dumper.dump(
                        url=url,
                        param=vuln.get("param", ""),
                        payload=vuln.get("payload", ""),
                    )
                    if dump:
                        dumps.append({
                            "type": "sqli_dump",
                            "url": url,
                            "param": vuln.get("param"),
                            "tables": getattr(dump, "tables", []),
                            "rows": getattr(dump, "row_count", 0),
                            "raw": dump,
                        })
        except Exception as exc:
            logger.debug(f"[stage:exploit] {vtype} dump failed on {url}: {exc}")

    return dumps


# ---- Stage 7: Result Formatting ----

async def result_formatting_stage(
    url: str,
    *,
    waf: Optional[Dict] = None,
    secrets: Optional[List[Dict]] = None,
    cookies: Optional[Dict] = None,
    scan_stats: Optional[Dict] = None,
    dumps: Optional[List[Dict]] = None,
    config: Any = None,
) -> Dict[str, Any]:
    """Aggregate and format all stage results into a single report dict."""
    domain = urlparse(url).netloc

    report: Dict[str, Any] = {
        "url": url,
        "domain": domain,
        "timestamp": datetime.now().isoformat(),
        "waf": waf or {"detected": False, "name": "none"},
        "secrets": secrets or [],
        "cookies": cookies or {},
        "scan_results": scan_stats or {},
        "dumps": dumps or [],
        "summary": {
            "total_secrets": len(secrets) if secrets else 0,
            "total_vulns": sum(len(v) for v in (scan_stats or {}).values()),
            "total_dumps": len(dumps) if dumps else 0,
            "waf_detected": bool(waf and waf.get("detected")),
        },
    }

    return report


logger.debug("[stages] Module loaded - 7 pipeline stages available")
