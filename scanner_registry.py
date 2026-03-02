"""scanner_registry.py — Scanner Plugin Registry (Phase 3 · Step 1)

Replaces 19 copy-paste scanner invocation blocks in process_url() with a
declarative registry.  Each scanner is described by a ``ScannerSpec`` and
its per-result behaviour (Telegram message, dedup key, reporter call) is
captured explicitly in a handler callback.

Usage from main_v3.py::

    from scanner_registry import SCANNER_REGISTRY, run_registered_scanners

    guards = {
        "is_static_ext": _is_static_ext,
        "has_query_params": _has_query_params,
        "is_api_path": _is_api_path,
        "is_xml_path": _is_xml_path,
    }
    await run_registered_scanners(
        pipeline=self, url=url, session=session,
        result=result, waf_name=waf_name, guards=guards,
        timeout=_gather_timeout,
    )
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from enum import Flag, auto

from exceptions import ScannerError, wrap_exception, categorize_exception
from typing import (
    TYPE_CHECKING,
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Optional,
    Sequence,
)

if TYPE_CHECKING:
    from aiohttp import ClientSession

logger = logging.getLogger("dorker")


# ────────────────────────────────────────────────────────────────────
# Guard flags — attack-surface gating conditions
# ────────────────────────────────────────────────────────────────────

class Guard(Flag):
    """Bit-flags for pre-scan guard conditions.

    Scanners declare which conditions must hold for the scan to fire.
    """
    NONE = 0
    NOT_STATIC      = auto()  # URL extension is NOT a static asset
    HAS_PARAMS      = auto()  # URL has query parameters
    IS_API          = auto()  # URL path looks like an API endpoint
    IS_XML          = auto()  # URL path looks like XML/SOAP


# ────────────────────────────────────────────────────────────────────
# ScannerSpec dataclass
# ────────────────────────────────────────────────────────────────────

# Handler signature:
#   async def handler(pipeline, url, scan_results, result_dict) -> None
HandlerFn = Callable[..., Awaitable[None]]


@dataclass(frozen=True)
class ScannerSpec:
    """Declarative description of a vulnerability scanner plug-in."""

    name: str                    # human label, e.g. "XSS"
    scanner_attr: str            # attribute on the pipeline, e.g. "xss_scanner"
    result_key: str              # key in the result dict, e.g. "xss"
    error_label: str             # log prefix, e.g. "XSS scan error"

    # Guard flags — ALL specified flags must pass for the scan to run
    require_guards: Guard = Guard.NONE

    # Scan invocation
    scan_method: str = "scan"    # method name on the scanner object
    pass_waf_name: bool = True   # whether to pass waf_name= to scan()

    # Result handling callback
    result_handler: Optional[HandlerFn] = None

    # Optional: attribute on reporter.stats to increment by len(results)
    stats_attr: Optional[str] = None


# ────────────────────────────────────────────────────────────────────
# Global registry
# ────────────────────────────────────────────────────────────────────

SCANNER_REGISTRY: List[ScannerSpec] = []


def register_scanner(spec: ScannerSpec) -> ScannerSpec:
    """Add a ScannerSpec to the global registry and return it."""
    SCANNER_REGISTRY.append(spec)
    return spec


# ────────────────────────────────────────────────────────────────────
# Helpers
# ────────────────────────────────────────────────────────────────────

def _conf_bar(confidence: float) -> str:
    """Confidence bar for Telegram messages."""
    filled = int(confidence * 5)
    return "█" * filled + "░" * (5 - filled)


# ────────────────────────────────────────────────────────────────────
# Per-scanner result handlers
# ────────────────────────────────────────────────────────────────────

async def _handle_xss(pipeline, url, results, result_dict):
    result_dict["xss"] = [
        {"param": r.parameter, "type": r.xss_type, "context": r.context,
         "payload": r.payload_used, "confidence": r.confidence}
        for r in results
    ]
    for xr in results:
        bar = _conf_bar(xr.confidence)
        await pipeline._report_dedup(
            url, "xss", f"{xr.parameter}:{xr.xss_type}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🎯 <b>XSS — Cross-Site Scripting</b>\n\n"
            f"<b>Target:</b> <code>{url[:100]}</code>\n"
            f"<b>Param:</b>  <code>{xr.parameter}</code>\n"
            f"<b>Type:</b>   {xr.xss_type} ({xr.context})\n"
            f"<b>Payload:</b> <code>{xr.payload_used[:80]}</code>\n\n"
            f"{bar} {xr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pipeline.reporter:
            try:
                await pipeline.reporter.report_xss(
                    url, xr.parameter, xr.xss_type,
                    xr.context, xr.payload_used, xr.confidence,
                    evidence=xr.evidence, waf_bypassed=xr.waf_bypassed,
                )
            except Exception:
                pass


async def _handle_ssti(pipeline, url, results, result_dict):
    result_dict["ssti"] = [
        {"param": r.parameter, "engine": r.engine, "rce": r.rce_possible,
         "payload": r.payload_used, "confidence": r.confidence}
        for r in results
    ]
    for sr in results:
        _rce_tag = "🔴 RCE POSSIBLE" if sr.rce_possible else "🟢 No RCE"
        bar = _conf_bar(sr.confidence)
        await pipeline._report_dedup(
            url, "ssti", f"{sr.parameter}:{sr.engine}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🔥 <b>SSTI — Server-Side Template Injection</b>\n\n"
            f"<b>Target:</b>  <code>{url[:100]}</code>\n"
            f"<b>Param:</b>   <code>{sr.parameter}</code>\n"
            f"<b>Engine:</b>  {sr.engine}\n"
            f"<b>Payload:</b> <code>{sr.payload_used[:80]}</code>\n\n"
            f"{_rce_tag}\n"
            f"{bar} {sr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pipeline.reporter:
            try:
                await pipeline.reporter.report_ssti(
                    url, sr.parameter, sr.engine,
                    sr.payload_used, sr.rce_possible,
                    sr.rce_output, sr.confidence,
                )
            except Exception:
                pass


async def _handle_nosql(pipeline, url, results, result_dict):
    result_dict["nosql"] = [
        {"param": r.parameter, "type": r.nosql_type, "db": r.dbms,
         "auth_bypass": r.nosql_type == "auth_bypass", "confidence": r.confidence,
         "data_leaked": bool(r.data_leaked), "severity": r.severity}
        for r in results
    ]
    for nr in results:
        _bypass_tag = "🔴 AUTH BYPASS" if nr.nosql_type == "auth_bypass" else ""
        _data_tag = "📦 DATA LEAKED" if nr.data_leaked else ""
        await pipeline._report_dedup(
            url, "nosql", f"{nr.parameter}:{nr.dbms}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🍃 <b>NoSQL Injection</b>\n\n"
            f"<b>Target:</b> <code>{url[:100]}</code>\n"
            f"<b>Param:</b>  <code>{nr.parameter}</code>\n"
            f"<b>DB:</b>     {nr.dbms}\n"
            f"<b>Type:</b>   {nr.nosql_type}\n"
            f"<b>Severity:</b> {nr.severity}\n"
            + (f"\n{_bypass_tag}\n" if _bypass_tag else "")
            + (f"\n{_data_tag}\n" if _data_tag else "")
            + "━━━━━━━━━━━━━━━━━━━━",
        )
        if nr.vulnerable and pipeline.reporter:
            try:
                await pipeline.reporter.report_nosql(
                    url=url, parameter=nr.parameter,
                    nosql_type=nr.nosql_type, dbms=nr.dbms,
                    payload=nr.payload_used,
                    data_leaked=nr.data_leaked[:200] if nr.data_leaked else "",
                    evidence=nr.evidence,
                    confidence=nr.confidence,
                    severity=nr.severity,
                )
            except Exception:
                pass

    # NoSQL dump (auto_dumper blind extraction)
    if pipeline.auto_dumper and getattr(pipeline.config, "auto_dump_nosql", True):
        try:
            # session is captured via the runner's closure — not available here,
            # so we use the pipeline's session pool or fall back gracefully.
            _session = getattr(pipeline, "_current_session", None)
            nosql_parsed = await pipeline.auto_dumper.nosql_dump(url, results, _session)
            if nosql_parsed and nosql_parsed.total_rows > 0:
                result_dict.setdefault("dumps", []).append({
                    "source": "nosql_blind",
                    "rows": nosql_parsed.total_rows,
                    "creds": len(nosql_parsed.credentials),
                    "secrets": len(nosql_parsed.secrets),
                    "emails": len(nosql_parsed.emails),
                })
        except Exception as e:
            logger.debug(f"NoSQL dump error: {e}")


async def _handle_lfi(pipeline, url, results, result_dict):
    result_dict["lfi"] = [
        {"param": r.parameter, "type": r.lfi_type, "file": r.file_read,
         "os": r.os_detected, "confidence": r.confidence}
        for r in results
    ]
    for lr in results:
        bar = _conf_bar(lr.confidence)
        await pipeline._report_dedup(
            url, "lfi", f"{lr.parameter}:{lr.file_read}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"📂 <b>LFI — Local File Inclusion</b>\n\n"
            f"<b>Target:</b> <code>{url[:100]}</code>\n"
            f"<b>Param:</b>  <code>{lr.parameter}</code>\n"
            f"<b>File:</b>   <code>{lr.file_read}</code>\n"
            f"<b>OS:</b>     {lr.os_detected}\n"
            f"<b>Method:</b> {lr.lfi_type}\n\n"
            f"{bar} {lr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pipeline.reporter:
            try:
                _files_read = len(getattr(lr, "auto_read_files", {}))
                _secrets = len(getattr(lr, "secrets_found", []))
                await pipeline.reporter.report_lfi(
                    url, lr.parameter, lr.lfi_type,
                    lr.payload_used if hasattr(lr, "payload_used") else "",
                    files_read=_files_read, secrets_found=_secrets,
                    evidence=lr.evidence if hasattr(lr, "evidence") else "",
                    confidence=lr.confidence,
                )
            except Exception:
                pass


async def _handle_ssrf(pipeline, url, results, result_dict):
    result_dict["ssrf"] = [
        {"param": r.parameter, "type": r.ssrf_type, "target": r.target_reached,
         "confidence": r.confidence, "severity": r.severity}
        for r in results
    ]
    for sr in results:
        bar = _conf_bar(sr.confidence)
        await pipeline._report_dedup(
            url, "ssrf", f"{sr.parameter}:{sr.ssrf_type}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🌐 <b>SSRF — Server-Side Request Forgery</b>\n\n"
            f"<b>Target:</b> <code>{url[:100]}</code>\n"
            f"<b>Param:</b>  <code>{sr.parameter}</code>\n"
            f"<b>Type:</b>   {sr.ssrf_type}\n"
            f"<b>Reached:</b> <code>{sr.target_reached[:80]}</code>\n\n"
            f"{bar} {sr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pipeline.reporter:
            try:
                await pipeline.reporter.report_ssrf(
                    url=url, param=sr.parameter,
                    ssrf_type=sr.ssrf_type,
                    payload=sr.payload_used,
                    evidence=sr.evidence,
                    cloud_provider=sr.cloud_provider,
                    target_reached=sr.target_reached,
                    confidence=sr.confidence,
                )
            except Exception:
                pass


async def _handle_cors(pipeline, url, results, result_dict):
    result_dict["cors"] = [
        {"origin": r.payload_origin, "type": r.cors_type,
         "credentials": r.acac_header, "severity": r.severity}
        for r in results
    ]
    for cr in results:
        _cred_tag = "🔴 Credentials: Yes" if cr.acac_header and cr.acac_header.lower() == "true" else "🟢 Credentials: No"
        await pipeline._report_dedup(
            url, "cors", f"{cr.payload_origin}:{cr.cors_type}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🔀 <b>CORS Misconfiguration</b>\n\n"
            f"<b>Target:</b>  <code>{url[:100]}</code>\n"
            f"<b>Origin:</b>  <code>{cr.payload_origin}</code>\n"
            f"<b>Type:</b> {cr.cors_type}\n"
            f"{_cred_tag}\n"
            f"<b>Severity:</b> {cr.severity}\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pipeline.reporter:
            try:
                await pipeline.reporter.report_cors(
                    url=url, cors_type=cr.cors_type,
                    poc_html=bool(cr.poc_html),
                    sensitive_endpoint=getattr(cr, 'sensitive_endpoint', ''),
                    severity=cr.severity,
                    confidence=cr.confidence if hasattr(cr, 'confidence') else 0.0,
                    details=f"Origin: {cr.payload_origin}, ACAC: {cr.acac_header}",
                )
            except Exception:
                pass


async def _handle_redirect(pipeline, url, results, result_dict):
    result_dict["redirect"] = [
        {"param": r.parameter, "payload": r.payload_used,
         "redirect_url": r.final_url, "confidence": r.confidence}
        for r in results
    ]
    for rr in results:
        bar = _conf_bar(rr.confidence)
        await pipeline._report_dedup(
            url, "redirect", f"{rr.parameter}:{rr.final_url[:50]}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"↪️ <b>Open Redirect</b>\n\n"
            f"<b>Target:</b>   <code>{url[:100]}</code>\n"
            f"<b>Param:</b>    <code>{rr.parameter}</code>\n"
            f"<b>Redirect:</b> <code>{rr.final_url[:80]}</code>\n\n"
            f"{bar} {rr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pipeline.reporter:
            try:
                await pipeline.reporter.report_redirect(
                    url=url, redirect_type=rr.redirect_type,
                    ssrf_confirmed=rr.ssrf_confirmed,
                    token_theft=rr.token_theft,
                    confidence=rr.confidence,
                    details=f"Param: {rr.parameter}, Redirect: {rr.final_url[:120]}",
                )
            except Exception:
                pass


async def _handle_crlf(pipeline, url, results, result_dict):
    result_dict["crlf"] = [
        {"param": r.parameter, "payload": r.payload_used,
         "header_injected": r.injected_header, "confidence": r.confidence}
        for r in results
    ]
    for cr in results:
        bar = _conf_bar(cr.confidence)
        await pipeline._report_dedup(
            url, "crlf", f"{cr.parameter}:{cr.injected_header}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"💉 <b>CRLF Injection</b>\n\n"
            f"<b>Target:</b>  <code>{url[:100]}</code>\n"
            f"<b>Param:</b>   <code>{cr.parameter}</code>\n"
            f"<b>Header:</b>  <code>{cr.injected_header}</code>\n\n"
            f"{bar} {cr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pipeline.reporter:
            try:
                await pipeline.reporter.report_crlf(
                    url=url, crlf_type=cr.crlf_type,
                    xss_confirmed=cr.xss_confirmed,
                    session_fixation=cr.session_fixation,
                    cache_poisoned=cr.cache_poisoned,
                    severity=cr.severity,
                    confidence=cr.confidence,
                    details=f"Param: {cr.parameter}, Header: {cr.injected_header}",
                )
            except Exception:
                pass


async def _handle_xxe(pipeline, url, results, result_dict):
    result_dict["xxe"] = [
        {"technique": r.technique, "injection_point": r.injection_point,
         "data_exfiltrated": bool(r.exfiltrated),
         "confidence": r.confidence}
        for r in results
    ]
    for xr in results:
        bar = _conf_bar(xr.confidence)
        _data_line = (
            f"\n<b>Data:</b>      <code>{xr.exfiltrated[:60]}</code>"
            if xr.exfiltrated else ""
        )
        await pipeline._report_dedup(
            url, "xxe", xr.technique,
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"📄 <b>XXE — XML External Entity</b>\n\n"
            f"<b>Target:</b>    <code>{url[:100]}</code>\n"
            f"<b>Technique:</b> {xr.technique}\n"
            f"<b>Point:</b>     {xr.injection_point}"
            f"{_data_line}\n\n"
            f"{bar} {xr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pipeline.reporter:
            try:
                await pipeline.reporter.report_xxe(
                    url=url, param=xr.injection_point,
                    xxe_type=xr.technique,
                    payload=xr.payload_used,
                    data_extracted=xr.exfiltrated[:200] if xr.exfiltrated else "",
                    confidence=xr.confidence,
                )
            except Exception:
                pass


async def _handle_jwt(pipeline, url, results, result_dict):
    result_dict["jwt"] = [
        {"technique": r.technique,
         "forged": r.forged_token is not None, "confidence": r.confidence,
         "severity": r.severity}
        for r in results
    ]
    for jr in results:
        bar = _conf_bar(jr.confidence)
        _forge_line = (
            f"\n<b>Forged:</b>    <code>{jr.forged_token[:40]}…</code>"
            if jr.forged_token else ""
        )
        await pipeline._report_dedup(
            url, "jwt", jr.technique,
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🔑 <b>JWT Vulnerability</b>\n\n"
            f"<b>Target:</b>    <code>{url[:100]}</code>\n"
            f"<b>Technique:</b> {jr.technique}"
            f"{_forge_line}\n\n"
            f"{bar} {jr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pipeline.reporter:
            try:
                await pipeline.reporter.report_jwt(
                    url=url, technique=jr.technique,
                    forged_verified=jr.forged_verified,
                    admin_escalated=jr.admin_escalated,
                    severity=jr.severity,
                    confidence=jr.confidence,
                    details=jr.details,
                )
            except Exception:
                pass


async def _handle_graphql(pipeline, url, results, result_dict):
    result_dict["graphql"] = [
        {"technique": r.technique, "data_dumped": bool(r.data_dumped),
         "sensitive_types": r.sensitive_types[:10] if r.sensitive_types else [],
         "confidence": r.confidence}
        for r in results
    ]
    for gr in results:
        bar = _conf_bar(gr.confidence)
        sens = ", ".join(gr.sensitive_types[:5]) if gr.sensitive_types else "none"
        await pipeline._report_dedup(
            url, "graphql", gr.technique,
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"\U0001f52e <b>GraphQL Vulnerability</b>\n\n"
            f"<b>Target:</b>    <code>{gr.url[:100]}</code>\n"
            f"<b>Technique:</b> {gr.technique}\n"
            f"<b>Sensitive:</b> {sens}\n"
            f"<b>Details:</b>   {gr.details[:150]}\n\n"
            f"{bar} {gr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if gr.vulnerable and pipeline.reporter:
            try:
                await pipeline.reporter.report_graphql(
                    url=url, vuln_type=gr.technique,
                    data_dumped=bool(gr.data_dumped),
                    severity=gr.severity,
                    confidence=gr.confidence,
                    details=gr.details[:200],
                )
            except Exception:
                pass


async def _handle_deser(pipeline, url, results, result_dict):
    result_dict["deser"] = [
        {"technique": r.technique, "payload_used": r.payload_used,
         "confidence": r.confidence,
         "rce_confirmed": r.rce_confirmed,
         "severity": r.severity}
        for r in results
    ]
    for dr in results:
        bar = _conf_bar(dr.confidence)
        _rce_line = "\n<b>RCE:</b>       ✅ CONFIRMED" if dr.rce_confirmed else ""
        _out_line = (
            f"\n<b>Output:</b>    <code>{dr.rce_output[:80]}</code>"
            if dr.rce_output else ""
        )
        # v8.4.1: Only Telegram-report deser with RCE confirmed
        # or high confidence — plain YAML unsafe loads on random
        # content sites are noise (0 RCE, floods Telegram 429)
        _is_noteworthy = dr.rce_confirmed or dr.confidence >= 0.80
        if _is_noteworthy:
            await pipeline._report_dedup(
                url, "deser", dr.technique,
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"\U0001f4a3 <b>Deserialization — RCE Risk</b>\n\n"
                f"<b>Target:</b>    <code>{dr.url[:100]}</code>\n"
                f"<b>Technique:</b> {dr.technique}\n"
                f"<b>Payload:</b>   <code>{dr.payload_used[:80]}</code>"
                f"{_rce_line}{_out_line}\n\n"
                f"{bar} {dr.confidence:.0%} confidence\n"
                f"━━━━━━━━━━━━━━━━━━━━",
            )
        else:
            logger.info(
                f"[DESER] {dr.technique} on {url[:80]} — "
                f"{dr.confidence:.0%} conf, no RCE (skipping Telegram)"
            )
        # v7.5: Wire dedicated reporter method (only for noteworthy)
        if _is_noteworthy and pipeline.reporter:
            try:
                await pipeline.reporter.report_deser(
                    url=url, technique=dr.technique,
                    payload=dr.payload_used,
                    rce_confirmed=dr.rce_confirmed,
                    rce_output=dr.rce_output,
                    confidence=dr.confidence,
                    severity=dr.severity,
                )
            except Exception:
                pass


async def _handle_prototype(pipeline, url, results, result_dict):
    result_dict["prototype"] = [
        {"technique": r.technique, "vector": r.vector, "confidence": r.confidence,
         "rce_confirmed": r.rce_confirmed, "privesc_confirmed": r.privesc_confirmed,
         "severity": r.severity}
        for r in results
    ]
    for pr in results:
        bar = _conf_bar(pr.confidence)
        _rce_line = "\n<b>RCE:</b>       ✅ CONFIRMED" if pr.rce_confirmed else ""
        _privesc_line = "\n<b>Privesc:</b>   ✅ CONFIRMED" if pr.privesc_confirmed else ""
        await pipeline._report_dedup(
            url, "prototype", pr.technique,
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"\u2622\ufe0f <b>Prototype Pollution</b>\n\n"
            f"<b>Target:</b>    <code>{pr.url[:100]}</code>\n"
            f"<b>Technique:</b> {pr.technique}\n"
            f"<b>Vector:</b>    {pr.vector}\n"
            f"<b>Severity:</b>  {pr.severity}"
            f"{_rce_line}{_privesc_line}\n\n"
            f"{bar} {pr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )
        if pr.vulnerable and pipeline.reporter:
            try:
                await pipeline.reporter.report_prototype(
                    url=url, technique=pr.technique,
                    vector=pr.vector,
                    rce_confirmed=pr.rce_confirmed,
                    rce_output=pr.rce_output if hasattr(pr, "rce_output") else "",
                    privesc_confirmed=pr.privesc_confirmed,
                    confidence=pr.confidence,
                    severity=pr.severity,
                )
            except Exception:
                pass


async def _handle_smuggling(pipeline, url, results, result_dict):
    result_dict["smuggling"] = [
        {"technique": r.technique, "server_info": r.server_info,
         "confidence": r.confidence,
         "desync_confirmed": r.desync_confirmed,
         "severity": r.severity}
        for r in results
    ]
    for sr in results:
        bar = _conf_bar(sr.confidence)
        _desync_line = "\n<b>Desync:</b>   ✅ CONFIRMED" if sr.desync_confirmed else ""
        # v8.4.1: Only Telegram-report smuggling with confirmed
        # desync or high confidence
        _is_noteworthy = sr.desync_confirmed or sr.confidence >= 0.60
        if _is_noteworthy:
            await pipeline._report_dedup(
                url, "smuggling", sr.technique,
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"\U0001f6a8 <b>HTTP Request Smuggling</b>\n\n"
                f"<b>Target:</b>    <code>{sr.url[:100]}</code>\n"
                f"<b>Technique:</b> {sr.technique}\n"
                f"<b>Server:</b>    {sr.server_info}"
                f"{_desync_line}\n\n"
                f"{bar} {sr.confidence:.0%} confidence\n"
                f"━━━━━━━━━━━━━━━━━━━━",
            )
        if _is_noteworthy and pipeline.reporter:
            try:
                await pipeline.reporter.report_smuggling(
                    url=url, technique=sr.technique,
                    server_info=sr.server_info,
                    desync_confirmed=sr.desync_confirmed,
                    confidence=sr.confidence,
                    evidence=sr.evidence[:200],
                    severity=sr.severity,
                )
            except Exception:
                pass


async def _handle_checkout(pipeline, url, results, result_dict):
    """Checkout is unique — results is a single CheckoutResult, not a list."""
    cr = results  # single object, not a list
    if not cr.is_checkout:
        return
    result_dict["checkout"] = {
        "gateways": cr.gateways,
        "api_keys": cr.api_keys[:5],
        "forms": len(cr.forms),
    }
    gw_str = ", ".join(cr.gateways[:5]) or "unknown"
    keys_str = f"\nAPI Keys: {len(cr.api_keys)}" if cr.api_keys else ""
    await pipeline._report_dedup(
        url, "checkout", gw_str,
        f"\U0001f4b3 <b>Payment Page Found!</b>\nURL: <code>{url}</code>\n"
        f"Gateways: {gw_str}\nForms: {len(cr.forms)}{keys_str}",
    )
    # v10h: Save to payment_sites DB
    try:
        from urllib.parse import urlparse as _up
        _dom = _up(url).netloc or url
        _gw = cr.gateways[0] if cr.gateways else "checkout"
        pipeline.db.save_payment_site(
            domain=_dom, url=url,
            gateway=_gw, method="checkout_analyzer",
            confidence=0.9, has_params=bool("?" in url),
        )
    except Exception as _dbe:
        logger.debug(f"checkout save_payment_site: {_dbe}")
    # v10h: Push injectable form actions + checkout sub-URLs into
    # priority queue for immediate SQLi
    _injectable = []
    for _form in cr.forms:
        _act = _form.get("action", "")
        if _act and ("?" in _act or "=" in _act):
            _injectable.append(_act)
    for _cu in getattr(cr, "checkout_urls", []):
        if _cu and ("?" in _cu or "=" in _cu):
            _injectable.append(_cu)
    for _iu in _injectable[:20]:
        try:
            pipeline._priority_queue.put_nowait({
                "url": _iu,
                "source": "checkout_sqli",
                "priority": 90,
            })
        except Exception:
            pass
    if _injectable:
        logger.info(
            f"💉 Queued {len(_injectable)} checkout "
            f"form URLs for SQLi from {url[:60]}"
        )


async def _handle_cmdi(pipeline, url, results, result_dict):
    result_dict["cmdi"] = [
        {"param": r.parameter, "technique": r.technique,
         "os": r.os_detected, "confidence": r.confidence,
         "severity": r.severity}
        for r in results
    ]
    for cr in results:
        bar = _conf_bar(cr.confidence)
        await pipeline._report_dedup(
            url, "cmdi", f"{cr.parameter}:{cr.technique}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"💣 <b>Command Injection</b>\n\n"
            f"<b>Target:</b>    <code>{url[:100]}</code>\n"
            f"<b>Param:</b>     <code>{cr.parameter}</code>\n"
            f"<b>Technique:</b> {cr.technique}\n"
            f"<b>OS:</b>        {cr.os_detected}\n\n"
            f"{bar} {cr.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )


async def _handle_upload(pipeline, url, results, result_dict):
    result_dict["upload"] = [
        {"endpoint": r.upload_url, "technique": r.technique,
         "upload_type": r.upload_type, "severity": r.severity}
        for r in results
    ]
    for ur in results:
        await pipeline._report_dedup(
            url, "upload", f"{ur.upload_url}:{ur.technique}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"📤 <b>File Upload Vulnerability</b>\n\n"
            f"<b>Target:</b>    <code>{url[:100]}</code>\n"
            f"<b>Endpoint:</b>  <code>{ur.upload_url[:100]}</code>\n"
            f"<b>Technique:</b> {ur.technique}\n"
            f"<b>Type:</b>      {ur.upload_type}\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )


async def _handle_idor(pipeline, url, results, result_dict):
    result_dict["idor"] = [
        {"param": r.parameter, "original_id": r.original_id,
         "test_id": r.tested_id, "data_type": r.data_type,
         "confidence": r.confidence, "severity": r.severity}
        for r in results
    ]
    for ir in results:
        bar = _conf_bar(ir.confidence)
        await pipeline._report_dedup(
            url, "idor", f"{ir.parameter}:{ir.original_id}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"🔓 <b>IDOR — Insecure Direct Object Ref</b>\n\n"
            f"<b>Target:</b>  <code>{url[:100]}</code>\n"
            f"<b>Param:</b>   <code>{ir.parameter}</code>\n"
            f"<b>ID:</b>      {ir.original_id} → {ir.tested_id}\n"
            f"<b>Data:</b>    {ir.data_type}\n\n"
            f"{bar} {ir.confidence:.0%} confidence\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )


async def _handle_cloud_misconfig(pipeline, url, results, result_dict):
    result_dict["cloud_misconfig"] = [
        {"service": r.service, "issue": r.issue,
         "evidence": r.evidence[:200], "severity": r.severity}
        for r in results
    ]
    for clr in results:
        await pipeline._report_dedup(
            url, "cloud", f"{clr.service}:{clr.issue}",
            f"━━━━━━━━━━━━━━━━━━━━\n"
            f"☁️ <b>Cloud Misconfiguration</b>\n\n"
            f"<b>Target:</b>  <code>{url[:100]}</code>\n"
            f"<b>Service:</b> {clr.service}\n"
            f"<b>Issue:</b>   {clr.issue}\n"
            f"<b>Detail:</b>  {clr.evidence[:150]}\n"
            f"━━━━━━━━━━━━━━━━━━━━",
        )


# ────────────────────────────────────────────────────────────────────
# Register all 19 scanners
# ────────────────────────────────────────────────────────────────────

register_scanner(ScannerSpec(
    name="XSS",
    scanner_attr="xss_scanner",
    result_key="xss",
    error_label="XSS scan error",
    require_guards=Guard.NOT_STATIC | Guard.HAS_PARAMS,
    result_handler=_handle_xss,
))

register_scanner(ScannerSpec(
    name="SSTI",
    scanner_attr="ssti_scanner",
    result_key="ssti",
    error_label="SSTI scan error",
    require_guards=Guard.NOT_STATIC | Guard.HAS_PARAMS,
    result_handler=_handle_ssti,
))

register_scanner(ScannerSpec(
    name="NoSQL",
    scanner_attr="nosql_scanner",
    result_key="nosql",
    error_label="NoSQL scan error",
    require_guards=Guard.NONE,
    result_handler=_handle_nosql,
))

register_scanner(ScannerSpec(
    name="LFI",
    scanner_attr="lfi_scanner",
    result_key="lfi",
    error_label="LFI scan error",
    require_guards=Guard.NOT_STATIC | Guard.HAS_PARAMS,
    result_handler=_handle_lfi,
))

register_scanner(ScannerSpec(
    name="SSRF",
    scanner_attr="ssrf_scanner",
    result_key="ssrf",
    error_label="SSRF scan error",
    require_guards=Guard.NOT_STATIC | Guard.HAS_PARAMS,
    result_handler=_handle_ssrf,
))

register_scanner(ScannerSpec(
    name="CORS",
    scanner_attr="cors_scanner",
    result_key="cors",
    error_label="CORS scan error",
    require_guards=Guard.NONE,
    result_handler=_handle_cors,
))

register_scanner(ScannerSpec(
    name="Open Redirect",
    scanner_attr="redirect_scanner",
    result_key="redirects",
    error_label="Redirect scan error",
    require_guards=Guard.NOT_STATIC | Guard.HAS_PARAMS,
    result_handler=_handle_redirect,
))

register_scanner(ScannerSpec(
    name="CRLF",
    scanner_attr="crlf_scanner",
    result_key="crlf",
    error_label="CRLF scan error",
    require_guards=Guard.NOT_STATIC | Guard.HAS_PARAMS,
    result_handler=_handle_crlf,
))

register_scanner(ScannerSpec(
    name="XXE",
    scanner_attr="xxe_scanner",
    result_key="xxe",
    error_label="XXE scan error",
    require_guards=Guard.NONE,
    pass_waf_name=True,
    result_handler=_handle_xxe,
))

register_scanner(ScannerSpec(
    name="JWT",
    scanner_attr="jwt_scanner",
    result_key="jwt",
    error_label="JWT scan error",
    require_guards=Guard.NONE,
    result_handler=_handle_jwt,
))

register_scanner(ScannerSpec(
    name="GraphQL",
    scanner_attr="graphql_scanner",
    result_key="graphql",
    error_label="GraphQL scan error",
    require_guards=Guard.IS_API,
    result_handler=_handle_graphql,
))

register_scanner(ScannerSpec(
    name="Deserialization",
    scanner_attr="deser_scanner",
    result_key="deser",
    error_label="Deser scan error",
    require_guards=Guard.NONE,
    result_handler=_handle_deser,
))

register_scanner(ScannerSpec(
    name="Prototype Pollution",
    scanner_attr="prototype_scanner",
    result_key="prototype",
    error_label="Prototype scan error",
    require_guards=Guard.NOT_STATIC,
    result_handler=_handle_prototype,
))

register_scanner(ScannerSpec(
    name="HTTP Smuggling",
    scanner_attr="smuggling_scanner",
    result_key="smuggling",
    error_label="Smuggling scan error",
    require_guards=Guard.NOT_STATIC,
    result_handler=_handle_smuggling,
))

register_scanner(ScannerSpec(
    name="Checkout",
    scanner_attr="checkout_analyzer",
    result_key="checkout",
    error_label="Checkout analysis error",
    require_guards=Guard.NONE,
    scan_method="analyze",
    pass_waf_name=False,
    result_handler=_handle_checkout,
))

register_scanner(ScannerSpec(
    name="CMDi",
    scanner_attr="cmdi_scanner",
    result_key="cmdi",
    error_label="CMDi scan error",
    require_guards=Guard.NOT_STATIC | Guard.HAS_PARAMS,
    pass_waf_name=False,
    stats_attr="cmdi_found",
    result_handler=_handle_cmdi,
))

register_scanner(ScannerSpec(
    name="File Upload",
    scanner_attr="upload_scanner",
    result_key="upload",
    error_label="Upload scan error",
    require_guards=Guard.NOT_STATIC,
    pass_waf_name=False,
    stats_attr="upload_found",
    result_handler=_handle_upload,
))

register_scanner(ScannerSpec(
    name="IDOR",
    scanner_attr="idor_scanner",
    result_key="idor",
    error_label="IDOR scan error",
    require_guards=Guard.NOT_STATIC | Guard.HAS_PARAMS,
    pass_waf_name=False,
    stats_attr="idor_found",
    result_handler=_handle_idor,
))

register_scanner(ScannerSpec(
    name="Cloud Misconfig",
    scanner_attr="cloud_misconfig_scanner",
    result_key="cloud_misconfig",
    error_label="Cloud misconfig scan error",
    require_guards=Guard.NONE,
    pass_waf_name=False,
    stats_attr="cloud_misconfig_found",
    result_handler=_handle_cloud_misconfig,
))


# ────────────────────────────────────────────────────────────────────
# Runner
# ────────────────────────────────────────────────────────────────────

async def run_registered_scanners(
    pipeline,
    url: str,
    session: "ClientSession",
    result: Dict[str, Any],
    waf_name: str,
    guards: Dict[str, bool],
    timeout: float = 60.0,
) -> None:
    """Run all registered scanners in parallel with guard gating and timeout.

    Parameters
    ----------
    pipeline : MadyDorkerPipeline
        The pipeline instance (provides scanner attrs, reporter, db, etc.)
    url : str
        Target URL being scanned.
    session : ClientSession
        Active aiohttp session.
    result : dict
        Mutable result dict to populate with findings.
    waf_name : str
        Detected WAF name (may be empty).
    guards : dict
        Pre-computed guard values::
            {
                "is_static_ext": bool,
                "has_query_params": bool,
                "is_api_path": bool,
                "is_xml_path": bool,
            }
    timeout : float
        Hard timeout for the parallel gather block.
    """

    async def _run_one(spec: ScannerSpec) -> None:
        # 1. Null check — scanner not initialised?
        scanner = getattr(pipeline, spec.scanner_attr, None)
        if scanner is None:
            return

        # 2. Guard gating
        if Guard.NOT_STATIC in spec.require_guards and guards.get("is_static_ext"):
            return
        if Guard.HAS_PARAMS in spec.require_guards and not guards.get("has_query_params"):
            return
        if Guard.IS_API in spec.require_guards and not guards.get("is_api_path"):
            return
        if Guard.IS_XML in spec.require_guards and not guards.get("is_xml_path"):
            return

        try:
            # 3. Invoke scan
            scan_fn = getattr(scanner, spec.scan_method)
            kwargs: Dict[str, Any] = {}
            if spec.pass_waf_name:
                kwargs["waf_name"] = waf_name

            scan_results = await scan_fn(url, session, **kwargs)

            if scan_results and spec.result_handler:
                # 4. Increment reporter stats if applicable
                if spec.stats_attr:
                    reporter = getattr(pipeline, "reporter", None)
                    if reporter:
                        stats = getattr(reporter, "stats", None)
                        if stats and hasattr(stats, spec.stats_attr):
                            count = (
                                len(scan_results)
                                if isinstance(scan_results, (list, tuple))
                                else 1
                            )
                            setattr(
                                stats,
                                spec.stats_attr,
                                getattr(stats, spec.stats_attr) + count,
                            )

                # 5. Delegate to per-scanner result handler
                await spec.result_handler(pipeline, url, scan_results, result)

        except Exception as e:
            de = wrap_exception(e, url=url, stage=spec.error_label)
            cat = categorize_exception(de)
            logger.debug(f"{spec.error_label} [{cat}]: {e}")

    tasks = [_run_one(spec) for spec in SCANNER_REGISTRY]
    try:
        await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        logger.warning(
            f"[Gather] Parallel scanners timed out after {timeout}s for {url[:60]}"
        )
        if hasattr(pipeline, "_track_error"):
            pipeline._track_error(
                "timeout", f"Scanner gather timed out ({timeout}s)", url
            )
