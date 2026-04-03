"""
Smart Output Handler - Intelligent result formatting for Telegram

Handles:
- Message size limits (4096 char per Telegram message)
- Auto-export to CSV/JSON when output exceeds limits
- Compression and condensing strategies
- Template-based formatting for different finding types
- Pagination for large result sets
"""

import json
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from loguru import logger
import csv


@dataclass
class FormattedResult:
    """Formatted output result."""
    
    messages: List[str]  # Telegram messages (each ≤ 4096 chars)
    exports: List[str]  # Export file paths
    summary: str
    metadata: Dict[str, Any]
    
    def __repr__(self):
        return (
            f"FormattedResult(messages={len(self.messages)}, "
            f"exports={len(self.exports)}, chars={sum(len(m) for m in self.messages)})"
        )


class SmartOutputHandler:
    """Intelligent output formatting and export."""
    
    TELEGRAM_LIMIT = 4096
    COMPRESSION_THRESHOLD = 2000  # Start condensing at this char count
    
    def __init__(self, export_dir: str = "exports"):
        """
        Initialize output handler.
        
        Args:
            export_dir: Directory for export files
        """
        self.export_dir = Path(export_dir)
        self.export_dir.mkdir(exist_ok=True)
        
        logger.info(f"[SmartOutputHandler] Initialized (export_dir={export_dir})")
    
    def format_findings(
        self,
        findings: List[Dict[str, Any]],
        finding_type: str,
        source: str = "scanner",
        auto_export: bool = True,
    ) -> FormattedResult:
        """
        Format findings for output.
        
        Args:
            findings: List of finding dictionaries
            finding_type: Type of finding (sqli, xss, payment, etc.)
            source: Source scanner name
            auto_export: Auto-export if exceeds size
        
        Returns:
            FormattedResult with formatted messages and exports
        """
        if not findings:
            return FormattedResult(
                messages=["No findings"],
                exports=[],
                summary="0 findings",
                metadata={"type": finding_type, "count": 0},
            )
        
        logger.info(
            f"[SmartOutputHandler] Formatting {len(findings)} {finding_type} findings"
        )
        
        # Format findings by type
        if finding_type == "sqli":
            return self._format_sqli_findings(findings, source, auto_export)
        elif finding_type == "xss":
            return self._format_xss_findings(findings, source, auto_export)
        elif finding_type == "payment":
            return self._format_payment_findings(findings, source, auto_export)
        elif finding_type == "url":
            return self._format_url_findings(findings, source, auto_export)
        else:
            return self._format_generic_findings(findings, finding_type, source, auto_export)
    
    def _format_sqli_findings(
        self, 
        findings: List[Dict], 
        source: str,
        auto_export: bool,
    ) -> FormattedResult:
        """Format SQL injection findings."""
        messages = []
        export_paths = []
        
        # Group by database type
        by_db = {}
        for f in findings:
            db_type = f.get("db_type", "unknown")
            if db_type not in by_db:
                by_db[db_type] = []
            by_db[db_type].append(f)
        
        # Build messages
        msg = f"🚨 SQL Injection Findings ({len(findings)} total)\n\n"
        
        for db_type, items in by_db.items():
            msg += f"📊 {db_type.upper()}: {len(items)} vulns\n"
            
            # Top 3 per DB type
            for item in items[:3]:
                url = item.get("url", "N/A")[:60]
                param = item.get("parameter", "?")
                msg += f"  • {url} ({param})\n"
            
            if len(items) > 3:
                msg += f"  ... and {len(items) - 3} more\n"
            
            msg += "\n"
        
        # Check size
        if len(msg) > self.TELEGRAM_LIMIT:
            # Export instead
            if auto_export:
                export_path = self._export_sqli_csv(findings)
                export_paths.append(export_path)
                
                msg = (
                    f"🚨 SQL Injection Findings: {len(findings)} vulns\n\n"
                    f"Output too large for Telegram ({len(msg)} chars)\n"
                    f"Exported to CSV (see file)"
                )
            else:
                # Condense
                msg = self._condense_message(msg, self.TELEGRAM_LIMIT)
        
        messages.append(msg)
        
        return FormattedResult(
            messages=messages,
            exports=export_paths,
            summary=f"{len(findings)} SQL injection vulnerabilities",
            metadata={"type": "sqli", "count": len(findings), "by_db": {k: len(v) for k, v in by_db.items()}},
        )
    
    def _format_xss_findings(
        self,
        findings: List[Dict],
        source: str,
        auto_export: bool,
    ) -> FormattedResult:
        """Format XSS findings."""
        messages = []
        export_paths = []
        
        # Group by injection point
        by_point = {}
        for f in findings:
            point = f.get("injection_point", "unknown")
            if point not in by_point:
                by_point[point] = []
            by_point[point].append(f)
        
        # Build messages
        msg = f"🔴 XSS Vulnerabilities ({len(findings)} total)\n\n"
        
        for point, items in by_point.items():
            msg += f"📍 {point}: {len(items)} findings\n"
            
            for item in items[:2]:
                url = item.get("url", "N/A")[:50]
                msg += f"  • {url}\n"
            
            if len(items) > 2:
                msg += f"  +{len(items) - 2} more\n"
            
            msg += "\n"
        
        if len(msg) > self.TELEGRAM_LIMIT and auto_export:
            export_path = self._export_xss_json(findings)
            export_paths.append(export_path)
            
            msg = (
                f"🔴 XSS Vulnerabilities: {len(findings)} found\n\n"
                f"Details exported to JSON (see file)"
            )
        
        messages.append(msg)
        
        return FormattedResult(
            messages=messages,
            exports=export_paths,
            summary=f"{len(findings)} XSS vulnerabilities",
            metadata={"type": "xss", "count": len(findings)},
        )
    
    def _format_payment_findings(
        self,
        findings: List[Dict],
        source: str,
        auto_export: bool,
    ) -> FormattedResult:
        """Format payment gateway findings."""
        messages = []
        export_paths = []
        
        # Group by gateway
        by_gateway = {}
        for f in findings:
            gateway = f.get("gateway", "unknown")
            if gateway not in by_gateway:
                by_gateway[gateway] = []
            by_gateway[gateway].append(f)
        
        msg = f"💳 Payment Gateways Found ({len(findings)} total)\n\n"
        
        for gateway, items in by_gateway.items():
            msg += f"🏦 {gateway}\n"
            msg += f"   Instances: {len(items)}\n"
            
            # Show sample URLs
            for item in items[:1]:
                url = item.get("url", "N/A")[:60]
                msg += f"   • {url}\n"
            
            # Show keys if found
            keys = [item.get("key") for item in items if item.get("key")]
            if keys:
                msg += f"   Keys: {len(keys)} found\n"
            
            msg += "\n"
        
        if len(msg) > self.TELEGRAM_LIMIT and auto_export:
            export_path = self._export_payment_csv(findings)
            export_paths.append(export_path)
            
            msg = (
                f"💳 Payment Gateways: {len(findings)} found\n\n"
                f"Gateways: {', '.join(by_gateway.keys())}\n"
                f"Full details exported (see file)"
            )
        
        messages.append(msg)
        
        return FormattedResult(
            messages=messages,
            exports=export_paths,
            summary=f"{len(findings)} payment gateways detected",
            metadata={"type": "payment", "count": len(findings), "gateways": list(by_gateway.keys())},
        )
    
    def _format_url_findings(
        self,
        findings: List[Dict],
        source: str,
        auto_export: bool,
    ) -> FormattedResult:
        """Format URL findings."""
        messages = []
        export_paths = []
        
        msg = f"🔗 URLs Found ({len(findings)} total)\n\n"
        
        # Add URLs (truncated)
        for i, finding in enumerate(findings[:10]):
            url = finding.get("url", "N/A")
            msg += f"{i+1}. {url}\n"
        
        if len(findings) > 10:
            msg += f"\n... and {len(findings) - 10} more URLs\n"
        
        if len(msg) > self.TELEGRAM_LIMIT or len(findings) > 20:
            if auto_export:
                export_path = self._export_urls_txt(findings)
                export_paths.append(export_path)
                
                msg = (
                    f"🔗 URLs Found: {len(findings)} total\n\n"
                    f"All URLs exported to text file"
                )
        
        messages.append(msg)
        
        return FormattedResult(
            messages=messages,
            exports=export_paths,
            summary=f"{len(findings)} URLs",
            metadata={"type": "url", "count": len(findings)},
        )
    
    def _format_generic_findings(
        self,
        findings: List[Dict],
        finding_type: str,
        source: str,
        auto_export: bool,
    ) -> FormattedResult:
        """Format generic findings."""
        messages = []
        export_paths = []
        
        msg = f"📋 {finding_type.upper()} Findings ({len(findings)} total)\n\n"
        
        for i, finding in enumerate(findings[:5]):
            msg += f"{i+1}. {str(finding)[:100]}\n"
        
        if len(findings) > 5:
            msg += f"\n... and {len(findings) - 5} more\n"
        
        if len(msg) > self.TELEGRAM_LIMIT and auto_export:
            export_path = self._export_json(findings, finding_type)
            export_paths.append(export_path)
            
            msg = (
                f"📋 {finding_type.upper()}: {len(findings)} findings\n\n"
                f"Full details exported to JSON"
            )
        
        messages.append(msg)
        
        return FormattedResult(
            messages=messages,
            exports=export_paths,
            summary=f"{len(findings)} {finding_type}",
            metadata={"type": finding_type, "count": len(findings)},
        )
    
    def _condense_message(self, msg: str, limit: int) -> str:
        """Condense message to fit limit."""
        if len(msg) <= limit:
            return msg
        
        # Remove details, keep summary
        lines = msg.split("\n")
        result = []
        char_count = 0
        
        for line in lines:
            if char_count + len(line) + 1 <= limit - 50:  # Leave 50 chars for ending
                result.append(line)
                char_count += len(line) + 1
            else:
                break
        
        result.append("\n[Output condensed to fit Telegram limit]")
        
        return "\n".join(result)
    
    def _export_sqli_csv(self, findings: List[Dict]) -> str:
        """Export SQLi findings to CSV."""
        filename = self.export_dir / f"sqli_findings_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        
        try:
            with open(filename, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(
                    f, 
                    fieldnames=["url", "parameter", "payload", "db_type", "technique", "timestamp"]
                )
                writer.writeheader()
                
                for finding in findings:
                    writer.writerow({
                        "url": finding.get("url", ""),
                        "parameter": finding.get("parameter", ""),
                        "payload": finding.get("payload", ""),
                        "db_type": finding.get("db_type", ""),
                        "technique": finding.get("technique", ""),
                        "timestamp": datetime.now().isoformat(),
                    })
            
            logger.info(f"[SmartOutputHandler] Exported SQLi: {filename}")
            return str(filename)
        
        except Exception as e:
            logger.error(f"[SmartOutputHandler] Export failed: {e}")
            return ""
    
    def _export_xss_json(self, findings: List[Dict]) -> str:
        """Export XSS findings to JSON."""
        filename = self.export_dir / f"xss_findings_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        try:
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(findings, f, indent=2)
            
            logger.info(f"[SmartOutputHandler] Exported XSS: {filename}")
            return str(filename)
        
        except Exception as e:
            logger.error(f"[SmartOutputHandler] Export failed: {e}")
            return ""
    
    def _export_payment_csv(self, findings: List[Dict]) -> str:
        """Export payment findings to CSV."""
        filename = self.export_dir / f"payments_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        
        try:
            with open(filename, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(
                    f,
                    fieldnames=["url", "gateway", "key", "keys_count", "timestamp"]
                )
                writer.writeheader()
                
                for finding in findings:
                    writer.writerow({
                        "url": finding.get("url", ""),
                        "gateway": finding.get("gateway", ""),
                        "key": finding.get("key", ""),
                        "keys_count": len(finding.get("keys", [])),
                        "timestamp": datetime.now().isoformat(),
                    })
            
            logger.info(f"[SmartOutputHandler] Exported payments: {filename}")
            return str(filename)
        
        except Exception as e:
            logger.error(f"[SmartOutputHandler] Export failed: {e}")
            return ""
    
    def _export_urls_txt(self, findings: List[Dict]) -> str:
        """Export URLs to text file."""
        filename = self.export_dir / f"urls_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        
        try:
            with open(filename, "w", encoding="utf-8") as f:
                for finding in findings:
                    url = finding.get("url", "")
                    if url:
                        f.write(url + "\n")
            
            logger.info(f"[SmartOutputHandler] Exported URLs: {filename}")
            return str(filename)
        
        except Exception as e:
            logger.error(f"[SmartOutputHandler] Export failed: {e}")
            return ""
    
    def _export_json(self, findings: List[Dict], finding_type: str) -> str:
        """Export findings to JSON."""
        filename = self.export_dir / f"{finding_type}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        try:
            with open(filename, "w", encoding="utf-8") as f:
                json.dump({
                    "type": finding_type,
                    "count": len(findings),
                    "timestamp": datetime.now().isoformat(),
                    "findings": findings,
                }, f, indent=2)
            
            logger.info(f"[SmartOutputHandler] Exported {finding_type}: {filename}")
            return str(filename)
        
        except Exception as e:
            logger.error(f"[SmartOutputHandler] Export failed: {e}")
            return ""


# Example usage
if __name__ == "__main__":
    handler = SmartOutputHandler(export_dir="exports")
    
    # Sample findings
    findings = [
        {"url": "http://example.com/search?q=test", "parameter": "q", "payload": "' OR '1'='1", "db_type": "MySQL", "technique": "union"},
        {"url": "http://example.com/user?id=1", "parameter": "id", "payload": "1 AND 1=1", "db_type": "PostgreSQL", "technique": "time-based"},
    ]
    
    result = handler.format_findings(findings, "sqli")
    
    print(f"✓ {result}")
    print(f"\nMessages ({len(result.messages)}):")
    for i, msg in enumerate(result.messages):
        print(f"  {i+1}. ({len(msg)} chars)")
    
    print(f"\nExports ({len(result.exports)}):")
    for export in result.exports:
        print(f"  • {export}")
