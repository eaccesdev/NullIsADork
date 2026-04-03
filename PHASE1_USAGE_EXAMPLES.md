"""
Phase 1 — Quick Reference: Command Handler Template

Use this template to add Phase 1 features to Telegram command handlers.


EXAMPLE 1: Authorize User (RBAC)
================================

    async def cmd_deepscan(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        user_id = update.effective_user.id
        
        # Check authorization
        if self.pipeline.phase1_bridge:
            authorized = await self.pipeline.phase1_bridge.check_user_authorized(
                user_id=user_id,
                required_role="OPERATOR",
                chat_id=str(update.effective_chat.id),
            )
            if not authorized:
                await update.message.reply_text("❌ Not authorized for this command")
                return
        
        # Proceed with command
        await update.message.reply_text("🔍 Starting deep scan...")
        ...


EXAMPLE 2: Fetch Page with JS Rendering
==========================================

    async def _process_url_with_rendering(self, url: str):
        # Try Playwright first
        if self.pipeline.phase1_bridge and self.pipeline.phase1_status["components"]["playwright_browser"]:
            try:
                content = await self.pipeline.phase1_bridge.fetch_page_cached(url)
                if content:
                    logger.info(f"✓ Rendered {url} ({content['status']} {content['forms']} forms)")
                    return {
                        "html": content["html"],
                        "forms": content["forms"],
                        "cloudflare": content["cloudflare_detected"],
                    }
            except Exception as e:
                logger.debug(f"Playwright failed for {url}: {e}")
        
        # Fallback to regular HTTP fetch
        return await self._fetch_with_http(url)


EXAMPLE 3: Queue Scan Task
============================

    async def _scan_url_async(self, url: str, scan_type: str = "full"):
        # Queue in async task manager
        if self.pipeline.phase1_bridge and self.pipeline.phase1_status["components"]["async_queue"]:
            task_id = await self.pipeline.phase1_bridge.submit_async_task(
                name=f"{scan_type}:{url}",
                func=self._do_scan,
                args=(url, scan_type),
                priority="HIGH" if "sqli" in scan_type else "NORMAL",
                timeout=120.0,
            )
            logger.info(f"Task queued: {task_id} for {url}")
            return task_id
        else:
            # Fallback: scan synchronously
            return await self._do_scan(url, scan_type)


EXAMPLE 4: Search with Dorks
==============================

    async def cmd_dork_search(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not context.args:
            await update.message.reply_text("Usage: /dork_google <dork>")
            return
        
        dork = " ".join(context.args)
        await update.message.reply_text(f"🔍 Searching: {dork}")
        
        # Search with Google scraper
        if self.pipeline.phase1_bridge and self.pipeline.phase1_status["components"]["google_search"]:
            try:
                urls = await self.pipeline.phase1_bridge.search_google_dork(dork)
                await update.message.reply_text(f"Found {len(urls)} results:\n" + "\n".join(urls[:10]))
                
                # Queue them for scanning
                for url in urls[:5]:
                    await self._scan_url_async(url, "full")
                
                await update.message.reply_text(f"Queued {min(5, len(urls))} URLs for scanning")
            except Exception as e:
                await update.message.reply_text(f"❌ Search error: {e}")
        else:
            await update.message.reply_text("❌ Google Search not available")


EXAMPLE 5: Format & Export Findings
=====================================

    async def _report_findings_with_phase1(self, findings: List[Dict], vuln_type: str):
        if not findings:
            return
        
        # Format with smart handler
        if self.pipeline.phase1_bridge and self.pipeline.phase1_status["components"]["output_handler"]:
            result = self.pipeline.phase1_bridge.format_findings(
                findings=findings,
                finding_type=vuln_type.lower(),  # "sqli", "xss", "payment", "urls"
                title=f"🚨 {vuln_type} on {len(set(f.get('domain', 'unknown') for f in findings))} domains",
            )
            
            # Send messages (auto-split if >4096 chars)
            for msg in result["messages"]:
                try:
                    await self.reporter.send_telegram_message(msg)
                except Exception as e:
                    logger.error(f"Send msg error: {e}")
            
            # Send exported files
            for export in result["exports"]:
                logger.info(f"Exporting: {export['file']} ({export['format']})")
                try:
                    with open(export["file"], "rb") as f:
                        await self.reporter.send_telegram_file(
                            f,
                            filename=f"findings_{export['format']}.{export['extension']}",
                            caption=f"{vuln_type} export ({len(findings)} findings)"
                        )
                except Exception as e:
                    logger.error(f"Send file error: {e}")
        else:
            # Fallback: simple message
            summary = f"Found {len(findings)} {vuln_type} vulnerabilities"
            await self.reporter.send_telegram_message(summary)


EXAMPLE 6: Status Report
==========================

    async def cmd_phase1_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not self.pipeline.phase1_bridge:
            await update.message.reply_text("❌ Phase 1 not initialized")
            return
        
        status = self.pipeline.phase1_bridge.get_status_report()
        
        msg = "📊 **Phase 1 Status**\\n\\n"
        msg += f"Enabled: {'✅' if status['enabled'] else '❌'}\\n"
        msg += f"Healthy: {'✅' if status['healthy'] else '⚠️'}\\n\\n"
        
        msg += "**Components:**\\n"
        for component, ready in status["components"].items():
            emoji = "✅" if ready else "❌"
            msg += f"  {emoji} {component}\\n"
        
        if status["errors"]:
            msg += "\\n**Errors:**\\n"
            for error in status["errors"]:
                msg += f"  - {error}\\n"
        
        await update.message.reply_text(msg, parse_mode="Markdown")


EXAMPLE 7: Full Integration Pattern
====================================

    async def cmd_unleash(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        \"\"\"Full integration: authorize → fetch → queue → format → report\"\"\"
        user_id = update.effective_user.id
        
        # 1. Authorize
        if not await self.pipeline.phase1_bridge.check_user_authorized(user_id, "OPERATOR"):
            await update.message.reply_text("❌ Unauthorized")
            return
        
        url = " ".join(context.args) if context.args else None
        if not url:
            await update.message.reply_text("Usage: /unleash <url>")
            return
        
        await update.message.reply_text("🚀 Unleashing Phase 1 full power...\\n")
        
        # 2. Fetch with render
        content = await self.pipeline.phase1_bridge.fetch_page_cached(url)
        if not content:
            await update.message.reply_text("❌ Failed to fetch")
            return
        
        # 3. Queue scans
        scans = ["sqli", "xss", "secret"]
        tasks = []
        for scan in scans:
            task_id = await self.pipeline.phase1_bridge.submit_async_task(
                f"{scan}:{url}",
                getattr(self.pipeline, f"{scan}_scanner").scan,
                args=(url, content["html"]),
                priority="HIGH",
                timeout=60.0,
            )
            tasks.append((scan, task_id))
        
        await update.message.reply_text(f"✅ Queued {len(tasks)} scans:\\n" + 
                                       "\\n".join(f"  - {s}: {t}" for s, t in tasks))
        
        # 4. Wait for results (optional - could also check later)
        # for scan_type, task_id in tasks:
        #     result = await self.pipeline.phase1_bridge.wait_for_task(task_id)
        #     findings = result.get("findings", [])
        #     if findings:
        #         await self._report_findings_with_phase1(findings, scan_type)


PATTERNS AND BEST PRACTICES
============================

Pattern 1: Graceful Degradation
--------------------------------
    
    # Always check phase1_status before using components
    if (self.pipeline.phase1_bridge and 
        self.pipeline.phase1_status["components"]["playwright_browser"]):
        # Use Playwright
        content = await self.pipeline.phase1_bridge.fetch_page_cached(url)
    else:
        # Fallback
        content = await self._fetch_with_http(url)


Pattern 2: Error Handling
--------------------------
    
    try:
        content = await self.pipeline.phase1_bridge.fetch_page_cached(url)
        if not content:
            logger.warning(f"Null response for {url}")
            # Handle null gracefully
        return content
    except Exception as e:
        logger.error(f"Phase 1 error for {url}: {e}")
        # Fallback logic
        return None


Pattern 3: Resource Management
-------------------------------
    
    # Phase 1 auto-cleans up its tasks
    # But you can also explicitly wait and cleanup:
    task_id = await self.pipeline.phase1_bridge.submit_async_task(...)
    
    # Wait for completion (optional)
    try:
        result = await self.pipeline.phase1_bridge.wait_for_task(
            task_id, 
            timeout=30.0
        )
    except asyncio.TimeoutError:
        logger.warning(f"Task {task_id} timed out")


Pattern 4: Batching Async Tasks
--------------------------------
    
    # Queue multiple tasks efficiently
    task_ids = []
    for url in urls:
        task_id = await self.pipeline.phase1_bridge.submit_async_task(
            f"scan:{url}",
            self._scan_url,
            args=(url,),
            priority="NORMAL",
        )
        task_ids.append(task_id)
    
    # Wait for all
    results = await asyncio.gather(*[
        self.pipeline.phase1_bridge.wait_for_task(tid) 
        for tid in task_ids
    ])


CONFIG TOGGLES
==============

Quick enable/disable in config_v3.py or env vars:

    # Disable browser rendering for low-memory systems
    phase1_browser_workers = 0  # Disables Playwright
    
    # Disable Google search to reduce traffic
    phase1_google_search_enabled = False
    
    # Disable async queue to run scans synchronously
    phase1_async_queue_workers = 0
    
    # Or use env vars:
    export PHASE1_BROWSER_WORKERS=5
    export PHASE1_GOOGLE_SEARCH_ENABLED=0


MONITORING
==========

Get statistics on Phase 1 usage:

    async def get_phase1_stats(self):
        if not self.pipeline.phase1_bridge:
            return {}
        
        # Get component status
        status = self.pipeline.phase1_bridge.get_status_report()
        
        # Get each component's stats if available
        stats = {}
        
        if self.pipeline.phase1_bridge.task_queue:
            stats["async_queue"] = self.pipeline.phase1_bridge.task_queue.get_stats()
        
        if self.pipeline.phase1_bridge.proxy_rotation:
            stats["proxy_rotation"] = self.pipeline.phase1_bridge.proxy_rotation.get_stats()
        
        if self.pipeline.phase1_bridge.access_control:
            stats["access_control"] = self.pipeline.phase1_bridge.access_control.get_user_stats()
        
        return stats
"""
