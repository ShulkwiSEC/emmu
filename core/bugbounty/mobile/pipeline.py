"""
MobilePipeline -- staged, concurrent Mobile (Android) pentesting engine.
Now fully dynamic: loads pattern categories from patterns.py automatically.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
from typing import Dict, List, Set, Optional

from core.bugbounty.mobile.context import MobilePipelineItem, MobileScanContext
from core.bugbounty.mobile.steps import analyzer as analyzer_steps
from core.bugbounty.mobile.patterns import CATEGORIES
from core.bugbounty.target_config import normalize_target_config

logger = logging.getLogger(__name__)

STEP_TIMEOUT = 600
# Define BASE_DIR
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
_WORKSPACE_BASE = os.path.join(BASE_DIR, "workspace", "targets")

class _MobileScanState:
    def __init__(self):
        self._seen: Set[str] = set()
        self._lock = asyncio.Lock()

    async def add(self, item: MobilePipelineItem) -> bool:
        key = str(item.data_type) + ":" + str(item.value) + ":" + str(item.file_path) + ":" + str(item.line_number)
        async with self._lock:
            if key in self._seen:
                return False
            self._seen.add(key)
        return True

class MobilePipeline:
    def __init__(self):
        os.makedirs(_WORKSPACE_BASE, exist_ok=True)
        self._loop = asyncio.new_event_loop()
        self._active: Dict[str, asyncio.Future] = {}
        self._lock = threading.Lock()
    
        def run_loop():
            asyncio.set_event_loop(self._loop)
            self._loop.run_forever()
        t = threading.Thread(
            target=run_loop, daemon=True, name="mobile-pipeline-loop"
        )
        t.start()
    @property
    def PHASES(self):
        # Dynamically build phases: Preparation + All Categories from patterns.py
        return [
            ("Preparation", ["download", "decompile"]),
            ("Security Audit", list(CATEGORIES.keys())),
        ]

    def start_scan(self, target_id: str, package_name: str, apk_path: Optional[str] = None) -> None:
        logger.info(f"[*] MobilePipeline: Requesting scan start for {package_name} ({target_id})")
        
        if not self._loop.is_running():
            logger.error("❌ MobilePipeline: Event loop is NOT running!")
            return

        future = asyncio.run_coroutine_threadsafe(
            self._run(target_id, package_name, apk_path), self._loop
        )
        with self._lock:
            self._active[target_id] = future
        logger.info(f"✅ MobilePipeline: Task submitted to loop for {target_id}")

    def stop_scan(self, target_id: str) -> None:
        with self._lock:
            future = self._active.pop(target_id, None)
        if future:
            future.cancel()
        try:
            from core.bugbounty.targets import TARGET_MANAGER
            TARGET_MANAGER.update_target_status(target_id, "Stopped")
            TARGET_MANAGER.flush_logs()
        except Exception: pass

    def stop(self):
        """Shutdown the whole pipeline and its loop."""
        self._loop.call_soon_threadsafe(self._loop.stop)
        # Flush all logs one last time
        try:
            from core.bugbounty.targets import TARGET_MANAGER
            TARGET_MANAGER.flush_logs()
        except: pass

    def run_step(self, target_id: str, step_name: str) -> None:
        asyncio.run_coroutine_threadsafe(
            self._manual_step(target_id, step_name), self._loop
        )

    async def _manual_step(self, target_id: str, step_name: str) -> None:
        from core.bugbounty.targets import TARGET_MANAGER as tm
        target = tm.get_target(target_id)
        if not target: return

        ws = os.path.join(_WORKSPACE_BASE, target_id)
        os.makedirs(ws, exist_ok=True)
        ctx = MobileScanContext(
            target_id=target_id, 
            package_name=target["package_name"], 
            workspace=ws,
            apk_path=os.path.join(BASE_DIR, "workspace", "uploads", f"{target_id}.apk")
        )

        tm.append_log(target_id, "[manual] Running mobile step: " + str(step_name))

        async def add_item(item: MobilePipelineItem):
            # Store in dynamic bucket
            data = {
                "value": str(item.value),
                "file": str(item.file_path),
                "line": item.line_number,
                "description": item.metadata.get("description", "")
            }
            tm.add_mobile_finding(target_id, item.data_type, data)

        try:
            fn = analyzer_steps.get_step_fn(step_name)
            if fn:
                if step_name in ["download", "decompile"]:
                    await fn(ctx, tm)
                else:
                    await fn(ctx, add_item, tm)

            tm.mark_step_complete(target_id, step_name)
            tm.append_log(target_id, "[SUCCESS] Manual step '" + str(step_name) + "' complete.")
        except Exception as e:
            tm.append_log(target_id, "[ERROR] Manual step '" + str(step_name) + "' error: " + str(e))

    async def _run(self, target_id: str, package_name: str, apk_path: Optional[str] = None) -> None:
        try:
            from core.bugbounty.targets import TARGET_MANAGER as tm
            ws = os.path.join(_WORKSPACE_BASE, target_id)
            os.makedirs(ws, exist_ok=True)

            target = tm.get_target(target_id) or {}
            enabled = target.get("enabled_steps", [])

            ctx = MobileScanContext(
                target_id=target_id, package_name=package_name, workspace=ws, 
                apk_path=apk_path, enabled_steps=enabled
            )
            state = _MobileScanState()

            all_steps = [s for _, steps in self.PHASES for s in steps]
            total_steps = len([s for s in all_steps if ctx.is_enabled(s)])
            done_steps = [0]

            def on_step_done(step_name: str, phase_name: str) -> None:
                done_steps[0] += 1
                pct = int(done_steps[0] / total_steps * 100) if total_steps else 0
                try:
                    tm.mark_step_complete(target_id, step_name)
                    tm.update_target_phase(target_id, phase_name, step_name, progress=pct)
                except Exception as db_e:
                    logger.error(f"DB Error in mobile on_step_done: {db_e}")

            try:
                tm.append_log(target_id, "🚀 STARTING Mobile Pipeline for " + str(package_name))
            except Exception as e:
                logger.error(f"DB Error appending initial mobile logs: {e}")

            async def add_item(item: MobilePipelineItem):
                if not await state.add(item): return
                
                data = {
                    "value": str(item.value),
                    "file": str(item.file_path),
                    "line": item.line_number,
                    "description": item.metadata.get("description", ""),
                    "status": item.metadata.get("status", "Info"),
                    "severity": item.metadata.get("severity", 5),
                    "exploit_hint": item.metadata.get("exploit_hint", "")
                }
                tm.add_mobile_finding(target_id, item.data_type, data)

            try:
                # OPTIMIZATION: Check if source code already exists (Fast Relaunch Support)
                source_dir = os.path.join(ws, "source")
                has_source = os.path.exists(source_dir) and os.path.isdir(source_dir) and len(os.listdir(source_dir)) > 0
                if has_source:
                    tm.append_log(target_id, "ℹ️ Found existing source code in workspace. Enabling FAST RELAUNCH.")
                    ctx.decompiled_path = source_dir

                audit_handled = False
                for phase_name, steps in self.PHASES:
                    
                    # INTERLEAVED EXECUTION LOGIC for Security Audit phase
                    if phase_name == "Security Audit":
                        if audit_handled: continue
                        
                        enabled_cats = [s for s in steps if ctx.is_enabled(s)]
                        if enabled_cats:
                            tm.append_log(target_id, "\n[STAGE] STARTING UNIFIED SECURITY AUDIT (Interleaved)...")
                            fn = analyzer_steps.get_step_fn("static_scan")
                            if fn:
                                await fn(ctx, add_item, tm, enabled_categories=enabled_cats)
                            
                            # Mark all categories as done in the UI
                            for cat in enabled_cats:
                                on_step_done(cat, phase_name)
                        
                        audit_handled = True
                        continue

                    for step in steps:
                        if not ctx.is_enabled(step): continue
                        
                        # Logic for skipping download/decompile if source present
                        if has_source and step in ["download", "decompile"]:
                            tm.append_log(target_id, f"[STAGE] SKIPPING {step.upper()} (Source already present)")
                            on_step_done(step, phase_name)
                            continue

                        # Logic for skipping download if APK present
                        if step == "download" and ctx.apk_path and os.path.exists(ctx.apk_path):
                            tm.append_log(target_id, "[STAGE] USING PROVIDED APK: " + str(ctx.apk_path))
                            on_step_done(step, phase_name)
                            continue

                        # Pinpoint stage
                        label = CATEGORIES.get(step, {}).get("label", step.upper())
                        tm.append_log(target_id, "\n[STAGE] " + label + "...")
                        tm.update_target_phase(target_id, phase_name, label)

                        fn = analyzer_steps.get_step_fn(step)
                        if fn:
                            if step in ["download", "decompile"]:
                                await fn(ctx, tm)
                            else:
                                await fn(ctx, add_item, tm)
                        
                        on_step_done(step, phase_name)
                        if tm.is_paused(target_id):
                            tm.update_target_status(target_id, "Paused")
                            return

            except asyncio.CancelledError:
                tm.append_log(target_id, "CANCELLED Scan.")
                tm.flush_logs()
                raise
            except Exception as e:
                import traceback
                tm.append_log(target_id, "PIPELINE ERROR: " + str(e) + "\n" + traceback.format_exc())
                tm.flush_logs()
                tm.update_target_status(target_id, "Error")
                return

            refreshed_target = tm.get_target(target_id) or {}
            config = normalize_target_config(refreshed_target.get("config") or {})
            if config.get("mobile_ai_enabled"):
                from core.bugbounty.mobile.ai_workflow import MOBILE_AI_WORKFLOW_MANAGER

                tm.update_target_status(target_id, "AI Processing")
                tm.update_target_phase(target_id, "AI Processing", "Launching mobile AI workflow", progress=100)
                tm.append_log(target_id, "FINISHED Mobile Scan for " + str(package_name))
                tm.append_log(target_id, "[mobile-ai] Launching post-static mobile AI workflow.")
                tm.flush_logs()
                if not MOBILE_AI_WORKFLOW_MANAGER.start_workflow(target_id, reason="initial"):
                    raise RuntimeError("Failed to schedule mobile AI workflow.")
            else:
                tm.update_target_phase(target_id, "Completed", "Done", progress=100)
                tm.update_target_status(target_id, "Completed")
                tm.append_log(target_id, "FINISHED Mobile Scan for " + str(package_name))
                tm.flush_logs()

            with self._lock:
                self._active.pop(target_id, None)

        except Exception as global_e:
            import traceback
            err_msg = traceback.format_exc()
            logger.critical(f"FATAL Mobile Pipeline Initialization Error: {err_msg}")
            try:
                from core.bugbounty.targets import TARGET_MANAGER as tm
                tm.update_target_status(target_id, "Error")
                tm.append_log(target_id, f"❌ FATAL Pipeline Initialization Error:\n{err_msg}")
                tm.flush_logs()
            except:
                pass
            return

MOBILE_PIPELINE = MobilePipeline()
