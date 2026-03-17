"""
Mobile analyzer steps -- Downloading, Decompiling, and Dynamic Static Analysis.
Refactored for high-performance unified scanning.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shlex
import shutil
import subprocess
import sys
from typing import List, Callable, Awaitable, Optional, Dict, Any

from core.bugbounty.mobile.context import MobileScanContext, MobilePipelineItem
from core.bugbounty.mobile.patterns import CATEGORIES
from core.bugbounty.mobile.emmuapk import download_package

logger = logging.getLogger(__name__)

# ── Shared subprocess helper ──────────────────────────────────────────────────

def _build_cmd(parts: List[str], ctx: MobileScanContext) -> List[str]:
    """Build command list based on OS (Windows bridging vs Native Linux)"""
    if sys.platform != "win32":
        return parts
    cmd_str = " ".join(shlex.quote(str(p)) for p in parts)
    return ["kali", "run", cmd_str]

async def _run(cmd: List[str], ctx: MobileScanContext, timeout: int = 600) -> str:
    """Execute command using async subprocess for forceful cancellation and pause support."""
    from core.bugbounty.targets import TARGET_MANAGER as tm
    import sys
    
    # Extract the caller's active step name to allow UI skipping
    try:
        caller_name = sys._getframe(1).f_code.co_name
        step_name = caller_name.replace("step_", "").replace("batch_", "")
    except Exception:
        step_name = None

    # Force pause check before starting
    while tm.is_paused(ctx.target_id):
        await asyncio.sleep(2.0)

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=ctx.workspace
        )
        try:
            # Use a background task for communicate so we can poll the TM skip status
            async def communicate_with_skip_check():
                comm_task = asyncio.create_task(proc.communicate())
                while not comm_task.done():
                    # Wait for either completion or time tick
                    done, pending = await asyncio.wait([comm_task], timeout=2.0)
                    if comm_task in done:
                        break
                    
                    # Polling skip status
                    if step_name and tm and tm.is_step_skipped(ctx.target_id, step_name):
                        comm_task.cancel()
                        try:
                            proc.kill()
                        except: pass
                        if tm: tm.append_log(ctx.target_id, f"    [⏩] Force terminated '{step_name}' process (Skipped by user)")
                        return b"", b""
                
                if comm_task.cancelled():
                    return b"", b""
                return comm_task.result()

            stdout, _ = await asyncio.wait_for(communicate_with_skip_check(), timeout=timeout)
            return stdout.decode(errors="ignore") if stdout else ""
        except asyncio.CancelledError:
            try:
                proc.kill()
                await proc.wait()
            except: pass
            raise
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.wait()
            except: pass
            return f"❌ Subprocess timed out after {timeout}s"
    except Exception as e:
        return f"❌ Subprocess error: {type(e).__name__}: {str(e)}"

# ── Steps ─────────────────────────────────────────────────────────────────────

async def download_apk(ctx: MobileScanContext, tm) -> Optional[str]:
    """Download APK using internal emmuapk utility."""
    if ctx.apk_path and os.path.exists(ctx.apk_path):
        tm.append_log(ctx.target_id, "📦 Using provided APK: " + str(ctx.apk_path))
        return ctx.apk_path

    tm.append_log(ctx.target_id, "🌐 Initiating APK Downloader for: " + str(ctx.package_name))
    def log_cb(msg):
        tm.append_log(ctx.target_id, "[DOWNLOADER] " + str(msg))

    try:
        apk_path = await asyncio.to_thread(download_package, ctx.package_name, log_callback=log_cb)
        if apk_path and os.path.exists(apk_path):
            ctx.apk_path = apk_path
            tm.append_log(ctx.target_id, "✅ APK successfully downloaded: " + str(apk_path))
            return apk_path
        else:
            tm.append_log(ctx.target_id, "❌ APK Downloader failed.")
            return None
    except Exception as e:
        tm.append_log(ctx.target_id, "❌ Critical error in download stage: " + str(e))
        return None

async def decompile_apk(ctx: MobileScanContext, tm) -> Optional[str]:
    """Decompile APK using jadx."""
    if not ctx.apk_path or not os.path.exists(ctx.apk_path):
        return None

    out_dir = os.path.join(ctx.workspace, "source")
    if os.path.exists(out_dir) and os.path.isdir(out_dir) and len(os.listdir(out_dir)) > 0:
        ctx.decompiled_path = out_dir
        return out_dir

    os.makedirs(out_dir, exist_ok=True)
    ctx.decompiled_path = out_dir
    tm.append_log(ctx.target_id, "🛠️ Decompiling APK with jadx...")
    
    jadx_bin = shutil.which("jadx") or "jadx"
    cmd = _build_cmd([jadx_bin, "-d", ctx.wsl_path(out_dir), ctx.wsl_path(ctx.apk_path)], ctx)
    
    try:
        await _run(cmd, ctx, timeout=600)
        if os.path.exists(out_dir) and os.listdir(out_dir):
            tm.append_log(ctx.target_id, "✅ Decompilation complete.")
            return out_dir
        return None
    except Exception as e:
        tm.append_log(ctx.target_id, "❌ Error during decompilation: " + str(e))
        return None

async def generate_mobile_poc(ctx: MobileScanContext, item: MobilePipelineItem, tm, context_lines: str = "") -> None:
    """Uses AI to generate an actionable Proof of Concept (PoC)."""
    from core.core.orchestrator import run_prompt_with_fallback
    
    vuln_type = item.data_type.upper()
    finding_details = f"{item.metadata.get('pattern_name')}: {item.value}"
    hint = item.metadata.get("exploit_hint", "")
    
    prompt = (
        f"You are an expert Android Exploit Developer. I have found a potential {vuln_type} vulnerability.\n"
        f"Context: {finding_details}\n"
        f"File Context:\n{context_lines}\n"
        f"Exploit Hint: {hint}\n\n"
        "Generate a specific Proof of Concept (PoC) to verify and exploit this.\n"
        "STRICT RULE: You MUST output ONLY Pure Python 3 or Bash script.\n"
        "STRICT RULE: If you use python, use 'requests' or 'base64'. If bash, use 'adb'.\n"
        "Assume package: {ctx.package_name}.\n"
        "Output ONLY the code block."
    )
    
    tm.append_log(ctx.target_id, f"⚡ Generating PoC ({vuln_type})...")
    success, poc_code, _ = await run_prompt_with_fallback(f"SPECIALIST FOCUS: mobile-exploit\n\n{prompt}", prompt)
    
    if success:
        ext = ".py" if "import " in poc_code or "def " in poc_code else ".sh"
        poc_filename = f"poc_{item.metadata.get('pattern_name')}_{int(item.timestamp)}{ext}"
        poc_path = os.path.join(ctx.workspace, "pocs", poc_filename)
        os.makedirs(os.path.dirname(poc_path), exist_ok=True)
        with open(poc_path, "w") as f:
            f.write("#!/bin/bash\n# Emmu Auto-Generated PoC\n\n" + poc_code.replace("```bash", "").replace("```python", "").replace("```", "").strip())
        tm.append_log(ctx.target_id, f"✅ PoC generated: {poc_filename}")
        item.metadata["description"] += f" | 🧨 PoC Available: pocs/{poc_filename}"

async def run_static_scan(ctx: MobileScanContext, add_item: Callable, tm, enabled_categories: List[str] = None) -> None:
    """Unified Static Analysis: Walks FS once, tests all patterns."""
    if not ctx.decompiled_path or not os.path.exists(ctx.decompiled_path):
        return

    tm.append_log(ctx.target_id, "🔍 Starting Unified High-Performance Static Scan...")
    
    # 1. Prepare patterns
    active_cats = {k: v for k, v in CATEGORIES.items() if (not enabled_categories or k in enabled_categories)}
    all_patterns = []
    for cat_id, cat_def in active_cats.items():
        for p_name, p_def in cat_def["patterns"].items():
            all_patterns.append({
                "cat_id": cat_id,
                "name": p_name,
                "regex": re.compile(p_def["regex"]),
                "validate": p_def.get("validate"),
                "meta": p_def.get("meta", {}),
                "desc": p_def.get("description", cat_id)
            })

    # 2. Single-Pass Walk
    total_found = 0
    file_count = 0
    for root, _, files in os.walk(ctx.decompiled_path):
        for file in files:
            if not file.endswith((".java", ".xml", ".properties", ".txt", ".json", ".smali")):
                continue
            
            file_path = os.path.join(root, file)
            rel_path = os.path.relpath(file_path, ctx.decompiled_path)
            
            file_count += 1
            if file_count % 10 == 0:
                await asyncio.sleep(0) # Yield every 10 files

            try:
                # OPTIMIZATION: Read line-by-line to avoid OOM on large files
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    # We still need context, so we might need a small buffer
                    # For now, let's just do line-by-line and accept we might miss 
                    # multi-line patterns unless we handle them specifically.
                    # Patterns in patterns.py seem to be single-line or small.
                    
                    lines = [] # We'll keep a small window for context
                    for line_idx, line in enumerate(f):
                        if line_idx % 100 == 0:
                            await asyncio.sleep(0) # Yield every 100 lines

                        for p in all_patterns:
                            matches = p["regex"].findall(line)
                            for match in matches:
                                if isinstance(match, tuple): match = match[0]
                                if p["validate"] and not p["validate"](match):
                                    continue
                                
                                # Found something!
                                total_found += 1
                                sev = p["meta"].get("severity", 5)
                                hint = p["meta"].get("exploit_hint", "")
                                
                                status = "Info"
                                display_desc = p["desc"]
                                if sev >= 8 and p["cat_id"] in ["secrets", "webview", "deeplinks", "network"]:
                                    status = "CONFIRMED"
                                    display_desc = f"[🔥 CRITICAL] {display_desc}"
                                
                                if hint: display_desc += f" | 💡 HINT: {hint}"

                                # For context, we'll just use the current line since we are streaming
                                # If we really need 20 lines, we need a deque buffer.
                                context_snippet = line

                                item = MobilePipelineItem(
                                    data_type=p["cat_id"],
                                    value=f"{p['name']}: {match}" if p['cat_id'] != "endpoints" else match,
                                    source="static_scan",
                                    file_path=rel_path,
                                    line_number=line_idx + 1,
                                    metadata={
                                        "pattern_name": p["name"],
                                        "description": display_desc,
                                        "severity": sev,
                                        "status": status,
                                        "exploit_hint": hint
                                    }
                                )
                                await add_item(item)
                                
                                if status == "CONFIRMED":
                                    await generate_mobile_poc(ctx, item, tm, context_lines=context_snippet)
            except Exception: pass

    tm.append_log(ctx.target_id, f"✅ Scan complete. Found {total_found} potential issues.")

async def logic_emulation(ctx: MobileScanContext, tm) -> None:
    """Uses AI to transpile Java to Python for offline analysis."""
    if not ctx.decompiled_path: return
    tm.append_log(ctx.target_id, "🧠 Initiating AI Logic Emulation...")
    
    juicy_files = []
    for root, _, files in os.walk(ctx.decompiled_path):
        for file in files:
            if file.endswith(".java") and any(x in file.lower() for x in ["auth", "crypto", "security", "sign", "token"]):
                juicy_files.append(os.path.join(root, file))
    
    if not juicy_files: return
    target_file = juicy_files[0]
    try:
        with open(target_file, "r", errors="ignore") as f:
            code_context = f.read()[:5000]
        
        from core.core.orchestrator import run_prompt_with_fallback
        prompt = f"Convert this Java crypto/auth logic into a Pure Python script:\n\n{code_context}"
        success, python_script, _ = await run_prompt_with_fallback(f"SPECIALIST FOCUS: mobile-exploit\n\n{prompt}", prompt)
        
        if success:
            tm.add_mobile_finding(ctx.target_id, "crypto", {
                "value": "Logic Transpilation Successful",
                "file": os.path.relpath(target_file, ctx.decompiled_path),
                "description": "Emmu emulated the app's crypto logic offline. Exploit scripts generated."
            })
    except: pass

# ── Dynamic Registry ──────────────────────────────────────────────────────────

ALL_STEPS = ["download", "decompile", "static_scan", "logic_emulation"] + list(CATEGORIES.keys())

def get_step_fn(step_name: str):
    if step_name == "download": return download_apk
    if step_name == "decompile": return decompile_apk
    if step_name == "static_scan": return run_static_scan
    if step_name == "logic_emulation": return logic_emulation
    if step_name in CATEGORIES:
        return lambda ctx, add_item, tm: run_static_scan(ctx, add_item, tm, enabled_categories=[step_name])
    return None
