"""
Phase 3: Deep Analysis & Vulnerability Engine (Dynamic AI-Enhanced Version).
Refactored to ensure JS Assets, Parameters, and Secrets are discovered comprehensively.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shlex
import subprocess
import sys
import json
import math
from typing import List, Dict, Callable, Any, Optional
from urllib.parse import urlparse
import aiohttp
import yaml
import re
from pathlib import Path

from core.core.config import Config
from core.bugbounty.web.scanner.context import ScanContext, ToolOutputSanitizer
from core.core.cortex import CORTEX, Event, EventType
from core.bugbounty.utils.dataset.api_mapping_patterns import API_MAPPER_PATTERN
from core.bugbounty.utils.dataset.lfi_dataset import LFI_PATTERNS


logger = logging.getLogger(__name__)

# ── Registry System ───────────────────────────────────────────────────────────

STEP_REGISTRY: Dict[str, Callable] = {}

def register_step(name: str):
    """Decorator to register a new Phase 3 analysis step."""
    def decorator(func):
        STEP_REGISTRY[name] = func
        return func
    return decorator

# ── Shared Helpers ────────────────────────────────────────────────────────────
_GO_PATHS = Config.GO_BIN_PATH

def detect_lfi(response: str):
    findings = []

    for category, patterns in LFI_PATTERNS["extract"].items():
        for pattern in patterns:
            if re.search(pattern, response, re.I):
                findings.append(category)

    if not findings:
        return None, 0

    # highest confidence match
    best = max(findings, key=lambda f: LFI_PATTERNS["confidence"].get(f, 0))
    return best, LFI_PATTERNS["confidence"].get(best, 0.8)


def _build_cmd(parts: List[str], ctx: ScanContext) -> List[str]:
    if sys.platform != "win32":
        return parts
    prefix = f"export PATH=$PATH:{_GO_PATHS}; "
    cmd_str = prefix + " ".join(shlex.quote(str(p)) for p in parts)
    return ["kali", "run", cmd_str]

async def _run(cmd: List[str], ctx: ScanContext, tm, timeout: int = 600) -> str:
    """Helper to run subprocess and handle logging/errors with forceful cancellation support."""
    from core.bugbounty.web.scanner.pipeline import ReconPipeline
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

    # Use global subprocess semaphore if available to prevent system exhaustion
    sem_cm = ReconPipeline._instance._process_sem if hasattr(ReconPipeline, "_instance") else None

    if tm:
        cmd_str = " ".join(shlex.quote(str(p)) for p in cmd)
        tm.append_log(ctx.target_id, f"[$] {cmd_str}")

    async def _execute():
        env = {**os.environ, "TERM": "dumb", "NO_COLOR": "1"}
        if sys.platform != "win32":
            env["PATH"] = f"{env.get('PATH', '')}:{_GO_PATHS}"

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env=env,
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
                if tm: tm.append_log(ctx.target_id, f"    [!] Timeout running {cmd[0]}")
                return ""
        except Exception as e:
            if tm: tm.append_log(ctx.target_id, f"    [!] Subprocess error: {e}")
            return ""

    if sem_cm:
        async with sem_cm:
            return await _execute()
    else:
        return await _execute()

# ── Registered Steps ──────────────────────────────────────────────────────────

@register_step("asset_inventory")
async def step_asset_inventory(ctx: ScanContext, batch: List[str], tm) -> None:
    """Explicitly audits and registers JS assets and parameters from the batch."""
    js_count = 0
    param_count = 0
    for url in batch:
        # 1. Register JS Assets
        if ".js" in url.lower() or "javascript" in url.lower():
            tm.add_js_asset(ctx.target_id, url)
            asyncio.create_task(CORTEX.publish(Event(EventType.NEW_ASSET, ctx.target_id, {"url": url, "type": "js"})))
            js_count += 1
            
        # 2. Register Parameters
        parsed = urlparse(url)
        if parsed.query:
            tm.add_parameter(ctx.target_id, url)
            param_count += 1
        elif "?" in url:
            tm.add_parameter(ctx.target_id, url)
            param_count += 1
            
    if js_count or param_count:
        tm.append_log(ctx.target_id, f"    [inventory] Collected {js_count} JS assets and {param_count} parameterized URLs")

@register_step("exposure_audit")
async def step_exposure_audit(ctx: ScanContext, batch: List[str], tm) -> None:
    """Audits headers and body for technical exposures (CORS, IPs, Stack Traces)."""
    valid_urls = [u for u in batch if u.startswith("http")]
    if not valid_urls: return

    STACK_TRACE_PATTERNS = [
        r"SQL syntax.*?trace", r"System\.Data\.SqlClient\.", r"Fatal error:.*?\bon\b",
        r"java\.io\.FileNotFoundException:", r"Django.*?DEBUG", r"Traceback",
        r"Uncaught Error", r"ReferenceError:", r"TypeError:"
    ]
    IP_PATTERN = re.compile(r"\b(?:10|172\.(?:1[6-9]|2[0-9]|3[0-1])|192\.168)\.\d{1,3}\.\d{1,3}\b")

    sem = asyncio.Semaphore(25)
    async def _check(url):
        async with sem:
            try:
                async with aiohttp.ClientSession() as s:
                    async with s.get(url, timeout=15, allow_redirects=True) as r:
                        if r.headers.get("Access-Control-Allow-Origin") == "*":
                            tm.add_finding(ctx.target_id, "low", "CORS Misconfiguration", f"Wildcard CORS on {url}")
                        
                        # Check for sensitive headers
                        if "Server" in r.headers:
                            host = urlparse(url).netloc
                            tm.add_technology(ctx.target_id, f"{host}|Server: {r.headers['Server']}")
                            
                        if r.status in [200, 403, 404, 500]:
                            text = await r.text(errors="replace")
                            for p in STACK_TRACE_PATTERNS:
                                if re.search(p, text, re.I):
                                    tm.add_finding(ctx.target_id, "medium", "Information Leakage (Stack Trace)", f"Debug error/trace on {url}")
                                    break
                            ips = IP_PATTERN.findall(text)
                            for ip in set(ips):
                                tm.add_finding(ctx.target_id, "info", "Internal IP Disclosure", f"Internal IP {ip} found in {url}")
            except: pass
    await asyncio.gather(*[_check(u) for u in valid_urls])

@register_step("surgical_fuzz")
async def step_surgical_fuzz(ctx: ScanContext, batch: List[str], tm) -> None:
    """Sensitive file fuzzing using ffuf."""
    import asyncio, json, tempfile
    from urllib.parse import urlparse
    from pathlib import Path
    WORDLIST = "/mnt/c/Users/shulkwi/Desktop/Work/emmu/bugbounty/custom-wordlists/sensitive_files.txt"
    hosts = { urlparse(u).netloc for u in batch if u.startswith("http") and ctx.domain in urlparse(u).netloc}
    if not hosts:
        return
    sem = asyncio.Semaphore(5)
    async def fuzz_host(host):
        async with sem:
            target = f"https://{host}/FUZZ"
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
            output = tmp.name
            tmp.close()
            cmd = ["ffuf","-u", target,"-w", WORDLIST,"-mc", "200,403,500","-t", "80","-timeout", "5","-of", "json","-o", output,"-s"]
            tm.append_log(ctx.target_id, f"[surgical_fuzz] scanning {host}")
            try:
                proc = await asyncio.create_subprocess_exec(*cmd,stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
                await proc.wait()
                if not Path(output).exists():
                    tm.append_log(ctx.target_id, f"[surgical_fuzz] no output for {host}")
                    return
                with open(output) as f:
                    data = json.load(f)
                for r in data.get("results", []):
                    url = r.get("url")
                    status = r.get("status")
                    length = r.get("length", 0)
                    if not url or length < 100:
                        continue
                    tm.append_log(ctx.target_id,f"[surgical_fuzz] {status} {url}")
                    tm.add_finding(ctx.target_id,"high","Sensitive File Exposure",f"{url} (status={status}, size={length})")
            except Exception as e:
                tm.append_log(ctx.target_id, f"[surgical_fuzz error] {host} -> {e}")
            finally:
                try:
                    Path(output).unlink(missing_ok=True)
                except:
                    pass
    await asyncio.gather(*(fuzz_host(h) for h in hosts))

@register_step("lfi_probe")
async def step_lfi_probe(ctx: ScanContext, batch: List[str], tm) -> None:
    """Advanced LFI probing using dataset-driven payloads."""
    hosts = list(set(urlparse(u).netloc for u in batch if u.startswith("http")))
    if not hosts:
        return
    # flatten payloads
    payloads = []
    for group in LFI_PATTERNS["payloads"].values():
        payloads.extend(group)
    sem = asyncio.Semaphore(20)
    async def _check(host):
        async with sem:
            for payload in payloads:
                target_url = f"http://{host}{payload}"
                cmd = _build_cmd(
                    ["curl", "-k", "--path-as-is", "-L", "-s", target_url],
                    ctx
                )
                output = await _run(cmd, ctx, tm, timeout=30)
                if not output:
                    continue
                finding, confidence = detect_lfi(output)
                if finding:
                    tm.add_finding(
                        ctx.target_id,
                        "critical",
                        "Local File Inclusion (LFI)",
                        f"LFI confirmed on {host} using payload {payload} ({finding})"
                        f" [confidence: {confidence*100:.0f}%]"
                    )
                    tm.update_subdomain(ctx.target_id,host,is_lfi=True)
                    tm.append_log(ctx.target_id,f"[lfi] confirmed {host} via {payload}")
                    return  # stop scanning this host
    await asyncio.gather(*[_check(h) for h in hosts])

@register_step("js_analysis")
async def step_js_analysis(ctx: ScanContext, batch, tm):
    """Extract endpoints and secrets from JS assets."""
    import asyncio, re
    from urllib.parse import urlparse
    from core.bugbounty.utils.tools.secretfinder import secretfinder_scan
    from core.bugbounty.utils.tools.linkfinder import linkfinder_scan

    # Filter JS URLs
    js_urls = [u for u in batch if u.lower().endswith(".js") and u.startswith("http")]
    if not js_urls:
        return

    sem = asyncio.Semaphore(8)
    param_re = re.compile(r"[?&]([a-zA-Z0-9_\-]+)=")

    def normalize(ep, origin):
        """Normalize relative endpoints to full URLs."""
        if ep.startswith("http"):
            return ep
        p = urlparse(origin)
        base = f"{p.scheme}://{p.netloc}"
        return base + (ep if ep.startswith("/") else "/" + ep)

    async def run(url):
        async with sem:
            tm.append_log(ctx.target_id, f"[js] {url}")

            # ---- endpoints (LinkFinder) ----
            try:
                endpoints = linkfinder_scan(url)
                for r in endpoints:
                    ep = normalize(r.get("url", ""), url)
                    if not ep:
                        continue
                    src = url.split("/")[-1] or url
                    tm.add_api_route(ctx.target_id, src, ep)
                    for p in param_re.findall(ep):
                        tm.add_parameter(ctx.target_id, p)
            except Exception as e:
                tm.append_log(ctx.target_id, f"[js] LinkFinder failed for {url}: {e}")

            # ---- secrets (SecretFinder) ----
            try:
                secrets = secretfinder_scan(url)
                for s in secrets:
                    tm.add_secret(
                        ctx.target_id,
                        f"[{s.get('name', 'secret')}] {s.get('matched')} ({url})"
                    )
            except Exception as e:
                tm.append_log(ctx.target_id, f"[js] SecretFinder failed for {url}: {e}")

    # Run max 40 JS URLs concurrently
    await asyncio.gather(*(run(u) for u in js_urls[:100]))
@register_step("injection_probe")
async def step_injection_probe(ctx: ScanContext, batch, tm):
    """Injection fuzzing via internal NucleiFuzzer wrapper."""

    import asyncio, tempfile, os, re

    targets = [u for u in batch if u.startswith("http")]
    if not targets:
        return

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".txt")
    tmp.write("\n".join(targets[:200]).encode())
    tmp.close()

    out_dir = tempfile.mkdtemp()
    cmd = [
        "/mnt/c/Users/shulkwi/Desktop/Work/emmu/bugbounty/utils/tools/nuclifuzzer.sh",
        "-f", tmp.name,
        "-o", out_dir
    ]

    tm.append_log(ctx.target_id, f"[inject] fuzzing {len(targets)} urls")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL
        )
        await proc.wait()

        result_file = os.path.join(out_dir, "nuclei.txt")
        if not os.path.exists(result_file):
            return

        rx = re.compile(r"\[(.*?)\]\s+\[(.*?)\]\s+(https?://\S+)")

        with open(result_file) as f:
            for line in f:
                m = rx.search(line)
                if not m:
                    continue

                name, severity, url = m.groups()

                tm.add_finding(ctx.target_id, severity, name, url)
                tm.append_log(ctx.target_id, f"[inject] {severity} {name} -> {url}")

    except Exception as e:
        tm.append_log(ctx.target_id, f"[inject error] {e}")

    finally:
        try: os.unlink(tmp.name)
        except: pass

# ── Registry Export ───────────────────────────────────────────────────────────
ALL_STEPS = list(STEP_REGISTRY.keys())
