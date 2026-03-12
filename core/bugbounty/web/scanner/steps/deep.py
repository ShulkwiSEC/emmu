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

async def _run_ai_task(specialist_key: str, task: str, context_data: Any = None) -> str:
    """Helper to run a task via Emmu Orchestrator."""
    try:
        from core.core.orchestrator import run_prompt_with_fallback
        
        prompt = f"SPECIALIST FOCUS: {specialist_key}\n\n{task}"
        if context_data:
            prompt += f"\n\nCONTEXT DATA:\n{json.dumps(context_data, indent=2)}"
            
        success, result, provider = await run_prompt_with_fallback(prompt, task)
        return result
    except Exception as e:
        return f"AI Task Error: {e}"

def _calculate_entropy(s: str) -> float:
    """Calculate the Shannon entropy of a string."""
    if not s: return 0
    prob = [float(s.count(c)) / len(s) for c in dict.fromkeys(list(s))]
    return - sum([p * math.log(p) / math.log(2.0) for p in prob])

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

@register_step("takeover_check")
async def step_takeover_check(ctx: ScanContext, batch: List[str], tm) -> None:
    """Checks for subdomain takeover signatures."""
    valid_urls = [u for u in batch if u.startswith("http")]
    SIGNATURES = {
        "AWS S3": "The specified bucket does not exist",
        "GitHub Pages": "There isn't a GitHub Pages site here",
        "Heroku": "no such app",
        "Tumblr": "Whatever you were looking for is not here",
        "Shopify": "Sorry, this shop is currently unavailable",
        "Bitbucket": "Repository not found",
        "Fastly": "Fastly error: unknown domain",
        "Ghost": "The thing you were looking for is no longer here",
        "Pantheon": "The gods are wise, but this page was not found"
    }
    sem = asyncio.Semaphore(25)
    async def _check(url):
        async with sem:
            try:
                async with aiohttp.ClientSession() as s:
                    async with s.get(url, timeout=15) as r:
                        text = await r.text(errors="replace")
                        for platform, sig in SIGNATURES.items():
                            if sig in text:
                                tm.add_finding(ctx.target_id, "high", "Subdomain Takeover", f"Potential {platform} takeover on {url}")
            except: pass
    await asyncio.gather(*[_check(u) for u in valid_urls])

@register_step("surgical_fuzz")
async def step_surgical_fuzz(ctx: ScanContext, batch: List[str], tm) -> None:
    """Fuzzes hosts for top-tier sensitive files."""
    hosts = list(set(urlparse(u).netloc for u in batch if u.startswith("http")))
    if not hosts: return
    SENSITIVE_PATHS = [
        ".env", ".git/config", "docker-compose.yml", "wp-config.php", "phpinfo.php", 
        "actuator/env", ".htaccess", "config.json", "web.config", "settings.py",
        ".ssh/id_rsa", ".aws/credentials", "server.js.bak", "db.sql"
    ]
    sem = asyncio.Semaphore(10)
    NOT_FOUND_SIGS = ["404", "not found", "page not found", "cannot find", "doesn't exist"]
    
    async def _fuzz(host):
        # Scope check: only fuzz if it belongs to the target domain
        if ctx.domain not in host:
            return

        async with sem:
            target = f"https://{host}"
            for path in SENSITIVE_PATHS:
                try:
                    async with aiohttp.ClientSession() as s:
                        async with s.get(f"{target}/{path}", timeout=5, allow_redirects=False) as r:
                            if r.status == 200:
                                length = int(r.headers.get("Content-Length", 0))
                                if length > 100: # Increase threshold to avoid tiny stubs
                                    content = await r.text(errors="replace")
                                    content_lower = content.lower()
                                    
                                    # Heuristic: Check for 404 signatures in the body (custom 404s that return 200)
                                    is_fake = any(sig in content_lower for sig in NOT_FOUND_SIGS)
                                    if not is_fake:
                                        tm.add_finding(ctx.target_id, "high", "Critical File Exposed", f"Sensitive file: {target}/{path}")
                except: pass
    await asyncio.gather(*[_fuzz(h) for h in hosts])

@register_step("js_analysis")
async def step_js_analysis(ctx: ScanContext, batch: List[str], tm) -> None:
    """Extracts secrets and tokens from JS files with AI enrichment."""
    js_urls = [u for u in batch if ".js" in u.lower() and u.startswith("http")]
    if not js_urls: return
    
    # Prioritize non-library JS
    interesting = [u for u in js_urls if not any(x in u.lower() for x in ['jquery', 'bootstrap', 'angular', 'react', 'vue'])]
    if not interesting: interesting = js_urls # Fallback if only libraries found

    sem = asyncio.Semaphore(15)
    async def _analyze(url):
        async with sem:
            try:
                async with aiohttp.ClientSession() as s:
                    async with s.get(url, timeout=20) as r:
                        if r.status == 200:
                            content = await r.text(errors="replace")
                            
                            # 1. Regex Match
                            found_any = False
                            for name, pattern in _SECRET_PATTERNS.items():
                                matches = pattern.findall(content)
                                for m in set(matches):
                                    match_str = m if isinstance(m, str) else m[0]
                                    if len(match_str.strip("'\" ")) > 12:
                                        tm.add_secret(ctx.target_id, f"[{name.upper()}] in {url}: {match_str}")
                                        await CORTEX.publish(Event(EventType.NEW_SECRET, ctx.target_id, {"secret": match_str, "type": name, "url": url}))
                                        found_any = True
                            
                            # 2. Entropy Analysis for potential custom keys
                            words = re.findall(r"['\"]([a-zA-Z0-9\/\+\=]{20,})['\"]", content)
                            for w in set(words):
                                if _calculate_entropy(w) > 4.5:
                                    tm.add_secret(ctx.target_id, f"[HIGH ENTROPY] in {url}: {w}")
                                    await CORTEX.publish(Event(EventType.NEW_SECRET, ctx.target_id, {"secret": w, "type": "entropy", "url": url}))
                                    found_any = True

                            # 3. AI Deep Dive for the first 3 interesting ones
                            if found_any or url in interesting[:3]:
                                tm.append_log(ctx.target_id, f"    [ai] Analyzing JS logic for {url}")
                                ai_report = await _run_ai_task("js_analyzer", 
                                    f"Analyze this JS file for endpoints, hidden logic, or secrets that regex might miss: {url}",
                                    context_data={"content_preview": content[:5000]})
                                if "Finding:" in ai_report or "Secret:" in ai_report:
                                    tm.add_js_finding(ctx.target_id, f"AI Analysis of {url}: {ai_report[:200]}")
            except: pass
    await asyncio.gather(*[_analyze(u) for u in interesting[:30]])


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
                    )
                    tm.update_subdomain(ctx.target_id,host,is_lfi=True)
                    tm.append_log(ctx.target_id,f"[lfi] confirmed {host} via {payload}")
                    return  # stop scanning this host
    await asyncio.gather(*[_check(h) for h in hosts])

@register_step("ai_vulnerability_probe")
async def step_ai_vulnerability_probe(ctx: ScanContext, batch: List[str], tm) -> None:
    """Uses Emmu AI to identify high-value targets in the batch and propose attacks."""
    if not batch: return
    
    # Sample the batch for AI overview
    sample = batch[:50]
    tm.append_log(ctx.target_id, "    [ai] Correlating batch data for vulnerability patterns...")
    
    analysis = await _run_ai_task("fuzzing_engine", 
        "Analyze these endpoints and identify the top 3 most likely to have high-impact vulnerabilities (SSRF, SQLi, RCE, IDOR). Explain why.",
        context_data={"endpoints": sample})
    
    tm.append_log(ctx.target_id, f"    [ai] Strategic Analysis: {analysis[:300]}...")
    
    # If AI suggests specific targets, log them as info findings
    if "Target:" in analysis or "URL:" in analysis:
        tm.add_finding(ctx.target_id, "info", "AI Strategic Recommendation", analysis[:500])

@register_step("injection_probe")
async def step_injection_probe(ctx: ScanContext, batch: List[str], tm) -> None:
    """Probes parameterized URLs for XSS and common injection points."""
    param_urls = [u for u in batch if ("?" in u or "=" in u) and u.startswith("http")]
    if not param_urls: return
    
    # Store these as parameters for the UI
    for u in param_urls: tm.add_parameter(ctx.target_id, u)

    urls_file = ctx.path(f"dalfox_in_{os.getpid()}.txt")
    with open(urls_file, "w") as f: f.write("\n".join(param_urls[:100]) + "\n")
    
    cmd = _build_cmd(["/home/shulkwisec/.go/bin/dalfox", "file", ctx.wsl_path(urls_file), "--silent", "--no-color", "--mining"], ctx)
    output = await _run(cmd, ctx, tm, timeout=500)
    for line in output.splitlines():
        if "[POC]" in line:
            tm.add_finding(ctx.target_id, "medium", "Cross-Site Scripting (XSS)", line.strip())
            
    if os.path.exists(urls_file): os.unlink(urls_file)

# ----------------------------
# Extraction functions
# ----------------------------
def extract_base_urls(content: str) -> set[str]:
    bases = set()
    for regex in API_MAPPER_PATTERN["base_url_patterns"]:
        for m in re.finditer(regex, content, re.I):
            bases.add(m.group("base"))
    return bases


def extract_endpoints(content: str) -> list[tuple[str, float]]:
    results = []
    for group in API_MAPPER_PATTERN["endpoint_patterns"].values():
        conf = group["confidence"]
        for regex in group["regex"]:
            for m in re.finditer(regex, content, re.I):
                path = m.groupdict().get("path")
                if path and len(path) > 1:
                    results.append((path, conf))
    return results


def extract_framework_routes(content: str) -> list[tuple[str, float]]:
    routes = []
    for group in API_MAPPER_PATTERN["framework_specific"].values():
        for regex in group:
            for m in re.finditer(regex, content, re.I):
                path = m.groupdict().get("path")
                if path:
                    routes.append((path, 0.9))
    return routes


def extract_parameters(route: str) -> set[str]:
    params = set()
    for p in API_MAPPER_PATTERN["parameter_patterns"]:
        for m in re.finditer(p, route):
            params.add(m.group("param"))
    return params


def normalize_route(route: str, bases: set[str]) -> set[str]:
    routes = set()
    if route.startswith("http"):
        routes.add(route)
        return routes
    
    # Always include the relative route
    routes.add(route)
    
    # Combine with base URLs found in the code
    for base in bases:
        clean_base = base.rstrip("/")
        clean_route = route.lstrip("/")
        routes.add(f"{clean_base}/{clean_route}")
    return routes


def is_noise(route: str) -> bool:
    # Check extensions
    if any(route.lower().split("?")[0].endswith(ext) for ext in API_MAPPER_PATTERN["ignore_extensions"]):
        return True
    # Check for binary/garbage
    if any(char in route for char in ['\x00', '\x01', '\x02']):
        return True
    return False


# ----------------------------
# Main async scanning step
# ----------------------------
@register_step("api_mapper")
async def step_api_mapper(ctx: ScanContext, batch, tm):
    js_urls = [u for u in batch if ".js" in u.lower() and u.startswith("http")]
    if not js_urls:
        return

    tm.append_log(ctx.target_id, f"[api] Mapping API routes from {len(js_urls)} JS assets...")
    sem = asyncio.Semaphore(15)

    async with aiohttp.ClientSession() as session:

        async def analyze(url: str):
            async with sem:
                try:
                    async with session.get(url, timeout=25) as r:
                        if r.status != 200:
                            return
                        content = await r.text(errors="replace")
                except Exception:
                    return

                bases = extract_base_urls(content)
                endpoints = extract_endpoints(content)
                endpoints.extend(extract_framework_routes(content))

                discovered_count = 0
                for route, confidence in endpoints:
                    if is_noise(route):
                        continue
                    
                    normalized = normalize_route(route, bases)
                    for r in normalized:
                        # Register in DB
                        source_label = url.split('/')[-1] or url
                        tm.add_api_route(ctx.target_id, source_label, r)
                        
                        # Publish to Cortex for further hunting
                        await CORTEX.publish(
                            Event(
                                EventType.NEW_ENDPOINT,
                                ctx.target_id,
                                {"url": r, "source": f"api_mapper:{source_label}", "confidence": confidence}
                            )
                        )
                        
                        # Extract and save parameters
                        for p in extract_parameters(r):
                            tm.add_parameter(ctx.target_id, p)
                        
                        discovered_count += 1

                if discovered_count > 0:
                    tm.append_log(
                        ctx.target_id,
                        f"    [api] {url.split('/')[-1]} -> Found {discovered_count} endpoints/routes"
                    )

        await asyncio.gather(*(analyze(u) for u in js_urls))

@register_step("smart_fuzz")
async def step_smart_fuzz(ctx: ScanContext, batch: List[str], tm) -> None:
    """Uses AI to perform targeted, intelligent fuzzing on discovered API routes."""
    target_data = tm.get_target(ctx.target_id)
    api_routes = target_data.get("api_routes", {})
    if not api_routes: return
    
    tm.append_log(ctx.target_id, "    [ai] Starting smart fuzzing on mapped API routes...")
    
    # Consolidate all routes for AI review
    all_routes = []
    for prefix, routes in api_routes.items():
        for r in routes: all_routes.append(f"{prefix} -> {r}")
        
    fuzz_plan = await _run_ai_task("api_security", 
        "Based on these discovered API routes, generate 3 high-priority fuzzing payloads or attack scenarios (e.g. Mass Assignment, BOLA, Injection).",
        context_data={"api_map": all_routes[:50]})
    
    tm.append_log(ctx.target_id, f"    [ai] Strategic Fuzzing Plan: {fuzz_plan[:300]}...")
    
    # Log the AI's plan as a finding if it's high value
    if "Attack:" in fuzz_plan or "Vulnerability:" in fuzz_plan:
        tm.add_finding(ctx.target_id, "info", "AI Smart Fuzzing Strategy", fuzz_plan[:1000])

# ── Patterns ──────────────────────────────────────────────────────────────────

_SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    "google_api": re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    "slack_token": re.compile(r"\b(xox[baprs]-[0-9a-zA-Z]{10,48})\b"),
    "github_token": re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,})\b"),
    "jwt_token": re.compile(r"\b(ey[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b"),
    "firebase": re.compile(r"AIzaSy[A-Za-z0-9_-]{33}"),
    "stripe": re.compile(r"sk_live_[0-9a-zA-Z]{24}"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
}

# ── Registry Export ───────────────────────────────────────────────────────────
ALL_STEPS = list(STEP_REGISTRY.keys())
