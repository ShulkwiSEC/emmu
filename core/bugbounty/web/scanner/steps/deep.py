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

from core.core.config import Config
from core.bugbounty.web.scanner.context import ScanContext, ToolOutputSanitizer
from core.core.cortex import CORTEX, Event, EventType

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

def _build_cmd(parts: List[str], ctx: ScanContext) -> List[str]:
    if sys.platform != "win32":
        return parts
    prefix = f"export PATH=$PATH:{_GO_PATHS}; "
    cmd_str = prefix + " ".join(shlex.quote(str(p)) for p in parts)
    return ["kali", "run", cmd_str]

async def _run(cmd: List[str], ctx: ScanContext, tm, timeout: int = 600) -> str:
    """Helper to run subprocess and handle logging/errors with forceful cancellation support."""
    from core.bugbounty.web.scanner.pipeline import ReconPipeline
    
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
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
                return stdout.decode(errors="ignore")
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
                                        tm.add_secret(ctx.target_id, f"[{name.upper()}] in {url}: {match_str[:20]}...")
                                        await CORTEX.publish(Event(EventType.NEW_SECRET, ctx.target_id, {"secret": match_str, "type": name, "url": url}))
                                        found_any = True
                            
                            # 2. Entropy Analysis for potential custom keys
                            words = re.findall(r"['\"]([a-zA-Z0-9\/\+\=]{20,})['\"]", content)
                            for w in set(words):
                                if _calculate_entropy(w) > 4.5:
                                    tm.add_secret(ctx.target_id, f"[HIGH ENTROPY] in {url}: {w[:20]}...")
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
    """Probes subdomains for LFI vulnerabilities."""
    # Extract unique hosts from batch
    hosts = list(set(urlparse(u).netloc for u in batch if u.startswith("http")))
    if not hosts: return

    LFI_PAYLOADS = [
        "/../../../../etc/passwd",
        "/../../../../../../../../etc/passwd",
        "/..%2f..%2f..%2f..%2fetc/passwd"
    ]
    
    sem = asyncio.Semaphore(15)
    async def _check(host):
        async with sem:
            for payload in LFI_PAYLOADS:
                # We use curl via kali run to match the user's request for --path-as-is
                target_url = f"http://{host}{payload}"
                cmd = _build_cmd(["curl", "-k", "--path-as-is", target_url, "-L", "-s"], ctx)
                output = await _run(cmd, ctx, tm, timeout=30)
                
                if "root:x:0:0:root" in output:
                    tm.add_finding(ctx.target_id, "critical", "Local File Inclusion (LFI)", f"LFI vulnerability confirmed on {host} via {payload}")
                    tm.update_subdomain(ctx.target_id, host, is_lfi=True)
                    break # Stop if one payload works
    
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

@register_step("api_mapper")
async def step_api_mapper(ctx: ScanContext, batch: List[str], tm) -> None:
    """
    Semantic API Mapper: Uses AI to reconstruct API endpoints from code logic 
    (Hotspot Analysis) rather than relying on regex or static tools.
    """
    js_urls = [u for u in batch if ".js" in u.lower() and u.startswith("http")]
    if not js_urls: return
    
    tm.append_log(ctx.target_id, f"    [api] Semantic mapping running on {len(js_urls)} JS assets...")
    
    # 0. Quick Doc Check (Keep this, it's high value)
    doc_files = [u for u in batch if any(d in u.lower() for d in ["swagger", "openapi", "api-docs", "graphql", "wsdl"])]
    for doc in doc_files[:5]:
        try:
            async with aiohttp.ClientSession() as s:
                async with s.get(doc, timeout=10) as r:
                    if r.status == 200:
                        content = await r.text(errors="replace")
                        # Basic heuristics to confirm it's a doc before asking AI
                        if any(k in content.lower() for k in ["swagger", "openapi", "paths:", "routes"]):
                            tm.append_log(ctx.target_id, f"    [api] Analyzing documentation: {doc}")
                            doc_report = await _run_ai_task("api_security", 
                                f"Extract valid API routes from this documentation file. Return one route per line.",
                                context_data={"doc_content": content[:8000]})
                            for line in doc_report.splitlines():
                                if line.strip().startswith(("/", "http")):
                                    route = line.strip()
                                    tm.add_api_route(ctx.target_id, "Documentation", route)
                                    await CORTEX.publish(Event(EventType.NEW_ENDPOINT, ctx.target_id, {"url": route, "source": "documentation"}))
        except: pass

    # 1. Semantic Hotspot Analysis
    # We look for *intent* (network calls), not *patterns* (urls).
    HOTSPOT_KEYWORDS = [
        "axios", "fetch(", "XMLHttpRequest", "$.ajax", "http.", 
        "api/", "v1/", "v2/", "v3/", "graphql",
        ".get(", ".post(", ".put(", ".delete(", 
        "route", "endpoint", "baseUrl", "rootUrl"
    ]
    
    sem = asyncio.Semaphore(10)
    async def _analyze_semantics(url):
        async with sem:
            try:
                async with aiohttp.ClientSession() as s:
                    async with s.get(url, timeout=20) as r:
                        if r.status != 200: return
                        content = await r.text(errors="replace")
                        
                        # Find Hotspots
                        hotspots = []
                        lower_content = content.lower()
                        for keyword in HOTSPOT_KEYWORDS:
                            # Simple string search is faster/safer than regex for this phase
                            start = 0
                            while True:
                                idx = lower_content.find(keyword, start)
                                if idx == -1: break
                                
                                # Extract context window (+/- 150 chars)
                                snippet_start = max(0, idx - 150)
                                snippet_end = min(len(content), idx + 150)
                                snippet = content[snippet_start:snippet_end]
                                
                                # Clean up whitespace for token efficiency
                                snippet = " ".join(snippet.split())
                                hotspots.append(snippet)
                                
                                start = idx + len(keyword)
                                if len(hotspots) > 20: break # Cap per keyword
                            if len(hotspots) > 50: break # Cap per file

                        if not hotspots: return

                        # Deduplicate hotspots
                        unique_hotspots = list(set(hotspots))[:40] # Analyze top 40 unique contexts

                        tm.append_log(ctx.target_id, f"    [ai] Reconstructing APIs from {len(unique_hotspots)} logic snippets in {url.split('/')[-1]}")
                        
                        ai_prompt = (
                            "You are a Reverse Engineering Expert. I will provide code snippets from a JavaScript file.\n"
                            "Your goal is to RECONSTRUCT the API endpoints being called.\n"
                            "1. Look for string concatenation (e.g. `baseUrl + '/users'`) and infer the full path (e.g. `/api/users`).\n"
                            "2. Look for object properties (e.g. `endpoints: { login: '/auth/login' }`).\n"
                            "3. Look for direct calls (e.g. `axios.get('/api/data')`).\n"
                            "Return ONLY the discovered routes, one per line. If you are unsure of a variable, use {{placeholder}}."
                        )

                        api_report = await _run_ai_task("js_analyzer", ai_prompt, context_data={"snippets": unique_hotspots})
                        
                        for line in api_report.splitlines():
                            clean = line.strip()
                            # AI sanity check filters
                            if (clean.startswith("/") or clean.startswith("http")) and len(clean) > 2 and " " not in clean:
                                tm.add_api_route(ctx.target_id, "AI_Reconstruction", clean)
                                await CORTEX.publish(Event(EventType.NEW_ENDPOINT, ctx.target_id, {"url": clean, "source": "ai_reconstruction"}))
                                
                                # Also harvest parameters if visible
                                if "{" in clean or ":" in clean:
                                     # e.g. /users/{id} -> extract 'id'
                                     params = re.findall(r"[\{\:]([a-zA-Z0-9_]+)[\}]?", clean)
                                     for p in params: tm.add_parameter(ctx.target_id, p)

            except Exception as e:
                pass

    # Prioritize main app files (heuristically)
    main_files = [u for u in js_urls if any(x in u.lower() for x in ["main", "app", "index", "bundle", "common"])]
    if not main_files: main_files = js_urls[:10]
    
    await asyncio.gather(*[_analyze_semantics(u) for u in main_files[:15]])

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
