"""
Active discovery steps — Phase 2, operates on batches of subdomains.
Overhauled for high-fidelity JSON parsing and aggressive crawling.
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
import tempfile
from typing import List
from urllib.parse import urlparse

import aiohttp

from core.core.config import Config
from core.bugbounty.web.scanner.context import ScanContext, ToolOutputSanitizer

logger = logging.getLogger(__name__)
TIMEOUT = aiohttp.ClientTimeout(total=60)

_GO_PATHS = Config.GO_BIN_PATH


# ── Shared helpers ────────────────────────────────────────────────────────────

def _build_cmd(parts: List[str], ctx: ScanContext) -> List[str]:
    if sys.platform != "win32":
        return parts
    prefix = f"export PATH=$PATH:{_GO_PATHS}; "
    cmd_str = prefix + " ".join(shlex.quote(str(p)) for p in parts)
    return ["kali", "run", cmd_str]

async def _run(cmd: List[str], ctx: ScanContext, tm, timeout: int = 300) -> str:
    """Helper to run subprocess and handle logging/errors with forceful cancellation support."""
    # Force pause check before starting
    while tm.is_paused(ctx.target_id):
        await asyncio.sleep(2.0)

    if tm:
        cmd_str = " ".join(shlex.quote(str(p)) for p in cmd)
        tm.append_log(ctx.target_id, f"[$] {cmd_str}")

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
            output = stdout.decode()
            return "\n".join(ToolOutputSanitizer.clean(l) for l in output.splitlines() if ToolOutputSanitizer.clean(l))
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

def _write_batch(items: List[str]) -> str:
    """Writes a batch file to a temporary location and returns the path."""
    fd, path = tempfile.mkstemp(suffix=".txt", prefix="emmu_")
    with os.fdopen(fd, 'w') as f:
        f.write("\n".join(items) + "\n")
    return path

# ── Steps ─────────────────────────────────────────────────────────────────────

async def batch_httpx_probe(ctx: ScanContext, batch: List[str], add_ep, add_tech, tm) -> None:
    """Probe live hosts with httpx using JSON for 100% parsing reliability."""
    if not batch: return
    
    # Write to local temp file to avoid WSL path/mount issues
    batch_file = _write_batch(batch)
    # Convert to WSL path if we are on Windows calling Kali
    wsl_batch = ctx.wsl_path(batch_file)

    cmd = _build_cmd([
        "httpx-toolkit", "-l", wsl_batch,
        "-json",'-title', "-silent", "-threads", "50"
    ], ctx)

    output = await _run(cmd, ctx, tm, timeout=300)
    found_count = 0
    for line in output.splitlines():
        try:
            data = json.loads(line)
            url = data.get("url")
            # Clean extraction: handle URLs or raw domains
            input_val = data.get("input", "")
            if "://" in input_val:
                domain_only = urlparse(input_val).netloc
            else:
                domain_only = input_val
            
            # Strip port and normalize
            domain_only = domain_only.split(":")[0]
            input_domain = domain_only.strip().lower()
            
            title = data.get("title", "")
            
            if url:
                await add_ep(url, "httpx")
                found_count += 1
                
                # Update subdomain info in DB with robust matching
                if input_domain:
                    tm.update_subdomain(ctx.target_id, input_domain, title=title, is_live=True)

                # Use 'host' field for IP if 'ip' is missing (httpx-toolkit specific)
                ip_addr = data.get("ip") or data.get("host")
                if ip_addr and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip_addr):
                    tm.add_ip(ctx.target_id, f"{input_domain}|{ip_addr}")
                
                # Collect technologies from both 'technologies' and 'webserver'
                techs = set(data.get("technologies", []))
                if data.get("webserver"):
                    techs.add(data.get("webserver"))
                
                for t in techs:
                    tm.add_technology(ctx.target_id, f"{input_domain}|{t}")
        except: continue
    
    tm.append_log(ctx.target_id, f"    [httpx] Discovered {found_count} live endpoints")
    if os.path.exists(batch_file): os.unlink(batch_file)

async def batch_katana_spider(ctx: ScanContext, batch: List[str], add_ep, tm) -> None:
    """Crawl with katana — full batch processing."""
    if not batch: return
    batch_file = _write_batch(batch)
    wsl_batch = ctx.wsl_path(batch_file)

    cmd = _build_cmd([
        "katana", "-list", wsl_batch,
        "-d", "2", "-jc", "-jsl", "-kf", "all", "-silent"
    ], ctx)

    output = await _run(cmd, ctx, tm, timeout=400)
    found_count = 0
    for line in output.splitlines():
        u = line.strip()
        if u.startswith("http"):
            await add_ep(u, "katana")
            found_count += 1
            if ".js" in u.lower(): tm.add_js_asset(ctx.target_id, u)
    
    tm.append_log(ctx.target_id, f"    [katana] Found {found_count} new URLs")
    if os.path.exists(batch_file): os.unlink(batch_file)

async def batch_gospider(ctx: ScanContext, batch: List[str], add_ep, tm) -> None:
    """Gospider logic — process top 10 most promising targets from batch."""
    if not batch: return
    targets = [f"http://{b}" if not b.startswith("http") else b for b in batch[:10]]
    for host in targets:
        cmd = _build_cmd(["gospider", "-s", host, "-d", "2", "--other-source", "--silent"], ctx)
        output = await _run(cmd, ctx, tm, timeout=120)
        for line in output.splitlines():
            if " - " in line:
                u = line.split(" - ")[-1].strip()
                if u.startswith("http"):
                    await add_ep(u, "gospider")
                    if ".js" in u.lower(): tm.add_js_asset(ctx.target_id, u)

async def batch_js_discovery(ctx: ScanContext, batch: List[str], tm) -> None:
    """Explicitly hunt for JS files using subjs."""
    if not batch: return
    urls_file = _write_batch(batch)
    wsl_batch = ctx.wsl_path(urls_file)

    cmd = _build_cmd(["subjs", "-i", wsl_batch], ctx)
    output = await _run(cmd, ctx, tm, timeout=120)
    found_count = 0
    for line in output.splitlines():
        js = line.strip()
        if js.startswith("http") and ".js" in js.lower():
            tm.add_js_asset(ctx.target_id, js)
            found_count += 1
    if found_count > 0:
        tm.append_log(ctx.target_id, f"    [js_discovery] Found {found_count} JS files")
    if os.path.exists(urls_file): os.unlink(urls_file)

async def batch_param_extract(ctx: ScanContext, batch: List[str], tm) -> None:
    found_urls = set()
    for item in batch:
        if "?" in item and urlparse(item).query:
            found_urls.add(item)
    for url in found_urls:
        tm.add_parameter(ctx.target_id, url)

async def batch_naabu_ports(ctx: ScanContext, batch: List[str], add_port, tm) -> None:
    if not batch: return
    batch_file = _write_batch(batch)
    wsl_batch = ctx.wsl_path(batch_file)
    cmd = _build_cmd(["naabu", "-l", wsl_batch, "-top-ports", "100", "-silent"], ctx)
    output = await _run(cmd, ctx, tm, timeout=300)
    for line in output.splitlines():
        if ":" in line:
            tm.add_port(ctx.target_id, line.strip())
    if os.path.exists(batch_file): os.unlink(batch_file)

async def batch_shodan(ctx: ScanContext, batch: List[str], add_ip, tm) -> None:
    key = Config.SHODAN_API_KEY
    if not key: return
    async with aiohttp.ClientSession() as s:
        try:
            async with s.get(f"https://api.shodan.io/dns/domain/{ctx.domain}", params={"key": key}, timeout=TIMEOUT) as resp:
                data = await resp.json(content_type=None)
                for r in data.get("data", []):
                    sub = r.get("subdomain", "")
                    ip = r.get("value", "")
                    if ip and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                        full_host = f"{sub}.{ctx.domain}" if sub else ctx.domain
                        await add_ip(f"{full_host}|{ip}")
        except Exception: pass

async def batch_cloud_enum(ctx: ScanContext, batch: List[str], tm) -> None:
    cmd = _build_cmd(["cloud_enum", "-k", ctx.domain, "-t", "20", "-qs"], ctx)
    await _run(cmd, ctx, tm, timeout=300)

# ── Registry ──────────────────────────────────────────────────────────────────
ALL_STEPS = ["katana_spider", "gospider", "httpx_probe", "shodan", "naabu_ports", "cloud_enum", "js_discovery", "param_extract"]
