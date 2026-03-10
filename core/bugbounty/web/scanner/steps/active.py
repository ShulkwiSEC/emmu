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
    from core.bugbounty.web.scanner.pipeline import ReconPipeline
    
    # Force pause check before starting
    while tm.is_paused(ctx.target_id):
        await asyncio.sleep(2.0)

    # Use global subprocess semaphore if available to prevent system exhaustion
    # Note: We assume ReconPipeline is initialized and has _process_sem
    # If not (e.g. manual CLI), we proceed without limit.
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
                output = stdout.decode(errors="ignore")
                return output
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

def _write_batch(items: List[str]) -> str:
    """Writes a batch file to a temporary location and returns the path."""
    fd, path = tempfile.mkstemp(suffix=".txt", prefix="emmu_")
    with os.fdopen(fd, 'w') as f:
        f.write("\n".join(items) + "\n")
    return path

# ── Steps ─────────────────────────────────────────────────────────────────────
async def batch_httpx_probe(ctx: ScanContext, batch: List[str], add_ep, add_tech, tm):
    """Probe hosts using httpx JSON output (clean parser)."""

    if not batch:
        return

    batch_file = _write_batch(batch)
    wsl_batch = ctx.wsl_path(batch_file)

    cmd = _build_cmd([
        "httpx-toolkit",
        "-l", wsl_batch,
        "-json",
        "-title",
        "-tech-detect",
        "-silent",
        "-threads", "10"
    ], ctx)

    output = await _run(cmd, ctx, tm, timeout=300)

    found = 0

    for line in output.splitlines():

        # skip banners or garbage
        if not line.startswith("{"):
            continue

        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue

        url = data.get("url")
        domain = data.get("input")
        title = data.get("title", "")

        if not url or not domain:
            continue

        domain = domain.lower().strip()

        await add_ep(url, "httpx")
        tm.update_subdomain(ctx.target_id, domain, title=title, is_live=True)

        found += 1

        # ---- IP extraction ----
        ips = data.get("a", [])
        if not ips:
            host = data.get("host")
            if host:
                ips = [host]

        for ip in ips:
            tm.add_ip(ctx.target_id, f"{domain}|{ip}")

        # ---- Technology detection ----
        techs = set()

        if data.get("technologies"):
            techs.update(data["technologies"])

        if data.get("webserver"):
            techs.add(data["webserver"])

        for tech in techs:
            tm.add_technology(ctx.target_id, f"{domain}|{tech}")

    tm.append_log(ctx.target_id, f"[httpx] Discovered {found} live endpoints")

    if os.path.exists(batch_file):
        os.unlink(batch_file)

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
    """Gospider logic — process targets from batch in parallel."""
    if not batch: return
    # Process up to 20 targets from the batch concurrently
    targets = [f"http://{b}" if not b.startswith("http") else b for b in batch[:20]]
    
    async def _run_gospider(host):
        cmd = _build_cmd(["gospider", "-s", host, "-d", "2", "--other-source", "--silent"], ctx)
        output = await _run(cmd, ctx, tm, timeout=120)
        found = 0
        for line in output.splitlines():
            if " - " in line:
                u = line.split(" - ")[-1].strip()
                if u.startswith("http"):
                    await add_ep(u, "gospider")
                    if ".js" in u.lower(): tm.add_js_asset(ctx.target_id, u)
                    found += 1
        return found

    tasks = [asyncio.create_task(_run_gospider(h)) for h in targets]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    total_found = sum(r for r in results if isinstance(r, int))
    if total_found > 0:
        tm.append_log(ctx.target_id, f"    [gospider] Found {total_found} URLs across {len(targets)} hosts")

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
