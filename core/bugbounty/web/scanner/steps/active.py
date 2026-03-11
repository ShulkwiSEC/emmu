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
from typing import List, Dict
from urllib.parse import urlparse
import time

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
                        add_ip(f"{full_host}|{ip}")
        except Exception: pass

async def batch_cloud_enum(ctx: ScanContext, batch: List[str], tm) -> None:
    cmd = _build_cmd(["cloud_enum", "-k", ctx.domain, "-t", "20", "-qs"], ctx)
    await _run(cmd, ctx, tm, timeout=300)

async def shodan_dorks_intelligence(ctx: ScanContext, tm) -> None:
    """Register target domain and its subdomains with the global Shodan batcher for optimized dorking."""
    from core.bugbounty.web.scanner.pipeline import ReconPipeline
    
    # Get all subdomains found so far
    subdomains = tm.get_subdomains(ctx.target_id)
    
    # We always include the main domain
    all_found = list(set([ctx.domain] + subdomains))
    
    if hasattr(ReconPipeline, "_instance") and ReconPipeline._instance:
        tm.append_log(ctx.target_id, f"[*] Shodan Intelligence: Registering {len(all_found)} domains for optimized dorking...")
        # Register main domain as a 'root' for cert-based ssl: dorking
        await ReconPipeline._instance._shodan_batcher.add_root(ctx.domain, ctx.target_id)
        # Register all domains for batched hostname: dorking
        for d in all_found:
            await ReconPipeline._instance._shodan_batcher.add_subdomain(d, ctx.target_id)
    else:
        tm.append_log(ctx.target_id, "[!] Shodan Intelligence: Running standalone.")
        # Standalone still uses the optimized batched function
        await shodan_dorks_intelligence_batched(all_found, {d: ctx.target_id for d in all_found}, is_root_only=True)
        await shodan_dorks_intelligence_batched(all_found, {d: ctx.target_id for d in all_found}, is_root_only=False)

async def shodan_dorks_intelligence_batched(domains: List[str], domain_map: Dict[str, str], is_root_only: bool = False) -> None:
    """Optimized Shodan Recon — Queries large domain batches (up to 100) with ultra-verbose error logging."""
    import yaml
    from core.bugbounty.targets import TARGET_MANAGER as tm
    
    key = Config.SHODAN_API_KEY.strip()
    def log_all(msg):
        # Unique target IDs to avoid duplicate logs in mult-domain batches for same target
        tids = set(domain_map.values())
        for tid in tids:
            tm.append_log(tid, msg)

    if not key:
        log_all("[!] Shodan Intelligence: API Key missing in Config.")
        return

    db_path = os.path.join("core", "bugbounty", "utils", "dataset", "shodan_dorks_database.yaml")
    if not os.path.exists(db_path):
        log_all(f"[!] Shodan Intelligence: Database YAML not found at {db_path}")
        return

    try:
        with open(db_path, 'r') as f:
            database = yaml.safe_load(f)
    except Exception as e:
        log_all(f"[!] Shodan Intelligence: Error loading YAML: {e}")
        return

    joined_domains = ",".join(domains)
    mode_label = "ROOT (ssl:)" if is_root_only else "SUBS (hostname:)"
    log_all(f"\n═══ 📡 SHODAN {mode_label} — {len(domains)} targets ═══")
    
    async with aiohttp.ClientSession() as session:
        for category, dorks in database.items():
            if not isinstance(dorks, list): continue
            
            for item in dorks:
                dork = item.get("dork")
                if not dork: continue
                
                # CHOOSE FILTER BASED ON MODE
                if is_root_only:
                    # ssl: is broad, often one root domain is enough to find all subs on that cert
                    query = f"ssl:{joined_domains} {dork}"
                else:
                    # hostname: is specific for catching leaks on un-indexed or secondary hosts
                    query = f"hostname:{joined_domains} {dork}"

                # Log truncated query for readability
                log_all(f"  [$] Shodan API: {query[:120]}..." if len(query) > 120 else f"  [$] Shodan API: {query}")
                
                try:
                    params = {"key": key, "query": query}
                    async with session.get("https://api.shodan.io/shodan/host/search", params=params, timeout=TIMEOUT) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            matches = data.get("matches", [])
                            total = data.get("total", 0)
                            
                            if total > 0:
                                log_all(f"      [+] Found {total} matches for dork in this batch.")
                            
                            for m in matches:
                                ip = m.get("ip_str")
                                port = m.get("port")
                                hostnames = m.get("hostnames", []) or []
                                
                                # Match back to target
                                target_id = None
                                matched_domain = None
                                
                                for h in hostnames:
                                    h_lower = h.lower()
                                    for d in domains:
                                        if d in h_lower:
                                            matched_domain = d
                                            target_id = domain_map[d]
                                            break
                                    if target_id: break
                                
                                if not target_id:
                                    # Attempt reverse domain matching
                                    for d in domains:
                                        if any(d in hn.lower() for hn in hostnames):
                                            target_id = domain_map[d]
                                            matched_domain = d
                                            break

                                if target_id:
                                    intel_item = {
                                        "category": category,
                                        "dork": dork,
                                        "ip": ip,
                                        "port": port,
                                        "hostnames": hostnames,
                                        "severity": item.get("severity", "Info"),
                                        "description": item.get("description", ""),
                                        "hint": item.get("hint", ""),
                                        "tags": item.get("tags", []),
                                        "action": item.get("action", "").format(host=hostnames[0] if hostnames else ip, ip=ip),
                                        "timestamp": time.time()
                                    }
                                    tm.append_log(target_id, f"      [✔] Match Mapped to {matched_domain}: {ip}:{port}")
                                    tm.add_shodan_intel(target_id, intel_item)
                                    
                                    if "nuclei" in intel_item["action"] or item.get("severity", "").lower() in ["high", "critical"]:
                                        tm.add_finding(target_id, item.get("severity", "medium").lower(), 
                                                     f"Shodan: {item.get('description')}", 
                                                     f"Target: {hostnames[0] if hostnames else ip}:{port}\nHint: {item.get('hint')}\nAction: {intel_item['action']}")
                        
                        elif resp.status == 403:
                            body = await resp.text()
                            log_all(f"      [!] Shodan API Error 403 (Forbidden): {body}")
                            log_all("      [!] Hint: Queries with multiple filter values might require a paid Shodan tier.")
                            return
                        elif resp.status == 401:
                            log_all("      [!] Shodan API Error 401 (Unauthorized): Invalid API Key.")
                            return
                        elif resp.status == 429:
                            log_all("      [!] Shodan API Error 429 (Rate Limit): Backing off...")
                            await asyncio.sleep(10.0)
                        else:
                            body = await resp.text()
                            log_all(f"      [!] Shodan API Error {resp.status}: {body}")
                except Exception as e:
                    log_all(f"      [!] Request Exception: {e}")
                    continue

# ── Registry ──────────────────────────────────────────────────────────────────
ALL_STEPS = ["katana_spider", "gospider", "httpx_probe", "shodan", "naabu_ports", "cloud_enum", "js_discovery", "param_extract", "shodan_dorks"]
