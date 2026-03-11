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
    """Optimized Shodan Recon — Queries large batches in parallel with ultra-verbose logging."""
    import yaml
    from core.bugbounty.targets import TARGET_MANAGER as tm
    
    key = (Config.SHODAN_API_KEY or "").strip()
    def log_all(msg):
        # Unique target IDs to avoid duplicate logs in mult-domain batches for same target
        tids = set(domain_map.values())
        for tid in tids:
            tm.append_log(tid, msg)

    if not key:
        log_all("[!] Shodan Intelligence: API Key missing in Config. Skipping.")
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
    filter_key = "ssl" if is_root_only else "hostname"
    
    # ── Optimized Query Construction ──────────────────
    # Shodan doesn't support comma separation for all filters. 
    # We must use: (filter:"d1" OR filter:"d2") dork
    domain_query_part = " OR ".join([f'{filter_key}:"{d}"' for d in domains])
    if len(domains) > 1:
        domain_query_part = f"({domain_query_part})"

    log_all(f"\n═══ 📡 SHODAN {mode_label} STARTED — {len(domains)} domains ═══")
    
    # ── Parallel Query Execution ──────────────────────
    query_sem = asyncio.Semaphore(5)
    total_found = 0
    
    async def run_dork(dork_item, category):
        nonlocal total_found
        dork = dork_item.get("dork")
        if not dork: return 0
        
        query = f"{domain_query_part} {dork}"
        if len(query) > 950:
            log_all(f"  [!] Query too long ({len(query)} chars). Consider smaller batches.")
            return 0
        
        async with query_sem:
            try:
                log_all(f"  [$] Shodan API Call: {query[:100]}...")
                
                async with aiohttp.ClientSession() as session:
                    params = {"key": key, "query": query}
                    async with session.get("https://api.shodan.io/shodan/host/search", params=params, timeout=TIMEOUT) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            matches = data.get("matches", [])
                            total = data.get("total", 0)
                            
                            if total > 0:
                                log_all(f"      [+] Found {total} matches for dork: {dork}")
                                total_found += total
                                for m in matches:
                                    ip = m.get("ip_str")
                                    port = m.get("port")
                                    hostnames = m.get("hostnames", []) or []
                                    
                                    # Match back to target
                                    target_id = None
                                    matched_domain = None
                                    for h in hostnames:
                                        h_lower = h.lower()
                                        for d in domain_map.keys():
                                            if d in h_lower:
                                                matched_domain = d
                                                target_id = domain_map[d]
                                                break
                                        if target_id: break
                                    
                                    if not target_id:
                                        # Fallback search in cert or reverse dns
                                        for d in domain_map.keys():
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
                                            "severity": dork_item.get("severity", "Info"),
                                            "description": dork_item.get("description", ""),
                                            "hint": dork_item.get("hint", ""),
                                            "tags": dork_item.get("tags", []),
                                            "action": dork_item.get("action", "").format(host=hostnames[0] if hostnames else ip, ip=ip),
                                            "timestamp": time.time()
                                        }
                                        tm.append_log(target_id, f"      [✔] Match Mapped to {matched_domain}: {ip}:{port}")
                                        tm.add_shodan_intel(target_id, intel_item)
                                        
                                        if "nuclei" in intel_item["action"] or dork_item.get("severity", "").lower() in ["high", "critical"]:
                                            tm.add_finding(target_id, dork_item.get("severity", "medium").lower(), 
                                                         f"Shodan: {dork_item.get('description')}", 
                                                         f"Target: {hostnames[0] if hostnames else ip}:{port}\nHint: {dork_item.get('hint')}\nAction: {intel_item['action']}")
                                return total
                            else:
                                log_all(f"      [-] No matches for: {dork}")
                                return 0
                        elif resp.status == 403:
                            body = await resp.text()
                            log_all(f"      [!] Shodan API Error 403 (Forbidden): {body}")
                            return 0
                        elif resp.status == 429:
                            log_all("      [!] Shodan API Error 429 (Rate Limit). Backing off.")
                            await asyncio.sleep(5.0)
                            return 0
                        else:
                            log_all(f"      [!] Shodan API Error {resp.status}")
                            return 0
            except Exception as e:
                log_all(f"      [!] Query Exception: {e}")
                return 0

    # Collect all tasks
    tasks = []
    for category, dorks in database.items():
        if not isinstance(dorks, list): continue
        for item in dorks:
            tasks.append(run_dork(item, category))
    
    if tasks:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        total_found = sum(r for r in results if isinstance(r, int))
        log_all(f"═══ 📡 SHODAN {mode_label} COMPLETE — Found {total_found} matches total ═══\n")

# ── Registry ──────────────────────────────────────────────────────────────────
ALL_STEPS = ["katana_spider", "gospider", "httpx_probe", "shodan", "naabu_ports", "cloud_enum", "js_discovery", "param_extract", "shodan_dorks"]
