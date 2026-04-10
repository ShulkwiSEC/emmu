"""
Passive recon steps — run fully concurrently in Phase 1.

Each step coroutine signature:
    async def step_<name>(ctx: ScanContext, add_sub, add_ep, tm) -> None

PERFORMANCE FIXES:
  - _get_json / _get_text: accept an existing session instead of creating a new
    one per call. Each step now owns exactly ONE session for its lifetime.
  - All sessions pass Accept-Encoding: gzip, deflate to avoid brotli decode
    crashes that were silently eating results and leaving sessions open.
  - TIMEOUT tightened: per-request 30s instead of 60s to fail fast on dead APIs.
"""

from __future__ import annotations

import logging
from typing import Awaitable, Callable, List, Dict
import sys
import aiohttp
import asyncio
import os
import time
import re
import yaml

from core.core.config import Config
from core.bugbounty.web.scanner.context import ScanContext, ToolOutputSanitizer
from core.bugbounty.web.scanner.util import build_cross_platform_command, run_subprocess

logger = logging.getLogger(__name__)

# Per-request timeout — tight enough to fail fast, generous enough for slow APIs.
_REQ_TIMEOUT    = aiohttp.ClientTimeout(total=30)
# Safe headers applied to every session to avoid brotli decode crashes.
_SAFE_HEADERS   = {"Accept-Encoding": "gzip, deflate"}

# Connector and retry defaults
_CONNECTOR_LIMIT = 40
_CONNECTOR_LIMIT_PER_HOST = 6
_MAX_HTTP_RETRIES = 2
_RETRY_BACKOFF_BASE = 0.5


def _make_session(headers: Dict[str, str] = None, timeout: aiohttp.ClientTimeout = None, ssl_verify: bool = False):
    hdrs = dict(_SAFE_HEADERS)
    if headers:
        hdrs.update(headers)
    connector = aiohttp.TCPConnector(limit=_CONNECTOR_LIMIT, limit_per_host=_CONNECTOR_LIMIT_PER_HOST, ssl=not ssl_verify)
    return aiohttp.ClientSession(headers=hdrs, timeout=timeout or _REQ_TIMEOUT, connector=connector)

AddFn = Callable[[str, str], Awaitable[None]]


# ── Helpers ───────────────────────────────────────────────────────────────────

async def _get_json(
    session: aiohttp.ClientSession,
    url: str,
    tm=None,
    target_id=None,
    **kwargs,
):
    """
    GET JSON with the provided session.
    FIX: no longer creates its own ClientSession — callers must provide one.
    This eliminates hundreds of leaked / unclosed sessions per scan.
    """
    attempt = 0
    while attempt <= _MAX_HTTP_RETRIES:
        try:
            async with session.get(url, **kwargs) as r:
                if r.status >= 400 and tm and target_id:
                    tm.append_log(target_id, f"[!] GET {url} returned status {r.status}")
                return await r.json(content_type=None)
        except Exception as e:
            attempt += 1
            msg = f"GET {url} failed (attempt {attempt}): {e}"
            logger.debug(msg)
            if tm and target_id:
                tm.append_log(target_id, f"[!] {msg}")
            if attempt > _MAX_HTTP_RETRIES:
                return {}
            await asyncio.sleep(_RETRY_BACKOFF_BASE * (2 ** (attempt - 1)))


async def _get_text(
    session: aiohttp.ClientSession,
    url: str,
    tm=None,
    target_id=None,
    **kwargs,
) -> str:
    """
    GET text with the provided session.
    FIX: same as _get_json — no per-call session creation.
    """
    attempt = 0
    while attempt <= _MAX_HTTP_RETRIES:
        try:
            async with session.get(url, **kwargs) as r:
                if r.status >= 400 and tm and target_id:
                    tm.append_log(target_id, f"[!] GET {url} returned status {r.status}")
                return await r.text()
        except Exception as e:
            attempt += 1
            msg = f"GET {url} failed (attempt {attempt}): {e}"
            logger.debug(msg)
            if tm and target_id:
                tm.append_log(target_id, f"[!] {msg}")
            if attempt > _MAX_HTTP_RETRIES:
                return ""
            await asyncio.sleep(_RETRY_BACKOFF_BASE * (2 ** (attempt - 1)))


# ── Shared helpers ────────────────────────────────────────────────────────────

def _build_cmd(parts: List[str], ctx: ScanContext) -> List[str]:
    return build_cross_platform_command(parts, Config.GO_BIN_PATH)


async def _run(cmd: List[str], ctx: ScanContext, tm, timeout: int = 300) -> str:
    """Wrapped runner using the centralized robust implementation."""
    try:
        caller_name = sys._getframe(1).f_code.co_name
        step_name = caller_name.replace("step_", "").replace("batch_", "")
    except Exception:
        step_name = None

    _GO_PATHS = Config.GO_BIN_PATH
    return await run_subprocess(
        cmd=cmd,
        target_id=ctx.target_id,
        workspace=ctx.workspace,
        tm=tm,
        step_name=step_name,
        timeout=timeout,
        go_paths=_GO_PATHS
    )


# ── Steps ─────────────────────────────────────────────────────────────────────

async def step_subfinder(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    subs_file = ctx.path("subdomains_subfinder.txt")
    wsl_out   = ctx.wsl_path(subs_file)
    cmd_parts = ["subfinder", "-d", ctx.domain, "-all", "-silent", "-o", wsl_out]
    cmd       = _build_cmd(cmd_parts, ctx)
    output    = await _run(cmd, ctx, tm, timeout=400)
    for line in output.splitlines():
        sub = ToolOutputSanitizer.parse_subdomain(line)
        if sub:
            await add_sub(sub, "subfinder")
    await add_sub(ctx.domain, "seed")


async def step_securitytrails(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    key = Config.SECURITYTRAILS_API_KEY
    if not key:
        return
    # FIX: one session for the entire step, not one per request
    async with _make_session(headers={"APIKEY": key}) as s:
        data = await _get_json(
            s,
            f"https://api.securitytrails.com/v1/domain/{ctx.domain}/subdomains",
            tm=tm, target_id=ctx.target_id,
            params={"children_only": "false", "include_inactive": "true"},
        )
        for sub in data.get("subdomains", []):
            await add_sub(f"{sub}.{ctx.domain}", "securitytrails")


async def step_hackertarget(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    params = {"q": ctx.domain}
    if Config.HACKERTARGET_API_KEY:
        params["apikey"] = Config.HACKERTARGET_API_KEY
    async with _make_session() as s:
        text = await _get_text(
            s, "https://api.hackertarget.com/hostsearch/",
            params=params, tm=tm, target_id=ctx.target_id,
        )
        for line in text.splitlines():
            if "," in line:
                sub = line.split(",")[0].strip()
                if sub:
                    await add_sub(sub, "hackertarget")


async def step_webarchive(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    async with _make_session() as s:
        text = await _get_text(
            s,
            f"http://web.archive.org/cdx/search/cdx"
            f"?url=*.{ctx.domain}/*&output=text&fl=original&collapse=urlkey&limit=50000",
            tm=tm, target_id=ctx.target_id,
        )
        for line in text.splitlines():
            clean = ToolOutputSanitizer.clean(line)
            if clean and clean.startswith("http"):
                await add_ep(clean, "webarchive")


async def step_bufferover(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    async with _make_session() as s:
        data = await _get_json(
            s, f"https://dns.bufferover.run/dns?q=.{ctx.domain}",
            tm=tm, target_id=ctx.target_id,
        )
        records = data.get("FDNS_A", []) + data.get("RDNS", [])
        for r in records:
            parts = r.split(",")
            if parts:
                sub = parts[-1]
                if sub.endswith(f".{ctx.domain}"):
                    await add_sub(sub, "bufferover")


async def step_urlscan(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    key = Config.URLSCAN_API_KEY
    if not key:
        return
    async with _make_session(headers={"API-Key": key}) as s:
        data = await _get_json(
            s, "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{ctx.domain}", "size": 1000},
            tm=tm, target_id=ctx.target_id,
        )
        for r in data.get("results", []):
            url = r.get("page", {}).get("url")
            if url:
                await add_ep(url, "urlscan")


async def step_alienvault(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    key = Config.ALIENVAULT_API_KEY
    if not key:
        return
    async with _make_session(headers={"X-OTX-API-KEY": key}) as s:
        data = await _get_json(
            s,
            f"https://otx.alienvault.com/api/v1/indicators/domain/{ctx.domain}/url_list",
            params={"limit": 500, "page": 1},
            tm=tm, target_id=ctx.target_id,
        )
        for r in data.get("url_list", []):
            url = r.get("url")
            if url:
                await add_ep(url, "alienvault")


async def step_virustotal(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    key = Config.VIRUSTOTAL_API_KEY
    if not key:
        return
    async with _make_session(headers={"x-apikey": key}) as s:
        data = await _get_json(
            s,
            f"https://www.virustotal.com/api/v3/domains/{ctx.domain}/subdomains",
            params={"limit": 40},
            tm=tm, target_id=ctx.target_id,
        )
        for r in data.get("data", []):
            await add_sub(r["id"], "virustotal")


async def step_shodan_dorks(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    """Register target domain and its subdomains with the global Shodan batcher for optimized dorking."""
    from core.bugbounty.web.scanner.pipeline import ReconPipeline
    
    # Get all subdomains found so far
    subdomains = tm.get_subdomains(ctx.target_id)
    all_found = list(set([ctx.domain] + subdomains))
    
    if hasattr(ReconPipeline, "_instance") and ReconPipeline._instance:
        tm.append_log(ctx.target_id, f"[*] Shodan Intelligence: Registering {len(all_found)} domains for optimized dorking...")
        await ReconPipeline._instance._shodan_batcher.add_root(ctx.domain, ctx.target_id)
        for d in all_found:
            await ReconPipeline._instance._shodan_batcher.add_subdomain(d, ctx.target_id)
    else:
        tm.append_log(ctx.target_id, "[!] Shodan Intelligence: Running standalone.")
        await shodan_dorks_intelligence_batched(all_found, {d: ctx.target_id for d in all_found}, is_root_only=True)
        await shodan_dorks_intelligence_batched(all_found, {d: ctx.target_id for d in all_found}, is_root_only=False)


async def shodan_dorks_intelligence_batched(domains: List[str], domain_map: Dict[str, str], is_root_only: bool = False) -> None:
    """Optimized Shodan Recon — Queries large batches in parallel with ultra-verbose logging."""
    from core.bugbounty.targets import TARGET_MANAGER as tm
    
    key = (Config.SHODAN_API_KEY or "").strip()
    def log_all(msg):
        tids = set(domain_map.values())
        for tid in tids:
            tm.append_log(tid, msg)

    if not key:
        log_all("[!] Shodan Intelligence: API Key missing. Skipping.")
        return

    _HERE = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.normpath(os.path.join(_HERE, "..", "..", "utils", "dataset", "shodan_patterns.yaml"))
    if not os.path.exists(db_path):
        db_path_legacy = os.path.join(os.getcwd(), "core", "bugbounty", "utils", "dataset", "shodan_patterns.yaml")
        if os.path.exists(db_path_legacy):
            db_path = db_path_legacy
        else:
            log_all(f"[!] Shodan Intelligence: Database YAML not found at {db_path}")
            return

    try:
        with open(db_path, 'r', encoding='utf-8') as f:
            database = yaml.safe_load(f)
    except Exception as e:
        log_all(f"[!] Shodan Intelligence: Error loading YAML: {e}")
        return

    filter_key = "ssl.cert.subject.cn" if is_root_only else "hostname"
    domain_query_part = " OR ".join([f'{filter_key}:"{d}"' for d in domains])
    if len(domains) > 1:
        domain_query_part = f"({domain_query_part})"

    query_sem = asyncio.Semaphore(10)
    
    async def run_dork(dork_item, category):
        dork = dork_item.get("dork")
        if not dork: return
        query = f"{domain_query_part} {dork}"
        if len(query) > 900: return
        
        async with query_sem:
            try:
                async with _make_session() as session:
                    params = {"key": key, "query": query}
                    async with session.get("https://api.shodan.io/shodan/host/search", params=params, timeout=30) as resp:
                        if resp.status == 200:
                            data = await resp.json(content_type=None)
                            if "error" in data: return
                            matches = data.get("matches", [])
                            count = data.get("total", 0)
                            if count > 0:
                                fallback_domain = list(domain_map.keys())[0] if domain_map else None
                                fallback_target_id = domain_map.get(fallback_domain) if fallback_domain else None
                                for m in matches:
                                    ip, port = m.get("ip_str"), m.get("port")
                                    hostnames = m.get("hostnames", []) or []
                                    target_id = None
                                    for h in (hostnames + m.get("domains", []) or []):
                                        h_l = h.lower()
                                        for d in domain_map.keys():
                                            if h_l == d or h_l.endswith(f".{d}"):
                                                target_id = domain_map[d]
                                                break
                                        if target_id: break
                                    if not target_id: target_id = fallback_target_id
                                    if target_id:
                                        host_display = hostnames[0] if hostnames else ip
                                        intel_item = {
                                            "category": category, "dork": dork, "ip": ip, "port": port,
                                            "hostnames": hostnames, "severity": dork_item.get("severity", "Info"),
                                            "description": dork_item.get("description", ""),
                                            "hint": dork_item.get("hint", ""), "tags": dork_item.get("tags", []),
                                            "action": dork_item.get("action", "").format(host=host_display, ip=ip),
                                            "timestamp": time.time()
                                        }
                                        tm.add_shodan_intel(target_id, intel_item)
                                        if dork_item.get("severity", "").lower() in ["high", "critical"]:
                                            tm.add_finding(target_id, dork_item.get("severity", "medium").lower(), 
                                                         f"Shodan Intelligence: {dork_item.get('description')}", 
                                                         f"Target: {host_display}:{port}\nCategory: {category}\nDork: {dork}\nAction: {intel_item['action']}")
            except Exception as e:
                logger.debug(f"shodan dork failed: {e}")

    tasks = []
    for cat, dorks in database.items():
        if isinstance(dorks, list):
            for d in dorks: tasks.append(run_dork(d, cat))
    if tasks: await asyncio.gather(*tasks, return_exceptions=True)


# ── Registry ──────────────────────────────────────────────────────────────────

ALL_STEPS = [
    "subfinder",
    "securitytrails",
    "hackertarget",
    "webarchive",
    "bufferover",
    "urlscan",
    "alienvault",
    "virustotal",
    "shodan_dorks",
]

STEP_FN = {
    "subfinder":       step_subfinder,
    "securitytrails":  step_securitytrails,
    "hackertarget":    step_hackertarget,
    "webarchive":      step_webarchive,
    "bufferover":      step_bufferover,
    "urlscan":         step_urlscan,
    "alienvault":      step_alienvault,
    "virustotal":      step_virustotal,
    "shodan_dorks":    step_shodan_dorks,
}
