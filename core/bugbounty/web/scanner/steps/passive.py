"""
Passive recon steps — run fully concurrently in Phase 1.

Each step coroutine signature:
    async def step_<name>(ctx: ScanContext, add_sub, add_ep) -> None

add_sub(value, source) — queues a subdomain
add_ep(value, source)  — queues an endpoint/URL
"""

from __future__ import annotations

import logging
from typing import Awaitable, Callable

import aiohttp

from core.core.config import Config
from core.bugbounty.web.scanner.context import ScanContext, ToolOutputSanitizer

logger = logging.getLogger(__name__)

AddFn = Callable[[str, str], Awaitable[None]]

TIMEOUT = aiohttp.ClientTimeout(total=60)


# ── Helpers ───────────────────────────────────────────────────────────────────


async def _get_json(session: aiohttp.ClientSession, url: str, tm=None, target_id=None, **kwargs):
    try:
        async with session.get(url, timeout=TIMEOUT, **kwargs) as r:
            if r.status >= 400 and tm and target_id:
                tm.append_log(target_id, f"[!] GET {url} returned status {r.status}")
            return await r.json(content_type=None)
    except Exception as e:
        msg = f"GET {url} failed: {e}"
        logger.debug(msg)
        if tm and target_id:
            tm.append_log(target_id, f"[!] {msg}")
        return {}


async def _get_text(session: aiohttp.ClientSession, url: str, tm=None, target_id=None, **kwargs) -> str:
    try:
        async with session.get(url, timeout=TIMEOUT, **kwargs) as r:
            if r.status >= 400 and tm and target_id:
                tm.append_log(target_id, f"[!] GET {url} returned status {r.status}")
            return await r.text()
    except Exception as e:
        msg = f"GET {url} failed: {e}"
        logger.debug(msg)
        if tm and target_id:
            tm.append_log(target_id, f"[!] {msg}")
        return ""


# ── Steps ─────────────────────────────────────────────────────────────────────


async def step_subfinder(
    ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm
) -> None:
    """Run subfinder via subprocess, stream subdomains immediately."""
    import asyncio
    import os
    import shlex
    import subprocess
    import sys

    subs_file = ctx.path("subdomains_subfinder.txt")
    wsl_out = ctx.wsl_path(subs_file)

    cmd_parts = ["subfinder", "-d", ctx.domain, "-all", "-silent", "-o", wsl_out]
    _GO_PATHS = Config.GO_BIN_PATH

    if sys.platform == "win32":
        path_prefix = f"export PATH=$PATH:{_GO_PATHS}; "
        cmd_str = path_prefix + " ".join(shlex.quote(c) for c in cmd_parts)
        cmd = ["kali", "run", cmd_str]
    else:
        cmd = cmd_parts

    if tm:
        display_cmd = " ".join(shlex.quote(c) for c in cmd)
        tm.append_log(ctx.target_id, f"[$] {display_cmd}")

    # Capture the running loop here (in the coroutine context) before entering the thread
    loop = asyncio.get_running_loop()

    env = {
        **os.environ,
        "TERM": "dumb",
        "NO_COLOR": "1",
        "PATH": os.environ.get("PATH", "") + ":" + _GO_PATHS,
    }

    def _run():
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=env,
            )
            lines = []
            for line in proc.stdout:
                lines.append(line) # Capture raw for logging
                sub = ToolOutputSanitizer.parse_subdomain(line)
                if sub:
                    asyncio.run_coroutine_threadsafe(add_sub(sub, "subfinder"), loop)
            proc.wait()
            
            # Log output
            full_out = "".join(lines)
            if tm and full_out.strip():
                # Clean it up slightly for the log but keep content
                tm.append_log(ctx.target_id, ToolOutputSanitizer.clean(full_out))

        except Exception as e:
            logger.error(f"subfinder error: {e}")
            if tm:
                tm.append_log(ctx.target_id, f"[!] subfinder error: {e}")

    await asyncio.to_thread(_run)

    # Always ensure domain itself is seeded
    await add_sub(ctx.domain, "seed")


async def step_securitytrails(
    ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm
) -> None:
    key = Config.SECURITYTRAILS_API_KEY
    if not key:
        return
    async with aiohttp.ClientSession() as s:
        data = await _get_json(
            s,
            f"https://api.securitytrails.com/v1/domain/{ctx.domain}/subdomains",
            tm=tm,
            target_id=ctx.target_id,
            headers={"APIKEY": key},
            params={"children_only": "false", "include_inactive": "true"},
        )
        for sub in data.get("subdomains", []):
            await add_sub(f"{sub}.{ctx.domain}", "securitytrails")


async def step_hackertarget(
    ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm
) -> None:
    params = {"q": ctx.domain}
    if Config.HACKERTARGET_API_KEY:
        params["apikey"] = Config.HACKERTARGET_API_KEY
    async with aiohttp.ClientSession() as s:
        text = await _get_text(
            s, "https://api.hackertarget.com/hostsearch/", params=params, tm=tm, target_id=ctx.target_id
        )
        for line in text.splitlines():
            if "," in line:
                sub = line.split(",")[0].strip()
                if sub:
                    await add_sub(sub, "hackertarget")


async def step_webarchive(
    ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm
) -> None:
    """Wayback Machine CDX — passive URL source (adds endpoints, not subdomains)."""
    async with aiohttp.ClientSession() as s:
        text = await _get_text(
            s,
            f"http://web.archive.org/cdx/search/cdx"
            f"?url=*.{ctx.domain}/*&output=text&fl=original&collapse=urlkey&limit=50000",
            tm=tm, target_id=ctx.target_id
        )
        for line in text.splitlines():
            clean = ToolOutputSanitizer.clean(line)
            if clean and clean.startswith("http"):
                await add_ep(clean, "webarchive")


async def step_bufferover(
    ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm
) -> None:
    async with aiohttp.ClientSession() as s:
        data = await _get_json(s, f"https://dns.bufferover.run/dns?q=.{ctx.domain}", tm=tm, target_id=ctx.target_id)
        records = data.get("FDNS_A", []) + data.get("RDNS", [])
        for r in records:
            parts = r.split(",")
            if parts:
                sub = parts[-1]
                if sub.endswith(f".{ctx.domain}"):
                    await add_sub(sub, "bufferover")


async def step_urlscan(
    ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm
) -> None:
    key = Config.URLSCAN_API_KEY
    if not key:
        return
    async with aiohttp.ClientSession() as s:
        data = await _get_json(
            s,
            "https://urlscan.io/api/v1/search/",
            headers={"API-Key": key},
            params={"q": f"domain:{ctx.domain}", "size": 1000},
            tm=tm, target_id=ctx.target_id
        )
        for r in data.get("results", []):
            url = r.get("page", {}).get("url")
            if url:
                await add_ep(url, "urlscan")


async def step_alienvault(
    ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm
) -> None:
    key = Config.ALIENVAULT_API_KEY
    if not key:
        return
    async with aiohttp.ClientSession() as s:
        data = await _get_json(
            s,
            f"https://otx.alienvault.com/api/v1/indicators/domain/{ctx.domain}/url_list",
            headers={"X-OTX-API-KEY": key},
            params={"limit": 500, "page": 1},
            tm=tm, target_id=ctx.target_id
        )
        for r in data.get("url_list", []):
            url = r.get("url")
            if url:
                await add_ep(url, "alienvault")


async def step_virustotal(
    ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm
) -> None:
    key = Config.VIRUSTOTAL_API_KEY
    if not key:
        return
    async with aiohttp.ClientSession() as s:
        data = await _get_json(
            s,
            f"https://www.virustotal.com/api/v3/domains/{ctx.domain}/subdomains",
            headers={"x-apikey": key},
            params={"limit": 40},
            tm=tm, target_id=ctx.target_id
        )
        for r in data.get("data", []):
            await add_sub(r["id"], "virustotal")


# ── Registry ─────────────────────────────────────────────────────────────────
# All passive steps in execution order.
ALL_STEPS = [
    "subfinder",
    "securitytrails",
    "hackertarget",
    "webarchive",
    "bufferover",
    "urlscan",
    "alienvault",
    "virustotal",
]

STEP_FN = {
    "subfinder": step_subfinder,
    "securitytrails": step_securitytrails,
    "hackertarget": step_hackertarget,
    "webarchive": step_webarchive,
    "bufferover": step_bufferover,
    "urlscan": step_urlscan,
    "alienvault": step_alienvault,
    "virustotal": step_virustotal,
}
