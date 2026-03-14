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
from typing import Awaitable, Callable, List
import aiohttp
from core.core.config import Config
from core.bugbounty.web.scanner.context import ScanContext, ToolOutputSanitizer
import os
import shlex
import sys
import asyncio

logger = logging.getLogger(__name__)

# Per-request timeout — tight enough to fail fast, generous enough for slow APIs.
_REQ_TIMEOUT    = aiohttp.ClientTimeout(total=30)
# Safe headers applied to every session to avoid brotli decode crashes.
_SAFE_HEADERS   = {"Accept-Encoding": "gzip, deflate"}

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
    try:
        async with session.get(url, timeout=_REQ_TIMEOUT, **kwargs) as r:
            if r.status >= 400 and tm and target_id:
                tm.append_log(target_id, f"[!] GET {url} returned status {r.status}")
            return await r.json(content_type=None)
    except Exception as e:
        msg = f"GET {url} failed: {e}"
        logger.debug(msg)
        if tm and target_id:
            tm.append_log(target_id, f"[!] {msg}")
        return {}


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
    try:
        async with session.get(url, timeout=_REQ_TIMEOUT, **kwargs) as r:
            if r.status >= 400 and tm and target_id:
                tm.append_log(target_id, f"[!] GET {url} returned status {r.status}")
            return await r.text()
    except Exception as e:
        msg = f"GET {url} failed: {e}"
        logger.debug(msg)
        if tm and target_id:
            tm.append_log(target_id, f"[!] {msg}")
        return ""


# ── Shared helpers ────────────────────────────────────────────────────────────

def _build_cmd(parts: List[str], ctx: ScanContext) -> List[str]:
    if sys.platform != "win32":
        return parts
    _GO_PATHS = Config.GO_BIN_PATH
    prefix    = f"export PATH=$PATH:{_GO_PATHS}; "
    cmd_str   = prefix + " ".join(shlex.quote(str(p)) for p in parts)
    return [cmd_str]


async def _run(cmd: List[str], ctx: ScanContext, tm, timeout: int = 300) -> str:
    """Helper to run subprocess and handle logging/errors with forceful cancellation support."""
    from core.bugbounty.web.scanner.pipeline import ReconPipeline
    import sys

    try:
        caller_name = sys._getframe(1).f_code.co_name
        step_name   = caller_name.replace("step_", "").replace("batch_", "")
    except Exception:
        step_name = None

    while tm.is_paused(ctx.target_id):
        await asyncio.sleep(2.0)

    sem_cm = ReconPipeline._instance._process_sem if getattr(ReconPipeline, "_instance", None) else None

    if tm:
        cmd_str = " ".join(shlex.quote(str(p)) for p in cmd)
        tm.append_log(ctx.target_id, f"[$] {cmd_str}")

    _GO_PATHS = Config.GO_BIN_PATH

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
                cwd=ctx.workspace,
            )
            try:
                async def communicate_with_skip_check():
                    comm_task = asyncio.create_task(proc.communicate())
                    while not comm_task.done():
                        await asyncio.wait([comm_task], timeout=2.0)
                        if step_name and tm and tm.is_step_skipped(ctx.target_id, step_name):
                            comm_task.cancel()
                            try:
                                proc.kill()
                            except Exception:
                                pass
                            if tm:
                                tm.append_log(
                                    ctx.target_id,
                                    f"    [⏩] Force terminated '{step_name}' process (Skipped by user)",
                                )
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
                except Exception:
                    pass
                raise
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
                if tm:
                    tm.append_log(ctx.target_id, f"    [!] Timeout running {cmd[0]}")
                return ""
        except Exception as e:
            if tm:
                tm.append_log(ctx.target_id, f"    [!] Subprocess error: {e}")
            return ""

    if sem_cm:
        async with sem_cm:
            return await _execute()
    return await _execute()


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
    async with aiohttp.ClientSession(headers=_SAFE_HEADERS) as s:
        data = await _get_json(
            s,
            f"https://api.securitytrails.com/v1/domain/{ctx.domain}/subdomains",
            tm=tm, target_id=ctx.target_id,
            headers={"APIKEY": key},
            params={"children_only": "false", "include_inactive": "true"},
        )
        for sub in data.get("subdomains", []):
            await add_sub(f"{sub}.{ctx.domain}", "securitytrails")


async def step_hackertarget(ctx: ScanContext, add_sub: AddFn, add_ep: AddFn, tm) -> None:
    params = {"q": ctx.domain}
    if Config.HACKERTARGET_API_KEY:
        params["apikey"] = Config.HACKERTARGET_API_KEY
    async with aiohttp.ClientSession(headers=_SAFE_HEADERS) as s:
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
    async with aiohttp.ClientSession(headers=_SAFE_HEADERS) as s:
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
    async with aiohttp.ClientSession(headers=_SAFE_HEADERS) as s:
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
    async with aiohttp.ClientSession(headers=_SAFE_HEADERS) as s:
        data = await _get_json(
            s, "https://urlscan.io/api/v1/search/",
            headers={"API-Key": key},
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
    async with aiohttp.ClientSession(headers=_SAFE_HEADERS) as s:
        data = await _get_json(
            s,
            f"https://otx.alienvault.com/api/v1/indicators/domain/{ctx.domain}/url_list",
            headers={"X-OTX-API-KEY": key},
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
    async with aiohttp.ClientSession(headers=_SAFE_HEADERS) as s:
        data = await _get_json(
            s,
            f"https://www.virustotal.com/api/v3/domains/{ctx.domain}/subdomains",
            headers={"x-apikey": key},
            params={"limit": 40},
            tm=tm, target_id=ctx.target_id,
        )
        for r in data.get("data", []):
            await add_sub(r["id"], "virustotal")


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
}