"""
Active discovery steps - Phase 2, operates on batches of subdomains.
Focused on high-fidelity asset discovery and technical fingerprinting.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import tempfile
from typing import List

import aiohttp

from core.bugbounty.web.scanner.context import ScanContext
from core.bugbounty.web.scanner.util import (
    build_cross_platform_command,
    run_subprocess,
)
from core.core.config import Config

logger = logging.getLogger(__name__)
TIMEOUT = aiohttp.ClientTimeout(total=60)

_GO_PATHS = Config.GO_BIN_PATH


def _build_cmd(parts: List[str], ctx: ScanContext) -> List[str]:
    return build_cross_platform_command(parts, _GO_PATHS)


async def _run(cmd: List[str], ctx: ScanContext, tm, timeout: int = 300) -> str:
    """Wrapped runner using the centralized robust implementation."""
    try:
        caller_name = sys._getframe(1).f_code.co_name
        step_name = caller_name.replace("step_", "").replace("batch_", "")
    except Exception:
        step_name = None

    return await run_subprocess(
        cmd=cmd,
        target_id=ctx.target_id,
        workspace=ctx.workspace,
        tm=tm,
        step_name=step_name,
        timeout=timeout,
        go_paths=_GO_PATHS,
    )


def _write_batch(items: List[str]) -> str:
    """Writes a batch file to a temporary location and returns the path."""
    fd, path = tempfile.mkstemp(suffix=".txt", prefix="emmu_")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(items) + "\n")
    return path


def _resolve_spider_targets(batch: List[str], live_endpoints: List[str]) -> List[str]:
    """Prefer confirmed live endpoints for crawling, then fall back to host guesses."""
    if live_endpoints:
        return list(dict.fromkeys(live_endpoints))
    return [
        item if item.startswith(("http://", "https://")) else f"http://{item}"
        for item in batch
    ]


async def batch_httpx_probe(ctx: ScanContext, batch: List[str], add_ep, add_tech, tm):
    """Probe hosts using httpx JSON output (clean parser)."""
    if not batch:
        return

    batch_file = _write_batch(batch)
    try:
        wsl_batch = ctx.wsl_path(batch_file)
        cmd = _build_cmd(
            [
                "httpx-toolkit",
                "-l",
                wsl_batch,
                "-json",
                "-title",
                "-tech-detect",
                "-silent",
                "-threads",
                "10",
            ],
            ctx,
        )

        output = await _run(cmd, ctx, tm, timeout=300)
        found = 0

        for line in output.splitlines():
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

            ips = data.get("a", [])
            if not ips:
                host = data.get("host")
                if host:
                    ips = [host]

            for ip in ips:
                tm.add_ip(ctx.target_id, f"{domain}|{ip}")

            techs = set()
            if data.get("technologies"):
                techs.update(data["technologies"])
            if data.get("webserver"):
                techs.add(data["webserver"])

            for tech in techs:
                tech_value = f"{domain}|{tech}"
                tm.add_technology(ctx.target_id, tech_value)
                if add_tech:
                    result = add_tech(tech_value)
                    if asyncio.iscoroutine(result):
                        await result

        tm.append_log(ctx.target_id, f"[httpx] Discovered {found} live endpoints")
    finally:
        if os.path.exists(batch_file):
            os.unlink(batch_file)


async def batch_katana_spider(ctx: ScanContext, batch: List[str], add_ep, tm) -> None:
    """Crawl with katana."""
    if not batch:
        return

    batch_file = _write_batch(batch)
    try:
        wsl_batch = ctx.wsl_path(batch_file)
        cmd = _build_cmd(
            ["katana", "-list", wsl_batch, "-d", "2", "-jc", "-jsl", "-kf", "all", "-silent"],
            ctx,
        )

        output = await _run(cmd, ctx, tm, timeout=400)
        found_count = 0
        for line in output.splitlines():
            url = line.strip()
            if not url.startswith("http"):
                continue
            await add_ep(url, "katana")
            found_count += 1
            if ".js" in url.lower():
                tm.add_js_asset(ctx.target_id, url)

        tm.append_log(ctx.target_id, f"    [katana] Found {found_count} new URLs")
    finally:
        if os.path.exists(batch_file):
            os.unlink(batch_file)


async def batch_gospider(ctx: ScanContext, batch: List[str], add_ep, tm) -> None:
    """Process a bounded set of crawl targets in parallel with gospider."""
    if not batch:
        return

    targets = batch[:20]

    async def _run_gospider(host: str):
        cmd = _build_cmd(["gospider", "-s", host, "-d", "2", "--other-source", "--silent"], ctx)
        output = await _run(cmd, ctx, tm, timeout=120)
        found = 0
        for line in output.splitlines():
            if " - " not in line:
                continue
            url = line.split(" - ")[-1].strip()
            if not url.startswith("http"):
                continue
            await add_ep(url, "gospider")
            if ".js" in url.lower():
                tm.add_js_asset(ctx.target_id, url)
            found += 1
        return found

    results = await asyncio.gather(
        *(asyncio.create_task(_run_gospider(target)) for target in targets),
        return_exceptions=True,
    )
    total_found = sum(result for result in results if isinstance(result, int))
    if total_found > 0:
        tm.append_log(
            ctx.target_id,
            f"    [gospider] Found {total_found} URLs across {len(targets)} hosts",
        )


async def batch_naabu_ports(ctx: ScanContext, batch: List[str], add_port, tm) -> None:
    if not batch:
        return

    batch_file = _write_batch(batch)
    try:
        wsl_batch = ctx.wsl_path(batch_file)
        cmd = _build_cmd(["naabu", "-l", wsl_batch, "-top-ports", "100", "-silent"], ctx)
        output = await _run(cmd, ctx, tm, timeout=300)
        for line in output.splitlines():
            if ":" in line:
                tm.add_port(ctx.target_id, line.strip())
    finally:
        if os.path.exists(batch_file):
            os.unlink(batch_file)


async def batch_shodan(ctx: ScanContext, batch: List[str], add_ip, tm) -> None:
    key = Config.SHODAN_API_KEY
    if not key:
        return

    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=40, limit_per_host=6, ssl=False)) as s:
        try:
            async with s.get(
                f"https://api.shodan.io/dns/domain/{ctx.domain}",
                params={"key": key},
                timeout=TIMEOUT,
            ) as resp:
                data = await resp.json(content_type=None)
                for row in data.get("data", []):
                    sub = row.get("subdomain", "")
                    ip = row.get("value", "")
                    if not ip or not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                        continue
                    full_host = f"{sub}.{ctx.domain}" if sub else ctx.domain
                    result = add_ip(f"{full_host}|{ip}")
                    if asyncio.iscoroutine(result):
                        await result
        except Exception as e:
            logger.debug(f"batch_shodan failed for {ctx.domain}: {e}")


async def batch_cloud_enum(ctx: ScanContext, batch: List[str], tm) -> None:
    cmd = _build_cmd(["cloud_enum", "-k", ctx.domain, "-t", "20", "-qs"], ctx)
    await _run(cmd, ctx, tm, timeout=300)


ALL_STEPS = ["katana_spider", "gospider", "httpx_probe", "shodan", "naabu_ports", "cloud_enum"]
