"""
Phase 3: Deep Analysis & Vulnerability Engine
Fixed: _run step-name detection, shodan step, api_mapper step, lfi scheme,
       sync-in-async JS tools, session reuse, missing dedup guards,
       hardcoded paths replaced with Config, and all 0-result root causes.
"""

from __future__ import annotations

import aiohttp
import asyncio
import logging
import os
import re
import shlex
import subprocess
import sys
import json
import math
import time
import yaml
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Callable, Any, Optional
from urllib.parse import urlparse, urlencode, quote
from pathlib import Path


from core.core.config import Config
from core.bugbounty.web.scanner.context import ScanContext, ToolOutputSanitizer
from core.core.cortex import CORTEX, Event, EventType
from core.bugbounty.utils.dataset.api_mapping_patterns import API_MAPPER_PATTERN
from core.bugbounty.utils.dataset.lfi_dataset import LFI_PATTERNS

logger = logging.getLogger(__name__)

# ── Registry ──────────────────────────────────────────────────────────────────

STEP_REGISTRY: Dict[str, Callable] = {}

def register_step(name: str):
    def decorator(func):
        STEP_REGISTRY[name] = func
        return func
    return decorator

# ── Config-driven paths ───────────────────────────────────────────────────────

_GO_PATHS       = Config.GO_BIN_PATH
_WORDLISTS_DIR  = getattr(Config, "WORDLISTS_DIR",  "/mnt/c/Users/shulkwi/Desktop/Work/emmu/core/bugbounty/custom-wordlists/")
_TOOLS_DIR      = getattr(Config, "TOOLS_DIR",      "/mnt/c/Users/shulkwi/Desktop/Work/emmu/core/bugbounty/utils/tools/")
_SENSITIVE_WL   = os.path.join(_WORDLISTS_DIR, "sensitive_files.txt")
_NUCLIFUZZER    = os.path.join(_TOOLS_DIR, "nuclifuzzer.sh")

# Thread pool for running blocking (sync) tools without blocking the event loop
_THREAD_POOL = ThreadPoolExecutor(max_workers=8)

# ── Helpers ───────────────────────────────────────────────────────────────────

def detect_lfi(response: str):
    """Return (category, confidence) or (None, 0)."""
    findings = []
    for category, patterns in LFI_PATTERNS["extract"].items():
        for pattern in patterns:
            if re.search(pattern, response, re.I):
                findings.append(category)
    if not findings:
        return None, 0
    best = max(findings, key=lambda f: LFI_PATTERNS["confidence"].get(f, 0))
    return best, LFI_PATTERNS["confidence"].get(best, 0.8)


def _build_cmd(parts: List[str], ctx: ScanContext) -> List[str]:
    if sys.platform != "win32":
        return parts
    prefix = f"export PATH=$PATH:{_GO_PATHS}; "
    cmd_str = prefix + " ".join(shlex.quote(str(p)) for p in parts)
    return [cmd_str]


async def _run(
    cmd: List[str],
    ctx: ScanContext,
    tm,
    timeout: int = 600,
    step_name: str = "",   # ← caller MUST pass step name explicitly now
) -> str:
    """
    Run a subprocess asynchronously.
    - Respects pause/resume via TM.
    - Respects per-step skip signal.
    - Uses global process semaphore when available.
    - step_name must be passed explicitly (frame inspection is unreliable in async).
    """
    from core.bugbounty.web.scanner.pipeline import ReconPipeline

    # Block while paused
    while tm.is_paused(ctx.target_id):
        await asyncio.sleep(2.0)

    sem_cm = (
        ReconPipeline._instance._process_sem
        if getattr(ReconPipeline, "_instance", None)
        else None
    )

    if tm:
        cmd_str = " ".join(shlex.quote(str(p)) for p in cmd)
        tm.append_log(ctx.target_id, f"[$] {cmd_str}")

    async def _execute() -> str:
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

            async def _communicate_with_skip() -> tuple:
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
                                f"    [⏩] Force-terminated '{step_name}' (skipped by user)",
                            )
                        return b"", b""
                if comm_task.cancelled():
                    return b"", b""
                return comm_task.result()

            try:
                stdout, _ = await asyncio.wait_for(_communicate_with_skip(), timeout=timeout)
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


async def _run_sync_in_thread(func, *args):
    """Run a blocking/sync function in the thread pool without blocking the event loop."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_THREAD_POOL, func, *args)


def _normalize_url(ep: str, origin: str) -> str:
    """Normalize a relative endpoint to a full URL. Returns '' on failure."""
    if not ep:
        return ""
    ep = ep.strip()
    if ep.startswith("http://") or ep.startswith("https://"):
        return ep
    parsed = urlparse(origin)
    if not parsed.scheme or not parsed.netloc:
        return ""
    base = f"{parsed.scheme}://{parsed.netloc}"
    return base + (ep if ep.startswith("/") else "/" + ep)


# ── Steps ─────────────────────────────────────────────────────────────────────

@register_step("asset_inventory")
async def step_asset_inventory(ctx: ScanContext, batch: List[str], tm) -> None:
    """Collect JS assets and parameterized URLs from the batch."""
    JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
    js_count = param_count = 0

    for url in batch:
        lower = url.lower()
        parsed = urlparse(url)

        # JS asset detection: extension in path OR explicit js content-type hint
        path_ext = Path(parsed.path).suffix.lower()
        if path_ext in JS_EXTS or any(ext in lower for ext in (".js?", ".js#")):
            tm.add_js_asset(ctx.target_id, url)
            asyncio.create_task(
                CORTEX.publish(Event(EventType.NEW_ASSET, ctx.target_id, {"url": url, "type": "js"}))
            )
            js_count += 1

        # Parameterized URL
        if parsed.query or "?" in url:
            tm.add_parameter(ctx.target_id, url)
            param_count += 1

    if js_count or param_count:
        tm.append_log(
            ctx.target_id,
            f"    [inventory] {js_count} JS assets, {param_count} parameterized URLs",
        )


@register_step("exposure_audit")
async def step_exposure_audit(ctx: ScanContext, batch: List[str], tm) -> None:
    """Audit HTTP responses for CORS, stack traces, internal IPs, and server banners."""
    valid_urls = [u for u in batch if u.startswith("http")]
    if not valid_urls:
        return

    STACK_PATTERNS = [
        r"SQL syntax.*?trace",
        r"System\.Data\.SqlClient\.",
        r"Fatal error:.*?\bon\b",
        r"java\.io\.FileNotFoundException:",
        r"Django.*?DEBUG",
        r"Traceback \(most recent call last\)",
        r"Uncaught Error",
        r"ReferenceError:",
        r"TypeError:",
        r"at Object\.<anonymous>",
    ]
    IP_PATTERN = re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
        r"|192\.168\.\d{1,3}\.\d{1,3})\b"
    )

    sem = asyncio.Semaphore(20)

    # Reuse one session for the whole step
    timeout = aiohttp.ClientTimeout(total=15)
    connector = aiohttp.TCPConnector(ssl=False, limit=30)

    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:

        async def _check(url: str):
            async with sem:
                try:
                    async with session.get(url, allow_redirects=True) as r:
                        # CORS wildcard
                        if r.headers.get("Access-Control-Allow-Origin") == "*":
                            tm.add_finding(
                                ctx.target_id, "low",
                                "CORS Misconfiguration",
                                f"Wildcard CORS on {url}",
                            )

                        # Server banner → technology fingerprint
                        server = r.headers.get("Server", "")
                        if server:
                            host = urlparse(url).netloc
                            tm.add_technology(ctx.target_id, f"{host}|{server}")

                        # X-Powered-By
                        xpb = r.headers.get("X-Powered-By", "")
                        if xpb:
                            host = urlparse(url).netloc
                            tm.add_technology(ctx.target_id, f"{host}|{xpb}")

                        if r.status in (200, 403, 404, 500):
                            text = await r.text(errors="replace")

                            # Stack traces
                            for p in STACK_PATTERNS:
                                if re.search(p, text, re.I):
                                    tm.add_finding(
                                        ctx.target_id, "medium",
                                        "Information Leakage (Stack Trace / Verbose Error)",
                                        f"Debug output detected on {url}",
                                    )
                                    break

                            # Internal IPs
                            for ip in set(IP_PATTERN.findall(text)):
                                tm.add_finding(
                                    ctx.target_id, "info",
                                    "Internal IP Disclosure",
                                    f"Internal IP {ip} found at {url}",
                                )

                            # Secret patterns (quick pass)
                            if re.search(r"(?:api[_-]?key|api[_-]?secret|access[_-]?token)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}", text, re.I):
                                tm.add_finding(
                                    ctx.target_id, "high",
                                    "Potential API Key / Token in Response",
                                    f"Credential-like string found at {url}",
                                )

                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass

        await asyncio.gather(*[_check(u) for u in valid_urls])


@register_step("surgical_fuzz")
async def step_surgical_fuzz(ctx: ScanContext, batch: List[str], tm) -> None:
    """Fuzz for sensitive files/directories with robust false positive filtering."""
    import tempfile
    import uuid
    import aiohttp
    import hashlib
    import json
    from pathlib import Path
    from urllib.parse import urlparse

    if not Path(_SENSITIVE_WL).exists():
        tm.append_log(ctx.target_id, f"[surgical_fuzz] wordlist not found: {_SENSITIVE_WL}")
        return

    hosts = {
        urlparse(u).netloc
        for u in batch
        if u.startswith("http") and ctx.domain in urlparse(u).netloc
    }
    if not hosts:
        return

    sem = asyncio.Semaphore(3)

    # How many random probes to use for baseline profiling.
    # More probes = better detection of dynamic 404 pages (e.g. ones that embed
    # timestamps, request IDs, or rotating ad content in the body).
    BASELINE_PROBES = 3

    # If the server returns bodies whose lengths vary by more than this across
    # random-path probes, we consider the 404 page "dynamic".  In that case we
    # rely on body-hash matching instead of length matching.
    DYNAMIC_LEN_VARIANCE = 50   # bytes

    # Minimum response body to bother saving at all.
    MIN_BODY_BYTES = 100

    # Minimum word count — very low-word responses are usually error stubs.
    MIN_WORDS = 5

    # Known WAF/CDN boilerplate phrases found in 403 bodies.  If a response
    # contains any of these it is almost certainly a generic block page, not an
    # actual access-controlled resource.
    WAF_PHRASES = [
        b"access denied", b"forbidden", b"cloudflare", b"you don't have permission",
        b"request blocked", b"security policy", b"waf", b"firewall",
        b"not authorized", b"403 error",
    ]

    # Generic Accept-Encoding that avoids the `br` decode failures seen in logs.
    SAFE_HEADERS = {"Accept-Encoding": "gzip, deflate", "User-Agent": "Mozilla/5.0"}

    # ------------------------------------------------------------------ #
    #  Helpers
    # ------------------------------------------------------------------ #

    async def is_live(session: aiohttp.ClientSession, base_url: str) -> bool:
        """Quick HEAD (fallback GET) to confirm the host is actually serving."""
        for method in ("HEAD", "GET"):
            try:
                fn = session.head if method == "HEAD" else session.get
                async with fn(base_url, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=8)) as r:
                    if r.status < 500:
                        return True
            except Exception:
                pass
        return False

    async def fetch_probe(session: aiohttp.ClientSession, url: str) -> tuple[int, str, bytes]:
        """Fetch a URL and return (length, sha256_hex, raw_body)."""
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as r:
                body = await r.read()
                return len(body), hashlib.sha256(body).hexdigest(), body
        except Exception:
            return 0, "", b""

    async def build_baseline(session: aiohttp.ClientSession, base_url: str) -> dict:
        """
        Fire BASELINE_PROBES random-path requests and return a profile dict:
            {
                "lengths": [int, ...],
                "hashes":  {str, ...},          # set of all seen sha256s
                "mean_len": float,
                "dynamic":  bool,               # True when lengths vary a lot
            }
        """
        lengths, hashes = [], set()
        for _ in range(BASELINE_PROBES):
            url = f"{base_url}/{uuid.uuid4().hex}/{uuid.uuid4().hex}"
            l, h, _ = await fetch_probe(session, url)
            if l > 0:
                lengths.append(l)
                hashes.add(h)
        if not lengths:
            # Host didn't respond at all to random paths — treat as dynamic so
            # we don't accidentally filter everything out.
            return {"lengths": [], "hashes": set(), "mean_len": 0, "dynamic": True}

        variance = max(lengths) - min(lengths)
        mean_len = sum(lengths) / len(lengths)
        dynamic = variance > DYNAMIC_LEN_VARIANCE
        return {
            "lengths": lengths,
            "hashes": hashes,
            "mean_len": mean_len,
            "dynamic": dynamic,
        }

    def is_false_positive(length: int, body_hash: str, body: bytes, baseline: dict) -> bool:
        """
        Return True if this response looks like a 404/block page rather than a
        real finding.

        Strategy:
        - If the server returned a *consistent* 404 page (non-dynamic), compare
          body hash first (exact match), then fall back to length proximity.
        - If the server has a *dynamic* 404 page, only the hash set is useful.
        - Either way: small bodies, low content, and WAF phrases are filtered.
        """
        if length < MIN_BODY_BYTES:
            return True

        # Body hash matches any of the baseline random-path responses
        if body_hash in baseline["hashes"]:
            return True

        # For stable (non-dynamic) servers, also reject length-matching responses
        if not baseline["dynamic"] and baseline["mean_len"] > 0:
            diff = abs(length - baseline["mean_len"])
            # Allow ≤5% deviation — catches trivially different 404 variants
            if diff <= max(DYNAMIC_LEN_VARIANCE, baseline["mean_len"] * 0.05):
                return True

        return False

    def is_waf_block(status: int, body: bytes) -> bool:
        """True when a 403 body is a generic WAF page, not a real resource."""
        if status != 403:
            return False
        lower = body.lower()
        return any(phrase in lower for phrase in WAF_PHRASES)

    # ------------------------------------------------------------------ #
    #  Per-host fuzzing coroutine
    # ------------------------------------------------------------------ #

    async def _fuzz(host: str) -> None:
        async with sem:
            connector = aiohttp.TCPConnector(ssl=False, limit=20)
            timeout = aiohttp.ClientTimeout(total=12)

            async with aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers=SAFE_HEADERS,
            ) as session:

                # ---- 1. Liveness check ----------------------------------- #
                for scheme in ("https", "http"):
                    base_url = f"{scheme}://{host}"
                    if await is_live(session, base_url):
                        break
                else:
                    tm.append_log(ctx.target_id, f"[surgical_fuzz] {host} — not live, skipping")
                    return

                tm.append_log(ctx.target_id, f"[surgical_fuzz] {host} is live ({base_url})")

                # ---- 2. Build multi-probe baseline ----------------------- #
                baseline = await build_baseline(session, base_url)
                tm.append_log(
                    ctx.target_id,
                    f"[surgical_fuzz] baseline {host}: mean_len={baseline['mean_len']:.0f} "
                    f"dynamic={baseline['dynamic']} hashes={len(baseline['hashes'])}",
                )

                # ---- 3. Run ffuf ----------------------------------------- #
                target = f"{base_url}/FUZZ"
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
                output = tmp.name
                tmp.close()

                cmd = [
                    "ffuf",
                    "-u", target,
                    "-w", _SENSITIVE_WL,
                    "-mc", "200,403,500",
                    "-fc", "404",
                    "-t", "40",
                    "-timeout", "8",
                    "-of", "json",
                    "-o", output,
                    "-s",
                    # No recursion — it explodes noise without extra value here
                    "-H", "Accept-Encoding: gzip, deflate",
                ]
                tm.append_log(ctx.target_id, f"[surgical_fuzz] fuzzing {base_url}")

                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=300)
                    except asyncio.TimeoutError:
                        proc.kill()
                        tm.append_log(ctx.target_id, f"[surgical_fuzz] timeout {host}")
                        return

                    if not Path(output).exists():
                        return

                    with open(output) as f:
                        data = json.load(f)

                    # ---- 4. Filter and save -------------------------------- #
                    for r in data.get("results", []):
                        url    = r.get("url", "")
                        status = r.get("status")
                        length = r.get("length", 0)
                        words  = r.get("words", 0)

                        if not url:
                            continue
                        if words < MIN_WORDS:
                            continue

                        # Re-fetch so we get the actual body for hash/content checks
                        actual_len, body_hash, body = await fetch_probe(session, url)

                        # Primary false-positive gate
                        if is_false_positive(actual_len, body_hash, body, baseline):
                            tm.append_log(ctx.target_id, f"[surgical_fuzz] fp-filtered {url}")
                            continue

                        # WAF 403 block — not a real exposed resource
                        if is_waf_block(status, body):
                            tm.append_log(ctx.target_id, f"[surgical_fuzz] waf-block {url}")
                            continue

                        # Severity: 200 = someone can read it → critical
                        #           403 that survived WAF filter = something is there → medium
                        #           500 = server-side error leaking a path → low
                        if status == 200:
                            sev = "critical"
                        elif status == 403:
                            sev = "medium"
                        else:
                            sev = "low"

                        tm.append_log(
                            ctx.target_id,
                            f"[surgical_fuzz] {status} {url} ({actual_len}b) [{sev}]",
                        )
                        tm.add_finding(
                            ctx.target_id, sev,
                            "Sensitive File / Directory Exposed",
                            f"{url} [HTTP {status}, {actual_len} bytes]",
                        )
                        tm.add_endpoint(ctx.target_id, url)

                except Exception as e:
                    tm.append_log(ctx.target_id, f"[surgical_fuzz error] {host}: {e}")
                finally:
                    try:
                        Path(output).unlink(missing_ok=True)
                    except Exception:
                        pass

    await asyncio.gather(*(_fuzz(h) for h in hosts))

@register_step("lfi_probe")
async def step_lfi_probe(ctx: ScanContext, batch: List[str], tm) -> None:
    """LFI probing using dataset-driven payloads. Tests both http and https."""
    hosts = list({
        urlparse(u).netloc
        for u in batch
        if u.startswith("http")
    })
    if not hosts:
        return

    # Flatten payloads, deduplicate
    payloads: List[str] = []
    seen = set()
    for group in LFI_PATTERNS["payloads"].values():
        for p in group:
            if p not in seen:
                seen.add(p)
                payloads.append(p)

    # Limit payloads to avoid combinatorial explosion
    payloads = payloads[:80]

    sem = asyncio.Semaphore(15)
    timeout = aiohttp.ClientTimeout(total=12)
    connector = aiohttp.TCPConnector(ssl=False, limit=50)

    async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:

        async def _probe_host(host: str):
            async with sem:
                for scheme in ("https", "http"):
                    for payload in payloads:
                        target_url = f"{scheme}://{host}{payload}"
                        try:
                            async with session.get(
                                target_url,
                                allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0"},
                            ) as resp:
                                if resp.status not in (200, 206):
                                    continue
                                text = await resp.text(errors="replace")
                                finding, confidence = detect_lfi(text)
                                if finding and confidence >= 0.7:
                                    tm.add_finding(
                                        ctx.target_id, "critical",
                                        "Local File Inclusion (LFI)",
                                        f"LFI on {host} via {payload} "
                                        f"[{finding}, confidence {confidence*100:.0f}%]",
                                    )
                                    tm.update_subdomain(ctx.target_id, host, is_lfi=True)
                                    tm.append_log(
                                        ctx.target_id,
                                        f"[lfi] ✓ {scheme}://{host}{payload}",
                                    )
                                    return  # stop after first confirmed hit
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            continue

        await asyncio.gather(*(_probe_host(h) for h in hosts))

@register_step("js_analysis")
async def step_js_analysis(ctx: ScanContext, batch: List[str], tm) -> None:
    """
    Extract endpoints, parameters, and secrets from JS assets.
    Uses async LinkFinder + threaded SecretFinder.
    """

    from core.bugbounty.utils.tools.secretfinder import secretfinder_scan
    from core.bugbounty.utils.tools.linkfinder import linkfinder_scan
    JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm", ".json", ".txt"}
    js_urls = [
        u for u in batch
        if u.startswith("http") and Path(urlparse(u).path).suffix.lower() in JS_EXTS
    ]
    if not js_urls:
        return
    param_re = re.compile(r"[?&]([a-zA-Z0-9_\-]+)=")
    # limit concurrency
    sem = asyncio.Semaphore(10)
    connector = aiohttp.TCPConnector(limit=40, ssl=False)
    async with aiohttp.ClientSession(
        connector=connector,
        headers={"User-Agent": "Mozilla/5.0"}
    ) as session:
        async def _process(url: str):
            async with sem:
                tm.append_log(ctx.target_id, f"[js] {url}")
                # ─────────────────────────────
                # LinkFinder (ASYNC)
                # ─────────────────────────────
                try:
                    endpoints = await linkfinder_scan(session, url)
                    for item in endpoints:
                        raw = item.get("url", "") if isinstance(item, dict) else str(item)
                        ep = _normalize_url(raw, url)
                        if not ep:
                            continue
                        src = urlparse(url).path.split("/")[-1] or url
                        tm.add_api_route(ctx.target_id, src, ep)
                        tm.add_endpoint(ctx.target_id, ep)
                        for param in param_re.findall(ep):
                            tm.add_parameter(ctx.target_id, param)
                except Exception as e:
                    tm.append_log(ctx.target_id, f"[js] LinkFinder error for {url}: {e}")
                # ─────────────────────────────
                # SecretFinder (THREAD)
                # ─────────────────────────────
                try:
                    secrets = await _run_sync_in_thread(secretfinder_scan, url)
                    for s in secrets:
                        kind = s.get("name", "secret") if isinstance(s, dict) else "secret"
                        matched = s.get("matched", str(s)) if isinstance(s, dict) else str(s)
                        tm.add_secret(
                            ctx.target_id,
                            f"[{kind}] {matched} (source: {url})",
                        )
                except Exception as e:
                    tm.append_log(ctx.target_id, f"[js] SecretFinder error for {url}: {e}")
        # Cap at 100 JS files per batch
        await asyncio.gather(*(_process(u) for u in js_urls[:100]))

@register_step("api_mapper")
async def step_api_mapper(ctx: ScanContext, batch: List[str], tm) -> None:
    """
    Download JS/HTML files and extract API routes using API_MAPPER_PATTERN regexes.
    """
    targets = [u for u in batch if u.startswith("http")]
    if not targets:
        return
    # ─────────────────────────────────────────────
    # Compile endpoint regexes
    # ─────────────────────────────────────────────
    compiled: List[tuple] = []
    for cat_name, cat_data in API_MAPPER_PATTERN["endpoint_patterns"].items():
        conf = cat_data.get("confidence", 0.5)
        for pattern in cat_data.get("regex", []):
            try:
                compiled.append((cat_name, conf, re.compile(pattern)))
            except re.error:
                pass
    # ─────────────────────────────────────────────
    # Framework-specific patterns
    # ─────────────────────────────────────────────
    for fw_name, patterns in API_MAPPER_PATTERN.get("framework_specific", {}).items():
        for pattern in patterns:
            try:
                compiled.append((fw_name, 0.85, re.compile(pattern)))
            except re.error:
                pass
    # ─────────────────────────────────────────────
    # Base URL patterns
    # ─────────────────────────────────────────────
    base_compiled = []
    for pattern in API_MAPPER_PATTERN.get("base_url_patterns", []):
        try:
            base_compiled.append(re.compile(pattern))
        except re.error:
            pass
    # ─────────────────────────────────────────────
    # FIX: compile parameter patterns separately
    # (prevents named-group collision)
    # ─────────────────────────────────────────────
    param_res = []
    for pattern in API_MAPPER_PATTERN.get("parameter_patterns", []):
        try:
            param_res.append(re.compile(pattern))
        except re.error:
            pass
    ignore_exts = set(API_MAPPER_PATTERN.get("ignore_extensions", []))
    # ─────────────────────────────────────────────
    # HTTP config
    # ─────────────────────────────────────────────
    sem = asyncio.Semaphore(15)
    timeout = aiohttp.ClientTimeout(total=20)
    connector = aiohttp.TCPConnector(
        ssl=False,
        limit=40
    )
    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        headers={"User-Agent": "Mozilla/5.0"}
    ) as session:
        async def _map(url: str):
            # Skip non-text resources
            ext = Path(urlparse(url).path).suffix.lower()
            if ext in ignore_exts and ext not in {".js", ".mjs", ".html"}:
                return
            async with sem:
                try:
                    async with session.get(url, allow_redirects=True) as resp:
                        if resp.status != 200:
                            return
                        ct = resp.headers.get("Content-Type", "")
                        if not any(t in ct for t in ("javascript", "html", "json", "text")):
                            return
                        text = await resp.text(errors="replace")
                except Exception:
                    return
            src = urlparse(url).path.split("/")[-1] or urlparse(url).netloc
            found_routes = set()
            # ─────────────────────────────────────────────
            # Extract base URLs
            # ─────────────────────────────────────────────
            for rx in base_compiled:
                for m in rx.finditer(text):
                    base = m.group("base") if "base" in rx.groupindex else m.group(0)
                    if base:
                        tm.add_api_route(
                            ctx.target_id,
                            src,
                            f"[BASE] {base.strip()}"
                        )
            # ─────────────────────────────────────────────
            # Extract endpoints
            # ─────────────────────────────────────────────
            for cat_name, conf, rx in compiled:
                for m in rx.finditer(text):
                    try:
                        path = m.group("path")
                    except (IndexError, KeyError):
                        continue
                    if not path or len(path) < 2:
                        continue
                    if any(path.lower().endswith(e) for e in ignore_exts):
                        continue
                    full = _normalize_url(path, url)
                    route_key = path.strip()
                    if route_key in found_routes:
                        continue
                    found_routes.add(route_key)
                    tm.add_api_route(
                        ctx.target_id,
                        src,
                        route_key
                    )
                    if full:
                        tm.add_endpoint(
                            ctx.target_id,
                            full
                        )
                    # ─────────────────────────────────────────────
                    # Extract parameters (FIXED)
                    # ─────────────────────────────────────────────
                    for prx in param_res:
                        for pm in prx.finditer(path):
                            param = pm.groupdict().get("param")
                            if param:
                                tm.add_parameter(
                                    ctx.target_id,
                                    param
                                )
            if found_routes:
                tm.append_log(
                    ctx.target_id,
                    f"[api_mapper] {src}: {len(found_routes)} routes",
                )
        await asyncio.gather(*(_map(u) for u in targets))

@register_step("injection_probe")
async def step_injection_probe(ctx: ScanContext, batch: List[str], tm) -> None:
    """Injection fuzzing via NucleiFuzzer wrapper."""
    import tempfile

    if not Path(_NUCLIFUZZER).exists():
        tm.append_log(ctx.target_id, f"[inject] nuclifuzzer not found: {_NUCLIFUZZER}")
        return

    targets = [u for u in batch if u.startswith("http")]
    if not targets:
        return

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".txt", mode="w")
    tmp.write("\n".join(targets[:200]))
    tmp.close()
    out_dir = tempfile.mkdtemp()

    cmd = [_NUCLIFUZZER, "-f", tmp.name, "-o", out_dir]
    tm.append_log(ctx.target_id, f"[inject] fuzzing {len(targets)} URLs")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(proc.wait(), timeout=600)
        except asyncio.TimeoutError:
            proc.kill()
            tm.append_log(ctx.target_id, "[inject] timeout")
            return

        # Parse results — support both nuclei.txt and .json
        result_txt  = os.path.join(out_dir, "nuclei.txt")
        result_json = os.path.join(out_dir, "nuclei.json")

        rx_txt = re.compile(r"\[([^\]]+)\]\s+\[([^\]]+)\]\s+(https?://\S+)")

        if os.path.exists(result_json):
            with open(result_json) as f:
                for line in f:
                    try:
                        obj = json.loads(line)
                        name     = obj.get("info", {}).get("name", "Injection Finding")
                        severity = obj.get("info", {}).get("severity", "medium").lower()
                        matched  = obj.get("matched-at", obj.get("host", ""))
                        if matched:
                            tm.add_finding(ctx.target_id, severity, name, matched)
                            tm.append_log(ctx.target_id, f"[inject] {severity} {name} → {matched}")
                    except json.JSONDecodeError:
                        pass

        elif os.path.exists(result_txt):
            with open(result_txt) as f:
                for line in f:
                    m = rx_txt.search(line)
                    if m:
                        name, severity, url = m.groups()
                        tm.add_finding(ctx.target_id, severity.lower(), name, url)
                        tm.append_log(ctx.target_id, f"[inject] {severity} {name} → {url}")

    except Exception as e:
        tm.append_log(ctx.target_id, f"[inject error] {e}")
    finally:
        try:
            os.unlink(tmp.name)
        except Exception:
            pass


@register_step("shodan_intel")
async def step_shodan_intel(ctx: ScanContext, batch: List[str], tm) -> None:
    """
    Query Shodan for each dork in the dataset filtered to the target domain/IPs.
    This step was completely missing — that's why shodan always returned 0 results.
    """
    shodan_key = getattr(Config, "SHODAN_API_KEY", None)
    if not shodan_key:
        tm.append_log(ctx.target_id, "[shodan] No SHODAN_API_KEY in Config — skipping")
        return

    # Load shodan dataset (YAML file supplied in the documents)
    shodan_dataset_path = os.path.join(
        getattr(Config, "DATASETS_DIR", "/mnt/c/Users/shulkwi/Desktop/Work/emmu/core/bugbounty/utils/dataset/"), "shodan_patterns.yaml"
    )
    if not Path(shodan_dataset_path).exists():
        tm.append_log(ctx.target_id, f"[shodan] dataset not found: {shodan_dataset_path}")
        return

    with open(shodan_dataset_path) as f:
        raw: dict = yaml.safe_load(f)

    # Flatten all dork entries across all categories
    all_dorks: List[Dict] = []
    for category, entries in raw.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, dict) and "dork" in entry:
                entry["_category"] = category
                all_dorks.append(entry)

    if not all_dorks:
        tm.append_log(ctx.target_id, "[shodan] No dorks loaded from dataset")
        return

    # Build domain-scoped queries
    domain = ctx.domain
    sem = asyncio.Semaphore(2)   # Shodan rate limit: 1 req/s on free tier
    timeout = aiohttp.ClientTimeout(total=30)

    async with aiohttp.ClientSession(timeout=timeout) as session:

        async def _query(entry: Dict):
            async with sem:
                base_dork = entry["dork"]
                # Scope the dork to our target domain or org
                scoped_dork = f"{base_dork} hostname:{domain}"

                params = {
                    "key": shodan_key,
                    "query": scoped_dork,
                    "minify": "true",
                }
                try:
                    async with session.get(
                        "https://api.shodan.io/shodan/host/search",
                        params=params,
                    ) as resp:
                        if resp.status == 401:
                            tm.append_log(ctx.target_id, "[shodan] Invalid API key")
                            return
                        if resp.status == 429:
                            await asyncio.sleep(2)
                            return
                        if resp.status != 200:
                            return

                        data = await resp.json()
                        matches = data.get("matches", [])

                        for match in matches:
                            ip    = match.get("ip_str", "")
                            port  = match.get("port", 0)
                            org   = match.get("org", "")
                            hostnames = match.get("hostnames", [])

                            intel_item = {
                                "ip":          ip,
                                "port":        port,
                                "org":         org,
                                "hostnames":   hostnames,
                                "dork":        base_dork,
                                "severity":    entry.get("severity", "info").lower(),
                                "description": entry.get("description", ""),
                                "hint":        entry.get("hint", ""),
                                "action":      entry.get("action", "").replace("{ip}", ip).replace("{host}", f"https://{ip}"),
                                "tags":        entry.get("tags", []),
                                "timestamp":   time.time(),
                            }
                            tm.add_shodan_intel(ctx.target_id, intel_item)
                            tm.append_log(
                                ctx.target_id,
                                f"[shodan] {entry.get('severity','?').upper()} {ip}:{port} — {entry.get('description','')[:80]}",
                            )

                            # Also register as a finding for high/critical
                            sev = entry.get("severity", "info").lower()
                            if sev in ("critical", "high"):
                                tm.add_finding(
                                    ctx.target_id, sev,
                                    f"Shodan: {entry.get('description', base_dork)[:120]}",
                                    f"Host {ip}:{port} matched dork: {base_dork}",
                                )

                    # Rate-limit compliance
                    await asyncio.sleep(1.1)

                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    tm.append_log(ctx.target_id, f"[shodan] error on dork '{base_dork[:60]}': {e}")

        await asyncio.gather(*(_query(e) for e in all_dorks))

    total = len(tm.get_target(ctx.target_id).get("shodan_intel", [])) if hasattr(tm, "get_target") else "?"
    tm.append_log(ctx.target_id, f"[shodan] Done. Total intel items: {total}")

# ─────────────────────────────────────────────────────────────────────────────
#  Shared dedup registry — prevents identical insights from firing repeatedly
#  across streaming batches.  Stored on the target object under "_hunter_seen".
# ─────────────────────────────────────────────────────────────────────────────

def _hunter_seen_key(ctx, tm, key: str) -> bool:
    """Return True if this insight key has already been logged for this target."""
    target = tm.get_target(ctx.target_id)
    if not target:
        return False
    seen = target.setdefault("_hunter_seen", set())
    if key in seen:
        return True
    seen.add(key)
    return False


def _emit(ctx, tm, hunter: str, message: str, dedup_key: str | None = None) -> None:
    """Log a hunter insight, skipping exact duplicates."""
    key = dedup_key or f"{hunter}:{message[:60]}"
    if _hunter_seen_key(ctx, tm, key):
        return
    tm.add_hunter_log(ctx.target_id, hunter, message)
    tm.append_log(ctx.target_id, f"[hunter] {hunter}: {message[:120]}")


# ─────────────────────────────────────────────────────────────────────────────
#  AI hunter
# ─────────────────────────────────────────────────────────────────────────────

@register_step("hunter_insights")
async def step_hunter_insights(ctx: ScanContext, batch: List[str], tm) -> None:
    """
    AI-powered hunter reasoning step.
    Uses Groq to generate actionable attack chains from live scan data.
    Falls back to rule-based analysis when Groq is unavailable or rate-limited.
    Deduplicates across all streaming batches so insights log exactly once.
    """
    import aiohttp as _aiohttp
    import json, re, hashlib

    ai_key = getattr(Config, "GROQ_API_KEY", None)
    model  = getattr(Config, "GROQ_MODEL", "llama3-70b-8192")

    target = tm.get_target(ctx.target_id)
    if not target:
        return

    # ── Always run rule-based first (it's cheap, instant, and deduped) ──────
    await _rule_based_hunter(ctx, tm)

    # ── Bail early if no AI key ──────────────────────────────────────────────
    if not ai_key:
        return

    # ── Build a stable fingerprint of current scan state ────────────────────
    # We only call Groq when the data has materially changed since last call.
    findings     = target.get("findings", [])
    subdomains   = [s["domain"] for s in target.get("subdomains", [])[:20]]
    endpoints    = target.get("endpoints", [])[:20]
    secrets      = target.get("secrets", [])[:10]
    technologies = target.get("technologies", [])[:15]
    api_routes   = target.get("api_routes", {})
    all_routes   = [r for routes in api_routes.values() for r in routes][:15]

    if not findings and not subdomains:
        return

    # Fingerprint = hash of (finding names + subdomain count + endpoint count)
    fp_src = "|".join(
        sorted(f"{f['name']}:{f['severity']}" for f in findings)
    ) + f"|subs:{len(subdomains)}|eps:{len(endpoints)}|secs:{len(secrets)}"
    fp = hashlib.md5(fp_src.encode()).hexdigest()[:12]

    if _hunter_seen_key(ctx, tm, f"ai_call:{fp}"):
        # Data hasn't changed enough to warrant another Groq call
        return

    # ── Build focused, deduplicated prompt ──────────────────────────────────
    finding_lines = "\n".join(
        f"- [{f['severity'].upper()}] {f['name']}: {f['description'][:100]}"
        for f in findings[:15]
    )
    prompt = f"""You are an elite bug bounty hunter. Analyse this recon snapshot for: {ctx.domain}

TECHNOLOGIES: {', '.join(technologies) or 'unknown'}

SUBDOMAINS ({len(subdomains)} sampled):
{chr(10).join(subdomains)}

ENDPOINTS ({len(endpoints)} sampled):
{chr(10).join(endpoints)}

API ROUTES ({len(all_routes)} sampled):
{chr(10).join(all_routes)}

FINDINGS ({len(findings)} total):
{finding_lines}

SECRETS DETECTED: {len(secrets)}

Generate 4-6 high-value, non-obvious attack chains grounded in the data above.
Each must name a specific URL, parameter, or subdomain from the data.
Avoid generic advice. Focus on chaining findings together for maximum impact.
Mention expected impact (data leak, RCE, account takeover, etc.).

Return ONLY a JSON array — no markdown, no preamble:
[{{"hunter": "TechniqueName", "message": "concise technical detail"}}]"""

    timeout = _aiohttp.ClientTimeout(total=45)
    raw     = ""

    try:
        connector = _aiohttp.TCPConnector(ssl=True)
        async with _aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers={"Accept-Encoding": "gzip, deflate"},   # avoid br decode crash
        ) as session:

            for attempt in range(1, 4):
                try:
                    async with session.post(
                        "https://api.groq.com/openai/v1/chat/completions",
                        headers={
                            "Authorization": f"Bearer {ai_key}",
                            "Content-Type": "application/json",
                        },
                        json={
                            "model": model,
                            "messages": [{"role": "user", "content": prompt}],
                            "max_completion_tokens": 1200,
                            "temperature": 0.25,
                        },
                    ) as resp:

                        if resp.status == 200:
                            data = await resp.json(content_type=None)
                            raw = (
                                data.get("choices", [{}])[0]
                                    .get("message", {})
                                    .get("content", "")
                                    .strip()
                            )
                            break

                        elif resp.status == 429:
                            wait = 2 ** attempt
                            tm.append_log(
                                ctx.target_id,
                                f"[hunter] Groq rate-limited — retry {attempt} in {wait}s",
                            )
                            await asyncio.sleep(wait)

                        elif resp.status in (401, 403):
                            tm.append_log(ctx.target_id, "[hunter] Groq auth error — check API key")
                            return

                        else:
                            tm.append_log(
                                ctx.target_id,
                                f"[hunter] Groq HTTP {resp.status} — skipping AI pass",
                            )
                            return

                except _aiohttp.ClientError as ce:
                    tm.append_log(ctx.target_id, f"[hunter] Groq connection error (attempt {attempt}): {ce}")
                    await asyncio.sleep(2 ** attempt)

            else:
                tm.append_log(ctx.target_id, "[hunter] Groq failed after 3 retries — rule-based already ran")
                return

        # ── Parse and emit ───────────────────────────────────────────────────
        if raw.startswith("```"):
            raw = re.sub(r"```[a-z]*\n?", "", raw).strip("` \n")

        insights = json.loads(raw)
        if not isinstance(insights, list):
            raise ValueError(f"Expected list, got {type(insights)}")

        for item in insights:
            hunter  = str(item.get("hunter", "AI Hunter")).strip()
            message = str(item.get("message", "")).strip()
            if hunter and message:
                _emit(ctx, tm, hunter, message)

        tm.append_log(
            ctx.target_id,
            f"[hunter] AI analysis complete — {len(insights)} insights generated",
        )

    except (json.JSONDecodeError, ValueError) as e:
        tm.append_log(ctx.target_id, f"[hunter] AI parse error ({e}) — rule-based already ran")

    except Exception as e:
        tm.append_log(ctx.target_id, f"[hunter] AI error ({type(e).__name__}: {e})")


# ─────────────────────────────────────────────────────────────────────────────
#  Rule-based hunter  (runs first, deduped, much richer pattern set)
# ─────────────────────────────────────────────────────────────────────────────

async def _rule_based_hunter(ctx: ScanContext, tm) -> None:
    """
    Pattern-based hunter that fires actionable insights from scan data.
    All rules are deduped — safe to call on every streaming batch.
    """
    import re

    target = tm.get_target(ctx.target_id)
    if not target:
        return

    findings   = target.get("findings", [])
    subdomains = target.get("subdomains", [])
    endpoints  = target.get("endpoints", [])
    parameters = target.get("parameters", [])
    secrets    = target.get("secrets", [])
    api_routes = target.get("api_routes", {})
    all_routes = [r for routes in api_routes.values() for r in routes]

    sub_domains = [s["domain"] for s in subdomains]

    # ── Helper: emit only when we have real examples to cite ─────────────────
    def emit(hunter: str, message: str, key: str) -> None:
        _emit(ctx, tm, hunter, message, dedup_key=key)

    # ─────────────────────────────────────────────────────────────────────────
    # 1. IDOR — numeric object IDs in parameters
    # ─────────────────────────────────────────────────────────────────────────
    idor_params = [
        p for p in parameters
        if re.search(r"[?&](id|user_id|account_?id|order_?id|invoice|item|record|ticket|uid)=\d+", p, re.I)
    ]
    if idor_params:
        emit(
            "IDOR",
            f"Numeric object ID parameters found ({len(idor_params)}). "
            f"Start with: {idor_params[0]}. "
            "Enumerate IDs ±1, try cross-account access with a second session, "
            "and test UUID predictability if IDs are GUIDs.",
            key="idor:found",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 2. Admin / internal panels
    # ─────────────────────────────────────────────────────────────────────────
    admin_subs = [
        d for d in sub_domains
        if re.search(r"\b(admin|manage|portal|internal|staff|dashboard|console|backoffice|ops|sysadmin)\b", d, re.I)
    ]
    if admin_subs:
        emit(
            "Admin Panel Recon",
            f"Admin-like subdomains: {', '.join(admin_subs[:4])}. "
            "Test unauthenticated access, default credentials (admin/admin, admin/password), "
            "and IP-based bypass headers: X-Forwarded-For: 127.0.0.1.",
            key="admin:subs",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 3. API versioning — BOLA / broken auth on older versions
    # ─────────────────────────────────────────────────────────────────────────
    versioned = [r for r in all_routes if re.search(r"/v[2-9]\d*/", r)]
    if versioned:
        # Find the highest version and suggest testing v1
        sample = versioned[0]
        old    = re.sub(r"/v[2-9]\d*/", "/v1/", sample)
        emit(
            "API Versioning BOLA",
            f"Versioned API routes found ({len(versioned)}). "
            f"Test deprecated v1 for missing auth: swap {sample} → {old}. "
            "Older versions often skip middleware auth checks.",
            key="api:versioning",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 4. Secrets → lateral movement
    # ─────────────────────────────────────────────────────────────────────────
    if secrets:
        aws     = [s for s in secrets if re.search(r"AKIA|aws_secret", str(s), re.I)]
        jwt     = [s for s in secrets if re.search(r"eyJ[A-Za-z0-9_-]{10}", str(s))]
        generic = [s for s in secrets if s not in aws and s not in jwt]
        parts   = []
        if aws:
            parts.append(f"{len(aws)} AWS key(s) → test with `aws sts get-caller-identity`")
        if jwt:
            parts.append(f"{len(jwt)} JWT(s) → decode, check alg:none, weak HMAC secret")
        if generic:
            parts.append(f"{len(generic)} other credential(s) → try against login endpoints and dev portals")
        emit(
            "Secrets Exploitation",
            f"{len(secrets)} secrets found. " + "; ".join(parts) + ".",
            key="secrets:found",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 5. Open Redirect / SSRF via URL-like parameters
    # ─────────────────────────────────────────────────────────────────────────
    redirect_params = [
        p for p in parameters
        if re.search(r"[?&](url|redirect|next|return|callback|goto|dest|target|redir|forward|continue|ref)=", p, re.I)
    ]
    if redirect_params:
        emit(
            "Open Redirect / SSRF",
            f"URL-like parameters found ({len(redirect_params)}). "
            f"Test: {redirect_params[0]}. "
            "For SSRF: inject http://169.254.169.254/latest/meta-data/ and "
            "http://100.100.100.200/latest/meta-data/ (Alibaba). "
            "For open redirect: use //evil.com or https://evil.com%40target.com.",
            key="ssrf:params",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 6. LFI → RCE escalation
    # ─────────────────────────────────────────────────────────────────────────
    lfi_hosts = [s["domain"] for s in subdomains if s.get("is_lfi")]
    if lfi_hosts:
        emit(
            "LFI → RCE Escalation",
            f"LFI confirmed on: {', '.join(lfi_hosts[:3])}. "
            "Escalation paths: /proc/self/environ (env var injection), "
            "PHP session poisoning via /var/lib/php/sessions/sess_<id>, "
            "/proc/self/fd/N log poisoning via User-Agent.",
            key="lfi:rce",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 7. Attack chain from multiple high/critical findings
    # ─────────────────────────────────────────────────────────────────────────
    critical = [f for f in findings if f.get("severity") in ("critical", "high")]
    if len(critical) >= 2:
        names = [f["name"] for f in critical[:3]]
        emit(
            "Attack Chain",
            f"{len(critical)} high/critical findings. "
            f"Priority chain: {' → '.join(names)}. "
            "Look for ways to combine: use info-leak findings to target auth bypass, "
            "then escalate with any exposed RCE surface.",
            key=f"chain:{'_'.join(names[:2])}",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 8. GraphQL introspection
    # ─────────────────────────────────────────────────────────────────────────
    gql_endpoints = [
        e for e in endpoints
        if re.search(r"/graphql|/gql|/graph$", e, re.I)
    ]
    if gql_endpoints:
        emit(
            "GraphQL Recon",
            f"GraphQL endpoint(s) found: {gql_endpoints[0]}. "
            "Run introspection query to dump full schema. "
            "Test for BOLA via direct object queries, batch query abuse, "
            "and nested query DoS (alias bombing).",
            key="graphql:found",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 9. Dev / staging subdomains — weaker auth, verbose errors
    # ─────────────────────────────────────────────────────────────────────────
    dev_subs = [
        d for d in sub_domains
        if re.search(r"\b(dev|staging|stage|test|uat|preprod|pre[-.]|qa|sandbox|beta|demo)\b", d, re.I)
    ]
    if dev_subs:
        emit(
            "Dev Environment Attack Surface",
            f"Dev/staging subdomains found ({len(dev_subs)}): {', '.join(dev_subs[:4])}. "
            "These often have debug mode on, relaxed CORS, verbose stack traces, "
            "and weaker auth. Test for config file exposure (.env, app.config) "
            "and check if production API keys are reused.",
            key="dev:subs",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 10. CORS misconfiguration — reflects Origin
    # ─────────────────────────────────────────────────────────────────────────
    cors_findings = [
        f for f in findings
        if re.search(r"cors|access-control", f.get("name", ""), re.I)
    ]
    if cors_findings:
        emit(
            "CORS Misconfiguration",
            f"CORS issue flagged on: {cors_findings[0].get('description', '')[:80]}. "
            "If the server reflects arbitrary Origin with credentials=true, "
            "craft a cross-origin XHR to extract authenticated API responses "
            "— cookie-based auth is fully exploitable.",
            key="cors:found",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 11. S3 / cloud storage exposure
    # ─────────────────────────────────────────────────────────────────────────
    s3_subs = [
        d for d in sub_domains
        if re.search(r"(s3|storage|assets|cdn|backup|static|files|media)\.", d, re.I)
    ]
    s3_findings = [
        f for f in findings
        if re.search(r"s3|bucket|storage|blob", f.get("name", "") + f.get("description", ""), re.I)
    ]
    if s3_subs or s3_findings:
        targets = (s3_subs or [f.get("description", "")[:60] for f in s3_findings])[:3]
        emit(
            "Cloud Storage Exposure",
            f"Potential cloud storage surface: {', '.join(targets)}. "
            "Test: GET /<bucket>?list-type=2 for S3 listing, "
            "PUT to check write access, "
            "and check for public ACL on sensitive file paths.",
            key="s3:found",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 12. Subdomain takeover candidates (CNAME pointing to unclaimed services)
    # ─────────────────────────────────────────────────────────────────────────
    takeover_indicators = [
        d for d in sub_domains
        if re.search(
            r"\.(github\.io|herokuapp\.com|azurewebsites\.net|s3\.amazonaws\.com"
            r"|netlify\.app|vercel\.app|surge\.sh|readme\.io|ghost\.io|cargo\.site"
            r"|helpscoutdocs\.com|bitbucket\.io|zendesk\.com|freshdesk\.com)$",
            d, re.I,
        )
    ]
    if takeover_indicators:
        emit(
            "Subdomain Takeover",
            f"CNAME-delegated subdomains pointing to third-party services "
            f"({len(takeover_indicators)}): {', '.join(takeover_indicators[:3])}. "
            "Check if the upstream service account is still claimed. "
            "If not, register the service handle and serve a PoC page.",
            key="takeover:cnames",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 13. JWT / OAuth surface
    # ─────────────────────────────────────────────────────────────────────────
    oauth_eps = [
        e for e in endpoints
        if re.search(r"/oauth|/token|/authorize|/auth/|/sso|/saml|/oidc", e, re.I)
    ]
    if oauth_eps:
        emit(
            "OAuth / JWT Attack Surface",
            f"Auth endpoints found: {oauth_eps[0]}. "
            "Test: open redirect in redirect_uri, state parameter CSRF, "
            "JWT alg:none / RS→HS256 confusion, "
            "and authorization code reuse after token exchange.",
            key="oauth:found",
        )

    # ─────────────────────────────────────────────────────────────────────────
    # 14. Sensitive file findings still returning 403 → try auth bypass
    # ─────────────────────────────────────────────────────────────────────────
    forbidden_files = [
        f for f in findings
        if "403" in f.get("description", "") and
        re.search(r"\.(env|git|sql|bak|key|pem|json|yaml|config)", f.get("description", ""), re.I)
    ]
    if forbidden_files:
        sample = forbidden_files[0].get("description", "")[:80]
        emit(
            "403 Bypass — Sensitive Files",
            f"{len(forbidden_files)} sensitive files returning 403 (e.g. {sample}). "
            "Try auth bypass: add X-Original-URL, X-Rewrite-URL, "
            "or path-case tricks (/.env, /%2e%2e/path, /./path). "
            "Cloudflare sometimes serves cached versions without auth headers.",
            key="403bypass:sensitive",
        )

# ── Registry Export ───────────────────────────────────────────────────────────
ALL_STEPS = list(STEP_REGISTRY.keys())