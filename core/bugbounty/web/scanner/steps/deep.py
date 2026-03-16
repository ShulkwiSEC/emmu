"""
Phase 3: Deep Analysis & Vulnerability Engine

PERFORMANCE FIXES:
  - step_lfi_probe: hosts × payloads concurrency was unbounded
    (200 hosts × 80 payloads = 16 000 simultaneous HTTP requests).
    Now gated by a host-level semaphore: one host at a time, payloads
    tested sequentially per host. Stops on first hit per host.
  - step_exposure_audit: session was created inside the per-URL check()
    closure on every invocation — now one session for the whole step.
  - surgical_fuzz: re-fetches use the already-open per-host session
    (no new session per result URL).
  - All steps that created aiohttp.ClientSession inside loops now
    create it once at step scope.
"""

from __future__ import annotations

import aiohttp
import logging
import os
import re
import shlex
import sys
import asyncio
import aiohttp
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
from core.bugbounty.web.scanner.util import run_subprocess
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

_THREAD_POOL = ThreadPoolExecutor(max_workers=8)

# Safe headers used by every aiohttp session in this file.
_SAFE_HEADERS = {"Accept-Encoding": "gzip, deflate", "User-Agent": "Mozilla/5.0"}

# ── Helpers ───────────────────────────────────────────────────────────────────

def detect_lfi(response: str):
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
    prefix  = f"export PATH=$PATH:{_GO_PATHS}; "
    cmd_str = prefix + " ".join(shlex.quote(str(p)) for p in parts)
    return [cmd_str]


async def _run(cmd: List[str],ctx: ScanContext,tm,timeout: int = 600,step_name: str = "",) -> str:
    return await run_subprocess(cmd, ctx, tm, timeout, step_name, _GO_PATHS)


async def _run_sync_in_thread(func, *args):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_THREAD_POOL, func, *args)


def _normalize_url(ep: str, origin: str) -> str:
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
    JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
    js_count = param_count = 0

    for url in batch:
        lower  = url.lower()
        parsed = urlparse(url)
        path_ext = Path(parsed.path).suffix.lower()
        if path_ext in JS_EXTS or any(ext in lower for ext in (".js?", ".js#")):
            tm.add_js_asset(ctx.target_id, url)
            asyncio.create_task(
                CORTEX.publish(Event(EventType.NEW_ASSET, ctx.target_id, {"url": url, "type": "js"}))
            )
            js_count += 1
        if parsed.query or "?" in url:
            tm.add_parameter(ctx.target_id, url)
            param_count += 1

    if js_count or param_count:
        tm.append_log(ctx.target_id, f"    [inventory] {js_count} JS assets, {param_count} parameterized URLs")


@register_step("exposure_audit")
async def step_exposure_audit(ctx: ScanContext, batch: List[str], tm) -> None:
    """
    Audit HTTP responses for CORS, stack traces, internal IPs, and server banners.

    FIX: one shared ClientSession for the entire step.
    Previously the session was instantiated inside _check() which was called
    once per URL — with 500 URLs that's 500 sessions opened simultaneously.
    """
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

    sem       = asyncio.Semaphore(20)
    timeout   = aiohttp.ClientTimeout(total=15)
    connector = aiohttp.TCPConnector(ssl=False, limit=30)

    # FIX: session created ONCE here, shared across all _check() calls.
    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        headers=_SAFE_HEADERS,
    ) as session:

        async def _check(url: str):
            async with sem:
                try:
                    async with session.get(url, allow_redirects=True) as r:
                        if r.headers.get("Access-Control-Allow-Origin") == "*":
                            tm.add_finding(ctx.target_id, "low", "CORS Misconfiguration", f"Wildcard CORS on {url}")

                        server = r.headers.get("Server", "")
                        if server:
                            tm.add_technology(ctx.target_id, f"{urlparse(url).netloc}|{server}")

                        xpb = r.headers.get("X-Powered-By", "")
                        if xpb:
                            tm.add_technology(ctx.target_id, f"{urlparse(url).netloc}|{xpb}")

                        if r.status in (200, 403, 404, 500):
                            text = await r.text(errors="replace")
                            for p in STACK_PATTERNS:
                                if re.search(p, text, re.I):
                                    tm.add_finding(ctx.target_id, "medium",
                                        "Information Leakage (Stack Trace / Verbose Error)",
                                        f"Debug output detected on {url}")
                                    break
                            for ip in set(IP_PATTERN.findall(text)):
                                tm.add_finding(ctx.target_id, "info", "Internal IP Disclosure",
                                    f"Internal IP {ip} found at {url}")
                            if re.search(
                                r"(?:api[_-]?key|api[_-]?secret|access[_-]?token)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}",
                                text, re.I
                            ):
                                tm.add_finding(ctx.target_id, "high",
                                    "Potential API Key / Token in Response",
                                    f"Credential-like string found at {url}")
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass

        await asyncio.gather(*[_check(u) for u in valid_urls])


@register_step("surgical_fuzz")
async def step_surgical_fuzz(ctx: ScanContext, batch: List[str], tm) -> None:
    """
    Fuzz for sensitive files/directories with robust false positive filtering.

    UPGRADES over previous version:
    1. Root-body fingerprinting  — fetch GET / and store its hash+size; any
       result whose body matches the root page is guaranteed a soft-404/catch-all.
    2. Root-size proximity check — reject results whose body size is within 5%
       of the root page body (catches TikTok-style WAFs that serve the homepage
       for every 403, giving dynamic but homepage-sized bodies).
    3. Multi-sample stability    — for every surviving candidate, re-fetch it
       twice more; if body size varies by >DYNAMIC_LEN_VARIANCE across the three
       samples, the response is dynamic (session/timestamp injection) and is a FP.
    4. Improved WAF/generic-403 detection — checks for status-code-only error
       pages (small body, no meaningful content) and plain HTTP error templates.
    5. Cross-batch finding dedup — a module-level set prevents the same path
       being reported multiple times across sequential batches.
    """
    import tempfile
    import uuid
    import hashlib
    from pathlib import Path as _Path

    if not _Path(_SENSITIVE_WL).exists():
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

    BASELINE_PROBES      = 3
    STABILITY_PROBES     = 2          # extra fetches for multi-sample check
    DYNAMIC_LEN_VARIANCE = 50
    MIN_BODY_BYTES       = 100
    MIN_WORDS            = 5
    ROOT_SIZE_TOLERANCE  = 0.05       # 5 % — reject if size ≈ root page size
    WAF_PHRASES = [
        b"access denied", b"forbidden", b"cloudflare", b"you don't have permission",
        b"request blocked", b"security policy", b"waf", b"firewall",
        b"not authorized", b"403 error",
    ]
    # Generic error-page signals that appear in catch-all / WAF 403 bodies
    GENERIC_ERROR_PHRASES = [
        b"<title>403</title>",
        b"<title>404</title>",
        b"error 403",
        b"error 404",
        b"page not found",
        b"the page you",
        b"does not exist",
        b"nothing to see",
        b"no content here",
    ]

    # ── Cross-batch deduplication ─────────────────────────────────────────────
    # Keyed by (target_id, url) so the same URL is never emitted twice even if
    # it appears in different streaming batches within the same scan.
    if not hasattr(ctx, "_fuzz_reported"):
        ctx._fuzz_reported = set()
    # ─────────────────────────────────────────────────────────────────────────

    async def is_live(session: aiohttp.ClientSession, base_url: str) -> bool:
        for method in ("HEAD", "GET"):
            try:
                fn = session.head if method == "HEAD" else session.get
                async with fn(base_url, allow_redirects=True,
                              timeout=aiohttp.ClientTimeout(total=8)) as r:
                    if r.status < 500:
                        return True
            except Exception:
                pass
        return False

    async def fetch_probe(session: aiohttp.ClientSession, url: str) -> tuple:
        """Returns (length, sha256_hex, body_bytes). All zeros/empty on failure."""
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as r:
                body = await r.read()
                return len(body), hashlib.sha256(body).hexdigest(), body
        except Exception:
            return 0, "", b""

    async def build_baseline(session: aiohttp.ClientSession, base_url: str) -> dict:
        """
        Probe random paths to characterise the server's 404/catch-all behaviour.
        Also fetch GET / to fingerprint the root page — a common WAF catch-all target.
        """
        lengths, hashes = [], set()
        for _ in range(BASELINE_PROBES):
            url = f"{base_url}/{uuid.uuid4().hex}/{uuid.uuid4().hex}"
            l, h, _ = await fetch_probe(session, url)
            if l > 0:
                lengths.append(l)
                hashes.add(h)

        # Root-page fingerprint
        root_len, root_hash, _ = await fetch_probe(session, base_url)
        root_hashes = {root_hash} if root_hash else set()

        if not lengths:
            return {
                "lengths": [], "hashes": set(), "mean_len": 0, "dynamic": True,
                "root_len": root_len, "root_hashes": root_hashes,
            }
        variance = max(lengths) - min(lengths)
        mean_len = sum(lengths) / len(lengths)
        return {
            "lengths":    lengths,
            "hashes":     hashes,
            "mean_len":   mean_len,
            "dynamic":    variance > DYNAMIC_LEN_VARIANCE,
            "root_len":   root_len,
            "root_hashes": root_hashes,
        }

    def _within_pct(a: int, b: int, pct: float) -> bool:
        """True when |a-b| / max(a,b,1) <= pct."""
        return abs(a - b) / max(a, b, 1) <= pct

    async def is_false_positive(
        session: aiohttp.ClientSession,
        url: str,
        length: int,
        body_hash: str,
        body: bytes,
        baseline: dict,
    ) -> tuple[bool, str]:
        """
        Returns (is_fp, reason).

        Checks (in order — fast to slow):
          1. Body too small to be meaningful.
          2. Body hash matches a known 404/catch-all hash.
          3. Body hash matches the root page (homepage served as error).
          4. Body size within ROOT_SIZE_TOLERANCE of the root page.
          5. Body contains generic error-page phrases.
          6. Static baseline: size too close to catch-all mean.
          7. Multi-sample stability: re-fetch twice; high variance → dynamic page.
        """
        if length < MIN_BODY_BYTES:
            return True, "body-too-small"

        if body_hash in baseline["hashes"]:
            return True, "baseline-hash-match"

        # Check 3 & 4: root-page equivalence
        if baseline["root_hashes"] and body_hash in baseline["root_hashes"]:
            return True, "root-page-hash-match"

        root_len = baseline.get("root_len", 0)
        if root_len > 0 and _within_pct(length, root_len, ROOT_SIZE_TOLERANCE):
            return True, f"root-size-proximity (got {length}b, root {root_len}b)"

        # Check 5: generic error phrases in body
        lower = body.lower()
        for phrase in GENERIC_ERROR_PHRASES:
            if phrase in lower:
                return True, f"generic-error-phrase ({phrase.decode()})"

        # Check 6: static-baseline size proximity
        if not baseline["dynamic"] and baseline["mean_len"] > 0:
            diff = abs(length - baseline["mean_len"])
            if diff <= max(DYNAMIC_LEN_VARIANCE, baseline["mean_len"] * 0.05):
                return True, "static-baseline-proximity"

        # Check 7: multi-sample stability — the most expensive check, run last
        sizes = [length]
        for _ in range(STABILITY_PROBES):
            extra_len, _, _ = await fetch_probe(session, url)
            if extra_len > 0:
                sizes.append(extra_len)

        if len(sizes) >= 2:
            size_variance = max(sizes) - min(sizes)
            if size_variance > DYNAMIC_LEN_VARIANCE:
                return True, (
                    f"multi-sample-dynamic "
                    f"(sizes={sizes}, variance={size_variance})"
                )

        return False, ""

    def is_waf_block(status: int, body: bytes) -> bool:
        """
        Extended WAF/block detection:
        - Original: 403 + WAF phrase in body.
        - New: any 403 whose body contains generic error signals.
        """
        if status != 403:
            return False
        lower = body.lower()
        if any(phrase in lower for phrase in WAF_PHRASES):
            return True
        # A 403 that contains generic "page not found" / "error" copy is still a block
        if any(phrase in lower for phrase in GENERIC_ERROR_PHRASES):
            return True
        return False

    async def _fuzz(host: str) -> None:
        async with sem:
            connector = aiohttp.TCPConnector(ssl=False, limit=20)
            timeout   = aiohttp.ClientTimeout(total=12)

            async with aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers=_SAFE_HEADERS,
            ) as session:

                for scheme in ("https", "http"):
                    base_url = f"{scheme}://{host}"
                    if await is_live(session, base_url):
                        break
                else:
                    tm.append_log(ctx.target_id, f"[surgical_fuzz] {host} — not live, skipping")
                    return

                tm.append_log(ctx.target_id, f"[surgical_fuzz] {host} is live ({base_url})")

                baseline = await build_baseline(session, base_url)
                tm.append_log(
                    ctx.target_id,
                    f"[surgical_fuzz] baseline {host}: "
                    f"mean_len={baseline['mean_len']:.0f} "
                    f"dynamic={baseline['dynamic']} "
                    f"hashes={len(baseline['hashes'])} "
                    f"root_len={baseline['root_len']}",
                )

                target = f"{base_url}/FUZZ"
                tmp    = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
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

                    if not _Path(output).exists():
                        return

                    with open(output) as f:
                        data = json.load(f)

                    # ── Deduplicate by URL ────────────────────────────────────
                    seen_urls: dict[str, dict] = {}
                    for r in data.get("results", []):
                        url = r.get("url", "")
                        if url and url not in seen_urls:
                            seen_urls[url] = r

                    skipped = len(data.get("results", [])) - len(seen_urls)
                    if skipped:
                        tm.append_log(
                            ctx.target_id,
                            f"[surgical_fuzz] deduped {skipped} duplicate URL(s) for {host}",
                        )
                    # ─────────────────────────────────────────────────────────

                    for url, r in seen_urls.items():
                        status = r.get("status")
                        words  = r.get("words", 0)

                        if words < MIN_WORDS:
                            continue

                        # Cross-batch dedup — skip if already reported this scan
                        dedup_key = (ctx.target_id, url)
                        if dedup_key in ctx._fuzz_reported:
                            tm.append_log(
                                ctx.target_id,
                                f"[surgical_fuzz] already-reported {url}",
                            )
                            continue

                        actual_len, body_hash, body = await fetch_probe(session, url)

                        fp, reason = await is_false_positive(
                            session, url, actual_len, body_hash, body, baseline
                        )
                        if fp:
                            tm.append_log(
                                ctx.target_id,
                                f"[surgical_fuzz] fp-filtered ({reason}) {url}",
                            )
                            continue

                        if is_waf_block(status, body):
                            tm.append_log(ctx.target_id, f"[surgical_fuzz] waf-block {url}")
                            continue

                        sev = "critical" if status == 200 else "medium" if status == 403 else "low"
                        tm.append_log(
                            ctx.target_id,
                            f"[surgical_fuzz] {status} {url} ({actual_len}b) [{sev}]",
                        )
                        ctx._fuzz_reported.add(dedup_key)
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
                        _Path(output).unlink(missing_ok=True)
                    except Exception:
                        pass

    await asyncio.gather(*(_fuzz(h) for h in hosts))

@register_step("lfi_probe")
async def step_lfi_probe(ctx: ScanContext, batch: List[str], tm) -> None:
    """
    LFI probing using dataset-driven payloads.

    FIX: the original spawned hosts × payloads concurrent tasks.
    200 hosts × 80 payloads = 16 000 simultaneous requests → instant CPU death.

    New strategy:
      - One shared ClientSession for the entire step.
      - Host-level semaphore (default 5) so at most 5 hosts are probed at once.
      - Payloads are tested sequentially per host and bail on first confirmed hit,
        which is faster in practice because we stop wasting slots on confirmed hosts.
    """
    hosts = list({
        urlparse(u).netloc
        for u in batch
        if u.startswith("http")
    })
    if not hosts:
        return

    payloads: List[str] = []
    seen_p = set()
    for group in LFI_PATTERNS["payloads"].values():
        for p in group:
            if p not in seen_p:
                seen_p.add(p)
                payloads.append(p)
    payloads = payloads[:80]

    # FIX: was asyncio.Semaphore(15) on tasks that were EACH iterating all 80
    # payloads — so 15 × 80 = 1 200 simultaneous requests minimum.
    # Now: one semaphore slot = one host = sequential payload scan.
    host_sem  = asyncio.Semaphore(5)
    timeout   = aiohttp.ClientTimeout(total=12)
    connector = aiohttp.TCPConnector(ssl=False, limit=30)

    # One shared session for the whole step.
    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        headers=_SAFE_HEADERS,
    ) as session:

        async def _probe_host(host: str):
            async with host_sem:
                for scheme in ("https", "http"):
                    for payload in payloads:
                        target_url = f"{scheme}://{host}{payload}"
                        try:
                            async with session.get(target_url, allow_redirects=True) as resp:
                                if resp.status not in (200, 206):
                                    continue
                                text = await resp.text(errors="replace")
                                finding, confidence = detect_lfi(text)
                                if finding and confidence >= 0.7:
                                    tm.add_finding(
                                        ctx.target_id, "critical",
                                        "Local File Inclusion (LFI)",
                                        f"LFI on {host} via {payload} "
                                        f"[{finding}, confidence {confidence * 100:.0f}%]",
                                    )
                                    tm.update_subdomain(ctx.target_id, host, is_lfi=True)
                                    tm.append_log(ctx.target_id, f"[lfi] ✓ {scheme}://{host}{payload}")
                                    return  # stop after first confirmed hit per host
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            continue

        await asyncio.gather(*(_probe_host(h) for h in hosts))


@register_step("js_analysis")
async def step_js_analysis(ctx: ScanContext, batch: List[str], tm) -> None:
    from core.bugbounty.utils.tools.secretfinder import secretfinder_scan
    from core.bugbounty.utils.tools.linkfinder import linkfinder_scan

    JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm", ".json", ".txt"}
    js_urls = [
        u for u in batch
        if u.startswith("http") and Path(urlparse(u).path).suffix.lower() in JS_EXTS
    ]
    if not js_urls:
        return

    param_re  = re.compile(r"[?&]([a-zA-Z0-9_\-]+)=")
    sem       = asyncio.Semaphore(10)
    connector = aiohttp.TCPConnector(limit=40, ssl=False)

    async with aiohttp.ClientSession(connector=connector, headers=_SAFE_HEADERS) as session:

        async def _process(url: str):
            async with sem:
                tm.append_log(ctx.target_id, f"[js] {url}")
                try:
                    endpoints = await linkfinder_scan(session, url)
                    for item in endpoints:
                        raw = item.get("url", "") if isinstance(item, dict) else str(item)
                        ep  = _normalize_url(raw, url)
                        if not ep:
                            continue
                        src = urlparse(url).path.split("/")[-1] or url
                        tm.add_api_route(ctx.target_id, src, ep)
                        tm.add_endpoint(ctx.target_id, ep)
                        for param in param_re.findall(ep):
                            tm.add_parameter(ctx.target_id, param)
                except Exception as e:
                    tm.append_log(ctx.target_id, f"[js] LinkFinder error for {url}: {e}")

                try:
                    secrets = await _run_sync_in_thread(secretfinder_scan, url)
                    for s in secrets:
                        kind    = s.get("name", "secret") if isinstance(s, dict) else "secret"
                        matched = s.get("matched", str(s)) if isinstance(s, dict) else str(s)
                        tm.add_secret(ctx.target_id, f"[{kind}] {matched} (source: {url})")
                except Exception as e:
                    tm.append_log(ctx.target_id, f"[js] SecretFinder error for {url}: {e}")

        await asyncio.gather(*(_process(u) for u in js_urls[:100]))


@register_step("api_mapper")
async def step_api_mapper(ctx: ScanContext, batch: List[str], tm) -> None:
    targets = [u for u in batch if u.startswith("http")]
    if not targets:
        return

    compiled: List[tuple] = []
    for cat_name, cat_data in API_MAPPER_PATTERN["endpoint_patterns"].items():
        conf = cat_data.get("confidence", 0.5)
        for pattern in cat_data.get("regex", []):
            try:
                compiled.append((cat_name, conf, re.compile(pattern)))
            except re.error:
                pass

    for fw_name, patterns in API_MAPPER_PATTERN.get("framework_specific", {}).items():
        for pattern in patterns:
            try:
                compiled.append((fw_name, 0.85, re.compile(pattern)))
            except re.error:
                pass

    base_compiled = []
    for pattern in API_MAPPER_PATTERN.get("base_url_patterns", []):
        try:
            base_compiled.append(re.compile(pattern))
        except re.error:
            pass

    param_res = []
    for pattern in API_MAPPER_PATTERN.get("parameter_patterns", []):
        try:
            param_res.append(re.compile(pattern))
        except re.error:
            pass

    ignore_exts = set(API_MAPPER_PATTERN.get("ignore_extensions", []))

    sem       = asyncio.Semaphore(15)
    timeout   = aiohttp.ClientTimeout(total=20)
    connector = aiohttp.TCPConnector(ssl=False, limit=40)

    async with aiohttp.ClientSession(
        timeout=timeout, connector=connector, headers=_SAFE_HEADERS
    ) as session:

        async def _map(url: str):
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

            src          = urlparse(url).path.split("/")[-1] or urlparse(url).netloc
            found_routes = set()

            for rx in base_compiled:
                for m in rx.finditer(text):
                    base = m.group("base") if "base" in rx.groupindex else m.group(0)
                    if base:
                        tm.add_api_route(ctx.target_id, src, f"[BASE] {base.strip()}")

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
                    full      = _normalize_url(path, url)
                    route_key = path.strip()
                    if route_key in found_routes:
                        continue
                    found_routes.add(route_key)
                    tm.add_api_route(ctx.target_id, src, route_key)
                    if full:
                        tm.add_endpoint(ctx.target_id, full)
                    for prx in param_res:
                        for pm in prx.finditer(path):
                            param = pm.groupdict().get("param")
                            if param:
                                tm.add_parameter(ctx.target_id, param)

            if found_routes:
                tm.append_log(ctx.target_id, f"[api_mapper] {src}: {len(found_routes)} routes")

        await asyncio.gather(*(_map(u) for u in targets))


@register_step("injection_probe")
async def step_injection_probe(ctx: ScanContext, batch: List[str], tm) -> None:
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

        result_txt  = os.path.join(out_dir, "nuclei.txt")
        result_json = os.path.join(out_dir, "nuclei.json")
        rx_txt      = re.compile(r"\[([^\]]+)\]\s+\[([^\]]+)\]\s+(https?://\S+)")

        if os.path.exists(result_json):
            with open(result_json) as f:
                for line in f:
                    try:
                        obj      = json.loads(line)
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
    shodan_key = getattr(Config, "SHODAN_API_KEY", None)
    if not shodan_key:
        tm.append_log(ctx.target_id, "[shodan] No SHODAN_API_KEY in Config — skipping")
        return

    shodan_dataset_path = os.path.join(
        getattr(Config, "DATASETS_DIR", "/mnt/c/Users/shulkwi/Desktop/Work/emmu/core/bugbounty/utils/dataset/"),
        "shodan_patterns.yaml",
    )
    if not Path(shodan_dataset_path).exists():
        tm.append_log(ctx.target_id, f"[shodan] dataset not found: {shodan_dataset_path}")
        return

    with open(shodan_dataset_path) as f:
        raw: dict = yaml.safe_load(f)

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

    domain  = ctx.domain
    sem     = asyncio.Semaphore(2)
    timeout = aiohttp.ClientTimeout(total=30)

    async with aiohttp.ClientSession(timeout=timeout, headers=_SAFE_HEADERS) as session:

        async def _query(entry: Dict):
            async with sem:
                base_dork    = entry["dork"]
                scoped_dork  = f"{base_dork} hostname:{domain}"
                params = {"key": shodan_key, "query": scoped_dork, "minify": "true"}
                try:
                    async with session.get(
                        "https://api.shodan.io/shodan/host/search", params=params
                    ) as resp:
                        if resp.status == 401:
                            tm.append_log(ctx.target_id, "[shodan] Invalid API key")
                            return
                        if resp.status == 429:
                            await asyncio.sleep(2)
                            return
                        if resp.status != 200:
                            return

                        data    = await resp.json(content_type=None)
                        matches = data.get("matches", [])

                        for match in matches:
                            ip        = match.get("ip_str", "")
                            port      = match.get("port", 0)
                            org       = match.get("org", "")
                            hostnames = match.get("hostnames", [])

                            intel_item = {
                                "ip": ip, "port": port, "org": org,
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
                            sev = entry.get("severity", "info").lower()
                            if sev in ("critical", "high"):
                                tm.add_finding(
                                    ctx.target_id, sev,
                                    f"Shodan: {entry.get('description', base_dork)[:120]}",
                                    f"Host {ip}:{port} matched dork: {base_dork}",
                                )

                    await asyncio.sleep(1.1)  # Shodan rate-limit compliance

                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    tm.append_log(ctx.target_id, f"[shodan] error on dork '{base_dork[:60]}': {e}")

        await asyncio.gather(*(_query(e) for e in all_dorks))

    total = len(tm.get_target(ctx.target_id).get("shodan_intel", [])) if hasattr(tm, "get_target") else "?"
    tm.append_log(ctx.target_id, f"[shodan] Done. Total intel items: {total}")


# ── Hunter dedup + emit helpers ───────────────────────────────────────────────

def _hunter_seen_key(ctx, tm, key: str) -> bool:
    target = tm.get_target(ctx.target_id)
    if not target:
        return False
    seen = target.setdefault("_hunter_seen", set())
    if key in seen:
        return True
    seen.add(key)
    return False


def _emit(ctx, tm, hunter: str, message: str, dedup_key: str | None = None) -> None:
    key = dedup_key or f"{hunter}:{message[:60]}"
    if _hunter_seen_key(ctx, tm, key):
        return
    tm.add_hunter_log(ctx.target_id, hunter, message)
    tm.append_log(ctx.target_id, f"[hunter] {hunter}: {message[:120]}")


# ── AI hunter ─────────────────────────────────────────────────────────────────

@register_step("hunter_insights")
async def step_hunter_insights(ctx: ScanContext, batch: List[str], tm) -> None:
    import hashlib

    ai_key = getattr(Config, "GROQ_API_KEY", None)
    model  = getattr(Config, "GROQ_MODEL", "llama3-70b-8192")

    target = tm.get_target(ctx.target_id)
    if not target:
        return

    await _rule_based_hunter(ctx, tm)

    if not ai_key:
        return

    findings     = target.get("findings", [])
    subdomains   = [s["domain"] for s in target.get("subdomains", [])[:20]]
    endpoints    = target.get("endpoints", [])[:20]
    secrets      = target.get("secrets", [])[:10]
    technologies = target.get("technologies", [])[:15]
    api_routes   = target.get("api_routes", {})
    all_routes   = [r for routes in api_routes.values() for r in routes][:15]

    if not findings and not subdomains:
        return

    fp_src = "|".join(sorted(f"{f['name']}:{f['severity']}" for f in findings)) \
           + f"|subs:{len(subdomains)}|eps:{len(endpoints)}|secs:{len(secrets)}"
    fp = hashlib.md5(fp_src.encode()).hexdigest()[:12]

    if _hunter_seen_key(ctx, tm, f"ai_call:{fp}"):
        return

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

    timeout = aiohttp.ClientTimeout(total=45)

    try:
        connector = aiohttp.TCPConnector(ssl=True)
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers={"Accept-Encoding": "gzip, deflate"},
        ) as session:

            raw = ""
            for attempt in range(1, 4):
                try:
                    async with session.post(
                        "https://api.groq.com/openai/v1/chat/completions",
                        headers={
                            "Authorization": f"Bearer {ai_key}",
                            "Content-Type":  "application/json",
                        },
                        json={
                            "model":    model,
                            "messages": [{"role": "user", "content": prompt}],
                            "max_completion_tokens": 1200,
                            "temperature": 0.25,
                        },
                    ) as resp:
                        if resp.status == 200:
                            data = await resp.json(content_type=None)
                            raw  = (
                                data.get("choices", [{}])[0]
                                    .get("message", {})
                                    .get("content", "")
                                    .strip()
                            )
                            break
                        elif resp.status == 429:
                            wait = 2 ** attempt
                            tm.append_log(ctx.target_id, f"[hunter] Groq rate-limited — retry {attempt} in {wait}s")
                            await asyncio.sleep(wait)
                        elif resp.status in (401, 403):
                            tm.append_log(ctx.target_id, "[hunter] Groq auth error — check API key")
                            return
                        else:
                            tm.append_log(ctx.target_id, f"[hunter] Groq HTTP {resp.status} — skipping AI pass")
                            return
                except aiohttp.ClientError as ce:
                    tm.append_log(ctx.target_id, f"[hunter] Groq connection error (attempt {attempt}): {ce}")
                    await asyncio.sleep(2 ** attempt)
            else:
                tm.append_log(ctx.target_id, "[hunter] Groq failed after 3 retries — rule-based already ran")
                return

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

        tm.append_log(ctx.target_id, f"[hunter] AI analysis complete — {len(insights)} insights generated")

    except (json.JSONDecodeError, ValueError) as e:
        tm.append_log(ctx.target_id, f"[hunter] AI parse error ({e}) — rule-based already ran")
    except Exception as e:
        tm.append_log(ctx.target_id, f"[hunter] AI error ({type(e).__name__}: {e})")


# ── Rule-based hunter ─────────────────────────────────────────────────────────

async def _rule_based_hunter(ctx: ScanContext, tm) -> None:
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

    def emit(hunter: str, message: str, key: str) -> None:
        _emit(ctx, tm, hunter, message, dedup_key=key)

    idor_params = [
        p for p in parameters
        if re.search(r"[?&](id|user_id|account_?id|order_?id|invoice|item|record|ticket|uid)=\d+", p, re.I)
    ]
    if idor_params:
        emit("IDOR",
             f"Numeric object ID parameters found ({len(idor_params)}). "
             f"Start with: {idor_params[0]}. "
             "Enumerate IDs ±1, try cross-account access with a second session.",
             key="idor:found")

    admin_subs = [
        d for d in sub_domains
        if re.search(r"\b(admin|manage|portal|internal|staff|dashboard|console|backoffice|ops|sysadmin)\b", d, re.I)
    ]
    if admin_subs:
        emit("Admin Panel Recon",
             f"Admin-like subdomains: {', '.join(admin_subs[:4])}. "
             "Test unauthenticated access, default credentials, X-Forwarded-For: 127.0.0.1.",
             key="admin:subs")

    versioned = [r for r in all_routes if re.search(r"/v[2-9]\d*/", r)]
    if versioned:
        sample = versioned[0]
        old    = re.sub(r"/v[2-9]\d*/", "/v1/", sample)
        emit("API Versioning BOLA",
             f"Versioned API routes found ({len(versioned)}). "
             f"Test deprecated v1: {sample} → {old}.",
             key="api:versioning")

    if secrets:
        aws     = [s for s in secrets if re.search(r"AKIA|aws_secret", str(s), re.I)]
        jwt     = [s for s in secrets if re.search(r"eyJ[A-Za-z0-9_-]{10}", str(s))]
        generic = [s for s in secrets if s not in aws and s not in jwt]
        parts   = []
        if aws:     parts.append(f"{len(aws)} AWS key(s) → test with `aws sts get-caller-identity`")
        if jwt:     parts.append(f"{len(jwt)} JWT(s) → check alg:none, weak HMAC")
        if generic: parts.append(f"{len(generic)} other credential(s) → try against login/dev portals")
        emit("Secrets Exploitation", f"{len(secrets)} secrets found. " + "; ".join(parts) + ".", key="secrets:found")

    redirect_params = [
        p for p in parameters
        if re.search(r"[?&](url|redirect|next|return|callback|goto|dest|target|redir|forward|continue|ref)=", p, re.I)
    ]
    if redirect_params:
        emit("Open Redirect / SSRF",
             f"URL-like parameters ({len(redirect_params)}). Test: {redirect_params[0]}. "
             "SSRF: http://169.254.169.254/latest/meta-data/ | redirect: //evil.com",
             key="ssrf:params")

    lfi_hosts = [s["domain"] for s in subdomains if s.get("is_lfi")]
    if lfi_hosts:
        emit("LFI → RCE Escalation",
             f"LFI confirmed on: {', '.join(lfi_hosts[:3])}. "
             "Escalation: /proc/self/environ, PHP session poisoning, log poisoning via User-Agent.",
             key="lfi:rce")

    critical = [f for f in findings if f.get("severity") in ("critical", "high")]
    if len(critical) >= 2:
        names = [f["name"] for f in critical[:3]]
        emit("Attack Chain",
             f"{len(critical)} high/critical findings. Chain: {' → '.join(names)}. "
             "Combine info-leak with auth bypass then escalate.",
             key=f"chain:{'_'.join(names[:2])}")

    gql_eps = [e for e in endpoints if re.search(r"/graphql|/gql|/graph$", e, re.I)]
    if gql_eps:
        emit("GraphQL Recon",
             f"GraphQL at {gql_eps[0]}. Run introspection, test BOLA, alias-bombing DoS.",
             key="graphql:found")

    dev_subs = [
        d for d in sub_domains
        if re.search(r"\b(dev|staging|stage|test|uat|preprod|pre[-.]|qa|sandbox|beta|demo)\b", d, re.I)
    ]
    if dev_subs:
        emit("Dev Environment Attack Surface",
             f"Dev/staging subdomains ({len(dev_subs)}): {', '.join(dev_subs[:4])}. "
             "Check debug mode, relaxed CORS, .env / app.config exposure, reused prod API keys.",
             key="dev:subs")

    cors_findings = [f for f in findings if re.search(r"cors|access-control", f.get("name", ""), re.I)]
    if cors_findings:
        emit("CORS Misconfiguration",
             f"CORS issue on: {cors_findings[0].get('description', '')[:80]}. "
             "If Origin is reflected with credentials=true → full cookie-auth XHR exploit.",
             key="cors:found")

    s3_subs = [d for d in sub_domains if re.search(r"(s3|storage|assets|cdn|backup|static|files|media)\.", d, re.I)]
    s3_findings = [f for f in findings if re.search(r"s3|bucket|storage|blob", f.get("name", "") + f.get("description", ""), re.I)]
    if s3_subs or s3_findings:
        targets_list = (s3_subs or [f.get("description", "")[:60] for f in s3_findings])[:3]
        emit("Cloud Storage Exposure",
             f"Cloud storage surface: {', '.join(targets_list)}. "
             "Test: GET /?list-type=2 (S3 listing), PUT (write access), public ACL on sensitive paths.",
             key="s3:found")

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
        emit("Subdomain Takeover",
             f"CNAME to third-party services ({len(takeover_indicators)}): {', '.join(takeover_indicators[:3])}. "
             "Check if upstream account is still claimed.",
             key="takeover:cnames")

    oauth_eps = [e for e in endpoints if re.search(r"/oauth|/token|/authorize|/auth/|/sso|/saml|/oidc", e, re.I)]
    if oauth_eps:
        emit("OAuth / JWT Attack Surface",
             f"Auth endpoints found: {oauth_eps[0]}. "
             "Test: redirect_uri open redirect, state CSRF, alg:none, RS→HS256 confusion, code reuse.",
             key="oauth:found")

    forbidden_files = [
        f for f in findings
        if "403" in f.get("description", "") and
        re.search(r"\.(env|git|sql|bak|key|pem|json|yaml|config)", f.get("description", ""), re.I)
    ]
    if forbidden_files:
        sample = forbidden_files[0].get("description", "")[:80]
        emit("403 Bypass — Sensitive Files",
             f"{len(forbidden_files)} sensitive files returning 403 (e.g. {sample}). "
             "Try X-Original-URL, X-Rewrite-URL, path-case tricks (/.env, /%2e%2e/path).",
             key="403bypass:sensitive")


# ── Registry Export ───────────────────────────────────────────────────────────

import importlib
import pkgutil
import os
import logging
logger = logging.getLogger(__name__)

# Search for any standalone python files in this directory and load their register_step wrappers
current_dir = os.path.dirname(__file__)
for _, module_name, _ in pkgutil.iter_modules([current_dir]):
    if module_name not in ('deep', 'active', 'passive', '__init__'):
        try:
            importlib.import_module(f"core.bugbounty.web.scanner.steps.{module_name}")
            logger.info(f"Loaded dynamic web scanner step plugin: {module_name}")
        except Exception as e:
            logger.error(f"Failed to load dynamic web scanner step '{module_name}': {e}")

ALL_STEPS = list(STEP_REGISTRY.keys())