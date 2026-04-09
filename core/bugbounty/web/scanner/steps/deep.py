"""
Phase 3: Deep Analysis & Recon Engine

Refactored for high performance and clean UI reporting.
Removed all AI dependencies, Cortex, and redundant JS logic.
UPGRADE: Verbose detailed findings for high-fidelity audits.
"""

from __future__ import annotations

import aiohttp
import logging
import os
import re
import shlex
import sys
import asyncio
import json
import time
import yaml
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Callable, Any, Optional, Tuple
from urllib.parse import urlparse, parse_qs
from pathlib import Path

from core.core.config import Config
from core.bugbounty.web.scanner.context import ScanContext
from core.bugbounty.web.scanner.util import run_subprocess
from core.bugbounty.utils.dataset.api_mapping_patterns import API_MAPPER_PATTERN
from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY

logger = logging.getLogger(__name__)

# ── Registry ──────────────────────────────────────────────────────────────────

STEP_REGISTRY: Dict[str, Callable] = {}

def register_step(name: str):
    def decorator(func):
        STEP_REGISTRY[name] = func
        return func
    return decorator

# ── UI Registrations ──────────────────────────────────────────────────────────

if PLUGIN_REGISTRY:
    PLUGIN_REGISTRY.register_ui_tab(
        tab_id="exposure_audit",
        name="Security Audits",
        icon="🔍",
        color="blue",
        render_js='''
        const sev = (it.severity || 'info').toLowerCase();
        const sc = (sev === 'critical' || sev === 'high') ? 'sev-critical-b sev-high-b' : (sev === 'medium' ? 'sev-medium-b' : 'sev-info-b');
        return `<div class="finding-card sev-${sev}">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.45rem;">
            <div style="font-family:'Space Mono',monospace;font-size:0.78rem;font-weight:800;color:white;">🔍 ${it.type}</div>
            <span class="sev-badge ${sc}">${sev.toUpperCase()}</span>
          </div>
          <div style="font-size:0.7rem;color:var(--text-secondary);margin-bottom:0.4rem;"><strong style="color:var(--primary-color);">URL:</strong> <code>${it.url}</code></div>
          <div style="font-size:0.76rem;color:white;font-weight:600;margin-bottom:0.4rem;">${it.detail}</div>
          ${it.match ? `<div style="margin-top:0.4rem;background:rgba(0,0,0,0.3);border-radius:6px;padding:0.4rem 0.6rem;font-family:'Space Mono',monospace;font-size:0.62rem;color:#a5f3fc;word-break:break-all;border:1px solid rgba(165,243,252,0.1);"><strong>Match:</strong> <code>${it.match}</code></div>` : ''}
        </div>`;
        '''
    )
    PLUGIN_REGISTRY.register_ui_tab(
        tab_id="js_recon",
        name="JS & Secrets",
        icon="📜",
        color="yellow",
        render_js='''
        if (it.type === "secret") {
            return `<div class="finding-card" style="border-left: 3px solid #fbbf24;">
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.4rem;">
                <strong style="color:#fbbf24;font-size:0.8rem;">🔑 Secret Found</strong>
                <span class="sev-badge sev-critical-b">CRITICAL</span>
              </div>
              <div style="font-size:0.7rem;color:var(--text-secondary);margin-bottom:0.4rem;"><strong style="color:var(--primary-color);">Source:</strong> <code>${it.source}</code></div>
              <div style="background:rgba(0,0,0,0.3);border-radius:6px;padding:0.6rem;font-family:'Space Mono',monospace;font-size:0.72rem;color:white;word-break:break-all;border:1px solid rgba(251,191,36,0.2);">${it.detail}</div>
            </div>`;
        }
        return `<div class="finding-card"><strong>📜 JS Asset</strong><br/><code>${it.url}</code></div>`;
        '''
    )
    PLUGIN_REGISTRY.register_ui_tab(
        tab_id="api_mapper",
        name="API Routes",
        icon="🗺️",
        color="green",
        render_js='return `<div class="finding-card"><strong>Route:</strong> <code style="color:#34d399;">${it.route}</code><br/><small style="color:var(--text-secondary);">Source: ${it.source}</small></div>`;'
    )

# ── Config-driven paths ───────────────────────────────────────────────────────

_GO_PATHS = Config.GO_BIN_PATH
_THREAD_POOL = ThreadPoolExecutor(max_workers=8)
_SAFE_HEADERS = {"Accept-Encoding": "gzip, deflate", "User-Agent": "Mozilla/5.0"}

# ── Helpers ───────────────────────────────────────────────────────────────────

async def _run_sync_in_thread(func, *args):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_THREAD_POOL, func, *args)

def _normalize_url(ep: str, origin: str) -> str:
    if not ep: return ""
    ep = ep.strip()
    if ep.startswith(("http://", "https://")): return ep
    parsed = urlparse(origin)
    if not parsed.scheme or not parsed.netloc: return ""
    base = f"{parsed.scheme}://{parsed.netloc}"
    return base + (ep if ep.startswith("/") else "/" + ep)

# ── Steps ─────────────────────────────────────────────────────────────────────

@register_step("exposure_audit")
async def step_exposure_audit(ctx: ScanContext, batch: List[str], tm) -> None:
    """Audit endpoints for sensitive data leaks, CORS, and debug info."""
    valid_urls = [u for u in batch if u.startswith("http")]
    if not valid_urls: return

    STACK_PATTERNS = [
        (re.compile(r"SQL syntax.*?trace", re.I), "SQL Error Trace"),
        (re.compile(r"System\.Data\.SqlClient\.", re.I), "ADO.NET Error"),
        (re.compile(r"Fatal error:.*?\bon\b", re.I), "PHP Fatal Error"),
        (re.compile(r"java\.io\.FileNotFoundException:", re.I), "Java IO Error"),
        (re.compile(r"Django.*?DEBUG", re.I), "Django Debug Mode"),
        (re.compile(r"Traceback \(most recent call last\)", re.I), "Python Traceback"),
        (re.compile(r"Uncaught Error", re.I), "JS Uncaught Error"),
        (re.compile(r"ReferenceError:", re.I), "JS Reference Error"),
        (re.compile(r"TypeError:", re.I), "JS Type Error"),
        (re.compile(r"at Object\.<anonymous>", re.I), "Node.js Stack Trace"),
    ]
    IP_PATTERN = re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
    )
    TOKEN_PATTERN = re.compile(
        r"(?:api[_-]?key|api[_-]?secret|access[_-]?token|bearer|token)\s*[:=]\s*[\"']([A-Za-z0-9_\-\.]{16,})[\"']", re.I
    )

    sem = asyncio.Semaphore(20)
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15), connector=aiohttp.TCPConnector(ssl=False), headers=_SAFE_HEADERS) as session:
        async def _check(url: str):
            async with sem:
                try:
                    async with session.get(url, allow_redirects=True) as r:
                        # 1. CORS Audit
                        acao = r.headers.get("Access-Control-Allow-Origin")
                        if acao == "*":
                            tm.add_finding(ctx.target_id, "low", "CORS Misconfiguration", f"Wildcard CORS on {url}\nHeader: Access-Control-Allow-Origin: *")
                            tm.add_plugin_data(ctx.target_id, "exposure_audit", {
                                "type": "CORS", "severity": "low", "url": url, 
                                "detail": "Wildcard Access-Control-Allow-Origin detected.",
                                "match": "Access-Control-Allow-Origin: *"
                            })

                        # 2. Tech Fingerprinting
                        for hdr in ["Server", "X-Powered-By"]:
                            val = r.headers.get(hdr)
                            if val: tm.add_technology(ctx.target_id, f"{urlparse(url).netloc}|{val}")

                        # 3. Content Audit
                        if r.status in (200, 403, 404, 500):
                            text = await r.text(errors="replace")
                            
                            # Stack Trace Check
                            for rx, label in STACK_PATTERNS:
                                m = rx.search(text)
                                if m:
                                    snippet = text[max(0, m.start()-50):min(len(text), m.end()+150)].strip()
                                    tm.add_finding(ctx.target_id, "medium", f"Information Leakage ({label})", f"URL: {url}\nSnippet: {snippet}")
                                    tm.add_plugin_data(ctx.target_id, "exposure_audit", {
                                        "type": label, "severity": "medium", "url": url, 
                                        "detail": f"Verbose error message or stack trace detected.",
                                        "match": snippet
                                    })
                                    break
                            
                            # IP Leak Check
                            for ip in set(IP_PATTERN.findall(text)):
                                tm.add_finding(ctx.target_id, "info", "Internal IP Disclosure", f"Internal IP {ip} found at {url}")
                                tm.add_plugin_data(ctx.target_id, "exposure_audit", {
                                    "type": "IP Leak", "severity": "info", "url": url, 
                                    "detail": f"Internal IP address {ip} found in body.",
                                    "match": ip
                                })

                            # Token Leak Check
                            for m in TOKEN_PATTERN.finditer(text):
                                full_match = m.group(0)
                                tm.add_finding(ctx.target_id, "high", "Sensitive Token Leak", f"URL: {url}\nMatch: {full_match}")
                                tm.add_plugin_data(ctx.target_id, "exposure_audit", {
                                    "type": "Token Leak", "severity": "high", "url": url, 
                                    "detail": f"Found credential-like string in response body.",
                                    "match": full_match
                                })
                except Exception: pass

        await asyncio.gather(*[_check(u) for u in valid_urls])

@register_step("js_recon")
async def step_js_recon(ctx: ScanContext, batch: List[str], tm) -> None:
    """Consolidated JS asset discovery, LinkFinding, and Secret Hunting."""
    from core.bugbounty.utils.tools.secretfinder import secretfinder_scan
    from core.bugbounty.utils.tools.linkfinder import linkfinder_scan

    JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
    
    # 1. First pass: Parameter and basic JS extraction from URLs
    js_urls = []
    for url in batch:
        parsed = urlparse(url)
        # Parameter extraction (Clean & centralized)
        if parsed.query or "?" in url:
            tm.add_parameter(ctx.target_id, url)
            for p in parse_qs(parsed.query).keys():
                tm.add_parameter(ctx.target_id, p)

        # JS detection
        if Path(parsed.path).suffix.lower() in JS_EXTS or any(ext in url.lower() for ext in (".js?", ".js#")):
            js_urls.append(url)
            tm.add_js_asset(ctx.target_id, url)
            tm.add_plugin_data(ctx.target_id, "js_recon", {"type": "asset", "url": url})

    if not js_urls: return

    # 2. Second pass: Deep Analysis (LinkFinder + SecretFinder)
    sem = asyncio.Semaphore(10)
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=40, ssl=False), headers=_SAFE_HEADERS) as session:
        async def _process(url: str):
            async with sem:
                # LinkFinder
                try:
                    endpoints = await linkfinder_scan(session, url)
                    for item in endpoints:
                        raw = item.get("url", "") if isinstance(item, dict) else str(item)
                        ep = _normalize_url(raw, url)
                        if ep:
                            src = urlparse(url).path.split("/")[-1] or url
                            tm.add_api_route(ctx.target_id, src, ep)
                            tm.add_endpoint(ctx.target_id, ep)
                except Exception: pass

                # SecretFinder
                try:
                    secrets = await _run_sync_in_thread(secretfinder_scan, url)
                    for s in secrets:
                        kind = s.get("name", "secret") if isinstance(s, dict) else "secret"
                        val = s.get("matched", str(s)) if isinstance(s, dict) else str(s)
                        tm.add_secret(ctx.target_id, f"[{kind}] {val} (source: {url})")
                        tm.add_finding(ctx.target_id, "critical", f"Verified Secret Leak ({kind})", f"Source: {url}\nMatch: {val}")
                        tm.add_plugin_data(ctx.target_id, "js_recon", {
                            "type": "secret", 
                            "detail": f"[{kind.upper()}] Found potential secret in JS source.",
                            "source": url,
                            "match": val
                        })
                except Exception: pass

        await asyncio.gather(*(_process(u) for u in js_urls[:50]))

@register_step("api_mapper")
async def step_api_mapper(ctx: ScanContext, batch: List[str], tm) -> None:
    """High-fidelity API route discovery from various content types."""
    targets = [u for u in batch if u.startswith("http")]
    if not targets: return

    # Compile patterns once
    compiled = []
    for cat, data in API_MAPPER_PATTERN["endpoint_patterns"].items():
        for p in data.get("regex", []):
            try: compiled.append((cat, re.compile(p)))
            except re.error: pass

    ignore_exts = set(API_MAPPER_PATTERN.get("ignore_extensions", []))
    sem = asyncio.Semaphore(15)

    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False, limit=40), headers=_SAFE_HEADERS) as session:
        async def _map(url: str):
            if Path(urlparse(url).path).suffix.lower() in ignore_exts: return
            async with sem:
                try:
                    async with session.get(url, allow_redirects=True) as resp:
                        if resp.status != 200: return
                        ct = resp.headers.get("Content-Type", "")
                        if not any(t in ct for t in ("javascript", "html", "json", "text")): return
                        text = await resp.text(errors="replace")
                except Exception: return

            src = urlparse(url).path.split("/")[-1] or urlparse(url).netloc
            found = set()
            for cat, rx in compiled:
                for m in rx.finditer(text):
                    try:
                        path = m.group("path")
                        if path and len(path) > 1 and not any(path.lower().endswith(e) for e in ignore_exts):
                            if path not in found:
                                found.add(path)
                                tm.add_api_route(ctx.target_id, src, path)
                                tm.add_plugin_data(ctx.target_id, "api_mapper", {"route": path, "source": src})
                                full = _normalize_url(path, url)
                                if full: tm.add_endpoint(ctx.target_id, full)
                    except (IndexError, KeyError): pass

        await asyncio.gather(*(_map(u) for u in targets))

# ── Registry Export ───────────────────────────────────────────────────────────

ALL_STEPS = list(STEP_REGISTRY.keys())
