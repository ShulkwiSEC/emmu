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
from urllib.parse import quote, urljoin, urlparse
from pathlib import Path

from core.core.config import Config
from core.bugbounty.web.scanner.context import ScanContext
from core.bugbounty.web.scanner.cve_lookup import lookup_cves_for_technologies
from core.bugbounty.web.scanner.normalization import (
    extract_parameter_names,
    normalize_endpoint_url,
    unique_preserve_order,
)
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


def _collapse_ws(value: str) -> str:
    return re.sub(r"\s+", " ", value or "").strip()


def _strip_js_string(raw: str) -> str:
    if not raw:
        return ""
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"', "`"}:
        raw = raw[1:-1]
    raw = raw.replace(r"\/", "/")
    raw = re.sub(r"\$\{([^}]+)\}", r"{\1}", raw)
    return _collapse_ws(raw)


def _is_js_source(url: str) -> bool:
    suffix = Path(urlparse(url).path).suffix.lower()
    return suffix in set(API_MAPPER_PATTERN.get("js_extensions", [])) or any(
        ext in url.lower() for ext in (".js?", ".mjs?", ".cjs?", ".js#", ".mjs#", ".cjs#")
    )


def _should_skip_content(url: str) -> bool:
    suffix = Path(urlparse(url).path).suffix.lower()
    return suffix in set(API_MAPPER_PATTERN.get("ignore_extensions", []))


def _extract_object_keys(blob: str) -> List[str]:
    if not blob:
        return []
    rx = re.compile(API_MAPPER_PATTERN["object_key_pattern"])
    seen = []
    for match in rx.finditer(blob):
        key = match.group("key").strip()
        if key and key not in seen:
            seen.append(key)
    return seen


def _extract_block(blob: str, pattern_key: str) -> str:
    for pattern in API_MAPPER_PATTERN["config_patterns"].get(pattern_key, []):
        match = re.search(pattern, blob or "", re.I | re.S)
        if not match:
            continue
        for group_name in ("headers", "params", "body", "url", "method"):
            value = match.groupdict().get(group_name)
            if value:
                return value
        return match.group(0)
    return ""


def _extract_balanced_braces(blob: str, start_idx: int) -> str:
    if start_idx < 0 or start_idx >= len(blob) or blob[start_idx] != "{":
        return ""
    depth = 0
    in_quote = ""
    escaped = False
    for idx in range(start_idx, len(blob)):
        ch = blob[idx]
        if in_quote:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == in_quote:
                in_quote = ""
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return blob[start_idx : idx + 1]
    return ""


def _extract_positional_object_args(call_blob: str) -> List[str]:
    if not call_blob:
        return []
    args = []
    idx = 0
    while idx < len(call_blob):
        brace_idx = call_blob.find("{", idx)
        if brace_idx == -1:
            break
        block = _extract_balanced_braces(call_blob, brace_idx)
        if not block:
            break
        args.append(block)
        idx = brace_idx + len(block)
    return args


def _extract_methods(blob: str, fallback: Optional[str] = None) -> List[str]:
    methods = []
    if fallback:
        methods.append(fallback.upper())
    for pattern in API_MAPPER_PATTERN["config_patterns"].get("method", []):
        for match in re.finditer(pattern, blob or "", re.I | re.S):
            method = (match.groupdict().get("method") or "").upper()
            if method and method not in methods:
                methods.append(method)
    return methods or ["GET"]


def _extract_base_nodes(text: str, source_url: str) -> List[str]:
    nodes = []
    source_origin = ""
    parsed_source = urlparse(source_url)
    if parsed_source.scheme and parsed_source.netloc:
        source_origin = f"{parsed_source.scheme}://{parsed_source.netloc}"
    for pattern in API_MAPPER_PATTERN.get("base_url_patterns", []):
        for match in re.finditer(pattern, text or "", re.I | re.S):
            base = _strip_js_string(match.groupdict().get("base") or "")
            if not base:
                continue
            if base.startswith("//") and parsed_source.scheme:
                base = f"{parsed_source.scheme}:{base}"
            if not base.startswith("http"):
                if source_origin:
                    base = urljoin(source_origin + "/", base)
                else:
                    continue
            parsed = urlparse(base)
            if parsed.scheme and parsed.netloc:
                node = f"{parsed.scheme}://{parsed.netloc}"
                if node not in nodes:
                    nodes.append(node)
    if source_origin and not nodes:
        nodes.append(source_origin)
    return nodes


def _path_params(path: str) -> List[str]:
    params = []
    for pattern in API_MAPPER_PATTERN.get("path_parameter_patterns", []):
        for match in re.finditer(pattern, path or ""):
            value = match.groupdict().get("param")
            if value and value not in params:
                params.append(value)
    return params


def _auth_summary(headers: List[str], params: List[str], with_credentials: bool) -> Tuple[List[str], List[str], str]:
    auth_headers = []
    auth_params = []
    header_names = {name.lower() for name in API_MAPPER_PATTERN.get("auth_header_names", [])}
    param_names = {name.lower() for name in API_MAPPER_PATTERN.get("auth_param_names", [])}

    for header in headers:
        lowered = header.lower()
        if lowered in header_names or any(token in lowered for token in ("auth", "token", "key", "cookie", "jwt")):
            auth_headers.append(header)

    for param in params:
        lowered = param.lower()
        if lowered in param_names or any(token in lowered for token in ("auth", "token", "key", "session", "jwt")):
            auth_params.append(param)

    if with_credentials and "cookie/session" not in auth_headers:
        auth_headers.append("cookie/session")

    mode = "auth" if auth_headers or auth_params else "none"
    return auth_headers, auth_params, mode


def _build_source_fragment_url(source_url: str, snippet: str) -> str:
    if not source_url:
        return ""
    clean_url = source_url.split("#", 1)[0]
    snippet = _collapse_ws(snippet)[:180]
    if not snippet:
        return f"view-source:{clean_url}"
    return f"view-source:{clean_url}#:~:text={quote(snippet, safe='')}"


def _route_record(
    node: str,
    path: str,
    methods: List[str],
    source_url: str,
    source_kind: str,
    snippet: str,
    query_params: List[str],
    body_fields: List[str],
    body_preview: str,
    auth_headers: List[str],
    auth_params: List[str],
) -> Dict[str, Any]:
    full_url = path if path.startswith(("http://", "https://")) else urljoin(node.rstrip("/") + "/", path.lstrip("/"))
    auth_mode = "auth" if auth_headers or auth_params else "none"
    endpoint_id = f"{','.join(methods)} {full_url}"
    return {
        "id": endpoint_id,
        "node": node,
        "host": urlparse(node).netloc or node,
        "path": path,
        "url": full_url,
        "methods": methods,
        "parameters": list(dict.fromkeys(_path_params(path) + query_params)),
        "body_fields": list(dict.fromkeys(body_fields)),
        "body_preview": _collapse_ws(body_preview)[:220],
        "auth_headers": list(dict.fromkeys(auth_headers)),
        "auth_parameters": list(dict.fromkeys(auth_params)),
        "auth_mode": auth_mode,
        "source_url": source_url,
        "source_fragment_url": _build_source_fragment_url(source_url, snippet),
        "source_snippet": _collapse_ws(snippet)[:220],
        "source_kind": source_kind,
        "timestamp": time.time(),
    }


def _parse_api_calls_from_source(text: str, source_url: str, source_kind: str = "javascript") -> List[Dict[str, Any]]:
    nodes = _extract_base_nodes(text, source_url)
    records: Dict[str, Dict[str, Any]] = {}

    def register(
        path_literal: str,
        snippet: str,
        blob: str,
        method_hint: Optional[str] = None,
        positional_body: str = "",
    ):
        path = _strip_js_string(path_literal)
        if not path:
            return
        if not path.startswith(("http://", "https://", "/")):
            return
        if _should_skip_content(path):
            return

        methods = _extract_methods(blob, method_hint)
        params_block = _extract_block(blob, "params")
        body_block = _extract_block(blob, "body")
        if not body_block and positional_body:
            body_block = positional_body.strip().strip("{}")
        headers_block = _extract_block(blob, "headers")
        query_params = extract_parameter_names(path)
        config_params = _extract_object_keys(params_block)
        body_fields = _extract_object_keys(body_block)
        header_fields = _extract_object_keys(headers_block)
        with_credentials = any(re.search(pattern, blob or "", re.I | re.S) for pattern in API_MAPPER_PATTERN["config_patterns"].get("with_credentials", []))
        auth_headers, auth_params, _ = _auth_summary(header_fields, query_params + config_params, with_credentials)
        candidate_nodes = list(nodes)
        if path.startswith(("http://", "https://")):
            parsed_path = urlparse(path)
            if parsed_path.scheme and parsed_path.netloc:
                candidate_nodes = [f"{parsed_path.scheme}://{parsed_path.netloc}"]
        if not candidate_nodes:
            return

        for node in candidate_nodes:
            record = _route_record(
                node=node,
                path=path,
                methods=methods,
                source_url=source_url,
                source_kind=source_kind,
                snippet=snippet,
                query_params=list(dict.fromkeys(query_params + config_params)),
                body_fields=body_fields,
                body_preview=body_block,
                auth_headers=auth_headers,
                auth_params=auth_params,
            )
            existing = records.get(record["id"])
            if existing:
                existing["methods"] = sorted(set(existing["methods"] + record["methods"]))
                existing["parameters"] = list(dict.fromkeys(existing["parameters"] + record["parameters"]))
                existing["body_fields"] = list(dict.fromkeys(existing["body_fields"] + record["body_fields"]))
                existing["auth_headers"] = list(dict.fromkeys(existing["auth_headers"] + record["auth_headers"]))
                existing["auth_parameters"] = list(dict.fromkeys(existing["auth_parameters"] + record["auth_parameters"]))
                if not existing.get("body_preview"):
                    existing["body_preview"] = record["body_preview"]
                continue
            records[record["id"]] = record

    for pattern in API_MAPPER_PATTERN["request_patterns"].get("axios_method_calls", []):
        for match in re.finditer(pattern, text or "", re.I | re.S):
            method_hint = match.groupdict().get("method")
            positional_body = ""
            if (method_hint or "").lower() in {"post", "put", "patch", "delete"}:
                positional_args = _extract_positional_object_args(match.groupdict().get("tail") or "")
                if positional_args:
                    positional_body = positional_args[0]
            register(
                path_literal=match.groupdict().get("url") or "",
                snippet=match.groupdict().get("call") or match.group(0),
                blob=(match.groupdict().get("tail") or "") + (match.groupdict().get("call") or ""),
                method_hint=method_hint,
                positional_body=positional_body,
            )

    for pattern in API_MAPPER_PATTERN["request_patterns"].get("fetch_calls", []):
        for match in re.finditer(pattern, text or "", re.I | re.S):
            register(
                path_literal=match.groupdict().get("url") or "",
                snippet=match.groupdict().get("call") or match.group(0),
                blob=(match.groupdict().get("tail") or "") + (match.groupdict().get("call") or ""),
                method_hint="GET",
            )

    for pattern in API_MAPPER_PATTERN["request_patterns"].get("request_object_calls", []):
        for match in re.finditer(pattern, text or "", re.I | re.S):
            config_blob = match.groupdict().get("config") or ""
            config_url = _extract_block(config_blob, "url")
            if not config_url:
                continue
            register(
                path_literal=config_url,
                snippet=match.groupdict().get("call") or match.group(0),
                blob=config_blob,
            )

    return list(records.values())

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
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15), connector=aiohttp.TCPConnector(ssl=False, limit=40, limit_per_host=6), headers=_SAFE_HEADERS) as session:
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
                except Exception as e:
                    logger.debug(f"exposure_audit check failed for {url}: {e}")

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
            # Preserve original URL as source so UI shows full context
            for p in extract_parameter_names(url):
                tm.add_parameter(ctx.target_id, p, source=url)

        # JS detection
        if Path(parsed.path).suffix.lower() in JS_EXTS or any(ext in url.lower() for ext in (".js?", ".js#")):
            js_urls.append(url)
            tm.add_js_asset(ctx.target_id, url)
            tm.add_plugin_data(ctx.target_id, "js_recon", {"type": "asset", "url": url})

    if not js_urls: return

    # 2. Second pass: Deep Analysis (LinkFinder + SecretFinder)
    sem = asyncio.Semaphore(10)
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=40, limit_per_host=6, ssl=False), headers=_SAFE_HEADERS) as session:
        async def _process(url: str):
            async with sem:
                # LinkFinder
                try:
                    endpoints = await linkfinder_scan(session, url)
                    for item in endpoints:
                        raw = item.get("url", "") if isinstance(item, dict) else str(item)
                        ep = _normalize_url(raw, url)
                        if ep:
                            tm.add_endpoint(ctx.target_id, normalize_endpoint_url(ep))
                except Exception as e:
                    logger.debug(f"linkfinder processing failed for {url}: {e}")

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
                except Exception as e:
                    logger.debug(f"secretfinder processing failed for {url}: {e}")

        await asyncio.gather(*(_process(u) for u in js_urls[:50]))

@register_step("api_mapper")
async def step_api_mapper(ctx: ScanContext, batch: List[str], tm) -> None:
    """Map API nodes and endpoint metadata from JavaScript request code."""
    targets = [u for u in batch if u.startswith("http")]
    if not targets:
        return

    target_data = tm.get_target(ctx.target_id) or {}
    seeded_js = list(dict.fromkeys((target_data.get("js_assets") or []) + [u for u in targets if _is_js_source(u)]))
    page_targets = [u for u in targets if not _should_skip_content(u)][:40]
    js_targets = seeded_js[:80]
    source_blobs: List[Tuple[str, str, str]] = []
    source_seen = set()
    sem = asyncio.Semaphore(12)

    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=False, limit=40, limit_per_host=6),
        headers=_SAFE_HEADERS,
        timeout=aiohttp.ClientTimeout(total=20),
    ) as session:
        async def _fetch(url: str) -> Optional[Tuple[str, str]]:
            async with sem:
                try:
                    async with session.get(url, allow_redirects=True) as resp:
                        if resp.status >= 400:
                            return None
                        text = await resp.text(errors="replace")
                        return text, (resp.headers.get("Content-Type") or "").lower()
                except Exception as e:
                    logger.debug(f"_fetch failed for {url}: {e}")
                    return None

        async def _collect_page(url: str):
            fetched = await _fetch(url)
            if not fetched:
                return
            text, content_type = fetched
            if "html" in content_type:
                for pattern in API_MAPPER_PATTERN["script_patterns"].get("external_src", []):
                    for match in re.finditer(pattern, text, re.I | re.S):
                        script_src = urljoin(url, match.groupdict().get("src") or "")
                        if script_src and _is_js_source(script_src) and script_src not in source_seen:
                            source_seen.add(script_src)
                            js_targets.append(script_src)

                for pattern in API_MAPPER_PATTERN["script_patterns"].get("inline", []):
                    for idx, match in enumerate(re.finditer(pattern, text, re.I | re.S), start=1):
                        script_text = match.groupdict().get("script") or ""
                        if "fetch(" not in script_text and ".request(" not in script_text and "axios" not in script_text:
                            continue
                        source_blobs.append((url, "html_inline", script_text))
                        source_seen.add(f"{url}#inline-{idx}")
                return

            if _is_js_source(url) or "javascript" in content_type or "text/plain" in content_type:
                source_blobs.append((url, "javascript", text))
                source_seen.add(url)

        await asyncio.gather(*(_collect_page(url) for url in page_targets), return_exceptions=True)

        async def _collect_js(url: str):
            if url in source_seen:
                return
            fetched = await _fetch(url)
            if not fetched:
                return
            text, _ = fetched
            source_blobs.append((url, "javascript", text))
            source_seen.add(url)

        await asyncio.gather(*(_collect_js(url) for url in js_targets[:80]), return_exceptions=True)

    mapped = 0
    for source_url, source_kind, text in source_blobs:
        for record in _parse_api_calls_from_source(text, source_url, source_kind):
            tm.add_api_route(ctx.target_id, record["node"], record)
            tm.add_endpoint(ctx.target_id, record["url"])
            for param in record.get("parameters", []):
                tm.add_parameter(ctx.target_id, param, source=record.get("url"))
            for body_field in record.get("body_fields", []):
                tm.add_parameter(ctx.target_id, body_field, source=record.get("url"))
            mapped += 1

    if mapped:
        tm.append_log(ctx.target_id, f"[api_mapper] Mapped {mapped} API endpoint definitions from JavaScript sources")


@register_step("infra_cves")
async def step_infra_cves(ctx: ScanContext, batch: List[str], tm) -> None:
    """Enrich live infrastructure with current NVD CVE matches based on detected server technologies."""
    if ctx.metadata.get("infra_cves_done"):
        return
    ctx.metadata["infra_cves_done"] = True

    target = tm.get_target(ctx.target_id) or {}
    subdomains = target.get("subdomains") or []
    endpoints = target.get("endpoints") or []
    tech_entries = target.get("technologies") or []

    live_domains = {
        (item.get("domain") or "").strip().lower()
        for item in subdomains
        if isinstance(item, dict) and item.get("is_live") and item.get("domain")
    }
    for endpoint in endpoints:
        host = urlparse(endpoint).hostname
        if host:
            live_domains.add(host.lower())
    live_domains = {domain for domain in live_domains if domain}
    if not live_domains:
        tm.replace_plugin_data(ctx.target_id, "infra_cves", [])
        return

    tech_map: Dict[str, List[str]] = {domain: [] for domain in live_domains}
    for entry in tech_entries:
        if "|" not in str(entry):
            continue
        host, tech = str(entry).split("|", 1)
        host = host.split(":", 1)[0].strip().lower()
        if host in tech_map and tech.strip():
            tech_map[host].append(tech.strip())

    results = []
    for domain in sorted(live_domains):
        techs = unique_preserve_order(tech_map.get(domain) or [])
        cves = await lookup_cves_for_technologies(techs)
        results.append(
            {
                "domain": domain,
                "techs": techs,
                "cves": cves,
                "updated_at": time.time(),
            }
        )

    tm.replace_plugin_data(ctx.target_id, "infra_cves", results)
    matched_hosts = sum(1 for item in results if item.get("cves"))
    matched_cves = sum(len(item.get("cves") or []) for item in results)
    tm.append_log(
        ctx.target_id,
        f"[infra_cves] Enriched {len(results)} live domains, matched {matched_cves} CVEs across {matched_hosts} hosts",
    )

# ── Registry Export ───────────────────────────────────────────────────────────

ALL_STEPS = list(STEP_REGISTRY.keys())
