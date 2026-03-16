from __future__ import annotations

import asyncio
import re
import ssl
import time
import uuid
import urllib.parse
from typing import Dict, List, Optional, Tuple

import aiohttp

from core.bugbounty.web.scanner.steps.deep import register_step
from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY

_SAFE_HEADERS = {"User-Agent": "Mozilla/5.0"}

PLUGIN_REGISTRY.register_ui_tab(
    id="request_smuggling",
    name="Smuggling",
    icon="⤳",
    color="coral",
    render_js=r'''
const sev = (it.severity || 'info').toLowerCase();
const sevCls = sev === 'critical' || sev === 'high' ? 'sev-critical-b sev-high-b' : 'sev-medium-b';
const techColors = { 'CL.TE':'#ef4444','TE.CL':'#f97316','TE.TE':'#a78bfa', 'H2.CL':'#06b6d4','H2.TE':'#ec4899','surface':'#94a3b8' };
const dot = techColors[it.technique] || '#ef4444';
return `<div class="finding-card" style="border-left:3px solid ${dot};margin-bottom:0.65rem;">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;margin-bottom:0.35rem;">
    <div style="display:flex;align-items:center;gap:0.5rem;">
      <span style="width:8px;height:8px;border-radius:50%;background:${dot};flex-shrink:0;display:inline-block;"></span>
      <span style="font-weight:800;font-size:0.82rem;color:white;">${it.technique || 'SMUGGLING'}</span>
      ${it.confirmed ? `<span style="font-size:0.55rem;font-weight:800;background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);border-radius:4px;padding:1px 6px;color:#fca5a5;">CONFIRMED</span>` : ''}
    </div>
    <span class="sev-badge ${sevCls}">${sev.toUpperCase()}</span>
  </div>
  <div style="font-family:'Space Mono',monospace;font-size:0.63rem;color:rgba(255,255,255,0.45);margin-bottom:0.3rem;">${it.url || ''}</div>
  <div class="finding-desc" style="font-size:0.72rem;">${it.detail || ''}</div>
  ${it.timing_delta ? `<div style="margin-top:0.35rem;font-family:'Space Mono',monospace;font-size:0.6rem;color:#fbbf24;">Timing delta: +${it.timing_delta.toFixed(1)}s</div>` : ''}
</div>`;
''',
)

TIMING_THRESHOLD = 5.0
TIMING_CONFIRM   = 3.0

async def _raw_request(host: str, port: int, use_tls: bool, payload: bytes, timeout: float = 12.0) -> Tuple[float, bytes]:
    t0 = time.monotonic()
    try:
        ctx = ssl.create_default_context() if use_tls else None
        if ctx:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx), timeout=5.0)
        writer.write(payload)
        await writer.drain()

        response = b""
        try:
            while True:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                if not chunk: break
                response += chunk
        except asyncio.TimeoutError: pass
        
        writer.close()
        try: await writer.wait_closed()
        except Exception: pass
        
        return time.monotonic() - t0, response
    except Exception:
        return time.monotonic() - t0, b""


def _parse_url(url: str):
    p = urllib.parse.urlparse(url)
    tls = p.scheme == "https"
    port = p.port or (443 if tls else 80)
    path = p.path or "/"
    if p.query: path += "?" + p.query
    return p.hostname, port, tls, path


def _build_cl_te(host: str, path: str, p_id: str) -> bytes:
    body = "1\r\nG\r\nX"
    cl = len(body)
    return (f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {cl}\r\nTransfer-Encoding: chunked\r\nX-Probe-ID: {p_id}\r\n\r\n{body}").encode()


def _build_te_cl(host: str, path: str, p_id: str) -> bytes:
    return (f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: 6\r\nTransfer-Encoding: chunked\r\nX-Probe-ID: {p_id}\r\n\r\n0\r\n\r\n").encode()


async def _probe_cl_te(host: str, port: int, tls: bool, path: str, baseline: float) -> Optional[Dict]:
    p_id = uuid.uuid4().hex[:8]
    payload = _build_cl_te(host, path, p_id)
    elapsed, _ = await _raw_request(host, port, tls, payload, timeout=12.0)
    if (elapsed - baseline) < TIMING_THRESHOLD: return None

    # Confirm
    c_path = path + ("?" if "?" not in path else "&") + f"c={p_id}"
    c_payload = _build_cl_te(host, c_path, p_id + "_c")
    c_elapsed, _ = await _raw_request(host, port, tls, c_payload, timeout=12.0)
    
    if (c_elapsed - baseline) >= TIMING_CONFIRM:
        return {
            "technique": "CL.TE", "severity": "critical", "confirmed": True,
            "url": f"{'https' if tls else 'http'}://{host}:{port}{path}",
            "timing_delta": elapsed - baseline,
            "detail": f"CL.TE smuggling confirmed via timing delta (+{elapsed - baseline:.1f}s).",
        }
    return None


async def _probe_te_cl(host: str, port: int, tls: bool, path: str, baseline: float) -> Optional[Dict]:
    p_id = uuid.uuid4().hex[:8]
    payload = _build_te_cl(host, path, p_id)
    elapsed, _ = await _raw_request(host, port, tls, payload, timeout=12.0)
    if (elapsed - baseline) < TIMING_THRESHOLD: return None

    # Confirm
    c_path = path + ("?" if "?" not in path else "&") + f"c={p_id}"
    c_payload = _build_te_cl(host, c_path, p_id + "_c")
    c_elapsed, _ = await _raw_request(host, port, tls, c_payload, timeout=12.0)

    if (c_elapsed - baseline) >= TIMING_CONFIRM:
        return {
            "technique": "TE.CL", "severity": "critical", "confirmed": True,
            "url": f"{'https' if tls else 'http'}://{host}:{port}{path}",
            "timing_delta": elapsed - baseline,
            "detail": f"TE.CL smuggling confirmed via timing delta (+{elapsed - baseline:.1f}s).",
        }
    return None


@register_step("request_smuggling")
async def step_request_smuggling(ctx, batch: List[str], tm) -> None:
    targets = set()
    for u in batch:
        if not u.startswith("http"): continue
        p = urllib.parse.urlparse(u)
        targets.add(f"{p.scheme}://{p.netloc}/")

    if not targets: return

    connector = aiohttp.TCPConnector(ssl=False, limit=5)
    async with aiohttp.ClientSession(connector=connector, headers=_SAFE_HEADERS) as session:
        proxy_hosts = []
        for url in list(targets)[:15]:
            try:
                async with session.get(url, timeout=8, ssl=False) as r:
                    h = str(r.headers).lower()
                    if any(x in h for x in ["via", "x-cache", "x-varnish", "cf-ray", "x-amz-cf-id", "age"]):
                        proxy_hosts.append(url)
            except Exception: pass

    if not proxy_hosts: return
    tm.append_log(ctx.target_id, f"[smuggling] Probing {len(proxy_hosts)} proxy hosts")

    all_findings = []
    sem = asyncio.Semaphore(2)

    async def _run(url):
        async with sem:
            host, port, tls, path = _parse_url(url)
            if not host: return
            
            # Baseline
            t0 = time.monotonic()
            await _raw_request(host, port, tls, f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode(), timeout=10.0)
            baseline = time.monotonic() - t0
            
            res = await asyncio.gather(_probe_cl_te(host, port, tls, path, baseline), _probe_te_cl(host, port, tls, path, baseline), return_exceptions=True)
            for r in res:
                if isinstance(r, dict): all_findings.append(r)

    await asyncio.gather(*(_run(u) for u in proxy_hosts), return_exceptions=True)

    if all_findings:
        tm.add_plugin_data(ctx.target_id, "request_smuggling", all_findings)
        for f in all_findings:
            tm.add_finding(ctx.target_id, f["severity"], f"HTTP Request Smuggling ({f['technique']})", f"{f['url']} — {f['detail']}")
    
    tm.append_log(ctx.target_id, f"[smuggling] Done — {len(all_findings)} finding(s)")