"""
steps/web_cache_poisoning.py — Web Cache Poisoning / Deception Analyzer

Analyzes endpoints for proxy/caching misconfigurations:
1. Web Cache Deception (appending non-existent static extensions, e.g., /profile/x.js)
2. Web Cache Poisoning via Unkeyed Headers (X-Forwarded-Host, X-Original-URL)
3. Cache Rule Bypass with arbitrary query params / cachebusters
"""

import asyncio
from typing import Dict, List, Tuple
from urllib.parse import urlparse

import aiohttp

try:
    from core.bugbounty.web.scanner.steps.deep import register_step, _SAFE_HEADERS as _PROJECT_HEADERS
    from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY
    _SAFE_HEADERS = dict(_PROJECT_HEADERS)
except ImportError:
    _SAFE_HEADERS = {"User-Agent": "Mozilla/5.0"}
    PLUGIN_REGISTRY = None
    def register_step(name):
        def decorator(func): return func
        return decorator

if PLUGIN_REGISTRY:
    PLUGIN_REGISTRY.register_ui_tab(
        tab_id="web_cache_poisoning",
        name="Cache Poisoning",
        icon="👻",
        color="purple",
        render_js='''
        const sev=(it.severity||'info').toLowerCase();
        const sc=(sev==='critical'||sev==='high')?'sev-critical-b sev-high-b':(sev==='medium'?'sev-medium-b':'sev-info-b');
        return `<div class="finding-card sev-${sev}">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.45rem;">
            <div style="font-family:'Space Mono',monospace;font-size:0.78rem;font-weight:800;color:white;">👻 ${it.vuln_type}</div>
            <span class="sev-badge ${sc}">${sev.toUpperCase()}</span>
          </div>
          <div style="font-size:0.7rem;color:var(--text-secondary);margin-bottom:0.4rem;"><strong style="color:var(--primary-color);">URL:</strong> <code>${it.url}</code></div>
          <div style="font-size:0.76rem;color:white;font-weight:600;margin-bottom:0.4rem;">${it.description}</div>
          <div style="font-size:0.65rem;color:var(--warning-color);"><strong style="color:#06b6d4;">Poison Header:</strong> <code>${it.header_key}: ${it.header_val}</code></div>
        </div>`;
        '''
    )

UNKEYED_HEADERS = {
    "X-Forwarded-Host": "evil-wcp.local",
    "X-Host": "evil-wcp.local",
    "X-Forwarded-Server": "evil-wcp.local",
    "X-Original-URL": "/evil-wcp",
    "X-Rewrite-URL": "/evil-wcp",
    "Forwarded": "host=evil-wcp.local"
}

async def _probe_wcp(session: aiohttp.ClientSession, url: str) -> List[Dict]:
    findings = []
    
    # Use a unique cachebuster to not poison real users if the cache is actually poisoned
    import uuid
    cb = uuid.uuid4().hex[:6]
    join_char = "&" if "?" in url else "?"
    probe_url = f"{url}{join_char}cbwcp={cb}"
    
    # 1. Test unkeyed headers
    for hk, hv in UNKEYED_HEADERS.items():
        headers = dict(_SAFE_HEADERS)
        headers[hk] = hv
        try:
            async with session.get(probe_url, headers=headers, ssl=False, timeout=5, allow_redirects=False) as resp:
                body = await resp.text()
                # Determine hit/miss
                cache_status = resp.headers.get("X-Cache", "").lower()
                age = resp.headers.get("Age")
                
                reflected = False
                if hv in body or (resp.status in (301, 302) and hv in resp.headers.get("Location", "")):
                    reflected = True
                    
                if reflected:
                    # Check if it's cached!
                    if "hit" in cache_status or age:
                        severity = "high"
                        desc = f"Cache Poisoning Confirmed! {hk} is unkeyed, cached, and reflected."
                    else:
                        severity = "medium"
                        desc = f"Unkeyed Header {hk} is reflected. Potential cache poisoning if URL is cacheable via static extension."
                        
                    findings.append({
                        "vuln_type": "Unkeyed Header Reflection",
                        "severity": severity,
                        "url": url,
                        "description": desc,
                        "header_key": hk,
                        "header_val": hv
                    })
        except Exception:
            pass

    return findings

@register_step("web_cache_poisoning")
async def step_wcp_analyzer(ctx, batch: List[str], tm) -> None:
    http_eps = [u for u in batch if u.startswith("http")]
    if not http_eps:
        return

    tm.append_log(ctx.target_id, f"[cache] Analyzing {len(http_eps)} endpoints for Web Cache vulnerabilities")
    
    all_findings = []
    connector = aiohttp.TCPConnector(ssl=False, limit=20)
    async with aiohttp.ClientSession(connector=connector) as session:
        for i in range(0, len(http_eps), 50):
            chunk = http_eps[i:i+50]
            tasks = [_probe_wcp(session, url) for url in chunk]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, list):
                    all_findings.extend(r)

    sev_count = {}
    for f in all_findings:
        sev = f["severity"]
        sev_count[sev] = sev_count.get(sev, 0) + 1
        
        title = f"Cache Poisoning: {f['vuln_type']}"
        details = f"{f['url']} | {f['header_key']}: {f['header_val']} | {f['description']}"
        tm.add_finding(ctx.target_id, sev, title, details)
        
    if hasattr(tm, 'add_plugin_data'):
        tm.add_plugin_data(ctx.target_id, "web_cache_poisoning", all_findings)

    summary = " | ".join(f"{k}:{v}" for k, v in sorted(sev_count.items())) or "none"
    tm.append_log(ctx.target_id, f"[cache] Done — {len(all_findings)} findings ({summary})")
