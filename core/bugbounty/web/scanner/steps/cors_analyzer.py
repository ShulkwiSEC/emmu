"""
steps/cors_analyzer.py — Specialized CORS Misconfiguration Scanner

Examines every endpoint for Cross-Origin Resource Sharing (CORS) misconfigurations.
Probes for:
1. Universal Reflection (Access-Control-Allow-Origin: *)
2. Dynamic Reflection (Access-Control-Allow-Origin: <evil-origin>)
3. Null Origin Reflection (Access-Control-Allow-Origin: null)
4. Domain Prefix/Suffix Bypass (e.g. Origin: https://evil-target.com)
5. HTTP Downgrade Bypass (Origin: http://target.com)
6. Credentials allowed (Access-Control-Allow-Credentials: true) with wildcards or arbitrary origins
"""

import asyncio
import uuid
from typing import Dict, List, Tuple
from urllib.parse import urlparse

import aiohttp

try:
    from core.bugbounty.web.scanner.steps.deep import register_step, _SAFE_HEADERS as _PROJECT_HEADERS
    from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY
    _SAFE_HEADERS = dict(_PROJECT_HEADERS)
except ImportError:
    _SAFE_HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
    PLUGIN_REGISTRY = None
    def register_step(name):
        def decorator(func): return func
        return decorator

if PLUGIN_REGISTRY:
    PLUGIN_REGISTRY.register_ui_tab(
        tab_id="cors_analyzer",
        name="CORS Configs",
        icon="🌐",
        color="orange",
        render_js='''
        const sev=(it.severity||'info').toLowerCase();
        const sc=(sev==='critical'||sev==='high')?'sev-critical-b sev-high-b':(sev==='medium'?'sev-medium-b':'sev-info-b');
        return `<div class="finding-card sev-${sev}">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.45rem;">
            <div style="font-family:'Space Mono',monospace;font-size:0.78rem;font-weight:800;color:white;">🌐 ${it.vuln_type}</div>
            <span class="sev-badge ${sc}">${sev.toUpperCase()}</span>
          </div>
          <div style="font-size:0.7rem;color:var(--text-secondary);margin-bottom:0.4rem;"><strong style="color:var(--primary-color);">URL:</strong> <code>${it.url}</code></div>
          <div style="font-size:0.75rem;color:white;font-weight:600;margin-bottom:0.4rem;">${it.description}</div>
          <div style="font-size:0.65rem;color:var(--success-color);"><strong style="color:var(--warning-color);">Payload:</strong> <code>${it.payload}</code></div>
          <div style="font-size:0.65rem;color:var(--text-secondary);margin-top:0.3rem;"><strong style="color:#a855f7;">ACAO:</strong> <code>${it.acao||'none'}</code> | <strong style="color:#06b6d4;">ACAC:</strong> <code>${it.acac||'none'}</code></div>
        </div>`;
        '''
    )

async def _probe_cors(session: aiohttp.ClientSession, url: str) -> List[Dict]:
    findings = []
    parsed = urlparse(url)
    domain = parsed.netloc

    probes = [
        {"type": "universal", "origin": "https://evil.local"},
        {"type": "null_origin", "origin": "null"},
        {"type": "prefix_bypass", "origin": f"https://evil{domain}"},
        {"type": "suffix_bypass", "origin": f"https://{domain}.evil.local"},
        {"type": "http_downgrade", "origin": f"http://{domain}"},
    ]

    for p in probes:
        headers = dict(_SAFE_HEADERS)
        headers["Origin"] = p["origin"]
        
        try:
            async with session.get(url, headers=headers, ssl=False, timeout=5, allow_redirects=False) as resp:
                acao = resp.headers.get("Access-Control-Allow-Origin")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "false").lower() == "true"
                
                if acao:
                    # Vulnerable if ACAO is exactly our injected origin, or "*" (if credentials are true)
                    # Note: "*" with Credentials=true is invalid in modern browsers, but shows back-end misconfig
                    vuln = False
                    severity = "info"
                    
                    if acao == p["origin"]:
                        vuln = True
                        severity = "high" if acac else "medium"
                    elif acao == "*" and p["type"] == "universal":
                        vuln = True
                        severity = "medium" if acac else "low"
                        
                    if vuln:
                        findings.append({
                            "vuln_type": f"cors_{p['type']}",
                            "severity": severity,
                            "url": url,
                            "payload": p["origin"],
                            "acao": acao,
                            "acac": acac,
                            "description": f"Reflected arbitrary origin '{p['origin']}' (Credentials allowed: {acac})"
                        })
        except Exception:
            pass
            
    return findings

@register_step("cors_analyzer")
async def step_cors_analyzer(ctx, batch: List[str], tm) -> None:
    http_eps = [u for u in batch if u.startswith("http")]
    if not http_eps:
        return

    tm.append_log(ctx.target_id, f"[cors] Analyzing {len(http_eps)} endpoints for CORS misconfigurations")
    
    all_findings = []
    connector = aiohttp.TCPConnector(ssl=False, limit=30)
    async with aiohttp.ClientSession(connector=connector) as session:
        # Batch max 50 URLS at a time to not blow out local resources
        for i in range(0, len(http_eps), 50):
            chunk = http_eps[i:i+50]
            tasks = [_probe_cors(session, url) for url in chunk]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, list):
                    all_findings.extend(r)

    sev_count = {}
    for f in all_findings:
        sev = f["severity"]
        sev_count[sev] = sev_count.get(sev, 0) + 1
        
        title = f"CORS Misconfiguration: {f['vuln_type'].replace('_', ' ').title()}"
        details = f"{f['url']} | Payload: {f['payload']} | ACAO: {f['acao']} | ACAC: {f['acac']}"
        tm.add_finding(ctx.target_id, sev, title, details)
        
    if hasattr(tm, 'add_plugin_data'):
        tm.add_plugin_data(ctx.target_id, "cors_analyzer", all_findings)

    summary = " | ".join(f"{k}:{v}" for k, v in sorted(sev_count.items())) or "none"
    tm.append_log(ctx.target_id, f"[cors] Done — {len(all_findings)} findings ({summary})")
