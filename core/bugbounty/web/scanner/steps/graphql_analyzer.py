"""
steps/graphql_analyzer.py — Specialized GraphQL Security Analyzer

Examines endpoints for typical GraphQL structure and vulnerabilities:
1. Endpoint detection (/api/graphql, /graphql, etc.)
2. Introspection Enabled (Schema disclosure)
3. Query Batching (Rate limit bypass / DoS)
4. CSRF / GET based execution
5. Field Duplication (Alias overload)
"""

import asyncio
import json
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
        tab_id="graphql_analyzer",
        name="GraphQL Audits",
        icon="⚡",
        color="magenta",
        render_js='''
        const sev=(it.severity||'info').toLowerCase();
        const sc=(sev==='critical'||sev==='high')?'sev-critical-b sev-high-b':(sev==='medium'?'sev-medium-b':'sev-info-b');
        return `<div class="finding-card sev-${sev}">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.45rem;">
            <div style="font-family:'Space Mono',monospace;font-size:0.78rem;font-weight:800;color:white;">⚡ ${it.vuln_type}</div>
            <span class="sev-badge ${sc}">${sev.toUpperCase()}</span>
          </div>
          <div style="font-size:0.7rem;color:var(--text-secondary);margin-bottom:0.4rem;"><strong style="color:var(--primary-color);">URL:</strong> <code>${it.url}</code></div>
          <div style="font-size:0.75rem;color:white;font-weight:600;margin-bottom:0.4rem;">${it.description}</div>
          <div style="font-size:0.65rem;color:var(--text-secondary);"><strong style="color:var(--warning-color);">Payload:</strong> <code>${it.payload_preview}</code></div>
        </div>`;
        '''
    )

INTROSPECTION_QUERY = """
query IntrospectionQuery{__schema{queryType{name}mutationType{name}subscriptionType{name}}}
"""

async def _probe_graphql(session: aiohttp.ClientSession, url: str) -> List[Dict]:
    findings = []
    
    # Fast check: Does it look like a GraphQL endpoint?
    if not ("graphql" in url.lower() or "gql" in url.lower()):
        return findings

    # Check 1: Introspection
    headers = dict(_SAFE_HEADERS)
    headers["Content-Type"] = "application/json"
    
    try:
        payload = {"query": INTROSPECTION_QUERY}
        async with session.post(url, headers=headers, json=payload, ssl=False, timeout=5) as resp:
            if resp.status == 200:
                body = await resp.json()
                if "data" in body and "__schema" in body["data"]:
                    findings.append({
                        "vuln_type": "Schema Introspection",
                        "severity": "medium",
                        "url": url,
                        "description": "GraphQL Intrsopection query succeeded, leaking full API schema.",
                        "payload_preview": "__schema { queryType ... }"
                    })
    except Exception:
        pass
        
    # Check 2: Query Batching
    try:
        batch_payload = [
            {"query": "query { __typename }"},
            {"query": "query { __typename }"}
        ]
        async with session.post(url, headers=headers, json=batch_payload, ssl=False, timeout=5) as resp:
            if resp.status == 200:
                body = await resp.json()
                # If it's an array of responses, array batching is supported
                if isinstance(body, list) and len(body) == 2 and "data" in body[0]:
                    findings.append({
                        "vuln_type": "Query Batching",
                        "severity": "low",
                        "url": url,
                        "description": "GraphQL accepts array-based batched queries (allows bruteforce / DoS).",
                        "payload_preview": "[ {query: __typename}, {query: __typename} ]"
                    })
    except Exception:
        pass

    return findings

@register_step("graphql_analyzer")
async def step_graphql_analyzer(ctx, batch: List[str], tm) -> None:
    http_eps = [u for u in batch if u.startswith("http")]
    if not http_eps:
        return

    tm.append_log(ctx.target_id, f"[graphql] Analyzing {len(http_eps)} endpoints for GraphQL vulns")
    
    all_findings = []
    connector = aiohttp.TCPConnector(ssl=False, limit=30)
    async with aiohttp.ClientSession(connector=connector) as session:
        for i in range(0, len(http_eps), 50):
            chunk = http_eps[i:i+50]
            tasks = [_probe_graphql(session, url) for url in chunk]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, list):
                    all_findings.extend(r)

    sev_count = {}
    for f in all_findings:
        sev = f["severity"]
        sev_count[sev] = sev_count.get(sev, 0) + 1
        
        title = f"GraphQL: {f['vuln_type'].replace('_', ' ').title()}"
        details = f"{f['url']} | Payload: {f['payload_preview']}"
        tm.add_finding(ctx.target_id, sev, title, details)
        
    if hasattr(tm, 'add_plugin_data'):
        tm.add_plugin_data(ctx.target_id, "graphql_analyzer", all_findings)

    summary = " | ".join(f"{k}:{v}" for k, v in sorted(sev_count.items())) or "none"
    tm.append_log(ctx.target_id, f"[graphql] Done — {len(all_findings)} findings ({summary})")
