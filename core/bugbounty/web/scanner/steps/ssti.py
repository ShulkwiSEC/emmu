from __future__ import annotations

import asyncio
import re
import time
import uuid
import urllib.parse
from typing import Dict, List, Optional, Tuple, Any

import aiohttp

from core.bugbounty.web.scanner.steps.deep import register_step
from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY

_SAFE_HEADERS = {"User-Agent": "Mozilla/5.0", "Accept-Encoding": "gzip, deflate"}

PLUGIN_REGISTRY.register_ui_tab(
    id="ssti_deep",
    name="SSTI",
    icon="💉",
    color="red",
    render_js=r'''
const sev = (it.severity || 'info').toLowerCase();
const sevCls = sev === 'critical' ? 'sev-critical-b sev-high-b' : sev === 'high' ? 'sev-critical-b sev-high-b' : 'sev-medium-b';
const dot = '#ef4444';
const confirmed = it.confirmed ? `<span style="font-size:0.55rem;font-weight:800;background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);border-radius:4px;padding:1px 6px;color:#fca5a5;margin-left:6px;">CONFIRMED RCE</span>` : '';
return `<div class="finding-card" style="border-left:3px solid ${dot};margin-bottom:0.65rem;">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;margin-bottom:0.35rem;">
    <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap;">
      <span style="width:8px;height:8px;border-radius:50%;background:${dot};flex-shrink:0;display:inline-block;"></span>
      <span style="font-weight:800;font-size:0.82rem;color:white;">${(it.engine||'UNKNOWN').toUpperCase()} SSTI</span>
      ${confirmed}
    </div>
    <span class="sev-badge ${sevCls}">${sev.toUpperCase()}</span>
  </div>
  <div style="font-family:'Space Mono',monospace;font-size:0.63rem;color:rgba(255,255,255,0.45);margin-bottom:0.35rem;">
    ${it.url || ''} — param: <span style="color:#fbbf24;">${it.param || 'unknown'}</span>
  </div>
  <div class="finding-desc" style="font-size:0.72rem;">${it.detail || ''}</div>
  ${it.payload ? `<div style="margin-top:0.4rem;background:rgba(0,0,0,0.3);border-radius:6px;padding:0.4rem 0.6rem;font-family:'Space Mono',monospace;font-size:0.62rem;color:#a5f3fc;word-break:break-all;">Payload: ${it.payload}</div>` : ''}
</div>`;
''',
)

POLYGLOT_PROBES = [("{{7*7}}", re.compile(r"\b49\b")), ("${7*7}", re.compile(r"\b49\b")), ("<%= 7*7 %>", re.compile(r"\b49\b"))]

ENGINE_PROBES = [
    ("{{7*'7'}}", re.compile(r"7777777"), "Jinja2"),
    ("{{7*'7'}}", re.compile(r"7777777"), "Twig"),
    ("${7*7}", re.compile(r"\b49\b"), "Freemarker"),
    ("<%= 7*7 %>", re.compile(r"\b49\b"), "ERB"),
]

def _mutate_url(url: str, param: str, val: str) -> str:
    p = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(p.query, keep_blank_values=True)
    qs[param] = [val]
    return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode({k: v[0] for k, v in qs.items()})))


async def _probe_url(session, url, param):
    for p_val, rx in POLYGLOT_PROBES:
        p_url = _mutate_url(url, param, p_val)
        try:
            async with session.get(p_url, timeout=12, ssl=False) as r:
                body = await r.text(errors="replace")
                if rx.search(body) and p_val not in body:
                    # Confirm engine
                    for c_val, c_rx, eng in ENGINE_PROBES:
                        c_url = _mutate_url(url, param, c_val)
                        async with session.get(c_url, timeout=12, ssl=False) as cr:
                            cb = await cr.text(errors="replace")
                            if c_rx.search(cb) and c_val not in cb:
                                return {"engine": eng, "severity": "high", "url": url, "param": param, "payload": c_val, "detail": f"{eng} SSTI confirmed via math evaluation."}
        except Exception: continue
    return None


@register_step("ssti_deep")
async def step_ssti_deep(ctx, batch: List[str], tm) -> None:
    param_eps = [u for u in batch if u.startswith("http") and "=" in u]
    if not param_eps: return

    tm.append_log(ctx.target_id, f"[ssti] Probing {len(param_eps)} parameterized URLs")
    connector = aiohttp.TCPConnector(ssl=False, limit=10)
    async with aiohttp.ClientSession(connector=connector, headers=_SAFE_HEADERS) as session:
        all_findings = []
        sem = asyncio.Semaphore(4)
        
        async def _run(u):
            async with sem:
                p_parsed = urllib.parse.urlparse(u)
                params = list(urllib.parse.parse_qs(p_parsed.query).keys())
                for p in params[:3]:
                    res = await _probe_url(session, u, p)
                    if res:
                        all_findings.append(res)
                        break

        await asyncio.gather(*(_run(u) for u in param_eps[:40]), return_exceptions=True)

        if all_findings:
            tm.add_plugin_data(ctx.target_id, "ssti_deep", all_findings)
            for f in all_findings:
                tm.add_finding(ctx.target_id, f["severity"], f"SSTI ({f['engine']})", f"{f['url']} param={f['param']} — {f['detail']}")

        tm.append_log(ctx.target_id, f"[ssti] Done — {len(all_findings)} finding(s)")