from __future__ import annotations

import asyncio
import hashlib
import io
import re
import uuid
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import aiohttp

from core.bugbounty.web.scanner.steps.deep import register_step
from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY

_SAFE_HEADERS = {"User-Agent": "Mozilla/5.0", "Accept-Encoding": "gzip, deflate"}

PLUGIN_REGISTRY.register_ui_tab(
    id="upload_hostinject",
    name="Upload/Host",
    icon="📤",
    color="amber",
    render_js=r'''
const sev = (it.severity || 'info').toLowerCase();
const sevCls = sev === 'critical' || sev === 'high' ? 'sev-critical-b sev-high-b' : sev === 'medium' ? 'sev-medium-b' : 'sev-info-b';
const catColors = { upload:'#f59e0b', host_header:'#ef4444' };
const dot = catColors[it.category] || '#f59e0b';
return `<div class="finding-card" style="border-left:3px solid ${dot};margin-bottom:0.65rem;">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;margin-bottom:0.35rem;">
    <div style="display:flex;align-items:center;gap:0.5rem;">
      <span style="width:8px;height:8px;border-radius:50%;background:${dot};flex-shrink:0;display:inline-block;"></span>
      <span style="font-weight:800;font-size:0.82rem;color:white;">${(it.probe||'').replace(/_/g,' ').toUpperCase()}</span>
    </div>
    <span class="sev-badge ${sevCls}">${sev.toUpperCase()}</span>
  </div>
  <div style="font-family:'Space Mono',monospace;font-size:0.63rem;color:rgba(255,255,255,0.45);margin-bottom:0.3rem;">${it.url || ''}</div>
  ${it.filename ? `<div style="font-family:'Space Mono',monospace;font-size:0.6rem;color:#fbbf24;margin-bottom:0.3rem;">Filename: ${it.filename}</div>` : ''}
  ${it.injected_header ? `<div style="font-family:'Space Mono',monospace;font-size:0.6rem;color:#fbbf24;margin-bottom:0.3rem;">Header: ${it.injected_header}</div>` : ''}
  <div class="finding-desc" style="font-size:0.72rem;">${it.detail || ''}</div>
  ${it.stored_url ? `<div style="margin-top:0.35rem;font-family:'Space Mono',monospace;font-size:0.62rem;color:#34d399;">Stored at: ${it.stored_url}</div>` : ''}
</div>`;
''',
)

UPLOAD_EP_RX = re.compile(
    r'/upload|/import|/attach|/file|/media|/image|/avatar|/photo|/document|'
    r'/resume|/cv|/asset|/resource|/content',
    re.I,
)

BENIGN_MARKER = "X-EMMU-PROBE-CONTENT"
GIF_MAGIC   = b"GIF89a"
SVG_PROBE = b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>var x="' + BENIGN_MARKER.encode() + b'"</script></svg>'

HOST_PROBE_VALUE = "emmu-probe-{id}.attacker.invalid"
HOST_INJECT_HEADERS = ["X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "X-HTTP-Host-Override", "Forwarded"]
PASSWORD_RESET_PATHS = ["/forgot-password", "/reset-password", "/password/reset", "/auth/reset", "/account/forgot", "/user/reset"]


async def _fetch(session, url, *, headers=None, method="GET", timeout=12):
    hdrs = dict(_SAFE_HEADERS)
    if headers: hdrs.update(headers)
    try:
        async with session.request(method, url, headers=hdrs, timeout=aiohttp.ClientTimeout(total=timeout), ssl=False, allow_redirects=True) as r:
            body = await r.read()
            return r.status, body, dict(r.headers)
    except Exception:
        return 0, b"", {}


async def _upload_file(session, url: str, filename: str, content: bytes, content_type: str) -> Tuple[int, str, Dict]:
    hdrs = dict(_SAFE_HEADERS)
    for field_name in ["file", "upload", "image", "attachment", "document"]:
        try:
            form = aiohttp.FormData()
            form.add_field(field_name, io.BytesIO(content), filename=filename, content_type=content_type)
            async with session.post(url, data=form, headers=hdrs, timeout=aiohttp.ClientTimeout(total=15), ssl=False) as r:
                body_text = await r.text(errors="replace")
                if r.status not in (400, 404, 405, 415):
                    return r.status, body_text, dict(r.headers)
        except Exception:
            continue
    return 0, "", {}


def _find_stored_url(body_text: str, base_url: str) -> Optional[str]:
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    patterns = [
        r'"(?:url|path|file_url|location|src|href)"\s*:\s*"([^"]{10,200})"',
        r"'(?:url|path|file_url|location|src|href)'\s*:\s*'([^']{10,200})'",
        r'(?:href|src|url)=["\']([^"\']{10,200}\.(?:jpg|png|gif|php|svg|html))["\']',
    ]
    for pattern in patterns:
        m = re.search(pattern, body_text, re.I)
        if m:
            path = m.group(1)
            return path if path.startswith("http") else base + ("/" if not path.startswith("/") else "") + path
    return None


async def _probe_double_extension(session, url: str) -> List[Dict]:
    findings = []
    u_id = uuid.uuid4().hex[:6]
    probe_content = GIF_MAGIC + f"\n{BENIGN_MARKER}".encode()
    
    test_names = [f"test_{u_id}.php.jpg", f"test_{u_id}.phtml.png", f"test_{u_id}.php%00.jpg", "test.svg"]

    for filename in test_names:
        status, body, _ = await _upload_file(session, url, filename, probe_content, "image/jpeg")
        if status not in (200, 201, 202): continue

        stored_url = _find_stored_url(body, url)
        if stored_url and re.search(r'\.(php|phtml|phar|asp|aspx|jsp|shtml|cgi)(\.|$)', stored_url, re.I):
            findings.append({
                "category": "upload",
                "probe":    "double_extension",
                "severity": "critical",
                "url":      url,
                "filename": filename,
                "stored_url": stored_url,
                "detail":   f"Double extension bypass: '{filename}' stored as {stored_url}. Server may execute as script.",
            })
            break
        elif BENIGN_MARKER in body:
            findings.append({
                "category": "upload",
                "probe":    "upload_accepted",
                "severity": "medium",
                "url":      url,
                "filename": filename,
                "detail":   f"Suspicious file '{filename}' accepted. Manual check required.",
            })
            break
    return findings


async def _probe_content_type_mismatch(session, url: str) -> Optional[Dict]:
    php_looking = b"<?php // emmu_probe ?>" + GIF_MAGIC
    status, body, _ = await _upload_file(session, url, "image.jpg", php_looking, "image/jpeg")
    if status not in (200, 201, 202): return None

    stored_url = _find_stored_url(body, url)
    if stored_url and re.search(r'\.(php|phtml|phar)', stored_url, re.I):
        return {
            "category": "upload",
            "probe":    "content_type_mismatch",
            "severity": "critical",
            "url":      url,
            "filename": "image.jpg (PHP content)",
            "stored_url": stored_url,
            "detail":   "Content-Type mismatch: PHP content accepted with image/jpeg type.",
        }
    return None


async def _probe_host_header_reset(session, base_url: str) -> List[Dict]:
    findings = []
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    for reset_path in PASSWORD_RESET_PATHS:
        url = origin + reset_path
        p_id = uuid.uuid4().hex[:8]
        p_host = HOST_PROBE_VALUE.replace("{id}", p_id)

        for hdr in HOST_INJECT_HEADERS:
            h = dict(_SAFE_HEADERS, **{hdr: p_host, "Content-Type": "application/json"})
            try:
                async with session.post(url, json={"email": "test@example.com"}, headers=h, timeout=aiohttp.ClientTimeout(total=10), ssl=False) as r:
                    b_str = await r.text(errors="replace")
                    if p_id in b_str or p_host in b_str or p_id in r.headers.get("Location", ""):
                        findings.append({
                            "category": "host_header",
                            "probe":    "password_reset_poison",
                            "severity": "high",
                            "url":      url,
                            "injected_header": f"{hdr}: {p_host}",
                            "detail":   f"Host header poisoning in password reset endpoint via {hdr}.",
                        })
                        return findings
            except Exception: continue
    return findings


@register_step("upload_hostinject")
async def step_upload_hostinject(ctx, batch: List[str], tm) -> None:
    http_eps = [u for u in batch if u.startswith("http")]
    upload_eps = [u for u in http_eps if UPLOAD_EP_RX.search(u)]
    base_urls = list({f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in http_eps})

    if not upload_eps and not base_urls: return

    tm.append_log(ctx.target_id, f"[upload_host] {len(upload_eps)} upload, {len(base_urls)} base")

    connector = aiohttp.TCPConnector(ssl=False, limit=10)
    async with aiohttp.ClientSession(connector=connector, headers=_SAFE_HEADERS) as session:
        all_findings = []
        sem = asyncio.Semaphore(4)

        async def _run_u(u):
            async with sem:
                f1 = await _probe_double_extension(session, u)
                f2 = await _probe_content_type_mismatch(session, u)
                all_findings.extend(f1)
                if f2: all_findings.append(f2)

        async def _run_h(b):
            async with sem:
                f3 = await _probe_host_header_reset(session, b)
                all_findings.extend(f3)

        await asyncio.gather(*(_run_u(u) for u in upload_eps[:15]), *(_run_h(b) for b in base_urls[:10]), return_exceptions=True)

        if all_findings:
            tm.add_plugin_data(ctx.target_id, "upload_hostinject", all_findings)
            for f in all_findings:
                cat = f.get("category", "upload")
                tm.add_finding(ctx.target_id, f["severity"], f"{cat.title()}: {f['probe'].replace('_',' ').title()}", f"{f['url']} — {f['detail']}")

        tm.append_log(ctx.target_id, f"[upload_host] Done — {len(all_findings)} finding(s)")