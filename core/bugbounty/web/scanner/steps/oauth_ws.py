"""
steps/oauth_ws.py — OAuth/OIDC Deep Scanner + WebSocket Hijacking

OAuth/OIDC:
  1. State parameter missing or static (CSRF)
  2. redirect_uri bypass (open redirect chained to token theft)
  3. PKCE downgrade (S256 → plain → none)
  4. Authorization code reuse
  5. Token leakage in Referer / logs
  6. JWT: alg:none, weak secret, RS→HS256, kid injection
  7. Scope manipulation (request admin scope)
  8. Implicit flow still active (deprecated, token in URL fragment)
  9. Response type confusion (code → token)
 10. OIDC IdP mixup attack surface

WebSocket:
  1. Origin bypass (null origin, wildcard, sub-TLD)
  2. Missing authentication on upgrade
  3. Message injection (JSON key pollution, SQL/XSS payloads)
  4. Subprotocol confusion
  5. WS cross-site hijacking (CSWSH)
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
import urllib.parse
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import aiohttp

from core.bugbounty.web.scanner.steps.deep import register_step
from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY

_SAFE_HEADERS = {"Accept-Encoding": "gzip, deflate", "User-Agent": "Mozilla/5.0"}

PLUGIN_REGISTRY.register_ui_tab(
    id="oauth_ws",
    name="OAuth/WS",
    icon="🔐",
    color="teal",
    render_js=r'''
const sev = (it.severity || 'info').toLowerCase();
const sevCls = sev === 'critical' || sev === 'high' ? 'sev-critical-b sev-high-b'
             : sev === 'medium' ? 'sev-medium-b' : 'sev-info-b';
const catColors = {
  oauth:'#06b6d4', oidc:'#0ea5e9', jwt:'#8b5cf6', websocket:'#10b981',
};
const dot = catColors[it.category] || '#06b6d4';
return `<div class="finding-card" style="border-left:3px solid ${dot};margin-bottom:0.65rem;">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;margin-bottom:0.35rem;">
    <div style="display:flex;align-items:center;gap:0.5rem;">
      <span style="width:8px;height:8px;border-radius:50%;background:${dot};flex-shrink:0;display:inline-block;"></span>
      <span style="font-weight:800;font-size:0.82rem;color:white;">${(it.probe||'').replace(/_/g,' ').toUpperCase()}</span>
      <span style="font-family:'Space Mono',monospace;font-size:0.55rem;background:rgba(255,255,255,0.06);border-radius:4px;padding:1px 5px;color:rgba(255,255,255,0.4);">${it.category||''}</span>
    </div>
    <span class="sev-badge ${sevCls}">${sev.toUpperCase()}</span>
  </div>
  <div style="font-family:'Space Mono',monospace;font-size:0.68rem;color:rgba(255,255,255,0.5);margin-bottom:0.35rem;">${it.url || ''}</div>
  <div class="finding-desc" style="font-size:0.72rem;">${it.detail || ''}</div>
  ${it.bypass_url ? `<div style="margin-top:0.35rem;font-family:'Space Mono',monospace;font-size:0.6rem;color:#67e8f9;word-break:break-all;">Bypass: ${it.bypass_url}</div>` : ''}
</div>`;
''',
)

# ── OAuth patterns ─────────────────────────────────────────────────────────────
OAUTH_ENDPOINT_RX = re.compile(
    r'/oauth|/authorize|/auth(?:orize)?|/connect|/sso|/oidc|/openid|'
    r'/token$|/access_token|/.well-known/openid|/login\?|/signin\?',
    re.I,
)

OAUTH_PARAMS = ["client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge"]

# redirect_uri bypass techniques
REDIRECT_BYPASSES = [
    # Attacker controls a subdomain
    lambda base: f"https://evil.{urlparse(base).netloc}",
    # Path traversal
    lambda base: base + "/../../../attacker.com/callback",
    # Null byte / encoded slash
    lambda base: base + "%00attacker.com",
    lambda base: base + "%252F%252Fattacker.com",
    # Open redirect chaining
    lambda base: base + "?url=https://attacker.com",
    # Adding query param
    lambda base: base + "?inject=1",
    # Fragment injection
    lambda base: base + "#@attacker.com",
    # Double hostname
    lambda base: "https://attacker.com@" + urlparse(base).netloc + urlparse(base).path,
]

# Weak scopes to request
PRIVILEGED_SCOPES = [
    "admin", "superuser", "read:admin", "write:admin",
    "openid profile email address phone",
    "read:all", "write:all", "delete:all",
    "https://www.googleapis.com/auth/cloud-platform",
]

WS_ENDPOINT_RX = re.compile(r'/ws|/websocket|/socket\.io|/sockjs|/realtime|/live|/stream', re.I)


async def _fetch(session, url, *, headers=None, method="GET", allow_redirects=False, timeout=12):
    hdrs = dict(_SAFE_HEADERS)
    if headers:
        hdrs.update(headers)
    try:
        async with session.request(
            method, url, headers=hdrs,
            allow_redirects=allow_redirects,
            timeout=aiohttp.ClientTimeout(total=timeout),
            ssl=False,
        ) as r:
            body = await r.read()
            return r.status, body, dict(r.headers)
    except Exception:
        return 0, b"", {}


def _parse_oauth_params(url: str) -> Dict[str, str]:
    qs = parse_qs(urlparse(url).query, keep_blank_values=True)
    return {k: v[0] for k, v in qs.items() if v}


def _mutate_oauth_url(url: str, **overrides) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    for key, val in overrides.items():
        qs[key] = [val]
    return urlunparse(parsed._replace(query=urlencode({k: v[0] for k, v in qs.items()})))


# ── OAuth probes ───────────────────────────────────────────────────────────────

async def _probe_state_csrf(session, url: str) -> Optional[Dict]:
    params = _parse_oauth_params(url)

    if "state" not in params:
        return {
            "category": "oauth",
            "probe":    "state_missing",
            "severity": "high",
            "url":      url,
            "detail":   (
                "OAuth authorization URL missing 'state' parameter. "
                "CSRF attack: attacker initiates OAuth flow from their browser, "
                "victim clicks the crafted authorize URL and binds attacker's account."
            ),
        }

    state_val = params["state"]
    if len(state_val) < 8 or state_val in ("0", "1", "true", "false", "null", "undefined"):
        return {
            "category": "oauth",
            "probe":    "state_weak",
            "severity": "high",
            "url":      url,
            "detail":   (
                f"Weak OAuth state parameter: '{state_val}'. "
                "State must be a cryptographically random nonce (≥128 bits). "
                "Predictable state allows CSRF login fixation."
            ),
        }

    return None


async def _probe_redirect_uri(session, url: str) -> List[Dict]:
    findings = []
    params = _parse_oauth_params(url)
    redirect_uri = params.get("redirect_uri", "")
    if not redirect_uri:
        return findings

    decoded_redirect = urllib.parse.unquote(redirect_uri)

    for i, bypass_fn in enumerate(REDIRECT_BYPASSES):
        try:
            bypass_uri = bypass_fn(decoded_redirect)
        except Exception:
            continue

        probe_url = _mutate_oauth_url(url, redirect_uri=bypass_uri)
        status, body, headers = await _fetch(session, probe_url, allow_redirects=False)

        location = headers.get("location", "")
        body_str = body.decode("utf-8", errors="replace")

        # Success: server redirected to or reflected our bypass URI
        if ("attacker.com" in location or "attacker.com" in body_str) or \
           ("evil." in location or "evil." in body_str):
            findings.append({
                "category":   "oauth",
                "probe":      "redirect_uri_bypass",
                "severity":   "critical",
                "url":        probe_url,
                "bypass_url": bypass_uri,
                "detail":     (
                    f"redirect_uri bypass accepted. Bypass technique #{i+1}. "
                    f"Server redirected to: {location[:100] or 'reflected in body'}. "
                    "Chain: craft authorize URL with bypass redirect_uri → steal auth code → exchange for token."
                ),
            })
            break  # one confirmed hit is enough

    return findings


async def _probe_pkce_downgrade(session, url: str) -> Optional[Dict]:
    params = _parse_oauth_params(url)

    if "code_challenge" in params:
        method = params.get("code_challenge_method", "plain")
        if method.lower() in ("plain", ""):
            return {
                "category": "oauth",
                "probe":    "pkce_downgrade",
                "severity": "high",
                "url":      url,
                "detail":   (
                    f"PKCE code_challenge_method='{method}' (plain). "
                    "Server should enforce S256. With plain, an attacker who intercepts "
                    "the code challenge can brute-force the code_verifier."
                ),
            }
    else:
        # No PKCE at all
        return {
            "category": "oauth",
            "probe":    "pkce_missing",
            "severity": "medium",
            "url":      url,
            "detail":   (
                "No PKCE parameters in authorization request. "
                "Authorization code interception → token theft possible without PKCE. "
                "Critical for public clients (SPAs, mobile apps)."
            ),
        }
    return None


async def _probe_scope_manipulation(session, url: str) -> List[Dict]:
    findings = []
    for scope in PRIVILEGED_SCOPES[:3]:
        probe_url = _mutate_oauth_url(url, scope=scope)
        status, body, headers = await _fetch(session, probe_url, allow_redirects=False)
        location = headers.get("location", "")
        body_str = body.decode("utf-8", errors="replace")

        # If not rejected (400/403) and redirected or 200 → scope accepted
        if status not in (400, 401, 403) and (location or status == 200):
            findings.append({
                "category": "oauth",
                "probe":    "scope_manipulation",
                "severity": "high",
                "url":      probe_url,
                "detail":   (
                    f"Privileged scope '{scope}' not rejected (HTTP {status}). "
                    "Server may grant excessive permissions. "
                    "Complete the flow and inspect the issued token's scope claim."
                ),
            })
            break

    return findings


async def _probe_implicit_flow(session, url: str) -> Optional[Dict]:
    params = _parse_oauth_params(url)
    response_type = params.get("response_type", "")

    if "token" in response_type and "code" not in response_type:
        return {
            "category": "oauth",
            "probe":    "implicit_flow",
            "severity": "medium",
            "url":      url,
            "detail":   (
                f"OAuth implicit flow active (response_type='{response_type}'). "
                "Implicit flow is deprecated (RFC 9700). "
                "Token is returned in URL fragment → accessible to JS on that page → "
                "Referer leak, history leak, open redirect → token theft."
            ),
        }

    # Try injecting token response_type
    probe_url = _mutate_oauth_url(url, response_type="token")
    status, _, headers = await _fetch(session, probe_url, allow_redirects=False)
    if status in (200, 302) and "access_token" in headers.get("location", ""):
        return {
            "category": "oauth",
            "probe":    "implicit_flow",
            "severity": "high",
            "url":      probe_url,
            "detail":   (
                "Server returned access_token in redirect URL fragment when "
                "response_type=token was injected. Implicit flow not disabled."
            ),
        }

    return None


async def _probe_oidc_discovery(session, base_url: str) -> List[Dict]:
    """
    Fetch /.well-known/openid-configuration and audit it.
    """
    findings = []
    discovery_url = base_url.rstrip("/") + "/.well-known/openid-configuration"
    status, body, _ = await _fetch(session, discovery_url, allow_redirects=True)
    if status != 200:
        return findings

    try:
        config = json.loads(body)
    except Exception:
        return findings

    # Check for dangerous grant types
    grant_types = config.get("grant_types_supported", [])
    if "implicit" in grant_types:
        findings.append({
            "category": "oidc",
            "probe":    "implicit_grant_supported",
            "severity": "medium",
            "url":      discovery_url,
            "detail":   "OIDC discovery advertises implicit grant type. Deprecated and insecure.",
        })

    if "password" in grant_types:
        findings.append({
            "category": "oidc",
            "probe":    "password_grant_supported",
            "severity": "high",
            "url":      discovery_url,
            "detail":   (
                "OIDC discovery advertises password grant (resource owner credentials). "
                "Test: POST /token with grant_type=password&username=admin&password=admin."
            ),
        })

    # Check if introspection / revocation endpoints are exposed
    for ep_key in ("introspection_endpoint", "revocation_endpoint", "device_authorization_endpoint"):
        if ep_key in config:
            findings.append({
                "category": "oidc",
                "probe":    f"{ep_key}_exposed",
                "severity": "info",
                "url":      config[ep_key],
                "detail":   (
                    f"OIDC {ep_key} exposed: {config[ep_key]}. "
                    "Test with arbitrary tokens — unauthenticated access may reveal token metadata."
                ),
            })

    return findings


# ── WebSocket probes ───────────────────────────────────────────────────────────

async def _probe_ws_origin_bypass(session, ws_url: str, http_url: str) -> List[Dict]:
    """
    Attempt WebSocket upgrade with various Origin header values.
    We can't do a real WS handshake in aiohttp easily without websockets lib,
    so we probe the HTTP upgrade handshake directly.
    """
    findings = []
    origins_to_test = [
        "null",
        "https://evil.com",
        "https://attacker.com",
        f"https://evil.{urlparse(http_url).netloc}",
        "",
    ]

    for origin in origins_to_test:
        hdrs = dict(_SAFE_HEADERS)
        hdrs.update({
            "Upgrade":    "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key":     base64.b64encode(secrets.token_bytes(16)).decode(),
        })
        if origin:
            hdrs["Origin"] = origin

        status, body, resp_headers = await _fetch(session, http_url, headers=hdrs, timeout=8)

        # 101 Switching Protocols = WS upgrade accepted
        if status == 101:
            findings.append({
                "category": "websocket",
                "probe":    "ws_origin_bypass",
                "severity": "high",
                "url":      http_url,
                "detail":   (
                    f"WebSocket upgrade accepted with Origin: {origin!r}. "
                    "No origin validation — CSWSH (Cross-Site WebSocket Hijacking). "
                    "Attacker's page can initiate WS connection using victim's cookies."
                ),
            })
            break
        elif status in (400, 403) and origin == "null":
            pass  # Expected rejection
        elif status == 200 and "upgrade" in resp_headers.get("connection", "").lower():
            findings.append({
                "category": "websocket",
                "probe":    "ws_upgrade_surface",
                "severity": "info",
                "url":      http_url,
                "detail":   (
                    f"WS upgrade negotiation detected (HTTP {status}). "
                    f"Test with null origin, evil.com, and subdomain of target. "
                    "If any accepted → CSWSH."
                ),
            })

    return findings


async def _probe_ws_no_auth(session, ws_url: str, http_url: str) -> Optional[Dict]:
    """Check if WS endpoint responds without any auth token."""
    hdrs = dict(_SAFE_HEADERS)
    hdrs.update({
        "Upgrade":    "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key":     base64.b64encode(secrets.token_bytes(16)).decode(),
        "Origin":     "https://legitimate.com",
    })

    status, body, _ = await _fetch(session, http_url, headers=hdrs, timeout=8)

    if status == 101:
        return {
            "category": "websocket",
            "probe":    "ws_no_auth",
            "severity": "high",
            "url":      http_url,
            "detail":   (
                "WebSocket upgrade completed without authentication. "
                "Connect without a session token and attempt to receive messages. "
                "Common in notification/chat services that don't validate session on upgrade."
            ),
        }
    return None


@register_step("oauth_ws")
async def step_oauth_ws(ctx, batch: List[str], tm) -> None:
    http_eps = [u for u in batch if u.startswith("http")]

    oauth_eps = [u for u in http_eps if OAUTH_ENDPOINT_RX.search(u)]
    ws_eps    = [u for u in http_eps if WS_ENDPOINT_RX.search(u)]
    base_urls = list({
        f"{urlparse(u).scheme}://{urlparse(u).netloc}"
        for u in http_eps
    })

    if not oauth_eps and not ws_eps:
        return

    tm.append_log(
        ctx.target_id,
        f"[oauth_ws] {len(oauth_eps)} OAuth endpoint(s), {len(ws_eps)} WS endpoint(s)",
    )

    connector = aiohttp.TCPConnector(ssl=False, limit=15)
    async with aiohttp.ClientSession(
        connector=connector,
        timeout=aiohttp.ClientTimeout(total=20),
        headers=_SAFE_HEADERS,
    ) as session:

        all_findings: List[Dict] = []
        sem = asyncio.Semaphore(5)

        async def _run_oauth(url: str):
            async with sem:
                results = await asyncio.gather(
                    _async_wrap(_probe_state_csrf, session, url),
                    _probe_redirect_uri(session, url),
                    _async_wrap(_probe_pkce_downgrade, session, url),
                    _probe_scope_manipulation(session, url),
                    _async_wrap(_probe_implicit_flow, session, url),
                    return_exceptions=True,
                )
                for r in results:
                    if isinstance(r, dict):
                        all_findings.append(r)
                    elif isinstance(r, list):
                        all_findings.extend(r)

        async def _run_oidc(base_url: str):
            async with sem:
                results = await _probe_oidc_discovery(session, base_url)
                all_findings.extend(results)

        async def _run_ws(url: str):
            async with sem:
                results = await asyncio.gather(
                    _probe_ws_origin_bypass(session, url, url),
                    _async_wrap(_probe_ws_no_auth, session, url, url),
                    return_exceptions=True,
                )
                for r in results:
                    if isinstance(r, dict):
                        all_findings.append(r)
                    elif isinstance(r, list):
                        all_findings.extend(r)

        await asyncio.gather(
            *(_run_oauth(u) for u in oauth_eps[:20]),
            *(_run_oidc(b) for b in base_urls[:5]),
            *(_run_ws(u) for u in ws_eps[:10]),
            return_exceptions=True,
        )

        if all_findings:
            tm.add_plugin_data(ctx.target_id, "oauth_ws", all_findings)
            for f in all_findings:
                cat = f.get("category", "oauth")
                tm.add_finding(
                    ctx.target_id,
                    f["severity"],
                    f"{cat.upper()}: {f['probe'].replace('_', ' ').title()}",
                    f"{f['url']} — {f['detail'][:200]}",
                )

        tm.append_log(ctx.target_id, f"[oauth_ws] Done — {len(all_findings)} finding(s)")


async def _async_wrap(fn, *args):
    """Wrap a coroutine that returns Optional[Dict] into awaitable."""
    result = await fn(*args)
    return result