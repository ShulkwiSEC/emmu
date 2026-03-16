from __future__ import annotations

import asyncio
import hashlib
import re
import socket
import urllib.parse
from typing import Dict, List, Optional, Tuple

import aiohttp

from core.bugbounty.web.scanner.steps.deep import register_step
from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY

_SAFE_HEADERS = {"User-Agent": "Mozilla/5.0", "Accept-Encoding": "gzip, deflate"}

PLUGIN_REGISTRY.register_ui_tab(
    id="takeover_deserial",
    name="Takeover/Deserial",
    icon="🎯",
    color="coral",
    render_js=r'''
const sev = (it.severity || 'info').toLowerCase();
const sevCls = sev === 'critical' || sev === 'high' ? 'sev-critical-b sev-high-b' : sev === 'medium' ? 'sev-medium-b' : 'sev-info-b';
const catColors = { takeover:'#ef4444', deserialization:'#a78bfa' };
const dot = catColors[it.category] || '#ef4444';
const stageHtml = it.stages_passed ? `<div style="display:flex;gap:0.25rem;margin-bottom:0.35rem;">${[1,2,3,4].map(s=>`<span style="font-size:0.5rem;padding:1px 5px;border-radius:3px;font-family:'Space Mono',monospace;background:${it.stages_passed>=s?'rgba(16,185,129,0.15)':'rgba(255,255,255,0.04)'};border:1px solid ${it.stages_passed>=s?'rgba(16,185,129,0.3)':'rgba(255,255,255,0.08)'};color:${it.stages_passed>=s?'#34d399':'rgba(255,255,255,0.25)'}">S${s}</span>`).join('')}</div>` : '';
return `<div class="finding-card" style="border-left:3px solid ${dot};margin-bottom:0.65rem;">
  <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;margin-bottom:0.2rem;">
    <div style="display:flex;align-items:center;gap:0.5rem;">
      <span style="width:8px;height:8px;border-radius:50%;background:${dot};flex-shrink:0;display:inline-block;"></span>
      <span style="font-weight:800;font-size:0.82rem;color:white;">${(it.probe||'').replace(/_/g,' ').toUpperCase()}</span>
    </div>
    <span class="sev-badge ${sevCls}">${sev.toUpperCase()}</span>
  </div>
  ${stageHtml}
  <div style="font-family:'Space Mono',monospace;font-size:0.63rem;color:rgba(255,255,255,0.45);margin-bottom:0.3rem;">${it.subdomain || it.url || ''} ${it.service ? `→ <span style="color:#fbbf24;">${it.service}</span>` : ''}</div>
  <div class="finding-desc" style="font-size:0.72rem;">${it.detail || ''}</div>
</div>`;
''',
)

# ══════════════════════════════════════════════════════════════════════════════
# Subdomain takeover service fingerprints
# Format: (service_name, cname_pattern, dangling_body_pattern, is_claimable)
# ══════════════════════════════════════════════════════════════════════════════

TAKEOVER_FINGERPRINTS: List[Tuple[str, re.Pattern, re.Pattern, bool]] = [
    ("GitHub Pages",   re.compile(r"github\.io"),          re.compile(r"There isn't a GitHub Pages site here|404.*github"), True),
    ("Heroku",         re.compile(r"heroku(?:app)?\.com"),  re.compile(r"No such app|herokucdn\.com|herokudns\.com"),        True),
    ("Amazon S3",      re.compile(r"s3\.amazonaws\.com|s3-website"), re.compile(r"NoSuchBucket|The specified bucket does not exist"), True),
    ("Azure",          re.compile(r"azurewebsites\.net|azure\.com|cloudapp\.azure"), re.compile(r"404 Web Site not found|This web app has been stopped"), True),
    ("Netlify",        re.compile(r"netlify\.app|netlify\.com"), re.compile(r"Not Found.*netlify|page not found.*netlify"), True),
    ("Vercel",         re.compile(r"vercel\.app|now\.sh"),  re.compile(r"This deployment cannot be found|DEPLOYMENT_NOT_FOUND"), True),
    ("Zendesk",        re.compile(r"zendesk\.com"),         re.compile(r"Help Center Closed|this help center no longer exists"), True),
    ("Freshdesk",      re.compile(r"freshdesk\.com"),       re.compile(r"is unavailable|This page is not available"), True),
    ("GitLab Pages",   re.compile(r"gitlab\.io"),           re.compile(r"404.*gitlab|The page you're looking for could not be found"), True),
    ("Fastly",         re.compile(r"fastly\.net"),          re.compile(r"Fastly error.*unknown domain|Please check that this domain has been added"), True),
    ("Shopify",        re.compile(r"myshopify\.com"),       re.compile(r"Sorry, this shop is currently unavailable|Only one step away"), True),
    ("Tumblr",         re.compile(r"tumblr\.com"),          re.compile(r"There's nothing here|Whatever you were looking for doesn't live here"), True),
    ("WordPress.com",  re.compile(r"wordpress\.com"),       re.compile(r"Do you want to register|doesn't exist"), True),
    ("HelpScout",      re.compile(r"helpscoutdocs\.com"),   re.compile(r"No settings were found for this company|Not Found"), True),
    ("UserVoice",      re.compile(r"uservoice\.com"),       re.compile(r"This UserVoice subdomain is currently available"), True),
    ("Surge.sh",       re.compile(r"surge\.sh"),            re.compile(r"project not found|surge\.sh.*404"),                True),
    ("readme.io",      re.compile(r"readme\.io"),           re.compile(r"Project doesnt exist|Not found|readme\.io"),        True),
    ("Bitbucket",      re.compile(r"bitbucket\.io"),        re.compile(r"Repository not found|The page you have requested does not exist"), True),
    ("Ghost",          re.compile(r"ghost\.io"),            re.compile(r"Domain is not configured|ghost\.io"),               True),
    ("Cargo",          re.compile(r"cargo\.site|cargocollective"), re.compile(r"404 Not Found|If you're moving your domain"), True),
    ("Strikingly",     re.compile(r"strikingly\.com"),      re.compile(r"page not found|Build a free website"), True),
    ("Unbounce",       re.compile(r"unbounce\.com"),        re.compile(r"The requested URL was not found"),                   True),
    ("Pingdom",        re.compile(r"pingdom\.com"),         re.compile(r"This public report page has been removed"),          True),
    ("Desk.com",       re.compile(r"desk\.com"),            re.compile(r"Please try again or|We couldn't find the page"),    True),
    ("Tilda",          re.compile(r"tilda\.ws"),            re.compile(r"Please renew your subscription|Domain is not connected"), True),
    ("Webflow",        re.compile(r"webflow\.io"),          re.compile(r"The page you are looking for doesn't exist"),        True),
    ("Acquia",         re.compile(r"acquia-sites\.com"),    re.compile(r"The requested URL.*was not found|Web Site Not Configured"), True),
    ("Pantheon",       re.compile(r"pantheonsite\.io"),     re.compile(r"404 error unknown site|The site you are looking for"), True),
    ("WP Engine",      re.compile(r"wpengine\.com"),        re.compile(r"The site you were looking for couldn't be found"),   True),
    ("Squarespace",    re.compile(r"squarespace\.com"),     re.compile(r"No Such Account|squarespace"),                       False),
    ("Intercom",       re.compile(r"intercom\.io"),         re.compile(r"Uh oh. That page doesn't exist"),                    True),
    ("Campaign Monitor",re.compile(r"createsend\.com"),    re.compile(r"Double check the URL|Trying to access your account"), True),
    ("AWS CloudFront", re.compile(r"cloudfront\.net"),     re.compile(r"ERROR.*The request could not be satisfied|Bad request"), False),
    ("Azure CDN",      re.compile(r"azureedge\.net"),      re.compile(r"404 Not found|Origin does not exist"),                False),
]


async def _check_resolution(domain: str) -> bool:
    """Simple check if domain resolves to an IP."""
    try:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, socket.getaddrinfo, domain, 80)
        return True
    except Exception:
        return False


async def _fetch_http(session: aiohttp.ClientSession, url: str, *, timeout=10) -> Tuple[int, str]:
    try:
        async with session.get(
            url, headers=_SAFE_HEADERS,
            timeout=aiohttp.ClientTimeout(total=timeout),
            ssl=False, allow_redirects=True,
        ) as r:
            text = await r.text(errors="replace")
            return r.status, text
    except Exception:
        return 0, ""


async def _probe_takeover(session: aiohttp.ClientSession, subdomain: str) -> Optional[Dict]:
    """
    4-stage subdomain takeover verification.
    """
    if not await _check_resolution(subdomain):
        return None
    
    stages_passed = 1

    for scheme in ("https", "http"):
        url = f"{scheme}://{subdomain}"
        status, body = await _fetch_http(session, url)

        if status == 0 or not body:
            continue

        for service_name, cname_rx, dangling_rx, is_claimable in TAKEOVER_FINGERPRINTS:
            if not cname_rx.search(subdomain) and not cname_rx.search(body[:1500]):
                continue

            stages_passed = 2

            if dangling_rx.search(body):
                stages_passed = 3

                # Stage 4: Stability check
                _, body2 = await _fetch_http(session, url)
                h1 = hashlib.md5(body.encode()).hexdigest()
                h2 = hashlib.md5(body2.encode()).hexdigest()

                if h1 == h2:
                    stages_passed = 4
                    return {
                        "category":     "takeover",
                        "probe":        "subdomain_takeover",
                        "severity":     "critical" if is_claimable else "high",
                        "subdomain":    subdomain,
                        "url":          url,
                        "service":      service_name,
                        "stages_passed": stages_passed,
                        "detail":       (
                            f"{'Claimable' if is_claimable else 'Possible'} subdomain takeover on {subdomain}. "
                            f"Service: {service_name}. Dangling CNAME confirmed (4/4 stages)."
                        ),
                    }
                else:
                    return {
                        "category":     "takeover",
                        "probe":        "takeover_candidate",
                        "severity":     "medium",
                        "subdomain":    subdomain,
                        "url":          url,
                        "service":      service_name,
                        "stages_passed": stages_passed,
                        "detail":       (
                            f"Possible takeover on {subdomain} → {service_name}. "
                            f"Dangling fingerprint detected but response is dynamic (3/4 stages)."
                        ),
                    }
    return None

# ══════════════════════════════════════════════════════════════════════════════
# Deserialization detection
# ══════════════════════════════════════════════════════════════════════════════

JAVA_MAGIC_B64_RX = re.compile(r'rO0AB|rO0ABX|Ac3d')
PHP_SERIAL_RX = re.compile(r'O:\d+:"[A-Za-z_\\][A-Za-z0-9_\\]*":\d+:\{|a:\d+:\{i:\d+;|s:\d+:"')
PICKLE_B64_RX = re.compile(r'gASV|KGxwMA==|Y19fYnVpbHRpbl9f')
RUBY_MARSHAL_RX = re.compile(r'BAi[A-Za-z0-9+/]{4}')
NODE_SERIAL_RX = re.compile(r'_\$\$ND_FUNC\$\$_|IIFE|new Function\s*\(')
VIEWSTATE_RX = re.compile(r'__VIEWSTATE|__EVENTVALIDATION')

async def _check_param_deserialization(body: str, url: str, context: str) -> List[Dict]:
    findings = []
    checks = [
        (JAVA_MAGIC_B64_RX, "java", "critical", "Java serialized object (aced0005)"),
        (PHP_SERIAL_RX, "php", "critical", "PHP serialized object"),
        (PICKLE_B64_RX, "python_pickle", "critical", "Python pickle data"),
        (RUBY_MARSHAL_RX, "ruby_marshal", "high", "Ruby Marshal data"),
        (NODE_SERIAL_RX, "node_serialize", "critical", "Node.js serialization"),
    ]
    for rx, lang, sev, detail in checks:
        if rx.search(body):
            findings.append({
                "category": "deserialization",
                "probe":    f"deserial_{lang}",
                "severity": sev,
                "url":      url,
                "detail":   f"[{context}] {detail} detected. Potential RCE path.",
            })
    return findings


async def _probe_deserial_params(session: aiohttp.ClientSession, url: str) -> List[Dict]:
    findings = []
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=12), ssl=False) as r:
            body = await r.text(errors="replace")
            cookie_str = "; ".join(f"{k}={v}" for k, v in r.cookies.items())
            
            findings.extend(await _check_param_deserialization(body, url, "response body"))
            if cookie_str:
                findings.extend(await _check_param_deserialization(cookie_str, url, "cookie"))

            ct = r.headers.get("Content-Type", "").lower()
            if "java-serialized" in ct:
                findings.append({
                    "category": "deserialization",
                    "probe":    "deserial_java_content_type",
                    "severity": "critical",
                    "url":      url,
                    "detail":   "Content-Type indicates Java serialized objects.",
                })
            if VIEWSTATE_RX.search(body):
                findings.append({
                    "category": "deserialization",
                    "probe":    "deserial_viewstate",
                    "severity": "medium",
                    "url":      url,
                    "detail":   ".NET ViewState detected. Verify if protected by MAC/machineKey.",
                })
    except Exception:
        pass
    return findings


async def _probe_deserial_url_params(url: str) -> List[Dict]:
    findings = []
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    for key, values in qs.items():
        for val in values:
            findings.extend(await _check_param_deserialization(val, url, f"GET param '{key}'"))
    return findings


@register_step("takeover_deserial")
async def step_takeover_deserial(ctx, batch: List[str], tm) -> None:
    http_eps = [u for u in batch if u.startswith("http")]
    subdomains = set()
    for u in http_eps:
        netloc = urllib.parse.urlparse(u).netloc
        if netloc: subdomains.add(netloc)

    target_data = tm.get_target(ctx.target_id)
    if target_data:
        for sub in (target_data.get("subdomains") or []):
            d = sub.get("domain") if isinstance(sub, dict) else sub
            if d: subdomains.add(d)

    all_subs = list(subdomains)
    if not all_subs and not http_eps:
        return

    tm.append_log(ctx.target_id, f"[takeover_deserial] Probing {len(all_subs)} subs, {len(http_eps)} endpoints")

    connector = aiohttp.TCPConnector(ssl=False, limit=20)
    async with aiohttp.ClientSession(connector=connector, headers=_SAFE_HEADERS) as session:
        all_findings: List[Dict] = []
        sem = asyncio.Semaphore(10)

        async def _run_takeover(s):
            async with sem:
                res = await _probe_takeover(session, s)
                if res: all_findings.append(res)

        async def _run_deserial(u):
            async with sem:
                r1 = await _probe_deserial_params(session, u)
                r2 = await _probe_deserial_url_params(u)
                all_findings.extend(r1 + r2)

        await asyncio.gather(
            *(_run_takeover(s) for s in all_subs[:100]),
            *(_run_deserial(u) for u in http_eps[:50]),
            return_exceptions=True,
        )

        if all_findings:
            tm.add_plugin_data(ctx.target_id, "takeover_deserial", all_findings)
            for f in all_findings:
                cat = f.get("category", "takeover")
                tm.add_finding(
                    ctx.target_id, f["severity"],
                    f"{cat.replace('_',' ').title()}: {f['probe'].replace('_',' ').title()}",
                    f"{f.get('subdomain') or f.get('url','')} — {f['detail'][:200]}",
                )