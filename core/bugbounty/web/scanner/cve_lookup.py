from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Dict, List, Tuple

import aiohttp

from core.core.config import Config


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{}"
_CACHE_TTL = 6 * 60 * 60
_QUERY_CACHE: Dict[str, Tuple[float, List[Dict[str, Any]]]] = {}

_GENERIC_TECHS = {
    "javascript", "jquery", "bootstrap", "react", "vue.js", "vue", "next.js",
    "nuxt.js", "tailwind css", "google analytics", "cloudflare", "hsts",
    "http/2", "httpapi", "open graph", "webpack", "core-js",
}

_ALIASES = {
    "apache": "apache http server",
    "apache httpd": "apache http server",
    "apache tomcat": "apache tomcat",
    "microsoft iis": "microsoft internet information services",
    "iis": "microsoft internet information services",
    "grafana": "grafana",
    "jenkins": "jenkins",
    "gitlab": "gitlab",
    "jira": "atlassian jira",
    "confluence": "atlassian confluence",
    "wordpress": "wordpress",
    "drupal": "drupal",
    "joomla": "joomla",
    "nginx": "nginx",
    "openresty": "openresty",
    "kibana": "kibana",
    "elasticsearch": "elasticsearch",
    "phpmyadmin": "phpmyadmin",
    "webmin": "webmin",
    "fortinet": "fortinet",
    "citrix": "citrix adc",
    "vmware": "vmware",
}

_VERSION_RE = re.compile(r"\b\d+(?:\.\d+){1,4}(?:[-._a-z0-9]+)?\b", re.I)
_STRIP_RE = re.compile(r"[\(\)\[\],;]+")


def _clean_tech_label(raw: str) -> str:
    clean = _STRIP_RE.sub(" ", str(raw or "").strip())
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean


def build_cve_queries(tech: str) -> List[str]:
    clean = _clean_tech_label(tech)
    lowered = clean.lower()
    if not clean or lowered in _GENERIC_TECHS:
        return []

    version_match = _VERSION_RE.search(clean)
    version = version_match.group(0) if version_match else ""
    base = clean
    if version:
        base = (clean[: version_match.start()] + clean[version_match.end() :]).strip(" -_/")
    base = re.sub(r"\s+", " ", base).strip()
    lowered_base = base.lower()
    if not lowered_base or lowered_base in _GENERIC_TECHS:
        return []

    alias = _ALIASES.get(lowered_base, base)
    queries = []
    if version:
        queries.append(f"{alias} {version}")
    queries.append(alias)
    return list(dict.fromkeys(q for q in queries if q.strip()))


def _extract_cvss(cve: Dict[str, Any]) -> Tuple[float, str, str]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        metric = entries[0] or {}
        cvss = metric.get("cvssData") or {}
        score = cvss.get("baseScore") or metric.get("baseScore") or 0.0
        severity = cvss.get("baseSeverity") or metric.get("baseSeverity") or "UNKNOWN"
        vector = cvss.get("vectorString") or ""
        try:
            score = float(score)
        except Exception:
            score = 0.0
        return score, str(severity).upper(), vector
    return 0.0, "UNKNOWN", ""


def _description(cve: Dict[str, Any]) -> str:
    for item in cve.get("descriptions") or []:
        if item.get("lang") == "en" and item.get("value"):
            return item["value"].strip()
    return ""


def _cpe_blob(cve: Dict[str, Any]) -> str:
    parts: List[str] = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                uri = match.get("criteria") or ""
                if uri:
                    parts.append(uri.lower())
    return " ".join(parts)


def _product_match(query: str, cve: Dict[str, Any]) -> bool:
    desc = _description(cve).lower()
    cpes = _cpe_blob(cve)
    tokens = [t for t in re.split(r"[^a-z0-9]+", query.lower()) if len(t) > 2 and t not in {"http", "server", "services"}]
    if not tokens:
        return True
    haystack = f"{desc} {cpes}"
    return any(token in haystack for token in tokens)


def normalize_cve_entry(vuln: Dict[str, Any], tech: str, query: str) -> Dict[str, Any] | None:
    cve = vuln.get("cve") or {}
    cve_id = cve.get("id") or ""
    if not cve_id:
        return None
    if not _product_match(query, cve):
        return None

    score, severity, vector = _extract_cvss(cve)
    desc = _description(cve)
    if score < 7.0 and severity not in {"HIGH", "CRITICAL"}:
        return None

    return {
        "id": cve_id,
        "severity": severity,
        "score": score,
        "vector": vector,
        "summary": desc[:220],
        "published": cve.get("published") or "",
        "last_modified": cve.get("lastModified") or "",
        "tech": tech,
        "query": query,
        "nvd_url": NVD_DETAIL_URL.format(cve_id),
        "source": "NVD",
    }


async def _query_nvd(session: aiohttp.ClientSession, query: str) -> List[Dict[str, Any]]:
    now = time.time()
    cached = _QUERY_CACHE.get(query)
    if cached and now - cached[0] < _CACHE_TTL:
        return list(cached[1])

    params = {"keywordSearch": query, "resultsPerPage": 12}
    try:
        async with session.get(NVD_API_URL, params=params) as resp:
            if resp.status >= 400:
                return []
            data = await resp.json(content_type=None)
    except Exception as e:
        import logging
        logging.getLogger(__name__).debug(f"_query_nvd network error for {query}: {e}")
        return []
    vulns = data.get("vulnerabilities") or []
    _QUERY_CACHE[query] = (now, list(vulns))
    return list(vulns)


async def lookup_cves_for_technologies(technologies: List[str]) -> List[Dict[str, Any]]:
    headers = {"User-Agent": "emmu-cve-intel/1.0"}
    if Config.NVD_API_KEY:
        headers["apiKey"] = Config.NVD_API_KEY

    queries: List[Tuple[str, str]] = []
    for tech in technologies:
        for query in build_cve_queries(tech):
            queries.append((tech, query))
    queries = list(dict.fromkeys(queries))
    if not queries:
        return []

    sem = asyncio.Semaphore(3)
    timeout = aiohttp.ClientTimeout(total=30)
    matches: Dict[str, Dict[str, Any]] = {}

    async with aiohttp.ClientSession(headers=headers, timeout=timeout, connector=aiohttp.TCPConnector(limit=20, limit_per_host=6, ssl=False)) as session:
        async def _run(tech: str, query: str):
            async with sem:
                try:
                    vulns = await _query_nvd(session, query)
                except Exception as e:
                    import logging
                    logging.getLogger(__name__).debug(f"NVD query failed for {query}: {e}")
                    return
                for vuln in vulns:
                    entry = normalize_cve_entry(vuln, tech, query)
                    if not entry:
                        continue
                    existing = matches.get(entry["id"])
                    if existing and (existing.get("score") or 0) >= entry["score"]:
                        continue
                    matches[entry["id"]] = entry

        await asyncio.gather(*(_run(tech, query) for tech, query in queries), return_exceptions=True)

    return sorted(
        matches.values(),
        key=lambda item: (item.get("score") or 0, item.get("published") or ""),
        reverse=True,
    )[:10]
