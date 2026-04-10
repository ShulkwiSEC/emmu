from __future__ import annotations

import re
from typing import Iterable, List
from urllib.parse import urlsplit, urlunsplit


_PARAM_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]+$")


def unique_preserve_order(items: Iterable[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in items:
        value = str(item or "").strip()
        if not value or value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


def normalize_endpoint_url(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if not raw.startswith(("http://", "https://")):
        return raw

    try:
        parsed = urlsplit(raw)
    except Exception:
        return raw

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return raw

    scheme = (parsed.scheme or "http").lower()
    port = parsed.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{hostname}:{port}"
    else:
        netloc = hostname

    path = re.sub(r"/{2,}", "/", parsed.path or "/")
    return urlunsplit((scheme, netloc, path or "/", parsed.query, ""))


def extract_parameter_names(value: str) -> List[str]:
    raw = str(value or "").strip()
    if not raw:
        return []

    candidates: List[str] = []

    if raw.startswith(("http://", "https://", "/")) or "?" in raw:
        query = ""
        try:
            if raw.startswith(("http://", "https://")):
                query = urlsplit(raw).query
            else:
                query = urlsplit(f"https://placeholder{raw if raw.startswith('/') else '/' + raw}").query
        except Exception:
            query = ""
        if not query and "?" in raw:
            query = raw.split("?", 1)[1]
        if query:
            for chunk in query.split("&"):
                token = chunk.strip()
                if not token:
                    continue
                name = token.split("=", 1)[0].lstrip("?&").strip()
                if name and _PARAM_NAME_RE.match(name):
                    candidates.append(name)
            return unique_preserve_order(candidates)

    queryish = raw.lstrip("?&").strip()
    if "=" in queryish or "&" in queryish:
        for chunk in queryish.split("&"):
            token = chunk.strip()
            if not token:
                continue
            name = token.split("=", 1)[0].lstrip("?&").strip()
            if name and _PARAM_NAME_RE.match(name):
                candidates.append(name)
        return unique_preserve_order(candidates)

    if _PARAM_NAME_RE.match(queryish):
        return [queryish]
    return []
