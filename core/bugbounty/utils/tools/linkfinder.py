import re
import jsbeautifier
import aiohttp
import asyncio

# ─────────────────────────────────────────
# Regex from original LinkFinder
# ─────────────────────────────────────────

REGEX_STR = r"""
(?:"|')
(
    ((?:[a-zA-Z]{1,10}://|//)
    [^"'/]{1,}\.
    [a-zA-Z]{2,}[^"']{0,})

    |

    ((?:/|\.\./|\./)
    [^"'><,;| *()(%%$^/\\\[\]]
    [^"'><,;|()]{1,})

    |

    ([a-zA-Z0-9_\-/]{1,}/
    [a-zA-Z0-9_\-/.]{1,}
    \.(?:[a-zA-Z]{1,4}|action)
    (?:[\?|#][^"|']{0,}|))

    |

    ([a-zA-Z0-9_\-/]{1,}/
    [a-zA-Z0-9_\-/]{3,}
    (?:[\?|#][^"|']{0,}|))

    |

    ([a-zA-Z0-9_\-]{1,}
    \.(?:php|asp|aspx|jsp|json|
    action|html|js|txt|xml)
    (?:[\?|#][^"|']{0,}|))
)
(?:"|')
"""

REGEX = re.compile(REGEX_STR, re.VERBOSE)

CONTEXT_DELIMITER = "\n"

# ─────────────────────────────────────────
# Context extraction
# ─────────────────────────────────────────

def get_context(matches, content):
    items = []

    max_index = len(content) - 1

    for match_str, start, end in matches:

        context_start = start
        context_end = end

        while context_start > 0 and content[context_start] != CONTEXT_DELIMITER:
            context_start -= 1

        while context_end < max_index and content[context_end] != CONTEXT_DELIMITER:
            context_end += 1

        context = content[context_start + 1 : context_end]

        items.append({
            "url": match_str,
            "context": context
        })

    return items


# ─────────────────────────────────────────
# JS parser
# ─────────────────────────────────────────

def parse_js(content: str):

    # Beautify small JS for better extraction
    if len(content) < 1_000_000:
        try:
            content = jsbeautifier.beautify(content)
        except Exception:
            pass
    else:
        content = content.replace(";", ";\n").replace(",", ",\n")

    matches = [(m.group(1), m.start(0), m.end(0)) for m in REGEX.finditer(content)]

    results = get_context(matches, content)

    # deduplicate
    seen = set()
    unique = []

    for r in results:
        url = r["url"]
        if url not in seen:
            seen.add(url)
            unique.append(r)

    return unique


# ─────────────────────────────────────────
# HTTP fetcher (FAST)
# ─────────────────────────────────────────

async def fetch_js(session: aiohttp.ClientSession, url: str):

    try:
        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(total=20),
            ssl=False
        ) as resp:

            if resp.status != 200:
                return ""

            return await resp.text(errors="ignore")

    except Exception:
        return ""


# ─────────────────────────────────────────
# Main scan function
# ─────────────────────────────────────────

async def linkfinder_scan(session: aiohttp.ClientSession, url: str):

    content = await fetch_js(session, url)

    if not content:
        return []

    return parse_js(content)


# ─────────────────────────────────────────
# Batch scanner (very fast)
# ─────────────────────────────────────────

async def linkfinder_scan_batch(urls, concurrency=10):

    connector = aiohttp.TCPConnector(limit=50, ssl=False)

    async with aiohttp.ClientSession(
        connector=connector,
        headers={"User-Agent": "Mozilla/5.0"}
    ) as session:

        sem = asyncio.Semaphore(concurrency)

        async def worker(u):
            async with sem:
                return await linkfinder_scan(session, u)

        tasks = [worker(u) for u in urls]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        flat = []
        for r in results:
            if isinstance(r, list):
                flat.extend(r)

        return flat