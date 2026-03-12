import re, jsbeautifier, html
from urllib.parse import urlparse
from core.bugbounty.utils.tools.linkfinder import send_request  # reuse or implement send_request if needed

# Default regex from original LinkFinder
regex_str_default = r"""
  (?:"|')                               # Start newline delimiter

  (
    ((?:[a-zA-Z]{1,10}://|//)           # Match a scheme [a-Z]*1-10 or //
    [^"'/]{1,}\.                        # Match a domainname (any character + dot)
    [a-zA-Z]{2,}[^"']{0,})              # The domainextension and/or path

    |

    ((?:/|\.\./|\./)                    # Start with /,../,./
    [^"'><,;| *()(%%$^/\\\[\]]          # Next character can't be...
    [^"'><,;|()]{1,})                   # Rest of the characters can't be

    |

    ([a-zA-Z0-9_\-/]{1,}/               # Relative endpoint with /
    [a-zA-Z0-9_\-/.]{1,}                # Resource name
    \.(?:[a-zA-Z]{1,4}|action)          # Rest + extension (length 1-4 or action)
    (?:[\?|#][^"|']{0,}|))              # ? or # mark with parameters

    |

    ([a-zA-Z0-9_\-/]{1,}/               # REST API (no extension) with /
    [a-zA-Z0-9_\-/]{3,}                 # Proper REST endpoints usually have 3+ chars
    (?:[\?|#][^"|']{0,}|))              # ? or # mark with parameters

    |

    ([a-zA-Z0-9_\-]{1,}                 # filename
    \.(?:php|asp|aspx|jsp|json|
         action|html|js|txt|xml)        # . + extension
    (?:[\?|#][^"|']{0,}|))              # ? or # mark with parameters

  )

  (?:"|')                               # End newline delimiter
"""

context_delimiter_str = "\n"

def getContext(list_matches, content, include_delimiter=0, context_delimiter_str=context_delimiter_str):
    items = []
    for m in list_matches:
        match_str, match_start, match_end = m
        context_start_index = match_start
        context_end_index = match_end
        delimiter_len = len(context_delimiter_str)
        content_max_index = len(content) - 1

        while context_start_index > 0 and content[context_start_index] != context_delimiter_str:
            context_start_index -= 1
        while context_end_index < content_max_index and content[context_end_index] != context_delimiter_str:
            context_end_index += 1

        if include_delimiter:
            context = content[context_start_index: context_end_index]
        else:
            context = content[context_start_index + delimiter_len: context_end_index]

        items.append({
            "url": match_str,
            "context": context
        })
    return items

def parser_file(content, regex_str=None, mode=1, more_regex=None, no_dup=1):
    """Parse JS content for endpoints."""
    if mode == 1:
        if len(content) > 1000000:
            content = content.replace(";",";\r\n").replace(",",",\r\n")
        else:
            content = jsbeautifier.beautify(content)

    regex_str = regex_str or regex_str_default
    regex = re.compile(regex_str, re.VERBOSE)

    if mode == 1:
        all_matches = [(m.group(1), m.start(0), m.end(0)) for m in re.finditer(regex, content)]
        items = getContext(all_matches, content)
    else:
        items = [{"url": m.group(1)} for m in re.finditer(regex, content)]

    if no_dup:
        seen = set()
        no_dup_items = []
        for i in items:
            if i["url"] not in seen:
                seen.add(i["url"])
                no_dup_items.append(i)
        items = no_dup_items

    if more_regex:
        items = [i for i in items if re.search(more_regex, i["url"])]

    return items

def linkfinder_scan(url: str, regex: str = None):
    """Scan a JS URL or file for endpoints.
    
    Returns a list of dicts: {"url": str, "context": str}
    """
    try:
        content = send_request(url)
    except Exception as e:
        return []

    return parser_file(content, regex_str=regex)