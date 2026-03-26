from __future__ import annotations

import re
from typing import Iterable, List


DEFAULT_PLAYBOOK = """\
General CTF execution playbook:
- Enumerate the local workspace before assuming anything is missing.
- Separate artifact problems from solver problems: confirm files, services, and challenge text first.
- Build one concrete hypothesis at a time and test it quickly.
- Prefer short verification loops over long speculative reasoning.
- When you have a strong candidate flag, return `FLAG: <value>` so the manager can verify it.
"""


CATEGORY_PLAYBOOKS = {
    "web": """\
Web playbook:
- Read the challenge text, local files, and any cached HTML/JS before touching the live target.
- Extract routes, parameters, websocket endpoints, tokens, cookies, and hidden client logic from source.
- Test auth, IDOR, SSTI, SSRF, upload, path traversal, template/debug endpoints, and unintended admin flows.
- If the target is unreachable, keep mining local HTML/JS/assets and prior logs for exploit hints.
- Preserve concrete exploit evidence: request shape, endpoint, parameter, and why it should yield the flag.
""",
    "pwn": """\
Pwn playbook:
- Identify binary type, architecture, protections, libc assumptions, and intended I/O flow first.
- Use strings, checksec, symbols, decompiler/disassembler output, and controlled local runs early.
- Prioritize memory corruption primitives: BOF, format string, heap misuse, type confusion, race conditions.
- Build the shortest reliable exploit path: leak, calculate, pivot, control, read flag.
- Record offsets, gadgets, protections, and exploit prerequisites as you go.
""",
    "reverse": """\
Reverse playbook:
- Start from strings, imports, exported symbols, argument parsing, and obvious flag checks.
- Map the success path before deobfuscating everything.
- For packed or obfuscated binaries, isolate decoding routines, constants, and comparison logic.
- Use dynamic validation when static reasoning stalls: patch checks, emulate branches, trace key functions.
- Return the derived flag only after reproducing the check or decoding path.
""",
    "crypto": """\
Crypto playbook:
- Identify the primitive first: encoding, substitution, XOR, RSA, ECC, block mode, hash misuse, PRNG, lattice.
- Check for the easy class before the hard one: base encodings, repeated key XOR, textbook RSA, nonce reuse, bad padding.
- Write tiny scripts to test hypotheses instead of reasoning in prose.
- Look for oracle behavior, malformed parameters, reused primes/nonces, and leaked structure.
- Preserve equations, assumptions, and the exact transform that produced the candidate flag.
""",
    "forensics": """\
Forensics playbook:
- Classify the artifact type immediately: archive, image, disk, memory dump, pcap, office doc, audio, firmware.
- Validate file signatures and container structure before trusting file names or extensions.
- Search metadata, strings, timestamps, embedded archives, alternate streams, and hidden payloads.
- For pcaps and memory, pivot on credentials, commands, URLs, filenames, and flag-like strings.
- Treat corrupted or unexpected HTML/text files as possible bad downloads and verify artifact integrity.
""",
    "osint": """\
OSINT playbook:
- Extract every identifier first: usernames, domains, hashes, emails, EXIF, coordinates, filenames, timestamps.
- Pivot carefully across platforms and preserve chain-of-evidence rather than random searching.
- Use reverse image, map/geolocation, archive history, and social/profile linkage where relevant.
- Validate that a clue belongs to this challenge, not a noisy unrelated result.
- Keep a compact evidence chain for why the derived flag or answer is correct.
""",
    "misc": """\
Misc playbook:
- Assume the challenge may mix categories; classify the artifact and intended interface first.
- Search for encodings, hidden files, simple automation angles, weird formats, and challenge-specific instructions.
- Prefer fast local experimentation over abstract reasoning.
- If the challenge looks scripted or repetitive, automate it immediately.
""",
}


TACTIC_PATTERNS = {
    "base64": [r"\bbase64\b"],
    "xor": [r"\bxor\b"],
    "rsa": [r"\brsa\b", r"\bprime\b", r"\bn\b", r"\be\b"],
    "websocket": [r"\bwebsocket\b", r"\bws://", r"\bwss://"],
    "sqli": [r"\bsql\b", r"\binjection\b"],
    "ssti": [r"\bssti\b", r"\btemplate\b"],
    "ssrf": [r"\bssrf\b", r"\bmetadata\b"],
    "idor": [r"\bidor\b", r"\bobject reference\b"],
    "path traversal": [r"\btraversal\b", r"\.\./"],
    "pcap": [r"\bpcap\b", r"\bwireshark\b", r"\btcpdump\b"],
    "memory": [r"\bmemory\b", r"\bvolatility\b", r"\bminidump\b"],
    "stego": [r"\bstego\b", r"\bzsteg\b", r"\bsteghide\b", r"\bexif\b"],
    "rop": [r"\brop\b", r"\bgadget\b"],
    "format string": [r"\bformat string\b", r"%n", r"%p"],
    "heap": [r"\bheap\b", r"\btcache\b", r"\bfastbin\b"],
    "ghidra": [r"\bghidra\b", r"\bdecompiler\b"],
}


def normalize_category(category: str | None) -> str:
    category = (category or "misc").strip().lower()
    aliases = {
        "rev": "reverse",
        "re": "reverse",
        "reversing": "reverse",
        "binary exploitation": "pwn",
        "pwning": "pwn",
        "crypto": "crypto",
        "cryptography": "crypto",
        "web exploitation": "web",
        "forensic": "forensics",
    }
    return aliases.get(category, category if category in CATEGORY_PLAYBOOKS else "misc")


def get_category_playbook(category: str | None) -> str:
    normalized = normalize_category(category)
    return CATEGORY_PLAYBOOKS.get(normalized, DEFAULT_PLAYBOOK)


def infer_tactic_tags(texts: Iterable[str]) -> List[str]:
    joined = "\n".join(text for text in texts if text).lower()
    tags: List[str] = []
    for tag, patterns in TACTIC_PATTERNS.items():
        if any(re.search(pattern, joined, re.IGNORECASE) for pattern in patterns):
            tags.append(tag)
    return tags
