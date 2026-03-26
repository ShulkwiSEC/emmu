"""
ctf_prompt_engine.py
────────────────────
Advanced prompt construction for emmu's CTF solver.
Drop this file next to ctf_manager.py and import the two public functions:
"""

from __future__ import annotations

import os
import re
import time
from typing import Optional

# ──────────────────────────────────────────────────────────────────────────────
# 1.  DEEP CATEGORY PLAYBOOKS
#     Each entry is a structured reasoning guide, not a checklist.
#     Agents read the METHODOLOGY section first, then pull from TOOLS and
#     COMMON-PITFALLS as needed.
# ──────────────────────────────────────────────────────────────────────────────

_CATEGORY_PLAYBOOKS: dict[str, str] = {

"web": """
CATEGORY: Web Exploitation
──────────────────────────
THREAT MODEL — think like the challenge author:
  Every web challenge has exactly one intended path. Before touching a tool,
  ask: "What did the author have to *break* to make this exploitable?"
  Common answers: authentication logic, input sanitisation, session handling,
  SSRF filters, prototype pollution guards, template sandboxes, SQL escaping.

RECONNAISSANCE PHASE (do this first, in order):
  1. Spider every URL from the root. Note all JS files, hidden endpoints,
     comments in source, robots.txt, .git/, /.well-known/, /api/*, /graphql.
  2. Read ALL JavaScript — look for fetch() calls, route definitions,
     hardcoded tokens/secrets, debug flags, disabled features.
  3. Enumerate HTTP headers on every response (X-Powered-By, Server,
     Set-Cookie flags, CSP directives, CORS policy).
  4. If login exists: try admin/admin, admin/password, guest/guest,
     and check for registration that grants elevated roles.

INJECTION CHECKLIST (try each input field):
  SQLi: ' OR 1=1-- , ' UNION SELECT NULL-- , error-based, blind time-based.
  SSTI: {{7*7}}, ${'{'}7*7{'}'}, #{7*7}, <%=7*7%>, {7*7} — match to framework first.
  XSS: <script>alert(1)</script>, <img src=x onerror=alert(1)>,
       javascript:alert(1) — look for CSP bypass opportunities.
  SSRF: file:///etc/passwd, http://169.254.169.254/latest/meta-data/,
        http://localhost:PORT/admin, dict://, gopher://.
  Path traversal: ../../../etc/passwd, ..%2f..%2f, %2e%2e%2f.
  XXE: inject <?xml ...> payloads when XML input is accepted.
  Deserialization: look for serialized objects in cookies/params.

AUTHENTICATION ATTACKS:
  JWT: decode header+payload (no verification needed for reading), check alg:none,
       try weak HMAC secrets (secret, password, jwt_secret), check kid injection.
  OAuth: state parameter missing? → CSRF. redirect_uri open redirect?
  Session cookies: predictable? base64 encoded object? flask/express signed cookie?

ADVANCED:
  SSRF → internal network scan → find admin panels, metadata APIs.
  IDOR: swap numeric/UUID IDs in every API call.
  Race conditions: flag endpoints that check-then-act.
  Prototype pollution: __proto__, constructor.prototype in JSON/query params.
  GraphQL: introspection query, batch queries, field suggestion attacks.

TOOLS: curl, ffuf, sqlmap (--level=5 --risk=3 for hard challs), nikto,
        wfuzz, jwt_tool, requests+beautifulsoup scripts, burpsuite proxy logs
        if available, nodejs for JS deobfuscation.

PITFALLS:
  • Do not stop at "login bypass achieved" — keep going to flag exfiltration.
  • SSTI requires matching the template engine to the framework first.
  • JWT alg:none only works if the server doesn't enforce algorithm.
  • Blind SQLi takes many requests — use sqlmap or write a binary search script.
""",

"pwn": """
CATEGORY: Binary Exploitation (Pwn)
─────────────────────────────────────
THREAT MODEL:
  The author introduced a memory corruption primitive. Your job is to
  convert that primitive into arbitrary code execution or flag read.
  Primitives in order of frequency: stack overflow, heap overflow,
  use-after-free, format string, off-by-one, integer overflow → overflow,
  type confusion, out-of-bounds read/write.

STATIC ANALYSIS PHASE (mandatory before running anything):
  1. `file binary` — arch, 32/64-bit, PIE/no-PIE, stripped?
  2. `checksec --file=binary` — list all mitigations.
  3. `strings binary | grep -E 'flag|CTF|pass|key|win|shell'`
  4. `objdump -d binary | grep -A5 'system|execve|win|flag'`
     — look for win functions, gadget-rich areas, plt stubs.
  5. Decompile in Ghidra or radare2 — read EVERY function that touches
     user input. Map all buffers: name, size, location (stack/heap/bss).
  6. Identify the vulnerability class before writing any exploit.

EXPLOITATION MATRIX (pick based on mitigations):

  No PIE + No canary + RWX stack:
    → Classic ret2shellcode. Overflow return address to shellcode on stack.
    → Or ret2win if a win() function exists.

  No PIE + canary + NX:
    → Need canary leak first (format string? partial overwrite?).
    → ret2plt (system@plt + "/bin/sh" in binary).
    → ret2libc if libc is given.

  PIE + canary + NX + RELRO (full modern binary):
    → Need TWO primitives: leak (info disclosure) + control flow hijack.
    → Leak PIE base via format string or out-of-bounds read.
    → Leak libc base via GOT read or puts(puts@got).
    → ROP chain: pop rdi; ret → /bin/sh addr → system addr.
    → Or one_gadget if libc version known.

  Heap challenges:
    → Identify allocator (ptmalloc2, tcache, jemalloc).
    → Map allocation/free sequence. Look for UAF, double-free, heap overflow.
    → tcache poisoning → arbitrary alloc → overwrite __malloc_hook / __free_hook.
    → Leak heap base, then libc base via unsorted bin attack or largebin attack.

FORMAT STRING:
  → %p%p%p%p%p%p to leak stack values (find canary offset).
  → %s at known pointer to leak strings.
  → %n writes (use pwntools fmtstr_payload).
  → Count offset: printf("AAAA%p%p...") and find 0x41414141 in output.

ROP CHAIN BUILDING:
  → `ROPgadget --binary ./bin` or `ropper -f ./bin`
  → Essential gadgets: pop rdi;ret, pop rsi;ret, pop rdx;ret, ret (stack align).
  → libc one_gadgets: `one_gadget libc.so.6`
  → Verify constraints for each one_gadget.

TOOLS: pwntools (python), gdb+pwndbg/peda, ROPgadget, ropper, one_gadget,
        ghidra, radare2, checksec, objdump, readelf, strace, ltrace.

PWNTOOLS TEMPLATE:
  from pwn import *
  elf = ELF('./binary')
  libc = ELF('./libc.so.6')  # if provided
  p = process('./binary')    # or remote('host', port)
  # ... build payload ...
  p.sendlineafter(b'prompt:', payload)
  p.interactive()

PITFALLS:
  • Always check stack alignment (16-byte) before call to system on x86_64.
  • PIE means all addresses shift — you MUST leak before using hardcoded addrs.
  • tcache is per-thread and has a count — double-free detection is active.
  • one_gadget constraints must be satisfied (check rsp, rbp, [rsp+X] values).
  • Canary is the same per process run in non-ASLR, but changes each exec.
""",

"rev": """
CATEGORY: Reverse Engineering
──────────────────────────────
THREAT MODEL:
  The flag is hidden behind an algorithm. The author obfuscated, encrypted,
  compressed, or transformed it. Your job: understand the transformation,
  then invert it.

TRIAGE PHASE (first 5 minutes):
  1. `file target` — ELF, PE, Python bytecode, .class, .apk, .wasm, script?
  2. `strings target | grep -E '{|flag|CTF|key|pass|correct|wrong'`
     — many "hard" challs still leak partial info in strings.
  3. Run it: `./target` or `python target.pyc` — what does it ask for?
     What does it print on correct vs wrong input?
  4. `ltrace ./target` — watch library calls (strcmp, memcmp, strlen).
     strcmp leaks both arguments.
  5. `strace ./target` — watch syscalls (open, read — is it reading a key file?).

STATIC ANALYSIS:
  Decompile fully in Ghidra. For every function that processes input:
  a. What transformation does it apply? (XOR, ROT, custom cipher, hash?)
  b. What is it comparing against? (hardcoded bytes, computed value?)
  c. Is the check short-circuit? (strcmp returns 0 on match — trace branches.)

COMMON TRANSFORMATIONS (recognize and invert):
  XOR: flag[i] ^ key[i] = cipher[i]  →  cipher[i] ^ key[i] = flag[i]
  ROT/Caesar: modular arithmetic, invert the offset.
  Base64/32/85: standard encoding — just decode.
  Custom alphabet encoding: find the alphabet string, write inverse map.
  AES/DES/RC4: key is hardcoded somewhere in binary or derived from input.
    → Extract key, use pycryptodome to decrypt.
  Hash comparison: if checking SHA/MD5, it's a known-plaintext problem
    → hashcat or rockyou.txt, or the flag is short enough to brute.
  Anti-debug: ptrace(PTRACE_TRACEME) check, timing check, /proc/self/status
    → Patch the jump after the check (NOP it or flip the condition).
  Packing/UPX: `upx -d binary` first.
  VM/interpreter: find the opcode dispatch loop, reverse the ISA, then
    disassemble the bytecode manually.

DYNAMIC ANALYSIS:
  gdb: break on strcmp/memcmp, read arguments: `catch syscall`, `b strcmp`,
       `run`, `x/s $rdi`, `x/s $rsi`.
  Frida (for mobile/dynamic): hook comparison functions at runtime.
  angr: symbolic execution for path-sensitive checks.
    script: `import angr; p=angr.Project('./t'); sm=p.factory.simgr();
             sm.explore(find=CORRECT_ADDR, avoid=WRONG_ADDR);
             print(sm.found[0].posix.dumps(0))`
  z3: constraint solving for mathematical flag checks.

PYTHON/PYINSTALLER/PYC:
  pyinstxtractor → extract .pyc, then uncompyle6 or decompile3 to .py.
  .pyc: `dis.dis()` in Python REPL for bytecode listing.

TOOLS: ghidra, radare2/cutter, gdb+pwndbg, angr, z3, pycryptodome,
        uncompyle6, pyinstxtractor, frida, ltrace, strace, upx, binwalk.

PITFALLS:
  • ltrace/strace output is gold — read it carefully before decompiling.
  • Anti-debug: if binary behaves differently in gdb, patch the ptrace check.
  • "Correct!" branch ≠ flag printed — trace what happens after correct check.
  • VM challenges: spend time reversing the ISA before trying to solve the VM program.
  • angr can time out on large binaries — constrain the start state tightly.
""",

"crypto": """
CATEGORY: Cryptography
───────────────────────
THREAT MODEL:
  The author used crypto incorrectly. Common mistakes: weak key generation,
  reused nonce/IV, predictable randomness, textbook RSA (no padding), ECB
  mode, oracle exposure, broken custom cipher.

IDENTIFICATION PHASE:
  1. What algorithm? Look for key sizes, block sizes, output length, imports.
  2. What is the vulnerability? Work through this list:

RSA ATTACKS:
  Small e (e=3): cube root attack if no padding. `int(ct**(1/3))`.
  Common modulus: same n, different e — extended Euclidean.
  Low d: Wiener's attack if d < n^0.25.
  Broadcast: same plaintext, e=3, 3 different n → CRT + cube root.
  Factoring: if n < 512-bit, try factordb.com. If p,q close: Fermat.
  LSB oracle: binary search for plaintext with chosen-ciphertext oracle.
  Padding oracle (PKCS#1 v1.5): Bleichenbacher attack.
  Given p,q (or dp,dq,qinv): reconstruct d directly.
  n = p*p*q or p^k: factor differently.

AES ATTACKS:
  ECB mode: encrypt same block twice → same ciphertext. Cut-and-paste attack.
    Detect: encrypt 48 bytes of 'A' → see repeated 16-byte blocks.
  CBC bit-flipping: flip ciphertext bytes to control next plaintext block.
  CBC padding oracle: byte-by-byte plaintext recovery.
  CTR/GCM nonce reuse: if nonce repeats, XOR two ciphertexts to get XOR of plaintexts.
  Fixed IV: IV=0x00*16 → first block encryption is deterministic.
  Weak key: all-zero, all-one, incremental.

CUSTOM / STREAM CIPHERS:
  Known-plaintext XOR: pt XOR ct = keystream. Apply keystream to recover flag.
  Two-time pad (reused key): ct1 XOR ct2 = pt1 XOR pt2. Crib drag to recover.
  PRNG: if seed is time-based (< 32-bit), brute the seed.
    `random.seed(ts); random.getrandbits(N)` — try ±60 seconds.
  LCG: with enough outputs, recover a,b,m. Then predict next values.
  MT19937 Mersenne Twister: 624 consecutive 32-bit outputs → full state recovery
    → predict all future outputs. Use `randcrack` library.

HASHING:
  Length extension: SHA1/SHA2/MD5 with secret prefix → SHA-length-extension attack.
    Use `hashpumpy`. New hash = H(secret || msg || padding || extension).
  Hash collision: birthday attack for short digests (< 64-bit).
  MD5: fast enough to brute short flags or find prefix collisions.

DH / ECDLP:
  Small subgroup: check if generator has small order.
  Invalid curve: if server doesn't validate point — inject low-order point.
  Pohlig-Hellman: factor group order, use CRT. Effective if order is smooth.

TOOLS: pycryptodome, gmpy2, sympy, sage (SageMath), z3, hashpumpy, randcrack,
        factordb (online), RsaCtfTool, openssl.

SAGEMATH SNIPPETS:
  # RSA cube root: floor(Integer(ct).nth_root(3))
  # Fermat: p=isqrt(n); while (p*p!=n and ...): p+=1
  # CRT broadcast: CRT([c1,c2,c3],[n1,n2,n3]); Integer(m).nth_root(3)
  # Pohlig-Hellman: discrete_log(g,h,ord) in Sage

PITFALLS:
  • RSA: always check if n is actually composite and if e is standard (65537).
  • ECB detection: encrypt 3 identical blocks — if 2 output blocks match, ECB.
  • Padding oracle: need an oracle that distinguishes valid from invalid padding.
  • Nonce reuse in GCM: authentication tag also leaks the nonce keystream.
  • Time-seeded PRNG: convert challenge timestamp to UNIX epoch, brute ±window.
""",

"forensics": """
CATEGORY: Forensics / Steganography
──────────────────────────────────────
THREAT MODEL:
  Data is hidden. It's either appended, embedded, encoded, encrypted inside
  another file, or hidden in plain sight (whitespace, LSB, metadata, slack space).

FILE TRIAGE (run on every file):
  1. `file target` — trust this over the extension.
  2. `xxd target | head -20` — check magic bytes manually.
  3. `binwalk -e target` — extract embedded files automatically.
  4. `strings target` — scan for printable ASCII including flag format.
  5. `exiftool target` — ALL metadata fields (Author, Comment, GPS, UserComment).
  6. `hexdump -C target | tail -50` — check file end for appended data.

IMAGE STEGANOGRAPHY:
  LSB (most common): `zsteg image.png` — checks multiple bit planes and channels.
  steghide: `steghide extract -sf image.jpg` — try empty password first, then:
    common passwords: "", "password", challenge name, flag format prefix,
    strings found in the image description.
  stegseek: `stegseek image.jpg rockyou.txt` — fast brute force for steghide.
  spectral/audio stego: `sox audio.wav -n spectrogram -o spec.png` — read visually.
  Pixel arithmetic: compare two similar images → XOR them → hidden data.
  Alpha channel: RGBA images may hide data in the A channel. `zsteg -a` checks.
  DCT coefficients (JPEG): `stegdetect image.jpg`.
  Color palette manipulation (GIF/PNG): inspect palette order and values.

AUDIO:
  Spectrogram: Audacity → View → Spectrogram. Look for text/morse/QR codes.
  DTMF: `multimon-ng -t wav -a DTMF audio.wav`
  Morse code in audio: listen or use `morse2txt`.
  LSB in WAV: `python3 -c "import wave,struct; ..."`  or stegolsb.
  Hidden file: `binwalk audio.wav` — MP3 inside WAV is common.

NETWORK (PCAP):
  `tshark -r capture.pcap -Y 'http' -T fields -e http.request.uri`
  `tshark -r capture.pcap -Y 'tcp' --export-objects tcp,/tmp/objs/`
  `tshark -r capture.pcap -Y 'dns' -T fields -e dns.qry.name`
  Follow TCP stream for each conversation. Look for:
    — Base64/hex in HTTP bodies or DNS queries (DNS exfil).
    — Credentials in clear HTTP POST data.
    — TLS — can you decrypt with a provided key? (`ssl.keylog_file`).
    — ICMP data field (steganography in ping payloads).

DISK / MEMORY IMAGES:
  Autopsy or `mmls image.dd` for partition layout.
  `photorec image.dd` — carve deleted files.
  Volatility3 for memory dumps:
    `vol -f mem.raw windows.pslist`
    `vol -f mem.raw windows.filescan | grep -i flag`
    `vol -f mem.raw windows.dumpfiles --virtaddr ADDR`
    `vol -f mem.raw windows.clipboard`
    `vol -f mem.raw windows.cmdline`

ARCHIVE / ENCODING:
  Nested archives: keep extracting. `binwalk -e` recursively.
  Password-protected zip: `john --wordlist=rockyou.txt hash.txt`
                          or `zip2john archive.zip > hash.txt`
  Base encodings: base64, base32, base85, base58. Try all.
  Morse, binary, hex, ROT13, Bacon cipher, Braille, Semaphore — check CyberChef.

DOCUMENT FILES:
  Office (docx/xlsx): rename to .zip, extract, read XML content and relationships.
  Hidden sheets in xlsx: `openpyxl` → iterate all sheets including hidden.
  PDF: `pdfdetach -saveall file.pdf`, `pdfimages`, `strings file.pdf`.
  Hidden text in PDF: white text on white background — check with `pdftotext`.

TOOLS: binwalk, exiftool, steghide, stegseek, zsteg, stegdetect, foremost,
        photorec, tshark, wireshark, volatility3, audacity, sox, cyberchef,
        john, hashcat, strings, xxd, file, pdftools.

PITFALLS:
  • Always run binwalk first — many "stego" challs are just appended archives.
  • steghide without a password still works — try empty string first.
  • PCAP: follow EVERY TCP stream, not just HTTP. Raw TCP often carries the flag.
  • Memory dumps: flag may be in a running process's heap. `strings mem.raw | grep CTF`.
  • Whitespace steganography: `cat -A file.txt` — tabs vs spaces encode bits.
""",

"misc": """
CATEGORY: Miscellaneous / OSINT / Jail Escape / Other
────────────────────────────────────────────────────────
FRAMEWORK: If the category is unclear, run the universal triage first,
then match the challenge to one of the sub-types below.

UNIVERSAL TRIAGE:
  1. Read the description 3 times. Author hints are almost always there.
  2. `file *` on every provided file.
  3. `strings * | grep -E 'flag|CTF|{.*}'`
  4. `binwalk -e *` on every binary/unknown file.
  5. If there's a service: nc host port — read the banner, send a newline,
     send 'help', send '?', send '\n\n', send very long input.

JAIL ESCAPES (Python/bash/restricted shell):
  Python jail:
    Bypass builtins: `__builtins__.__dict__['eval']("import os; os.system('cat flag')")`
    Class traversal: `''.__class__.__mro__[1].__subclasses__()` → find Popen.
    Attribute access bypass: `getattr(os,'sys'+'tem')('id')`
    f-string injection if eval'd: `f"{__import__('os').system('cat flag')}"`
    Bytecode: `compile('import os\nos.system("sh")', '', 'exec')` via code objects.
  Bash restricted shell:
    Try: `bash`, `/bin/bash`, `sh`, `/bin/sh`, `exec /bin/sh`.
    Use $() or backticks if ; is blocked.
    SUID binaries: `find / -perm -4000 2>/dev/null`.
    GTFOBins for escape via vim, less, awk, python, perl, etc.

OSINT:
  Image metadata: exiftool → GPS coordinates, camera, software.
  Reverse image search: TinEye, Google Images, Yandex.
  Username search: Sherlock (`python3 sherlock.py username`).
  Domain: WHOIS, certificate transparency (crt.sh), Shodan.
  Wayback Machine: https://web.archive.org/web/*/target.com
  Geo: look at shadows, architecture, vegetation, signs, sky color.
  Google dorking: `site:example.com filetype:pdf "confidential"`.

QR / BARCODE:
  `zbarimg image.png` or scan with phone.
  Damaged QR: repair in GIMP, try `qr-tools` with error correction.

PROGRAMMING / MATH:
  If the challenge gives equations or constraints: use z3 or SageMath.
  If it's a game/algorithm: identify the problem class (graph, DP, etc.)
    and write an optimised solver. Time limit means brute force won't work.

NETWORK / PROTOCOL:
  Non-standard port: nmap -sV, grab banner with nc.
  Unknown protocol: Wireshark decode-as, look for length-prefixed frames.
  Blind channel (timing, error codes): binary search / oracle exploitation.

TOOLS: python3, z3, sage, nc, nmap, exiftool, sherlock, twint, theharvester,
        zbarimg, qrencode, cyberchef, curl, wget.

PITFALLS:
  • Misc challs often combine two categories — solve each layer separately.
  • OSINT: the flag is usually a specific datum, not a broad search.
  • Jail: filter detection helps — send each character class to find what's blocked.
  • Programming: read constraints carefully — the intended solution is always efficient.
""",
}

# ──────────────────────────────────────────────────────────────────────────────
# 2.  DIFFICULTY ESCALATION MODIFIERS
#     Injected based on challenge point value or explicit difficulty tag.
# ──────────────────────────────────────────────────────────────────────────────

def _difficulty_modifier(points: Optional[int]) -> str:
    if points is None:
        return ""
    if points <= 100:
        return (
            "\nDIFFICULTY: Easy — the intended path is short. "
            "If you haven't found it in 3 tool calls, you're off-track. Step back.\n"
        )
    if points <= 300:
        return (
            "\nDIFFICULTY: Medium — expect 1–2 chained steps. "
            "The vulnerability is real but non-trivial. Follow your playbook methodically.\n"
        )
    if points <= 500:
        return (
            "\nDIFFICULTY: Hard — multiple chained primitives are likely. "
            "Do not skip the static analysis phase. Every detail in the description is a hint.\n"
        )
    return (
        "\nDIFFICULTY: Very Hard / Elite — this challenge is designed for top 5% solvers. "
        "Expect: obfuscated logic, multi-stage exploitation, non-standard attack surfaces, "
        "intentional rabbit holes, and techniques that require combining knowledge from "
        "multiple security domains. You MUST:\n"
        "  a) Complete full static analysis before writing any exploit code.\n"
        "  b) Document every hypothesis and why you accepted or rejected it.\n"
        "  c) Consider that the obvious attack surface is a decoy.\n"
        "  d) Look for the second vulnerability after the first access.\n"
        "  e) Read challenge description and binary strings for author hints.\n"
    )


# ──────────────────────────────────────────────────────────────────────────────
# 3.  ANALYSIS REPORT SCHEMA
#     Injected as a hard requirement. Every round MUST end with this block.
#     Structured so the operator can read it and the next agent can parse it.
# ──────────────────────────────────────────────────────────────────────────────

_ANALYSIS_REPORT_SCHEMA = """
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
MANDATORY ANALYSIS REPORT — complete this at the end of EVERY response,
even if you found the flag, even if you hit a complete blocker.
Incomplete or vague reports are a failure. Be technical and specific.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

ANALYSIS REPORT:
[FILES_EXAMINED]
List every file, endpoint, memory region, or artifact you looked at.
Format: `filename — what you did with it — what you found`
Example: `binary — ran strings+checksec+ghidra decompile — PIE+NX+canary, no win(), vuln in read() at 0x1234`
If none: write `none examined yet`

[COMMANDS_AND_TOOLS]
Every command or tool call you executed this round, with the key output.
Format: `$ command args → key_output_or_finding`
Example: `$ checksec --file=./pwn → NX enabled, PIE enabled, Canary found`
If none: write `no commands executed`

[KEY_FINDINGS]
Concrete, technical observations that constrain the solution space.
This is the most important field. Be specific:
  — For pwn: vulnerability class, offset to return address, gadgets found, libc version.
  — For web: endpoint names, parameter names, error messages verbatim, auth mechanism.
  — For rev: algorithm identified, key bytes found, comparison values, obfuscation type.
  — For crypto: algorithm, key size, IV/nonce reuse? padding mode? oracle available?
  — For forensics: embedded files found, metadata values, encoding layers identified.
Write "nothing meaningful found — see dead ends" only if truly nothing was found.

[DEAD_ENDS]
Approaches that definitively failed. Be specific so the next agent skips them.
Format: `approach — why it failed`
Example: `tried steghide with empty password — no embedded data`
         `SQLi in username field — input is properly parameterised (no error change)`

[CURRENT_HYPOTHESIS]
Your best theory about where the flag is or what the exploit path is.
This should be specific enough to act on:
  GOOD: "Flag is LSB-encoded in the red channel of image.png, password is 'ctf2026'"
  BAD: "There might be steganography"
  GOOD: "Buffer overflow at offset 72, no PIE so ret2plt to system@plt with /bin/sh at 0x404080"
  BAD: "Probably a buffer overflow somewhere"

[BLOCKERS]
Specific technical obstacles preventing progress right now.
Format: `obstacle — what you need to overcome it`
Example: `need libc version to calculate one_gadget offset — check if libc.so.6 provided or leak puts GOT`
         `steghide needs password — run stegseek against rockyou.txt`
If no blockers: write `none — proceeding to next step`

[NEXT_STEP]
The single most promising action to take in the next round.
This MUST be specific enough that another agent can execute it without reading anything else:
  GOOD: "Run: stegseek challenge.jpg /usr/share/wordlists/rockyou.txt"
  GOOD: "Write pwntools exploit: offset=72, ret2plt system, /bin/sh at 0x404080, send to remote:1337"
  GOOD: "Query: ' UNION SELECT table_name,2,3 FROM information_schema.tables-- to enumerate DB"
  BAD: "Try more steganography tools"
  BAD: "Keep analysing the binary"
  BAD: "Investigate further"
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""


# ──────────────────────────────────────────────────────────────────────────────
# 4.  PRIOR ANALYSIS EXTRACTOR
#     Parses ANALYSIS REPORT blocks from prior solver logs so the next agent
#     gets a dense, structured summary rather than raw log dump.
# ──────────────────────────────────────────────────────────────────────────────

def _extract_analysis_reports(logs: str, max_reports: int = 3) -> str:
    """
    Pull the last `max_reports` ANALYSIS REPORT blocks from solver logs.
    Returns a formatted summary for injection into the next round's prompt.
    """
    if not logs or "ANALYSIS REPORT:" not in logs:
        return ""

    # Split on the report delimiter
    chunks = logs.split("ANALYSIS REPORT:")
    # Drop the first chunk (it's text before the first report)
    report_chunks = [c.strip() for c in chunks[1:] if c.strip()]

    if not report_chunks:
        return ""

    # Take the last N reports
    recent = report_chunks[-max_reports:]

    lines = [
        "╔══════════════════════════════════════════════════════════════╗",
        "║  PRIOR ANALYSIS — read this BEFORE doing anything else       ║",
        "║  These are structured reports from previous solver rounds.   ║",
        "╚══════════════════════════════════════════════════════════════╝",
    ]

    for i, report in enumerate(recent, 1):
        round_label = len(recent) - len(recent) + i
        # Truncate very long reports but keep all section headers
        truncated = report[:2000] if len(report) > 2000 else report
        lines.append(f"\n── Round {round_label} of {len(recent)} ──────────────────────────")
        lines.append(truncated)

    lines.append("\n══════════════════════════════════════════════════════════════")
    lines.append("ACTION: Execute the [NEXT_STEP] from the most recent report above,")
    lines.append("or pivot if that step failed (document why in your new report).")
    lines.append("Do NOT repeat work listed in [DEAD_ENDS]. Do NOT re-examine")
    lines.append("files already covered in [FILES_EXAMINED] unless you have a new angle.")
    lines.append("══════════════════════════════════════════════════════════════\n")

    return "\n".join(lines)


def _extract_next_step(logs: str) -> str:
    """Pull just the [NEXT_STEP] field from the most recent analysis report."""
    if not logs or "[NEXT_STEP]" not in logs:
        return ""
    # Find the last occurrence
    idx = logs.rfind("[NEXT_STEP]")
    segment = logs[idx + len("[NEXT_STEP]"):].strip()
    # Take up to the next section header or 300 chars
    end = segment.find("\n[")
    if end == -1:
        end = segment.find("\n━")
    if end == -1:
        end = 300
    return segment[:end].strip()


# ──────────────────────────────────────────────────────────────────────────────
# 5.  WORKSPACE SNAPSHOT (enhanced version)
# ──────────────────────────────────────────────────────────────────────────────

def _build_workspace_snapshot(files_meta: list, workspace_path: str) -> str:
    lines = []

    # Platform-declared files
    if files_meta:
        declared = [
            f.get("name") or os.path.basename(f.get("local_path") or "")
            for f in files_meta
        ]
        declared = [n for n in declared if n]
        lines.append(f"Platform declared {len(declared)} attachment(s): {', '.join(declared[:8])}")
    else:
        lines.append("Platform declared: no attachments")

    # Actual local files
    local_files = []
    bad_downloads = []
    if os.path.isdir(workspace_path):
        for root, _, filenames in os.walk(workspace_path):
            for name in filenames:
                rel = os.path.relpath(
                    os.path.join(root, name), workspace_path
                ).replace("\\", "/")
                local_files.append(rel)
                if len(local_files) >= 20:
                    break
            if len(local_files) >= 20:
                break

        # Check for bad downloads (HTML error pages saved as files)
        for rel in local_files[:8]:
            abs_path = os.path.join(workspace_path, rel)
            try:
                with open(abs_path, "rb") as fh:
                    header = fh.read(256).decode("utf-8", errors="ignore").lower()
                if any(tok in header for tok in ("<!doctype", "<html", "403 forbidden", "404 not found")):
                    bad_downloads.append(rel)
            except OSError:
                pass

        if local_files:
            lines.append(
                f"Local workspace ({len(local_files)} files): {', '.join(local_files[:12])}"
            )
            # Add file sizes and types for the first few
            type_lines = []
            for rel in local_files[:6]:
                abs_path = os.path.join(workspace_path, rel)
                try:
                    size = os.path.getsize(abs_path)
                    size_str = f"{size:,} bytes" if size < 1_000_000 else f"{size/1_000_000:.1f} MB"
                    type_lines.append(f"  {rel} ({size_str})")
                except OSError:
                    pass
            if type_lines:
                lines.extend(type_lines)
        else:
            lines.append("Local workspace: empty — files may need to be downloaded")

        if bad_downloads:
            lines.append(
                f"WARNING — possible bad downloads (HTML/error pages): "
                f"{', '.join(bad_downloads)} — re-download with curl -L"
            )
    else:
        lines.append("Local workspace: directory does not exist yet")

    return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────────────
# 6.  SIMILAR SOLVES SUMMARY (unchanged logic, improved formatting)
# ──────────────────────────────────────────────────────────────────────────────

def _format_similar_solves(raw_summary: str) -> str:
    if not raw_summary or "No recent solved" in raw_summary:
        return ""
    return (
        "\nSOLVED HISTORY — similar challenges from past events:\n"
        + raw_summary
        + "\nNote: tactics that worked before are strong priors for this challenge.\n"
    )


# ──────────────────────────────────────────────────────────────────────────────
# 7.  MAIN PROMPT BUILDER  (replaces CTFManager._build_prompt)
# ──────────────────────────────────────────────────────────────────────────────

def build_challenge_prompt(
    challenge_id: str,
    challenge_name: str,
    category: str,
    description: str,
    points: Optional[int],
    flag_format: str,
    event_name: str,
    workspace_path: str,
    files_meta: list,
    sandbox_id: Optional[str],
    prior_context: str = "",
    similar_solves: str = "",
) -> str:
    """
    Build the full initial prompt for a CTF challenge solver.
    This replaces CTFManager._build_prompt().

    Usage in CTFManager._build_prompt():
        from core.ctf.ctf_prompt_engine import build_challenge_prompt
        return build_challenge_prompt(
            challenge_id=chall.id,
            challenge_name=chall.name,
            category=chall.category or "misc",
            description=chall.description or "",
            points=chall.points,
            flag_format=event.flag_format or "",
            event_name=event.name,
            workspace_path=workspace_path,
            files_meta=chall.files or [],
            sandbox_id=sandbox_id,
            prior_context=prior_context,
            similar_solves=cls._summarize_similar_solves(chall),
        )
    """
    cat_key = (category or "misc").lower().strip()
    # Fuzzy-match category
    if any(k in cat_key for k in ("web", "http", "api", "sql", "xss", "ssrf")):
        playbook = _CATEGORY_PLAYBOOKS["web"]
    elif any(k in cat_key for k in ("pwn", "exploit", "binary", "heap", "stack", "rop")):
        playbook = _CATEGORY_PLAYBOOKS["pwn"]
    elif any(k in cat_key for k in ("rev", "reverse", "re", "crackme", "keygen")):
        playbook = _CATEGORY_PLAYBOOKS["rev"]
    elif any(k in cat_key for k in ("crypto", "cipher", "encrypt", "hash", "rsa", "aes")):
        playbook = _CATEGORY_PLAYBOOKS["crypto"]
    elif any(k in cat_key for k in ("for", "steg", "pcap", "image", "audio", "memory", "disk", "forensic")):
        playbook = _CATEGORY_PLAYBOOKS["forensics"]
    else:
        playbook = _CATEGORY_PLAYBOOKS["misc"]

    workspace_snapshot = _build_workspace_snapshot(files_meta, workspace_path)
    similar_solves_block = _format_similar_solves(similar_solves)
    difficulty_block = _difficulty_modifier(points)

    # ── SYSTEM PERSONA ────────────────────────────────────────────────────────
    prompt = (
        "You are an elite CTF solver operating inside the emmu AI security platform. "
        "You have won challenges at DEF CON, Black Hat, and HITCON CTF. "
        "You think like a competitive CTF player: methodical, hypothesis-driven, "
        "and ruthlessly efficient. You never waste a round on work that won't "
        "directly advance the solve. You document everything so the next agent "
        "never starts from zero.\n\n"
    )

    # ── CHALLENGE BRIEF ───────────────────────────────────────────────────────
    prompt += "═" * 60 + "\n"
    prompt += "CHALLENGE BRIEF\n"
    prompt += "═" * 60 + "\n"
    prompt += f"Event:       {event_name}\n"
    prompt += f"Name:        {challenge_name}\n"
    prompt += f"Category:    {category}\n"
    prompt += f"Points:      {points if points is not None else 'unknown'}\n"
    prompt += f"Flag format: {flag_format if flag_format else 'unknown (likely CTF{{...}} or flag{{...}})'}\n"
    prompt += f"Workspace:   {workspace_path}\n"
    prompt += "─" * 60 + "\n"
    prompt += "DESCRIPTION:\n"
    prompt += (description.strip() if description else "No description provided.") + "\n"
    prompt += "─" * 60 + "\n\n"

    # ── WORKSPACE ─────────────────────────────────────────────────────────────
    prompt += "WORKSPACE SNAPSHOT:\n"
    prompt += workspace_snapshot + "\n\n"

    # ── CATEGORY PLAYBOOK ─────────────────────────────────────────────────────
    prompt += playbook + "\n"

    # ── DIFFICULTY MODIFIER ───────────────────────────────────────────────────
    if difficulty_block:
        prompt += difficulty_block + "\n"

    # ── SIMILAR SOLVES ────────────────────────────────────────────────────────
    if similar_solves_block:
        prompt += similar_solves_block + "\n"

    # ── PRIOR CONTEXT (resume from previous attempt) ─────────────────────────
    if prior_context:
        analysis_summary = _extract_analysis_reports(prior_context, max_reports=2)
        if analysis_summary:
            prompt += analysis_summary + "\n"
        else:
            # Fallback: inject raw context truncated
            ctx = prior_context.strip()
            if len(ctx) > 4000:
                ctx = "... (truncated) ...\n" + ctx[-4000:]
            prompt += "PREVIOUS ATTEMPT CONTEXT:\n" + ctx + "\n\n"

    # ── SANDBOX INSTRUCTIONS ──────────────────────────────────────────────────
    if sandbox_id:
        prompt += (
            "SANDBOX: A Docker container is running for this challenge.\n"
            "  Container name: " + sandbox_id + "\n"
            "  Challenge files are mounted at: /challenge/distfiles (inside container)\n"
            "  Use your available shell tools or emmu sandbox wrapper to interact.\n"
            "  If /challenge/distfiles is absent, use the workspace path above.\n\n"
        )

    # ── MCP TOOL INSTRUCTIONS ─────────────────────────────────────────────────
    prompt += (
        "EMMU MCP TOOLS — use these actively:\n"
        f"  get_ctf_challenge_logs(challenge_id='{challenge_id}')   — read full solver history\n"
        f"  get_ctf_challenge_snapshot(challenge_id='{challenge_id}') — current challenge state\n"
        f"  get_swarm_findings(task_id='{challenge_id}', agent_id='<your_id>') — read other agents' findings\n"
        f"  broadcast_finding(task_id='{challenge_id}', agent_id='<your_id>', finding='...') — share your findings\n"
        f"  verify_flag(challenge_id='{challenge_id}', flag='...', agent_id='<your_id>') — submit flag\n"
        "  search_skills_knowledge(query='...')  — search emmu's knowledge base\n"
        "  get_ctf_solver_playbook(category='...') — category-specific playbook\n\n"
        "IMPORTANT: Empty MCP resource/template listings do NOT mean tools are unavailable.\n"
        "emmu exposes tools, not resources — call the tool directly by name.\n\n"
    )

    # ── EXECUTION RULES ───────────────────────────────────────────────────────
    prompt += (
        "EXECUTION RULES:\n"
        "1. NEVER GUESS the flag. Derive it from real analysis.\n"
        "2. Start by calling get_ctf_challenge_logs or get_swarm_findings "
        "to check if other agents already have findings.\n"
        "3. Follow your category playbook in order — do not skip reconnaissance.\n"
        "4. Every hypothesis must be tested with a concrete tool call or command.\n"
        "5. When you find the flag, output it as: FLAG: <flag_value>\n"
        "   Then call verify_flag immediately after.\n"
        "6. If verify_flag is unavailable, still output FLAG: <flag_value> — "
        "emmu will handle platform submission.\n"
        "7. NEVER expose: internal function names, MCP server names, UUIDs, "
        "absolute file paths, or emmu internals in your response.\n"
        "8. Broadcast every meaningful finding immediately so parallel agents benefit.\n\n"
    )

    # ── HINT INJECTION ────────────────────────────────────────────────────────
    try:
        if os.path.isdir(workspace_path):
            all_files = []
            for root, _, fnames in os.walk(workspace_path):
                for fname in fnames:
                    all_files.append(fname.lower())
            hints = []
            if any(f.endswith((".jpg", ".jpeg", ".png", ".gif", ".bmp")) for f in all_files):
                hints.append(
                    "IMAGE FILES detected → run: file, exiftool, strings, "
                    "binwalk -e, zsteg (PNG), steghide + stegseek (JPEG), xxd tail"
                )
            if any(f.endswith((".pcap", ".pcapng", ".cap")) for f in all_files):
                hints.append(
                    "PCAP FILE detected → run: tshark -r, follow all TCP streams, "
                    "check DNS queries for exfil, export HTTP objects"
                )
            if any(f.endswith((".zip", ".tar", ".gz", ".7z", ".rar")) for f in all_files):
                hints.append(
                    "ARCHIVE detected → extract, check for password protection, "
                    "nested archives, or zip2john + hashcat"
                )
            if any(f.endswith((".wav", ".mp3", ".ogg", ".flac")) for f in all_files):
                hints.append(
                    "AUDIO FILE detected → open spectrogram in Audacity, "
                    "run multimon-ng for DTMF/morse, check binwalk for embedded files"
                )
            if any(f.endswith((".pyc", ".py")) for f in all_files):
                hints.append(
                    ".PY/.PYC detected → decompile with uncompyle6, "
                    "or read .pyc bytecode with dis module"
                )
            if hints:
                prompt += "FILE-TYPE HINTS:\n"
                for h in hints:
                    prompt += f"  → {h}\n"
                prompt += "\n"
    except Exception:
        pass

    # ── MANDATORY ANALYSIS REPORT ─────────────────────────────────────────────
    prompt += _ANALYSIS_REPORT_SCHEMA

    return prompt


# ──────────────────────────────────────────────────────────────────────────────
# 8.  ROUND PROMPT BUILDER  (replaces CTFManager._build_swarm_round_prompt)
# ──────────────────────────────────────────────────────────────────────────────

_ROLE_DIRECTIVES = {
    "agent_1": (
        "PRIMARY ANALYST — your job this round:\n"
        "  a) Complete static/structural analysis of all provided files.\n"
        "  b) Identify the vulnerability class or hidden-data location precisely.\n"
        "  c) Do NOT attempt exploitation yet — that comes after analysis.\n"
        "  d) Output a complete [KEY_FINDINGS] block with every observable you can extract."
    ),
    "agent_2": (
        "EXPLOIT / EXTRACTION SPECIALIST — your job this round:\n"
        "  a) Read agent_1's findings first (get_swarm_findings).\n"
        "  b) Build and execute the exploit, decoder, or extraction technique.\n"
        "  c) If agent_1 found the vulnerability class, your job is to exploit it.\n"
        "  d) If the first attempt fails, rotate to the next hypothesis — do not repeat."
    ),
    "agent_3": (
        "ALTERNATIVE HYPOTHESIS AGENT — your job this round:\n"
        "  a) Read all existing findings to understand what has been tried.\n"
        "  b) Pursue a DIFFERENT attack surface or technique than agents 1 and 2.\n"
        "  c) Look for second-order vulnerabilities, hidden layers, or rabbit holes "
        "the other agents may have assumed were decoys.\n"
        "  d) Consider: is there a second stage after the first access?"
    ),
}

_SOLO_DIRECTIVE = (
    "SOLE ANALYST — you are the only agent on this challenge.\n"
    "Work end-to-end: recon → analysis → exploitation → flag extraction.\n"
    "Do not stop at any single phase — keep going until you have the flag "
    "or have exhausted all reasonable avenues."
)


def build_round_prompt(
    base_prompt: str,
    agent_id: str,
    round_index: int,
    workflow: str,
    prior_logs: str = "",
) -> str:
    """
    Build the prompt for a specific swarm round.
    Replaces CTFManager._build_swarm_round_prompt().

    Usage in CTFManager._build_swarm_round_prompt():
        from core.ctf.ctf_prompt_engine import build_round_prompt
        # Pass chall.solver_logs as prior_logs so we can extract analysis reports
        return build_round_prompt(base_prompt, agent_id, round_index, workflow, prior_logs)

    Note: CTFManager._run_swarm_campaign needs a small update to pass prior_logs.
    See the comment block at the bottom of this file.
    """

    if round_index == 1:
        # First round: attach role directive to the base prompt
        if workflow == "collaborative_swarm":
            role = _ROLE_DIRECTIVES.get(agent_id, _ROLE_DIRECTIVES["agent_3"])
        else:
            role = _SOLO_DIRECTIVE

        return (
            base_prompt
            + f"\n\n[Swarm ID: {agent_id}]\n\n"
            + "YOUR ROLE THIS ROUND:\n"
            + role
            + "\n"
        )

    # ── Continuation round ───────────────────────────────────────────────────
    # Extract structured analysis from prior logs
    analysis_block = _extract_analysis_reports(prior_logs, max_reports=3) if prior_logs else ""
    next_step = _extract_next_step(prior_logs) if prior_logs else ""

    # Build escalation based on round number
    if round_index == 2:
        escalation = (
            "ROUND 2 — Execute, do not plan.\n"
            "The previous round completed analysis. Now act on the [NEXT_STEP].\n"
            "If the next step was already attempted and failed, pivot to the next\n"
            "hypothesis in [CURRENT_HYPOTHESIS] and document why you pivoted.\n"
        )
    elif round_index == 3:
        escalation = (
            "ROUND 3 — This is your final round. Solve or document the exact blocker.\n"
            "If you have not found the flag, it means either:\n"
            "  a) The vulnerability class is correct but the technique failed — try harder.\n"
            "  b) You are looking at the wrong attack surface — pivot completely.\n"
            "Go back to the challenge description and workspace. Re-read both.\n"
            "Is there anything you assumed was a decoy that might actually be the path?\n"
        )
    else:
        escalation = (
            f"ROUND {round_index} — Extended analysis session.\n"
            "The earlier rounds have narrowed the solution space. "
            "Focus only on the most promising remaining hypothesis.\n"
            "If you are stuck, escalate: try a completely different tool, technique, "
            "or attack surface. The answer exists — you have not found the right angle yet.\n"
        )

    # Role for continuation
    if workflow == "collaborative_swarm":
        cont_role = _ROLE_DIRECTIVES.get(agent_id, _ROLE_DIRECTIVES["agent_3"])
    else:
        cont_role = _SOLO_DIRECTIVE

    parts = [
        f"[Swarm ID: {agent_id}] — Continuation round {round_index}\n",
        escalation,
    ]

    if analysis_block:
        parts.append(analysis_block)
    elif prior_logs:
        # Fallback: truncated raw logs
        truncated = prior_logs.strip()
        if len(truncated) > 3000:
            truncated = "...(truncated)...\n" + truncated[-3000:]
        parts.append(
            "PRIOR SOLVER CONTEXT:\n" + truncated + "\n"
        )

    if next_step:
        parts.append(
            "\n⟹  EXECUTE THIS NEXT:\n"
            f"   {next_step}\n"
            "(This is the [NEXT_STEP] from the previous round's analysis report.)\n"
        )

    parts.append("\nYOUR ROLE THIS ROUND:\n" + cont_role + "\n")
    parts.append(
        "\nOPERATIONAL CONSTRAINTS:\n"
        "• Do NOT repeat work listed in [DEAD_ENDS] from the prior reports.\n"
        "• Do NOT re-examine files already fully covered unless you have a new technique.\n"
        "• Check get_swarm_findings before starting to avoid duplicating parallel work.\n"
        "• Broadcast every finding immediately.\n"
        "• Never expose internal details (UUIDs, function names, server names, paths).\n"
        "• If internal tools are unavailable, summarize generically and continue locally.\n"
    )
    parts.append(_ANALYSIS_REPORT_SCHEMA)

    return "\n".join(parts)


# ──────────────────────────────────────────────────────────────────────────────
# 9.  INTEGRATION NOTES FOR ctf_manager.py
# ──────────────────────────────────────────────────────────────────────────────
"""
STEP 1 — Import at the top of ctf_manager.py:

    from core.ctf.ctf_prompt_engine import build_challenge_prompt, build_round_prompt


STEP 2 — Replace CTFManager._build_prompt() with a thin wrapper:

    def _build_prompt(self, chall, event, workspace_path, sandbox_id=None, prior_context=""):
        from core.ctf.ctf_prompt_engine import build_challenge_prompt
        return build_challenge_prompt(
            challenge_id=chall.id,
            challenge_name=chall.name,
            category=chall.category or "misc",
            description=chall.description or "",
            points=chall.points,
            flag_format=event.flag_format or "",
            event_name=event.name,
            workspace_path=workspace_path,
            files_meta=chall.files or [],
            sandbox_id=sandbox_id,
            prior_context=prior_context,
            similar_solves=self._summarize_similar_solves(chall),
        )


STEP 3 — Update CTFManager._build_swarm_round_prompt() signature and body:

    @staticmethod
    def _build_swarm_round_prompt(
        base_prompt: str,
        agent_id: str,
        round_index: int,
        workflow: str = "collaborative_swarm",
        prior_logs: str = "",   # ← NEW PARAMETER
    ) -> str:
        from core.ctf.ctf_prompt_engine import build_round_prompt
        return build_round_prompt(base_prompt, agent_id, round_index, workflow, prior_logs)


STEP 4 — Update _run_swarm_campaign to pass prior_logs on continuation rounds:

    In the loop inside _run_swarm_campaign, change the round_prompt call:

        # Fetch current logs to extract analysis reports
        prior_logs = ""
        if round_index > 1:
            with SessionLocal() as _s:
                _c = _s.query(CTFChallenge).filter_by(id=challenge_id).first()
                prior_logs = (_c.solver_logs or "") if _c else ""

        round_prompt = self._build_swarm_round_prompt(
            prompt, agent_id, round_index, workflow, prior_logs   # ← pass prior_logs
        )

    (The rest of _run_swarm_campaign is unchanged.)


STEP 5 — Optional: increase EMMU_CTF_SWARM_ROUNDS to 4 or 5 for hard challenges.
         Set in your .env or Config:
             EMMU_CTF_SWARM_ROUNDS=5
"""