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


def _rewrite_connection_info(conn: str) -> str:
    """Rewrite host-local endpoints for containerized challenge solvers."""
    if not conn:
        return conn
    rewritten = re.sub(r"\blocalhost\b", "host.docker.internal", conn, flags=re.IGNORECASE)
    rewritten = re.sub(r"\b127\.0\.0\.1\b", "host.docker.internal", rewritten)
    return rewritten

# ──────────────────────────────────────────────────────────────────────────────
# 1.  DEEP CATEGORY PLAYBOOKS
#     Each entry is a structured reasoning guide, not a checklist.
#     Agents read the METHODOLOGY section first, then pull from TOOLS and
#     COMMON-PITFALLS as needed.
# ──────────────────────────────────────────────────────────────────────────────

_CATEGORY_PLAYBOOKS: dict[str, str] = {
"web": "CATEGORY: Web. Recon (spider, JS, headers). Test (SQLi, XSS, SSRF). Auth (JWT). TOOLS: ffuf, sqlmap, burpsuite.",
"pwn": "CATEGORY: Pwn. Static (file, checksec, ghidra). Exploit (bof, ROP, fmt). Mitigations. TOOLS: pwntools, gdb, ROPgadget.",
"rev": "CATEGORY: Rev. Triage (strings, ltrace). Static (ghidra). Dynamic (gdb). TOOLS: ghidra, gdb.",
"crypto": "CATEGORY: Crypto. Identify algo. Look for weak params (small e, oracle, padding). TOOLS: sage, pycryptodome.",
"forensics": "CATEGORY: Forensics. Triage (binwalk, exiftool). Stego (zsteg, steghide). PCAP. TOOLS: binwalk, wireshark.",
"misc": "CATEGORY: Misc/OSINT/Jails. Basic triage. Filter bypass for jails. Metadata search. TOOLS: z3, nc."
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
[FILES] Examined files & findings.
[CMD] Commands run & output.
[FINDINGS] Concrete technical observations.
[DEAD_ENDS] Failed approaches.
[HYPOTHESIS] Best theory.
[BLOCKERS] Obstacles.
[NEXT] Promising next action.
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

    lines = ["PRIOR ANALYSIS:"]
    for i, report in enumerate(recent, 1):
        trunc = report[:800] if len(report) > 800 else report
        lines.append(f"-- Round {i} --{trunc}")
    lines.append("Execute the [NEXT] step from above. Skip [DEAD_ENDS].")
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

def _build_workspace_snapshot(
    files_meta: list,
    workspace_path: str,
    connection_info: str = "",
    hints: Optional[list] = None,
) -> str:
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

    challenge_root = workspace_path
    distfiles_path = os.path.join(challenge_root, "distfiles")
    scratch_path = os.path.join(challenge_root, "workspace")
    root_files = []
    distfiles_files = []
    scratch_files = []
    bad_downloads = []
    if os.path.isdir(challenge_root):
        try:
            for name in sorted(os.listdir(challenge_root)):
                abs_path = os.path.join(challenge_root, name)
                if os.path.isfile(abs_path):
                    root_files.append(name)
        except OSError:
            root_files = []

        if os.path.isdir(distfiles_path):
            for root, _, filenames in os.walk(distfiles_path):
                for name in filenames:
                    rel = os.path.relpath(os.path.join(root, name), distfiles_path).replace("\\", "/")
                    distfiles_files.append(rel)
                    if len(distfiles_files) >= 12:
                        break
                if len(distfiles_files) >= 12:
                    break

        if os.path.isdir(scratch_path):
            for root, _, filenames in os.walk(scratch_path):
                for name in filenames:
                    rel = os.path.relpath(os.path.join(root, name), scratch_path).replace("\\", "/")
                    scratch_files.append(rel)
                    if len(scratch_files) >= 10:
                        break
                if len(scratch_files) >= 10:
                    break

        # Check for bad downloads (HTML error pages saved as files)
        for rel in distfiles_files[:8]:
            abs_path = os.path.join(distfiles_path, rel)
            try:
                with open(abs_path, "rb") as fh:
                    header = fh.read(256).decode("utf-8", errors="ignore").lower()
                if any(tok in header for tok in ("<!doctype", "<html", "403 forbidden", "404 not found")):
                    bad_downloads.append(rel)
            except OSError:
                pass

        if root_files:
            lines.append(f"Challenge root helper files: {', '.join(root_files[:8])}")
        if distfiles_files:
            lines.append(f"distfiles/ ({len(distfiles_files)} sampled): {', '.join(distfiles_files[:10])}")
        else:
            lines.append("distfiles/: empty")
        if scratch_files:
            lines.append(
                "workspace/ scratch files: "
                + ", ".join(scratch_files[:8])
                + " (generated notes/scripts, not original challenge artifacts)"
            )

        if bad_downloads:
            lines.append(
                f"WARNING — possible bad downloads (HTML/error pages): "
                f"{', '.join(bad_downloads)} — re-download with curl -L"
            )
        if not files_meta and not distfiles_files:
            lines.append(
                "No downloadable attachments were recorded for this challenge. "
                "Treat the description, visible hints, and remote connection details as the primary attack surface."
            )
        if connection_info:
            lines.append("A live service/instance is described for this challenge. Prioritize it over unrelated local file hunting.")
        elif hints:
            lines.append("If files are absent, mine the description and hints instead of roaming outside this challenge directory.")
    else:
        lines.append("Local workspace: directory does not exist yet")
        if not files_meta:
            lines.append(
                "No downloadable attachments were recorded for this challenge. "
                "Treat the description, visible hints, and remote connection details as the primary attack surface."
            )

    lines.append(
        "SCOPE GUARD: stay inside this challenge directory only. "
        "Do not inspect sibling challenge folders under the event root."
    )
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
    connection_info: str = "",
    hints: Optional[list] = None,
    tags: Optional[list] = None,
    solves: Optional[int] = None,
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

    raw_conn_info = (connection_info or "").strip()
    conn_info = _rewrite_connection_info(raw_conn_info)
    workspace_snapshot = _build_workspace_snapshot(files_meta, workspace_path, connection_info=raw_conn_info, hints=hints)
    similar_solves_block = _format_similar_solves(similar_solves)
    difficulty_block = _difficulty_modifier(points)
    normalized_tags = [str(tag).strip() for tag in (tags or []) if str(tag).strip()]
    visible_hints = []
    for hint in (hints or []):
        if isinstance(hint, dict):
            content = str(hint.get("content") or "").strip()
            if content:
                visible_hints.append(content)
        elif str(hint).strip():
            visible_hints.append(str(hint).strip())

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
    if solves is not None:
        prompt += f"Solves:      {solves}\n"
    if normalized_tags:
        prompt += f"Tags:        {', '.join(normalized_tags[:6])}\n"
    prompt += f"Flag format: {flag_format if flag_format else 'unknown (likely CTF{{...}} or flag{{...}})'}\n"
    prompt += f"Workspace:   {workspace_path}\n"
    prompt += "─" * 60 + "\n"
    prompt += "DESCRIPTION:\n"
    prompt += (description.strip() if description else "No description provided.") + "\n"
    prompt += "─" * 60 + "\n\n"

    if conn_info:
        prompt += "SERVICE CONNECTION:\n"
        prompt += conn_info + "\n"
        if conn_info != raw_conn_info:
            prompt += (
                "NOTE: host-local endpoints were rewritten for Docker access. "
                "Use host.docker.internal from inside the sandbox.\n"
            )
        if re.match(r"^https?://", conn_info):
            prompt += (
                "FIRST ACTION: connect to this web service immediately. "
                "Treat the service as the primary attack surface before digging into side paths.\n"
            )
        elif conn_info.startswith("nc "):
            prompt += (
                "FIRST ACTION: connect to this TCP service immediately. "
                "Use a single script or heredoc so the session stays stateful.\n"
            )
        else:
            prompt += (
                "FIRST ACTION: use the connection details above before spending time on speculative local analysis.\n"
            )
        prompt += "\n"

    # ── WORKSPACE ─────────────────────────────────────────────────────────────
    prompt += "WORKSPACE SNAPSHOT:\n"
    prompt += workspace_snapshot + "\n\n"

    prompt += (
        "CHALLENGE SCOPE GUARD:\n"
        f"- Challenge root: {workspace_path}\n"
        f"- Original artifacts belong under: {os.path.join(workspace_path, 'distfiles')}\n"
        f"- Generated notes/scripts belong under: {os.path.join(workspace_path, 'workspace')}\n"
        "- Do not inspect sibling challenge folders under the event directory.\n"
        "- If there are no attachments, that is not a blocker: the real surface is in the description, hints, or remote service.\n\n"
    )

    if visible_hints:
        prompt += "VISIBLE HINTS:\n"
        for hint in visible_hints[:5]:
            prompt += f"- {hint}\n"
        prompt += "\n"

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
        f"  run_ctf_solver_command(challenge_id='{challenge_id}', command='python3 workspace/exploit.py REMOTE=1') — run your generated solver script on the host side\n"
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
        "5. When repeated steps, decoding, brute-force, stateful interaction, or exploit orchestration are needed, write a script immediately.\n"
        "6. Prefer fast one-off solvers in Python3, Bash, or the most suitable language over manual repetition.\n"
        "7. After you write or patch exploit.py / solve.py, run it with run_ctf_solver_command instead of stopping at a manual instruction.\n"
        "8. If the solver command fails or prints no flag, review the output, patch the script, and run it again.\n"
        "9. If a missing dependency is blocking the best path, install the package or library you need inside the environment and continue.\n"
        "10. Use FLAG: <flag_value> only for a real, high-confidence candidate that you are ready to verify.\n"
        "11. If you only have a theory, write CANDIDATE: <flag_value> instead and keep investigating.\n"
        "12. Never echo placeholder examples such as CTF{flag}, flag{test}, or <flag_value> in a FLAG line.\n"
        "13. Call verify_flag immediately after you output a real FLAG line.\n"
        "14. If verify_flag is unavailable, still output FLAG: <flag_value> only when you are confident "
        "the value was derived from actual evidence.\n"
        "15. Broadcast only material breakthroughs. Do not spam routine progress or repeated dead ends.\n"
        "16. NEVER expose: internal function names, MCP server names, UUIDs, "
        "absolute file paths, or emmu internals in your response.\n"
        "17. If the same command, script idea, or technique failed already, pivot instead of repeating it unchanged.\n\n"
    )

    prompt += (
        "MANDATORY RESPONSE CONTRACT:\n"
        "- Do not produce any FLAG line unless the value is intended for verification.\n"
        "- If a candidate was already rejected, do not resubmit cosmetic variants.\n"
        "- Keep the final answer concise and execution-focused.\n\n"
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
        "• Broadcast only high-signal findings that change another agent's plan.\n"
        "• If the next step needs repetition, parsing, brute-force, or stateful interaction, write a small solver script now.\n"
        "• If a missing tool or library blocks the best path, install it and continue instead of stopping.\n"
        "• Never expose internal details (UUIDs, function names, server names, paths).\n"
        "• If internal tools are unavailable, summarize generically and continue locally.\n"
        "• Do not emit FLAG unless you are ready for verification.\n"
        "• If your previous round repeated the same result, pivot attack surface or tool class now.\n"
    )
    parts.append(_ANALYSIS_REPORT_SCHEMA)

    return "\n".join(parts)
