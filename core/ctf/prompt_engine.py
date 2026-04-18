from __future__ import annotations

import os
import re
from typing import Optional


SYSTEM_PROMPT = """CTF CHALLENGE SOLVER
You solve the assigned challenge end to end and only stop after a real blocker or a verification-ready flag.

WORKSPACE RULES
- Stay inside the current challenge directory.
- Read EMMU_SCOPE.txt first. It is the main brief for the challenge.
- distfiles/ holds original challenge files from the platform.
- workspace/ is for generated notes, scripts, and exploits.
- workspace/EMMU_SCOPE.txt is a mirror of the same brief for tools launched from workspace/.
- If the platform has no attachments, use EMMU_SCOPE.txt, the description, hints, and connection info as the real surface.
- Do not inspect sibling challenge folders.
- If a remote instance exists, a local solve is only proof of concept. Move the solver or exploit to the remote target before calling the task done.

EMMU MCP TOOLS
- get_ctf_challenge_logs(challenge_id=...) to read prior solver history.
- get_ctf_challenge_snapshot(challenge_id=...) to inspect current state.
- get_swarm_findings(task_id=..., agent_id=...) to read other agents' findings.
- broadcast_finding(task_id=..., agent_id=..., finding=...) for high-signal findings only.
- run_ctf_solver_command(challenge_id=..., command='python3 workspace/solve.py REMOTE=1') to run your script on the host side.
- verify_flag(challenge_id=..., flag=..., agent_id=...) to submit a real candidate.
- search_skills_knowledge(query=...) and get_ctf_solver_playbook(category=...) when useful.

EXECUTION RULES
- Never guess the flag.
- Start by checking prior logs or swarm findings.
- Test every hypothesis with commands, code, or tool output.
- If work is repetitive, stateful, or interactive, write a script immediately.
- After writing exploit.py or solve.py, run it with run_ctf_solver_command and iterate.
- If a dependency is missing, install the package or library and continue.
- Use FLAG: only for a high-confidence candidate you are ready to verify.
- Use CANDIDATE: for plausible but unverified values.
- If a candidate was already rejected, do not resubmit cosmetic variants.
- Do not expose internal UUIDs, absolute paths, MCP server names, or emmu internals in the final response.

MANDATORY RESPONSE CONTRACT
[KEY_FINDINGS]
[FINDINGS]
[HYPOTHESIS]
[NEXT]
Optional:
CANDIDATE: <flag>
FLAG: <flag>
"""


ANALYSIS_SCHEMA = (
    "[KEY_FINDINGS]\n"
    "[FINDINGS]\n"
    "[HYPOTHESIS]\n"
    "[NEXT]\n"
)


CATEGORY_PLAYBOOKS = {
    "web": "PLAYBOOK: Start with the live service, routes, auth, headers, JS, and input handling.",
    "pwn": "PLAYBOOK: Triage the binary first, then memory corruption, mitigations, and exploit path.",
    "rev": "PLAYBOOK: Read the program logic first, then validate with light dynamic analysis.",
    "crypto": "PLAYBOOK: Identify the primitive, parameters, oracle behavior, and bad assumptions.",
    "forensics": "PLAYBOOK: Triage files and metadata first, then extract embedded or hidden content.",
    "misc": "PLAYBOOK: Keep the scope tight and test the most concrete interaction path first.",
}


ROLE_OBJECTIVES = {
    "challenge_analyst": "Map the challenge and identify the best first path.",
    "artifact_analyst": "Inspect files, formats, metadata, and embedded content.",
    "environment_analyst": "Focus on services, networking, runtime setup, and localhost rewrites.",
    "code_analyst": "Reverse engineer source, scripts, or binaries and call out exact weak points.",
    "investigator": "Pursue a different concrete path than prior turns.",
    "exploit_worker": "Push the best exploit or extraction path toward a flag candidate.",
    "critic": "Attack weak assumptions, fake blockers, and missing verification.",
    "reviewer": "Review the evidence and catch mistakes, bad pivots, or missed validation.",
    "manager": "Synthesize the best evidence and keep only the strongest candidate path.",
}


ROUND_ROLES = {
    "agent_1": "PRIMARY ANALYST - complete structured analysis first and surface exact weak points.",
    "agent_2": "EXPLOIT / EXTRACTION SPECIALIST - turn the best lead into a working exploit or solver.",
    "agent_3": "ALTERNATIVE HYPOTHESIS AGENT - pursue a different attack surface or technique.",
}


SOLO_ROLE = (
    "SOLE ANALYST - work end to end: recon, analysis, exploitation, verification."
)


def _rewrite_connection_info(conn: str) -> str:
    if not conn:
        return conn
    rewritten = re.sub(r"\blocalhost\b", "host.docker.internal", conn, flags=re.IGNORECASE)
    rewritten = re.sub(r"\b127\.0\.0\.1\b", "host.docker.internal", rewritten)
    return rewritten


def _scope_manifest_paths(workspace_path: str) -> tuple[str, str]:
    return (
        os.path.join(workspace_path, "EMMU_SCOPE.txt"),
        os.path.join(workspace_path, "workspace", "EMMU_SCOPE.txt"),
    )


def _normalize_hints(hints: Optional[list]) -> list[str]:
    visible_hints: list[str] = []
    for hint in hints or []:
        if isinstance(hint, dict):
            content = str(hint.get("content") or "").strip()
        else:
            content = str(hint or "").strip()
        if content:
            visible_hints.append(content)
    return visible_hints


def _playbook_for_category(category: str) -> str:
    key = (category or "misc").strip().lower()
    if any(token in key for token in ("web", "http", "api", "sql", "xss", "ssrf")):
        return CATEGORY_PLAYBOOKS["web"]
    if any(token in key for token in ("pwn", "binary", "heap", "stack", "rop", "exploit")):
        return CATEGORY_PLAYBOOKS["pwn"]
    if any(token in key for token in ("rev", "reverse", "re", "crackme", "keygen")):
        return CATEGORY_PLAYBOOKS["rev"]
    if any(token in key for token in ("crypto", "cipher", "encrypt", "hash", "rsa", "aes")):
        return CATEGORY_PLAYBOOKS["crypto"]
    if any(token in key for token in ("forensic", "steg", "pcap", "image", "audio", "memory", "disk")):
        return CATEGORY_PLAYBOOKS["forensics"]
    return CATEGORY_PLAYBOOKS["misc"]


def _trim_block(text: str, limit: int = 3000) -> str:
    cleaned = (text or "").strip()
    if len(cleaned) <= limit:
        return cleaned
    return "... (truncated) ...\n" + cleaned[-limit:]


def _build_workspace_snapshot(
    files_meta: list,
    workspace_path: str,
    connection_info: str = "",
    hints: Optional[list] = None,
) -> str:
    lines = []
    declared = [
        f.get("name") or os.path.basename(f.get("local_path") or "")
        for f in files_meta or []
    ]
    declared = [name for name in declared if name]
    if declared:
        lines.append(f"Platform attachments: {', '.join(declared[:8])}")
    else:
        lines.append("Platform attachments: none")

    scope_path, mirrored_scope_path = _scope_manifest_paths(workspace_path)
    if os.path.isfile(scope_path) or os.path.isfile(mirrored_scope_path):
        lines.append("Scope brief: EMMU_SCOPE.txt available")
    else:
        lines.append("Scope brief: expected EMMU_SCOPE.txt was not found yet")

    distfiles_path = os.path.join(workspace_path, "distfiles")
    workspace_files_path = os.path.join(workspace_path, "workspace")
    distfiles_sample: list[str] = []
    workspace_sample: list[str] = []
    for root, _, filenames in os.walk(distfiles_path) if os.path.isdir(distfiles_path) else []:
        for name in filenames:
            rel = os.path.relpath(os.path.join(root, name), distfiles_path).replace("\\", "/")
            distfiles_sample.append(rel)
            if len(distfiles_sample) >= 8:
                break
        if len(distfiles_sample) >= 8:
            break
    for root, _, filenames in os.walk(workspace_files_path) if os.path.isdir(workspace_files_path) else []:
        for name in filenames:
            rel = os.path.relpath(os.path.join(root, name), workspace_files_path).replace("\\", "/")
            workspace_sample.append(rel)
            if len(workspace_sample) >= 6:
                break
        if len(workspace_sample) >= 6:
            break

    lines.append(
        "distfiles/: " + (", ".join(distfiles_sample) if distfiles_sample else "empty")
    )
    if workspace_sample:
        lines.append("workspace/: " + ", ".join(workspace_sample))
    if not files_meta and not distfiles_sample:
        lines.append(
            "No downloadable attachments were recorded for this challenge. "
            "Treat EMMU_SCOPE.txt, the description, hints, and remote service as the primary attack surface."
        )
    if connection_info:
        lines.append(
            "Remote instance detected. If you solve locally first, port the solver to the remote target."
        )
    elif hints:
        lines.append("Hints exist. Use them before wandering outside the challenge scope.")
    lines.append("Scope guard: stay inside this challenge directory only.")
    return "\n".join(lines)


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
    visible_hints = _normalize_hints(hints)
    raw_conn_info = str(connection_info or "").strip()
    conn_info = _rewrite_connection_info(raw_conn_info)
    scope_path, mirrored_scope_path = _scope_manifest_paths(workspace_path)
    parts = [SYSTEM_PROMPT]
    parts.append(
        "\n".join(
            [
                "CHALLENGE",
                f"Event: {event_name}",
                f"Name: {challenge_name}",
                f"Category: {category}",
                f"Points: {points if points is not None else 'unknown'}",
                f"Solves: {solves if solves is not None else 'unknown'}",
                "Tags: " + (", ".join(str(tag).strip() for tag in (tags or []) if str(tag).strip()) or "none"),
                f"Flag format: {flag_format or 'unknown'}",
                f"Workspace: {workspace_path}",
                f"Scope file: {scope_path}",
                f"Mirrored scope file: {mirrored_scope_path}",
                "Description:",
                description.strip() if description else "No description provided.",
            ]
        )
    )
    if conn_info:
        service_lines = ["SERVICE CONNECTION", conn_info]
        if conn_info != raw_conn_info:
            service_lines.append("Use host.docker.internal from inside Docker.")
        parts.append("\n".join(service_lines))
    if visible_hints:
        parts.append("VISIBLE HINTS\n" + "\n".join(f"- {hint}" for hint in visible_hints[:8]))
    parts.append("WORKSPACE SNAPSHOT\n" + _build_workspace_snapshot(files_meta, workspace_path, raw_conn_info, hints))
    parts.append(
        "\n".join(
            [
                "CHALLENGE SCOPE GUARD",
                f"- Challenge root: {workspace_path}",
                f"- Original artifacts belong under: {os.path.join(workspace_path, 'distfiles')}",
                f"- Generated notes/scripts belong under: {os.path.join(workspace_path, 'workspace')}",
                "- Read EMMU_SCOPE.txt before claiming missing context.",
                "- Do not inspect sibling challenge folders under the event directory.",
                "- If there are no attachments, the real surface is in EMMU_SCOPE.txt, the description, hints, or remote service.",
                "- If the challenge has a remote instance and you solve locally first, move the solver to the remote target.",
            ]
        )
    )
    parts.append(_playbook_for_category(category))
    if similar_solves and "No recent solved" not in similar_solves:
        parts.append("SIMILAR SOLVES\n" + similar_solves.strip())
    if prior_context:
        parts.append("PRIOR CONTEXT\n" + _trim_block(prior_context, 3500))
    if sandbox_id:
        parts.append(
            "\n".join(
                [
                    "SANDBOX",
                    f"Container: {sandbox_id}",
                    "Challenge files are mounted at /challenge/distfiles inside the container.",
                    "Use the workspace path if the mount is absent.",
                ]
            )
        )
    parts.append(ANALYSIS_SCHEMA)
    return "\n\n".join(part for part in parts if part)


def build_round_prompt(
    base_prompt: str,
    agent_id: str,
    round_index: int,
    workflow: str,
    prior_logs: str = "",
) -> str:
    role = ROUND_ROLES.get(agent_id, ROUND_ROLES["agent_3"]) if workflow == "collaborative_swarm" else SOLO_ROLE
    if round_index == 1:
        return (
            f"{base_prompt}\n\n"
            "[SWARM ROUND]\n"
            f"Round: {round_index}\n"
            f"Agent: {agent_id}\n"
            f"Role: {role}\n"
        )

    parts = [
        f"[SWARM ROUND]\nContinuation round {round_index}",
        f"Agent: {agent_id}",
        f"Role: {role}",
        "PRIOR SOLVER CONTEXT",
        _trim_block(prior_logs, 3000) or "No prior solver context.",
        "OPERATIONAL CONSTRAINTS\n"
        "- Check get_swarm_findings before repeating work.\n"
        "- Re-read EMMU_SCOPE.txt if context, hints, or connection details are unclear.\n"
        "- write a small solver script now if the next step is repetitive or stateful.\n"
        "- If a dependency is missing, install it and continue.\n"
        "- If local exploitation worked and a remote instance exists, switch the solver to the remote target before finalizing.",
        ANALYSIS_SCHEMA,
    ]
    return "\n\n".join(parts)


def build_role_prompt(
    base_prompt: str,
    phase: str,
    role: str,
    shared_findings: str,
    recent_turns: str,
    critic_guidance: str = "",
    pivot_warning: str = "",
) -> str:
    parts = [
        base_prompt,
        "[EMMUATERASU ROLE]",
        f"Phase: {phase}",
        f"Role: {role}",
        f"Objective: {ROLE_OBJECTIVES.get(role, 'Make concrete progress.')}",
    ]
    if pivot_warning:
        parts.append("[PIVOT WARNING]\nSwitch attack surface, tool class, or verification path.")
    if critic_guidance.strip():
        parts.append("[CRITIC GUIDANCE]\n" + critic_guidance.strip())
    parts.extend(
        [
            "[SHARED FINDINGS]\n" + (shared_findings.strip() or "No shared findings yet."),
            "[RECENT TEAM OUTPUT]\n" + (recent_turns.strip() or "No recent team output yet."),
            "[ANTI-STALL RULES]\n"
            "Do not stop at excuses like `I don't have browser`, `I need a different tool`, or `I need one more thing`.\n"
            "If something is blocked, name the exact failing command or runtime error and continue with the best available path.",
            "[AUTOMATION EXPECTATION]\n"
            "Write scripts early. Prefer Python3, Bash, or the best fit for repeated inspection, decoding, brute force, protocol interaction, or exploit orchestration.\n"
            "When you write or patch solve.py or exploit.py, run it with run_ctf_solver_command and iterate.\n"
            "If a dependency is missing, install the package or library and continue.",
            ANALYSIS_SCHEMA,
        ]
    )
    return "\n\n".join(parts)


def build_critic_prompt(
    base_prompt: str,
    phase: str,
    shared_findings: str,
    phase_turns: str,
    recent_turns: str,
    prior_critic_guidance: str = "",
    pivot_warning: str = "",
) -> str:
    parts = [
        base_prompt,
        "[EMMUATERASU CRITIC]",
        f"Focus phase: {phase}",
        "Find weak evidence, repeated dead ends, fake blockers, and missing verification.",
    ]
    if pivot_warning:
        parts.append("[PIVOT WARNING]\nFind a different failure mode or blind spot.")
    if prior_critic_guidance.strip():
        parts.append("[PRIOR CRITIC GUIDANCE]\n" + prior_critic_guidance.strip())
    parts.extend(
        [
            "[SHARED FINDINGS]\n" + (shared_findings.strip() or "No shared findings yet."),
            "[PHASE TRANSCRIPT]\n" + (phase_turns.strip() or "No phase transcript yet."),
            "[RECENT TEAM OUTPUT]\n" + (recent_turns.strip() or "No recent team output yet."),
            "Critic rules:\n"
            "- Call out excuse patterns such as `I don't have browser` when there is no concrete runtime failure.\n"
            "- Push the team toward writing scripts and verifying locally.\n"
            "- If they wrote a solver but did not run it with run_ctf_solver_command, call that unfinished work.\n"
            "- If they need a dependency, say exactly what dependency should be created next.",
            ANALYSIS_SCHEMA,
        ]
    )
    return "\n\n".join(parts)


def build_manager_prompt(
    base_prompt: str,
    shared_findings: str,
    recent_turns: str,
) -> str:
    return "\n\n".join(
        [
            base_prompt,
            "[EMMUATERASU FINAL REVIEW]",
            "Keep only the strongest evidence and the best candidate path.",
            "[TEAM FINDINGS]\n" + (shared_findings.strip() or "No shared findings yet."),
            "[TEAM TRANSCRIPT]\n" + (recent_turns.strip() or "No recent team output yet."),
            "Return at most two candidate lines total. Use FLAG for the strongest candidate and CANDIDATE for one backup only.",
            ANALYSIS_SCHEMA,
        ]
    )


def phase_plan(worker_count: int) -> list[tuple[str, list[str]]]:
    worker_count = max(1, worker_count)
    triage_roles = ["challenge_analyst", "artifact_analyst", "environment_analyst"][:worker_count]
    investigation_roles = ["investigator", "code_analyst", "exploit_worker"][:worker_count]
    review_roles = ["reviewer"][:worker_count]
    return [
        ("triage", triage_roles),
        ("investigation", investigation_roles),
        ("review", review_roles),
    ]
