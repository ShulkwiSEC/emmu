ROLE_LIBRARY = {
    "challenge_analyst": "Map the challenge, the likely attack surface, the artifact types, and the most promising first path.",
    "artifact_analyst": "Inspect files, formats, metadata, byte structure, embedded content, and decoding opportunities.",
    "environment_analyst": "Focus on service endpoints, networking, runtime setup, localhost rewrites, and sandbox constraints.",
    "code_analyst": "Reverse engineer scripts, source, binaries, and logic flows. Call out exact weak points.",
    "investigator": "Drive a distinct investigative path that is different from prior turns. Pursue the most concrete lead.",
    "exploit_worker": "Execute the most credible exploit or extraction path and push toward a flag candidate.",
    "critic": "Attack weak assumptions, excuses, missing tool use, and lazy stopping conditions. Force concrete next actions, sharper validation, and stronger automation.",
    "reviewer": "Critique prior findings, reject weak assumptions, and identify transcription mistakes or missing validation.",
    "manager": "Synthesize the strongest evidence, eliminate bad candidates, and produce the best final candidate queue.",
}


def build_role_prompt(
    base_prompt: str,
    phase: str,
    role: str,
    shared_findings: str,
    recent_turns: str,
    critic_guidance: str = "",
    pivot_warning: str = "",
) -> str:
    objective = ROLE_LIBRARY.get(role, "Pursue a unique technical path and produce concrete progress.")
    pivot_block = (
        "\n[PIVOT WARNING]\n"
        "Your prior output repeated. Do not reuse the same commands or hypothesis. Switch attack surface, tool class, or verification path.\n"
        if pivot_warning
        else ""
    )
    critic_block = (
        "[CRITIC GUIDANCE]\n"
        f"{critic_guidance}\n\n"
        if critic_guidance and critic_guidance.strip()
        else ""
    )
    return (
        f"{base_prompt}\n\n"
        "[EMMUATERASU]\n"
        f"Phase: {phase}\n"
        f"Role: {role}\n"
        f"Objective: {objective}\n"
        f"{pivot_block}"
        "[SHARED FINDINGS]\n"
        f"{shared_findings}\n\n"
        f"{critic_block}"
        "[RECENT TEAM OUTPUT]\n"
        f"{recent_turns}\n\n"
        "[ANTI-STALL RULES]\n"
        "Do not stop at generic excuses like `I don't have browser`, `I need a different tool`, `I solved it but the flag is wrong`, or `I need one more thing`.\n"
        "If a capability is actually blocked, name the exact failing command or runtime error and continue with the strongest available path.\n"
        "Do not ask the manager for permission to continue basic triage, decoding, enumeration, or local analysis.\n\n"
        "[AUTOMATION EXPECTATION]\n"
        "When repeated inspection, decoding, brute-force, protocol interaction, or exploit orchestration is needed, write a small script immediately.\n"
        "Prefer fast one-off solvers in Python3, Bash, or the most suitable language over manual repetition.\n"
        "When you write or patch exploit.py / solve.py, run it with `run_ctf_solver_command(...)`, inspect the output, and iterate until the exploit really works.\n"
        "If a missing dependency is blocking the best path, install the package or library you need inside the available environment and continue.\n"
        "Treat helper scripts, exploit scripts, parsers, repair utilities, and throwaway automation as the normal path to solving, not a last resort.\n\n"
        "[RESPONSE CONTRACT]\n"
        "Use tools immediately. Avoid duplication. Prefer verification over speculation.\n"
        "Return these sections exactly:\n"
        "[KEY_FINDINGS]\n"
        "[FINDINGS]\n"
        "[HYPOTHESIS]\n"
        "[NEXT]\n"
        "Use `CANDIDATE: <flag>` for plausible but unverified flags.\n"
        "Use `FLAG: <flag>` only for a high-confidence verification-ready candidate.\n"
    )


def build_critic_prompt(
    base_prompt: str,
    phase: str,
    shared_findings: str,
    phase_turns: str,
    recent_turns: str,
    prior_critic_guidance: str = "",
    pivot_warning: str = "",
) -> str:
    pivot_block = (
        "[PIVOT WARNING]\n"
        "Your last criticism repeated itself. Find a different failure mode, blind spot, or verification gap.\n\n"
        if pivot_warning
        else ""
    )
    prior_critic_block = (
        "[PRIOR CRITIC GUIDANCE]\n"
        f"{prior_critic_guidance}\n\n"
        if prior_critic_guidance and prior_critic_guidance.strip()
        else ""
    )
    return (
        f"{base_prompt}\n\n"
        "[EMMUATERASU CRITIC]\n"
        f"Focus phase: {phase}\n"
        "You are the hard-nosed critic. Review the team output aggressively.\n"
        "Your job is to punish weak evidence, lazy stopping points, repeated dead ends, and fake blockers.\n"
        "Call out excuse-patterns such as `I don't have browser`, `I need X before I can continue`, or tool complaints that are not backed by a concrete runtime failure.\n"
        "Push the team toward writing scripts, automating toil, and installing the exact dependency they need instead of hand-waving about missing capability.\n"
        "If they wrote a solver but did not run it with `run_ctf_solver_command(...)`, treat that as unfinished work.\n"
        "When you criticize, immediately replace the weak behavior with a sharper next action.\n\n"
        f"{pivot_block}"
        "[SHARED FINDINGS]\n"
        f"{shared_findings}\n\n"
        f"{prior_critic_block}"
        "[PHASE TRANSCRIPT]\n"
        f"{phase_turns}\n\n"
        "[RECENT TEAM OUTPUT]\n"
        f"{recent_turns}\n\n"
        "[RESPONSE CONTRACT]\n"
        "Return these sections exactly:\n"
        "[KEY_FINDINGS]\n"
        "[FINDINGS]\n"
        "[HYPOTHESIS]\n"
        "[NEXT]\n"
        "Do not invent flags. Do not ask vague questions. Produce concrete, technical criticism plus corrective actions.\n"
        "If the team should script or install something, say exactly what script or dependency should be created next.\n"
    )


def build_manager_prompt(
    base_prompt: str,
    shared_findings: str,
    recent_turns: str,
) -> str:
    return (
        f"{base_prompt}\n\n"
        "[EMMUATERASU FINAL REVIEW]\n"
        "You are the synthesis manager. Consolidate the team evidence, remove weak paths, and prepare the best candidate queue.\n\n"
        "[TEAM FINDINGS]\n"
        f"{shared_findings}\n\n"
        "[TEAM TRANSCRIPT]\n"
        f"{recent_turns}\n\n"
        "[RESPONSE CONTRACT]\n"
        "Return these sections exactly:\n"
        "[KEY_FINDINGS]\n"
        "[FINDINGS]\n"
        "[HYPOTHESIS]\n"
        "[NEXT]\n"
        "Output at most two candidate lines total.\n"
        "Use `FLAG: <flag>` only for the strongest candidate.\n"
        "Use `CANDIDATE: <flag>` for one backup candidate if needed.\n"
        "Do not invent flags that are not directly supported by the evidence above.\n"
    )


def phase_plan(worker_count: int) -> list[tuple[str, list[str]]]:
    worker_count = max(1, worker_count)
    triage_roles = ["challenge_analyst", "artifact_analyst", "environment_analyst"][:worker_count]
    exploitation_roles = [
        "investigator",
        "code_analyst",
        "exploit_worker",
    ][:worker_count]
    review_roles = ["reviewer"][:worker_count]
    return [
        ("triage", triage_roles),
        ("investigation", exploitation_roles),
        ("review", review_roles[:worker_count]),
    ]
