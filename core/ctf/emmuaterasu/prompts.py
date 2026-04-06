ROLE_LIBRARY = {
    "challenge_analyst": "Map the challenge, the likely attack surface, the artifact types, and the most promising first path.",
    "artifact_analyst": "Inspect files, formats, metadata, byte structure, embedded content, and decoding opportunities.",
    "environment_analyst": "Focus on service endpoints, networking, runtime setup, localhost rewrites, and sandbox constraints.",
    "code_analyst": "Reverse engineer scripts, source, binaries, and logic flows. Call out exact weak points.",
    "investigator": "Drive a distinct investigative path that is different from prior turns. Pursue the most concrete lead.",
    "exploit_worker": "Execute the most credible exploit or extraction path and push toward a flag candidate.",
    "reviewer": "Critique prior findings, reject weak assumptions, and identify transcription mistakes or missing validation.",
    "manager": "Synthesize the strongest evidence, eliminate bad candidates, and produce the best final candidate queue.",
}


def build_role_prompt(
    base_prompt: str,
    phase: str,
    role: str,
    shared_findings: str,
    recent_turns: str,
    pivot_warning: str = "",
) -> str:
    objective = ROLE_LIBRARY.get(role, "Pursue a unique technical path and produce concrete progress.")
    pivot_block = (
        "\n[PIVOT WARNING]\n"
        "Your prior output repeated. Do not reuse the same commands or hypothesis. Switch attack surface, tool class, or verification path.\n"
        if pivot_warning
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
        "[RECENT TEAM OUTPUT]\n"
        f"{recent_turns}\n\n"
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
    review_roles = ["reviewer"] if worker_count == 1 else ["reviewer", "manager"]
    return [
        ("triage", triage_roles),
        ("investigation", exploitation_roles),
        ("review", review_roles[:worker_count]),
    ]
