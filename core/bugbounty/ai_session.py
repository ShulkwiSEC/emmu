from __future__ import annotations

import copy
import json
import os
import re
import time
from typing import Any, Dict, Iterable, List


def default_target_ai_session(target_id: str = "", target_type: str = "web") -> Dict[str, Any]:
    return {
        "session_id": f"target:{target_type}:{target_id or 'unknown'}",
        "target_type": str(target_type or "web"),
        "status": "idle",
        "workflow_mode": "standard",
        "last_provider": "",
        "last_error": "",
        "last_reply": "",
        "last_operator_message": "",
        "last_started_at": 0.0,
        "last_completed_at": 0.0,
        "run_count": 0,
        "queued_messages": 0,
        "messages": [],
    }


def normalize_target_ai_session(
    raw: Any,
    *,
    target_id: str = "",
    target_type: str = "web",
    max_messages: int = 200,
) -> Dict[str, Any]:
    base = default_target_ai_session(target_id=target_id, target_type=target_type)
    if isinstance(raw, dict):
        base.update(copy.deepcopy(raw))
    base["session_id"] = str(base.get("session_id") or f"target:{target_type}:{target_id or 'unknown'}").strip()
    base["target_type"] = str(base.get("target_type") or target_type or "web").strip() or "web"
    base["status"] = str(base.get("status") or "idle").strip().lower() or "idle"
    base["workflow_mode"] = str(base.get("workflow_mode") or "standard").strip() or "standard"
    base["last_provider"] = str(base.get("last_provider") or "").strip()
    base["last_error"] = str(base.get("last_error") or "").strip()
    base["last_reply"] = str(base.get("last_reply") or "")
    base["last_operator_message"] = str(base.get("last_operator_message") or "")
    try:
        base["last_started_at"] = float(base.get("last_started_at") or 0.0)
    except Exception:
        base["last_started_at"] = 0.0
    try:
        base["last_completed_at"] = float(base.get("last_completed_at") or 0.0)
    except Exception:
        base["last_completed_at"] = 0.0
    try:
        base["run_count"] = max(0, int(base.get("run_count") or 0))
    except Exception:
        base["run_count"] = 0
    try:
        base["queued_messages"] = max(0, int(base.get("queued_messages") or 0))
    except Exception:
        base["queued_messages"] = 0

    messages = []
    for item in base.get("messages") or []:
        if not isinstance(item, dict):
            continue
        text = str(item.get("text") or "").strip()
        if not text:
            continue
        try:
            timestamp = float(item.get("timestamp") or 0.0)
        except Exception:
            timestamp = 0.0
        messages.append(
            {
                "id": str(item.get("id") or f"msg-{int(timestamp * 1000) if timestamp else len(messages) + 1}").strip(),
                "role": str(item.get("role") or "assistant").strip().lower() or "assistant",
                "text": text,
                "provider": str(item.get("provider") or "").strip(),
                "kind": str(item.get("kind") or "chat").strip().lower() or "chat",
                "timestamp": timestamp,
            }
        )
    if max_messages > 0:
        messages = messages[-max_messages:]
    base["messages"] = messages
    return base


def append_workspace_chat_entry(
    workspace_root: str,
    *,
    role: str,
    text: str,
    provider: str = "",
) -> None:
    clean_text = str(text or "").strip()
    if not clean_text:
        return
    ai_dir = os.path.join(workspace_root, "ai")
    os.makedirs(ai_dir, exist_ok=True)
    path = os.path.join(ai_dir, "chat_history.md")
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    speaker = "Operator" if str(role).strip().lower() == "user" else "Agent"
    provider_line = f" via {provider}" if provider else ""
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"## {speaker}{provider_line} [{stamp}]\n\n{clean_text}\n\n")


def persist_session_snapshot(workspace_root: str, session_data: Dict[str, Any]) -> None:
    ai_dir = os.path.join(workspace_root, "ai")
    os.makedirs(ai_dir, exist_ok=True)
    path = os.path.join(ai_dir, "session.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(session_data, handle, indent=2, ensure_ascii=False)


def _trim_text(value: Any, limit: int = 1200) -> str:
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def _markdown_to_excerpt(value: Any, limit: int = 320) -> str:
    text = str(value or "")
    text = re.sub(r"`{1,3}.*?`{1,3}", " ", text, flags=re.DOTALL)
    text = re.sub(r"[*_>#\-\[\]\(\)!]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return _trim_text(text, limit=limit)


def _read_text_if_exists(path: str, limit: int = 1800) -> str:
    if not os.path.isfile(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return _trim_text(handle.read(), limit=limit)
    except Exception:
        return ""


def _workspace_memory_sections(workspace_root: str) -> List[str]:
    sections: List[str] = []
    for rel_path in (
        os.path.join("notes", "operator_notes.md"),
        os.path.join("notes", "session_notes.md"),
        os.path.join("Research", "session.txt"),
        os.path.join("reports", "ai_summary.md"),
        os.path.join("ai", "chat_history.md"),
    ):
        content = _read_text_if_exists(os.path.join(workspace_root, rel_path))
        if content:
            sections.append(f"[{rel_path}]\n{content}")
    return sections[:5]


def _render_named_items(title: str, values: Iterable[str], limit: int = 12) -> str:
    clean = [str(v or "").strip() for v in values if str(v or "").strip()]
    if not clean:
        return f"- {title}: none"
    preview = clean[:limit]
    suffix = ""
    if len(clean) > limit:
        suffix = f" (+{len(clean) - limit} more)"
    return f"- {title}: " + ", ".join(preview) + suffix


def _summarize_web_target(target: Dict[str, Any]) -> str:
    findings = target.get("findings") or []
    finding_lines = []
    for finding in findings[:10]:
        sev = str(finding.get("severity") or "info").upper()
        name = str(finding.get("name") or "Unnamed finding").strip()
        desc = _markdown_to_excerpt(finding.get("description") or finding.get("evidence") or "", limit=180)
        finding_lines.append(f"  - [{sev}] {name}: {desc or 'No description'}")
    if not finding_lines:
        finding_lines.append("  - none recorded")

    return "\n".join(
        [
            f"- Confirmed findings: {len(findings)}",
            *finding_lines,
            _render_named_items("Subdomains", [item.get('domain') if isinstance(item, dict) else item for item in (target.get('subdomains') or [])]),
            _render_named_items("Endpoints", target.get("endpoints") or []),
            _render_named_items("Parameters", target.get("parameters") or []),
            _render_named_items("Technologies", target.get("technologies") or []),
        ]
    )


def _summarize_mobile_target(target: Dict[str, Any]) -> str:
    findings = target.get("mobile_vulnerabilities_flat") or []
    infos = target.get("mobile_ai_informations") or []
    finding_lines = []
    for finding in findings[:10]:
        sev = str(finding.get("severity") or "info").upper()
        title = str(finding.get("title") or finding.get("value") or "Unnamed finding").strip()
        desc = _markdown_to_excerpt(finding.get("markdown") or finding.get("description") or "", limit=180)
        finding_lines.append(f"  - [{sev}] {title}: {desc or 'No details'}")
    if not finding_lines:
        finding_lines.append("  - none recorded")

    info_lines = []
    for item in infos[:8]:
        title = str(item.get("title") or "Untitled note").strip()
        status = str(item.get("status") or "DRAFT").upper()
        summary = _markdown_to_excerpt(item.get("summary") or item.get("markdown") or "", limit=160)
        info_lines.append(f"  - [{status}] {title}: {summary or 'No details'}")
    if not info_lines:
        info_lines.append("  - none recorded")

    return "\n".join(
        [
            f"- Confirmed mobile findings: {len(findings)}",
            *finding_lines,
            f"- AI notes / exploit drafts: {len(infos)}",
            *info_lines,
        ]
    )


def render_target_memory_summary(target: Dict[str, Any]) -> str:
    target_type = str(target.get("target_type") or "web").strip().lower()
    if target_type == "mobile":
        return _summarize_mobile_target(target)
    return _summarize_web_target(target)


def render_recent_chat(messages: List[Dict[str, Any]], limit: int = 10) -> str:
    lines: List[str] = []
    for item in (messages or [])[-limit:]:
        role = str(item.get("role") or "assistant").strip().lower()
        label = "Operator" if role == "user" else ("System" if role == "system" else "Agent")
        provider = str(item.get("provider") or "").strip()
        suffix = f" via {provider}" if provider and label == "Agent" else ""
        text = _trim_text(item.get("text") or "", limit=700)
        if text:
            lines.append(f"{label}{suffix}: {text}")
    return "\n".join(lines) if lines else "No prior chat."


def build_target_ai_prompt(
    *,
    base_prompt: str,
    target: Dict[str, Any],
    session_data: Dict[str, Any],
    workspace_root: str,
    operator_message: str = "",
    reason: str = "continue",
) -> str:
    target_name = (
        target.get("domain")
        or target.get("package_name")
        or target.get("id")
        or "target"
    )
    workspace_sections = _workspace_memory_sections(workspace_root)
    workspace_block = "\n\n".join(workspace_sections) if workspace_sections else "No saved workspace notes yet."
    current_message = str(operator_message or "").strip()
    if current_message:
        current_task = (
            "Respond to the operator message directly, preserve all prior context, then continue the assessment from the current state.\n"
            f"Operator message: {current_message}"
        )
    elif str(reason).strip().lower() == "initial":
        current_task = (
            "This is the initial autonomous workflow run. Review the saved context first, then continue the assessment without restarting from scratch."
        )
    else:
        current_task = "Continue the assessment from the current saved state without discarding prior findings, notes, or operator guidance."

    return (
        f"{base_prompt}\n\n"
        "### Persistent Session Continuity\n"
        "You are resuming an existing EMMU bug bounty workflow.\n"
        "Do not restart from zero unless the operator explicitly requests a full reset.\n"
        "Preserve previous findings, notes, authenticated-session details, exploit ideas, and unresolved threads.\n\n"
        f"- Target: {target_name}\n"
        f"- Target ID: {target.get('id')}\n"
        f"- Target Type: {target.get('target_type')}\n"
        f"- Current Status: {target.get('status')}\n"
        f"- Current Phase: {target.get('current_phase') or 'unknown'}\n"
        f"- Session ID: {session_data.get('session_id')}\n"
        f"- Previous Turns: {len(session_data.get('messages') or [])}\n"
        f"- Previous Workflow Runs: {session_data.get('run_count') or 0}\n\n"
        "### Saved Target Memory\n"
        f"{render_target_memory_summary(target)}\n\n"
        "### Workspace Memory\n"
        f"{workspace_block}\n\n"
        "### Recent Session Chat\n"
        f"{render_recent_chat(session_data.get('messages') or [], limit=12)}\n\n"
        "### Current Task\n"
        f"{current_task}\n"
    )
