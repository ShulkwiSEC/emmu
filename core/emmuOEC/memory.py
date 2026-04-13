from __future__ import annotations

from typing import Any, Dict, Iterable, List


def _clean_text(value: Any, limit: int = 280) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def compress_messages(messages: Iterable[Dict[str, Any]], *, keep: int = 10) -> List[str]:
    trimmed = list(messages)[-max(1, keep) :]
    lines: List[str] = []
    for item in trimmed:
        role = str(item.get("role") or "agent").upper()
        text = _clean_text(item.get("text") or item.get("content") or "", 260)
        if text:
            lines.append(f"{role}: {text}")
    return lines


def compress_memory_items(items: Iterable[Dict[str, Any]], *, keep: int = 14) -> List[str]:
    trimmed = list(items)[: max(1, keep)]
    lines: List[str] = []
    for item in trimmed:
        memory_type = str(item.get("memory_type") or "fact")
        title = _clean_text(item.get("title") or memory_type, 120)
        content = _clean_text(item.get("content") or "", 220)
        tags = ", ".join(str(tag) for tag in (item.get("tags") or [])[:4])
        suffix = f" tags={tags}" if tags else ""
        lines.append(f"[{memory_type}] {title}: {content}{suffix}")
    return lines


def compress_tasks(tasks: Iterable[Dict[str, Any]], *, keep: int = 10) -> List[str]:
    trimmed = list(tasks)[: max(1, keep)]
    lines: List[str] = []
    for task in trimmed:
        status = str(task.get("status") or "pending")
        title = _clean_text(task.get("title") or task.get("id") or "task", 120)
        details = _clean_text(task.get("details") or "", 180)
        lines.append(f"[{status}] {title}: {details}")
    return lines


def build_phase_snapshot(
    *,
    phase: str,
    triage: Dict[str, Any] | None = None,
    memory_items: Iterable[Dict[str, Any]] | None = None,
    tasks: Iterable[Dict[str, Any]] | None = None,
    messages: Iterable[Dict[str, Any]] | None = None,
    findings: Iterable[Dict[str, Any]] | None = None,
) -> str:
    triage = dict(triage or {})
    findings = list(findings or [])

    lines: List[str] = [f"Phase: {phase or 'unknown'}"]

    triage_bits = []
    for key in ("manifests", "dependencies", "secrets", "services", "imports", "binary_iocs"):
        value = triage.get(key) or []
        if value:
            triage_bits.append(f"{key}={len(value)}")
    if triage_bits:
        lines.append("Triage: " + ", ".join(triage_bits))

    if findings:
        sample = []
        for item in findings[:5]:
            sample.append(
                f"{str(item.get('severity') or 'info').upper()}:{_clean_text(item.get('title') or 'finding', 90)}"
            )
        lines.append("Findings: " + "; ".join(sample))

    memory_lines = compress_memory_items(memory_items or [], keep=8)
    if memory_lines:
        lines.append("Memory:")
        lines.extend(memory_lines)

    task_lines = compress_tasks(tasks or [], keep=6)
    if task_lines:
        lines.append("Tasks:")
        lines.extend(task_lines)

    message_lines = compress_messages(messages or [], keep=6)
    if message_lines:
        lines.append("Recent chat:")
        lines.extend(message_lines)

    return "\n".join(lines).strip()
