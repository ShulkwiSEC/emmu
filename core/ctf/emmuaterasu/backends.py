import os
from typing import List, Optional

from core.core.bridges.manager import BRIDGE_MANAGER
from core.core.manager import EMMU_MANAGER
from core.core.orchestrator import normalize_agent_reply
from core.core.prompt_utils import compress_task_prompt
from core.ctf.emmuaterasu.models import EmmuaterasuBackend


def _selected_ids(enabled_agent_ids: Optional[List[str]]) -> List[str]:
    return [str(agent_id).strip() for agent_id in (enabled_agent_ids or []) if str(agent_id).strip()]


def resolve_enabled_backends(enabled_agent_ids: Optional[List[str]] = None) -> List[EmmuaterasuBackend]:
    selected = _selected_ids(enabled_agent_ids)
    selected_set = set(selected)
    ordered: List[EmmuaterasuBackend] = []
    seen: set[str] = set()

    def _include(candidate_id: str) -> bool:
        return not selected_set or candidate_id in selected_set

    for bridge in BRIDGE_MANAGER.get_preferred_bridges():
        candidate_id = getattr(bridge, "bridge_id", "") or getattr(bridge, "name", "")
        if not candidate_id or candidate_id in seen or not _include(candidate_id):
            continue
        seen.add(candidate_id)
        ordered.append(
            EmmuaterasuBackend(
                backend_id=candidate_id,
                display_name=getattr(bridge, "name", candidate_id),
                backend_type="bridge",
                handle=bridge,
            )
        )

    for agent in getattr(EMMU_MANAGER, "agents", []):
        candidate_id = getattr(agent, "id", None) or getattr(agent, "name", None)
        if not candidate_id or candidate_id in seen or not _include(str(candidate_id)):
            continue
        seen.add(str(candidate_id))
        ordered.append(
            EmmuaterasuBackend(
                backend_id=str(candidate_id),
                display_name=getattr(agent, "name", str(candidate_id)),
                backend_type="internal",
                handle=agent,
            )
        )

    if selected:
        index = {backend_id: position for position, backend_id in enumerate(selected)}
        ordered.sort(key=lambda item: index.get(item.backend_id, len(index)))
    return ordered


async def execute_backend(
    backend: EmmuaterasuBackend,
    prompt: str,
    session_id: str,
) -> str:
    sent_prompt = compress_task_prompt(prompt)
    if backend.backend_type == "bridge":
        success, result = await backend.handle.run(sent_prompt, session_id=session_id)
        normalized = normalize_agent_reply(result)
        if success:
            return normalized or str(result or "")
        return f"Error: {result}"

    from cai.sdk.agents import Runner
    from cai.sdk.agents.items import ItemHelpers

    result = await Runner.run(backend.handle, sent_prompt)
    raw_output = ""
    if result and getattr(result, "final_output", None):
        raw_output = str(result.final_output)
    elif result and getattr(result, "new_items", None):
        try:
            raw_output = str(ItemHelpers.text_message_outputs(result.new_items) or "")
        except Exception:
            raw_output = ""
    return normalize_agent_reply(raw_output) or raw_output or ""


def get_max_emmuaterasu_workers() -> int:
    try:
        configured = int(os.getenv("EMMU_CTF_EMMUATERASU_MAX_WORKERS", "6"))
    except (TypeError, ValueError):
        configured = 6
    return max(1, min(8, configured))
