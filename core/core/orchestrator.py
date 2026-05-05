import asyncio
import json
import logging
import os
import re
from typing import Dict, List, Optional, Tuple

# Defer importing heavy CAI SDK modules to runtime to avoid circular import issues

from core.core.bridges.manager import BRIDGE_MANAGER
from core.core.manager import EMMU_MANAGER
from core.core.prompt_utils import compress_task_prompt
from core.core.router import SpecialistRouter

logger = logging.getLogger("emmu-orchestrator")

_PSEUDO_TOOL_PATTERN = re.compile(
    r"<(?P<tool>[a-zA-Z_][\w-]*)>\s*(?P<body>\{.*?\})\s*</(?P=tool)>",
    flags=re.DOTALL,
)


def _strip_inline_think_blocks(text: str) -> str:
    return re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL).strip()


def _extract_text_like_value(payload) -> str:
    if payload is None:
        return ""
    if isinstance(payload, str):
        return payload.strip()
    if isinstance(payload, list):
        parts = [_extract_text_like_value(item) for item in payload]
        return "\n".join(part for part in parts if part).strip()
    if not isinstance(payload, dict):
        return str(payload).strip()

    for key in ("message", "content", "text", "result", "reply", "output"):
        value = _extract_text_like_value(payload.get(key))
        if value:
            return value
    return ""


def normalize_agent_reply(raw_output) -> str:
    text = _strip_inline_think_blocks(str(raw_output or ""))
    if not text:
        return ""

    matches = list(_PSEUDO_TOOL_PATTERN.finditer(text))
    if matches:
        normalized_chunks: List[str] = []
        for match in matches:
            tool_name = match.group("tool").strip().lower()
            body = match.group("body").strip()
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                continue

            extracted = _extract_text_like_value(payload)
            if tool_name == "notify_user" and extracted:
                normalized_chunks.append(extracted)
                continue

            if extracted:
                normalized_chunks.append(extracted)

        if normalized_chunks:
            return "\n".join(chunk for chunk in normalized_chunks if chunk).strip()

    return text


async def run_prompt_with_fallback(
    prompt: str,
    original_text: str,
    allowed_agent_ids: Optional[List[str]] = None,
    allowed_bridge_ids: Optional[List[str]] = None,
    prefer_internal_agents: bool = False,
    session_id: str = "default",
    cwd: Optional[str] = None,
    on_log_chunk: Optional[callable] = None,
) -> Tuple[bool, str, Optional[str]]:
    """
    Run a prompt through selected bridges first, then selected in-process agents.
    Empty explicit allowlists are respected as hard restrictions.
    """
    specialist_key = SpecialistRouter.find_best_specialist_key(original_text)
    agent_allowlist_is_explicit = allowed_agent_ids is not None
    bridge_allowlist_is_explicit = allowed_bridge_ids is not None
    allowed_agent_set = {str(item).strip() for item in (allowed_agent_ids or []) if str(item).strip()}
    allowed_bridge_set = {str(item).strip() for item in (allowed_bridge_ids or []) if str(item).strip()}

    bridges = BRIDGE_MANAGER.get_preferred_bridges_for_ids(
        allowed_bridge_ids if bridge_allowlist_is_explicit else None
    )
    agents_permitted = (not agent_allowlist_is_explicit) or bool(allowed_agent_set)
    bridges_permitted = (not bridge_allowlist_is_explicit) or bool(allowed_bridge_set)

    if not agents_permitted and not bridges_permitted:
        return False, "No allowed agents or bridges were available for this task.", None

    async def _run_bridges() -> Optional[Tuple[bool, str, Optional[str]]]:
        if not bridges_permitted:
            return None
        if not bridges:
            if bridge_allowlist_is_explicit:
                logger.info("Bridge allowlist resolved to no usable bridges; skipping bridge execution.")
            else:
                logger.info("No enabled bridges available. Skipping bridge execution.")
            return None

        for bridge in bridges:
            logger.info("Routing to %s (Specialist: %s)", bridge.name, specialist_key or "None")
            try:
                sent_prompt = compress_task_prompt(prompt)
                if sent_prompt != prompt:
                    logger.info("Prompt compressed before sending to bridge to preserve critical structure.")
                success, result = await bridge.run(
                    sent_prompt,
                    specialist_key,
                    session_id=session_id,
                    cwd=cwd,
                    on_log_chunk=on_log_chunk,
                )
                if success and result:
                    normalized = normalize_agent_reply(result)
                    return True, normalized or result, f"{bridge.bridge_id.title()}-{specialist_key or 'EMMU'}"
                logger.warning("%s returned failure or empty: %s", bridge.name, result)
            except Exception as exc:
                logger.error("%s exception in orchestrator: %s", bridge.name, exc)
        return None

    async def _run_agents() -> Optional[Tuple[bool, str, Optional[str]]]:
        if not agents_permitted:
            return None

        logger.info("Fallback: activating in-process specialist agents.")

        specialist = await SpecialistRouter.route_query(original_text, EMMU_MANAGER.mcp_servers)
        agents_pool = list(EMMU_MANAGER.agents)
        if agent_allowlist_is_explicit:
            agents_pool = [
                agent
                for agent in agents_pool
                if (getattr(agent, "id", None) and str(getattr(agent, "id", None)) in allowed_agent_set)
                or (getattr(agent, "name", None) and str(getattr(agent, "name", None)) in allowed_agent_set)
                or (getattr(agent, "bridge_id", None) and str(getattr(agent, "bridge_id", None)) in allowed_agent_set)
                or (getattr(agent, "name", None) and agent.name in allowed_agent_set)
            ]

        logger.info(
            "Orchestrator allowed_agents=%s allowed_bridges=%s available_agents=%s filtered_agents=%s",
            sorted(allowed_agent_set),
            sorted(allowed_bridge_set),
            [getattr(agent, "name", None) for agent in EMMU_MANAGER.agents],
            [getattr(agent, "name", None) for agent in agents_pool],
        )

        try:
            max_fallback = int(os.getenv("EMMU_MAX_FALLBACK_AGENTS", "3"))
        except Exception:
            max_fallback = 3

        include_specialist = False
        if specialist:
            if not agent_allowlist_is_explicit:
                include_specialist = True
            else:
                spec_id = getattr(specialist, "id", None)
                spec_name = getattr(specialist, "name", None)
                if (
                    (spec_id and str(spec_id) in allowed_agent_set)
                    or (spec_name and str(spec_name) in allowed_agent_set)
                    or (getattr(specialist, "name", None) and specialist.name in allowed_agent_set)
                ):
                    include_specialist = True

        execution_list = ([specialist] + agents_pool) if include_specialist and specialist else agents_pool
        if max_fallback and len(execution_list) > max_fallback:
            logger.info(
                "Orchestrator truncating execution_list from %s to %s due to EMMU_MAX_FALLBACK_AGENTS=%s",
                len(execution_list),
                max_fallback,
                max_fallback,
            )
            execution_list = execution_list[:max_fallback]

        for agent in execution_list:
            if not agent:
                continue
            logger.info(
                "Orchestrator executing agent: id=%s name=%s bridge_id=%s",
                getattr(agent, "id", None),
                getattr(agent, "name", None),
                getattr(agent, "bridge_id", None),
            )
            try:
                try:
                    sent_prompt = compress_task_prompt(prompt)
                    if sent_prompt != prompt:
                        logger.info("Prompt compressed before sending to agent to reduce token usage.")
                except Exception:
                    sent_prompt = prompt

                from cai.sdk.agents import Runner

                result = await Runner.run(agent, sent_prompt)
                if result and hasattr(result, "final_output") and result.final_output:
                    raw_output = str(result.final_output)
                    normalized = normalize_agent_reply(raw_output)
                    return True, normalized or raw_output, agent.name
            except Exception as exc:
                logger.error("%s failed: %s", getattr(agent, "name", str(agent)), exc)
                continue
        return None

    execution_order = [_run_agents, _run_bridges] if prefer_internal_agents else [_run_bridges, _run_agents]
    for executor in execution_order:
        result = await executor()
        if result:
            return result

    return False, "All allowed agents and bridges failed to respond.", None


async def run_swarm(tasks: Dict[str, str]) -> Dict[str, str]:
    """
    Runs multiple different tasks in PARALLEL using the preferred enabled bridges.
    """
    bridges = BRIDGE_MANAGER.get_preferred_bridges()
    if bridges:
        logger.info("Launching swarm for %s parallel tasks through %s bridge(s)...", len(tasks), len(bridges))
        return await BRIDGE_MANAGER.run_swarm_with_bridges(tasks, bridges)
    return {task_id: "Bridge disabled" for task_id in tasks}
