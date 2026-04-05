import asyncio
import json
import logging
import os
import re
from typing import Tuple, Optional, List, Dict

from cai.sdk.agents import Runner
from cai.sdk.agents.items import ItemHelpers

from core.core.manager import EMMU_MANAGER
from core.core.router import SpecialistRouter
from core.core.bridges.manager import BRIDGE_MANAGER
from core.core.prompt_utils import compress_task_prompt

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


async def run_prompt_with_fallback(prompt: str, original_text: str, allowed_agent_ids: Optional[List[str]] = None) -> Tuple[bool, str, Optional[str]]:
    """
    Runs a prompt through the agent orchestrator, using the new BridgeManager
    to communicate with external agents (Gemini, Codex, Claude) with fallback.
    """
    # Determine specialist routing
    specialist_key = SpecialistRouter.find_best_specialist_key(original_text)
    
    # Compute allowed set early for consistent filtering
    allowed_set = None
    if allowed_agent_ids:
        allowed_set = {str(a).strip() for a in allowed_agent_ids if str(a).strip()}

    # 1. Primary: Use the master bridge from BRIDGE_MANAGER
    bridge = BRIDGE_MANAGER.master_bridge
    if bridge and bridge.is_enabled:
        if allowed_set and bridge.bridge_id not in allowed_set and bridge.name not in allowed_set:
            logger.info(f"Master bridge '{bridge.bridge_id}' not allowed by event selection; skipping master bridge.")
        else:
            logger.info(f"🧠 Routing to {bridge.name} (Specialist: {specialist_key or 'None'})")
        try:
            sent_prompt = compress_task_prompt(prompt)
            if sent_prompt != prompt:
                logger.info("Prompt compressed before sending to bridge to preserve critical structure.")
            success, result = await bridge.run(sent_prompt, specialist_key)
            if success and result:
                normalized = normalize_agent_reply(result)
                return True, normalized or result, f"{bridge.bridge_id.title()}-{specialist_key or 'EMMU'}"
            else:
                logger.warning(f"⚠️ {bridge.name} returned failure or empty: {result}")
        except Exception as e:
            logger.error(f"❌ {bridge.name} Exception in Orchestrator: {e}")
    else:
        logger.info("⏭️ Master bridge is disabled or unavailable. Skipping to fallback agents.")

    # 2. Fallback: Original Agent Orchestrator
    logger.warning("🔄 FALLBACK: Activating original specialist agents...")
    
    specialist = await SpecialistRouter.route_query(original_text, EMMU_MANAGER.mcp_servers)
    # Build execution list: include specialist only if allowed, then the allowed internal agents.
    agents_pool = EMMU_MANAGER.agents
    if allowed_agent_ids:
        allowed_set = {str(a).strip() for a in allowed_agent_ids if str(a).strip()}
        # Filter internal agents by their id attribute if present, else by name
        filtered = [a for a in agents_pool if (getattr(a, "id", None) in allowed_set) or (getattr(a, "name", None) in allowed_set) or (a.name in allowed_set) or (getattr(a, "bridge_id", None) in allowed_set)]
        agents_pool = filtered

    logger.info(f"Orchestrator allowed_set={allowed_set} available_agents={[getattr(a,'name',None) for a in EMMU_MANAGER.agents]} filtered_agents={[getattr(a,'name',None) for a in agents_pool]}")

    # Enforce a maximum number of fallback agents to avoid cascading load
    try:
        max_fallback = int(os.getenv("EMMU_MAX_FALLBACK_AGENTS", "3"))
    except Exception:
        max_fallback = 3

    # Only prepend the specialist if it exists and is allowed (or no explicit allowed set provided)
    include_specialist = False
    if specialist:
        if not allowed_set:
            include_specialist = True
        else:
            spec_id = getattr(specialist, "id", None)
            spec_name = getattr(specialist, "name", None)
            if (spec_id and str(spec_id) in allowed_set) or (spec_name and str(spec_name) in allowed_set) or (specialist.name and specialist.name in allowed_set):
                include_specialist = True

    # Build the final execution list and truncate if necessary
    execution_list = ([specialist] + agents_pool) if include_specialist and specialist else agents_pool
    if max_fallback and len(execution_list) > max_fallback:
        logger.warning(f"Orchestrator truncating execution_list from {len(execution_list)} to {max_fallback} due to EMMU_MAX_FALLBACK_AGENTS={max_fallback}")
        execution_list = execution_list[:max_fallback]

    for agent in execution_list:
        if not agent:
            continue
        logger.info(f"Orchestrator executing agent: id={getattr(agent,'id',None)} name={getattr(agent,'name',None)} bridge_id={getattr(agent,'bridge_id',None)}")
        try:
            # Compress prompt for agent-run if it would otherwise be large
            try:
                sent_prompt = compress_task_prompt(prompt)
                if sent_prompt != prompt:
                    logger.info("Prompt compressed before sending to agent to reduce token usage.")
            except Exception:
                sent_prompt = prompt

            result = await Runner.run(agent, sent_prompt)
            if result and hasattr(result, "final_output") and result.final_output:
                raw_output = str(result.final_output)
                normalized = normalize_agent_reply(raw_output)
                return True, normalized or raw_output, agent.name
        except Exception as e:
            logger.error(f"❌ {getattr(agent,'name',str(agent))} failed: {e}")
            continue

    return False, "⚠️ All agents failed to respond.", None


async def run_swarm(tasks: Dict[str, str]) -> Dict[str, str]:
    """
    Runs multiple different tasks in PARALLEL using the Master Bridge.
    """
    bridge = BRIDGE_MANAGER.master_bridge
    if bridge and bridge.is_enabled:
        logger.info(f"🚀 Launching swarm for {len(tasks)} parallel tasks through {bridge.name}...")
        return await bridge.run_swarm(tasks)
    return {tid: "Bridge disabled" for tid in tasks}

