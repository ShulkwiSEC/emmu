import logging
import asyncio
import os
from typing import Tuple, Optional, List, Dict

from cai.sdk.agents import Runner
from cai.sdk.agents.items import ItemHelpers

from core.core.manager import EMMU_MANAGER
from core.core.router import SpecialistRouter
from core.core.bridges.manager import BRIDGE_MANAGER

logger = logging.getLogger("emmu-orchestrator")


async def run_prompt_with_fallback(prompt: str, original_text: str) -> Tuple[bool, str, Optional[str]]:
    """
    Runs a prompt through the agent orchestrator, using the new BridgeManager
    to communicate with external agents (Gemini, Codex, Claude) with fallback.
    """
    # Determine specialist routing
    specialist_key = SpecialistRouter.find_best_specialist_key(original_text)
    
    # 1. Primary: Use the master bridge from BRIDGE_MANAGER
    bridge = BRIDGE_MANAGER.master_bridge
    if bridge and bridge.is_enabled:
        logger.info(f"🧠 Routing to {bridge.name} (Specialist: {specialist_key or 'None'})")
        try:
            success, result = await bridge.run(prompt, specialist_key)
            if success and result:
                return True, result, f"{bridge.bridge_id.title()}-{specialist_key or 'EMMU'}"
            else:
                logger.warning(f"⚠️ {bridge.name} returned failure or empty: {result}")
        except Exception as e:
            logger.error(f"❌ {bridge.name} Exception in Orchestrator: {e}")
    else:
        logger.info("⏭️ Master bridge is disabled or unavailable. Skipping to fallback agents.")

    # 2. Fallback: Original Agent Orchestrator
    logger.warning("🔄 FALLBACK: Activating original specialist agents...")
    
    specialist = await SpecialistRouter.route_query(original_text, EMMU_MANAGER.mcp_servers)
    execution_list = (
        [specialist] + EMMU_MANAGER.agents if specialist else EMMU_MANAGER.agents
    )

    for agent in execution_list:
        if not agent: continue
        try:
            result = await Runner.run(agent, prompt)
            if result and hasattr(result, "final_output") and result.final_output:
                return True, str(result.final_output), agent.name
        except Exception as e:
            logger.error(f"❌ {agent.name} failed: {e}")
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

