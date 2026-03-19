import logging
import asyncio
import os
from typing import Tuple, Optional, List, Dict

from cai.sdk.agents import Runner
from cai.sdk.agents.items import ItemHelpers

from core.core.manager import EMMU_MANAGER
from core.core.router import SpecialistRouter
from core.core.gemini_bridge import GeminiBridge

logger = logging.getLogger("emmu-orchestrator")


async def run_prompt_with_fallback(prompt: str, original_text: str) -> Tuple[bool, str, Optional[str]]:
    """
    Runs a prompt through the agent orchestrator, using Gemini Bridge as primary and existing agents as fallback.
    """
    # Determine specialist routing
    specialist_key = SpecialistRouter.find_best_specialist_key(original_text)
    
    # 1. Primary: Gemini CLI Bridge (if enabled)
    if os.getenv("GEMINI_BRIDGE_ENABLED", "true").lower() == "true":
        logger.info(f"🧠 Routing to Gemini Bridge (Specialist: {specialist_key or 'None'})")
        try:
            success, result = await GeminiBridge.run(prompt, specialist_key)
            if success and result:
                return True, result, f"Gemini-{specialist_key or 'EMMU'}"
            else:
                logger.warning(f"⚠️ Gemini Bridge returned failure or empty: {result}")
        except Exception as e:
            logger.error(f"❌ Gemini Bridge Exception in Orchestrator: {e}")
    else:
        logger.info("⏭️ Gemini Bridge is disabled. Skipping to fallback agents.")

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
    Runs multiple different tasks in PARALLEL using Gemini Bridge.
    """
    logger.info(f"🚀 Launching Gemini Swarm for {len(tasks)} parallel tasks...")
    return await GeminiBridge.run_swarm(tasks)

