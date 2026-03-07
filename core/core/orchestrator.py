import logging
import asyncio
from typing import Tuple, Optional, List, Dict

from cai.sdk.agents import Runner
from cai.sdk.agents.items import ItemHelpers

from core.core.manager import EMMU_MANAGER
from core.core.router import SpecialistRouter

logger = logging.getLogger("emmu-orchestrator")


async def run_prompt_with_fallback(prompt: str, original_text: str) -> Tuple[bool, str, Optional[str]]:
    """
    Runs a prompt through the agent orchestrator, handling routing and fallback (Sequential).
    """
    # Determine specialist routing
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

    return False, "⚠️ No agents responded.", None


async def run_swarm(tasks: Dict[str, str]) -> Dict[str, str]:
    """
    Runs multiple different tasks in PARALLEL using the best available specialists.
    Input: {"task_id": "prompt", ...}
    Output: {"task_id": "result", ...}
    """
    logger.info(f"🚀 Launching AI Swarm for {len(tasks)} parallel tasks...")
    
    async def _execute_single(tid, p):
        success, result, provider = await run_prompt_with_fallback(p, p)
        return tid, result if success else f"Error: {result}"

    # Dispatch all tasks concurrently
    jobs = [asyncio.create_task(_execute_single(tid, p)) for tid, p in tasks.items()]
    results = await asyncio.gather(*jobs)
    
    return {tid: res for tid, res in results}

