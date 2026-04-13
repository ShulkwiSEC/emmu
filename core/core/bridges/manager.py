import asyncio
import logging
import os
from typing import Dict, Optional, List
from core.core.bridges.base import BaseBridge
from core.core.bridges.gemini import GeminiCLIBridge
from core.core.bridges.codex import CodexBridge
from core.core.bridges.claude import ClaudeCodeBridge

logger = logging.getLogger("emmu-bridge-manager")

class BridgeManager:
    """
    Central registry and coordinator for all agent-to-agent bridges.
    Enables scalable addition of new external agent clients.
    """
    
    def __init__(self):
        self._bridges: Dict[str, BaseBridge] = {}
        self._load_bridges()

    def _load_bridges(self):
        """Initialize all supported bridges."""
        self._bridges = {}
        # 1. Gemini CLI (Master)
        gemini = GeminiCLIBridge()
        self.register_bridge(gemini)
        
        # 2. Codex (Disabled by default)
        codex = CodexBridge()
        self.register_bridge(codex)
        
        # 3. Claude Code (Disabled by default)
        claude = ClaudeCodeBridge()
        self.register_bridge(claude)

    def reload_bridges(self):
        """Recreate bridge instances so new config/env values take effect immediately."""
        self._load_bridges()

    def register_bridge(self, bridge: BaseBridge):
        """Add a new bridge to the registry."""
        self._bridges[bridge.bridge_id] = bridge
        logger.info(f"Registered bridge: {bridge.name} ({bridge.bridge_id})")

    def get_bridge(self, bridge_id: str) -> Optional[BaseBridge]:
        """Retrieve a bridge by its ID."""
        return self._bridges.get(bridge_id)

    def get_enabled_bridges(self) -> List[BaseBridge]:
        """Return all bridges that are enabled in the environment."""
        return [b for b in self._bridges.values() if b.is_enabled]

    def get_preferred_bridges(self) -> List[BaseBridge]:
        """Return enabled bridges ordered by EMMU_MASTER_BRIDGE when set."""
        enabled = self.get_enabled_bridges()
        if not enabled:
            return []

        preferred_id = os.getenv("EMMU_MASTER_BRIDGE", "").strip().lower()
        if not preferred_id:
            return enabled

        preferred = None
        others = []
        for bridge in enabled:
            if bridge.bridge_id == preferred_id:
                preferred = bridge
            else:
                others.append(bridge)

        return [preferred] + others if preferred else enabled

    def get_preferred_bridges_for_ids(self, allowed_ids: Optional[List[str]] = None) -> List[BaseBridge]:
        """Return enabled bridges filtered by bridge/name allowlist while preserving preference order."""
        preferred = self.get_preferred_bridges()
        if allowed_ids is None:
            return preferred

        selected = {str(item).strip() for item in allowed_ids if str(item).strip()}
        if not selected:
            return []

        return [
            bridge
            for bridge in preferred
            if bridge.bridge_id in selected or bridge.name in selected
        ]

    @property
    def master_bridge(self) -> Optional[BaseBridge]:
        """The primary enabled bridge."""
        preferred = self.get_preferred_bridges()
        return preferred[0] if preferred else None

    async def run_swarm_with_bridges(
        self,
        tasks: Dict[str, str],
        bridges: List[BaseBridge],
    ) -> Dict[str, str]:
        """Distribute swarm tasks across a specific bridge set."""
        if not bridges:
            return {task_id: "Error: No enabled bridges." for task_id in tasks}

        async def _run_one(index: int, task_id: str, prompt: str):
            bridge = bridges[index % len(bridges)]
            success, result = await bridge.run(
                prompt,
                session_id=f"swarm_{bridge.bridge_id}_{task_id}",
            )
            if success:
                return task_id, f"[bridge:{bridge.bridge_id}]\n{result}"
            return task_id, f"[bridge:{bridge.bridge_id}]\nError: {result}"

        jobs = [
            asyncio.create_task(_run_one(index, task_id, prompt))
            for index, (task_id, prompt) in enumerate(tasks.items())
        ]
        results = await asyncio.gather(*jobs)
        return {task_id: result for task_id, result in results}

    async def run_swarm(self, tasks: Dict[str, str]) -> Dict[str, str]:
        """Distribute swarm tasks across the enabled bridges."""
        return await self.run_swarm_with_bridges(tasks, self.get_preferred_bridges())

# Global instance
BRIDGE_MANAGER = BridgeManager()
