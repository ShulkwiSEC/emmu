import logging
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
        # 1. Gemini CLI (Master)
        gemini = GeminiCLIBridge()
        self.register_bridge(gemini)
        
        # 2. Codex (Disabled by default)
        codex = CodexBridge()
        self.register_bridge(codex)
        
        # 3. Claude Code (Disabled by default)
        claude = ClaudeCodeBridge()
        self.register_bridge(claude)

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

    @property
    def master_bridge(self) -> Optional[BaseBridge]:
        """The primary bridge (usually gemini-cli)."""
        return self.get_bridge("gemini-cli")

# Global instance
BRIDGE_MANAGER = BridgeManager()
