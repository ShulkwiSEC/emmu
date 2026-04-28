import abc
import asyncio
import logging
from typing import Optional, Tuple, Dict, Any, List

logger = logging.getLogger("emmu-bridge")

class BaseBridge(abc.ABC):
    """
    Abstract base class for all external agent-to-agent bridges.
    This provides a scalable interface for integrating diverse AI agents
    (Gemini, Codex, Claude Code, etc.) into the emmu ecosystem.
    """
    
    def __init__(self, bridge_id: str, name: str, env_key: str, description: str = ""):
        self.bridge_id = bridge_id
        self.name = name
        self.env_key = env_key
        self.description = description
        self._history: Dict[str, List[Dict[str, str]]] = {} # session_id -> history

    @abc.abstractmethod
    async def run(
        self,
        prompt: str,
        specialist_key: Optional[str] = None,
        session_id: str = "default",
        cwd: Optional[str] = None,
        on_log_chunk: Optional[callable] = None,
    ) -> Tuple[bool, str]:
        """
        Execute a prompt through the bridge.
        Must handle agent-to-agent communication patterns.
        """
        pass

    async def run_swarm(self, tasks: Dict[str, str]) -> Dict[str, str]:
        """
        Runs multiple tasks in parallel through this bridge.
        Default implementation uses asyncio.gather.
        """
        logger.info(f"[{self.name}] Launching swarm for {len(tasks)} tasks.")
        
        async def _run_one(tid, p):
            success, result = await self.run(p, session_id=f"swarm_{tid}")
            return tid, result if success else f"Error: {result}"

        jobs = [asyncio.create_task(_run_one(tid, p)) for tid, p in tasks.items()]
        results = await asyncio.gather(*jobs)
        return {tid: res for tid, res in results}

    @property
    def is_enabled(self) -> bool:
        """Check if this bridge is enabled in the environment."""
        import os
        from core.core.config import Config
        # Default to true only for the primary Gemini bridge (bridge_id="gemini"); all others must be explicitly enabled
        default = "true" if self.bridge_id == "gemini" else "false"
        return os.getenv(self.env_key, default).lower() == "true"

    def _get_history(self, session_id: str) -> str:
        """Build a text history for non-interactive agents if needed."""
        if session_id not in self._history:
            return ""
        from core.core.prompt_utils import compress_history

        recent = self._history[session_id][-50:]  # keep more raw entries for compression logic
        history_str = "\n\nCONVERSATION HISTORY:\n"
        for msg in recent:
            role = "User" if msg["role"] == "user" else "Assistant"
            history_str += f"{role}: {msg['content']}\n"

        # Compress history to preserve recent, important messages while reducing size
        try:
            return compress_history(history_str)
        except Exception:
            # Fallback: return the uncompressed recent block
            return history_str

    def _save_history(self, session_id: str, user_msg: str, assistant_msg: str):
        """Save interaction to history."""
        if session_id not in self._history:
            self._history[session_id] = []
        
        self._history[session_id].append({"role": "user", "content": user_msg})
        self._history[session_id].append({"role": "assistant", "content": assistant_msg})
        
        # Keep last 20 messages
        if len(self._history[session_id]) > 20:
            self._history[session_id] = self._history[session_id][-20:]
