import threading
import time
from typing import List, Dict, Any

class MessageBus:
    """
    A globally shared append-only ledger for Swarm AI coordination.
    Allows agents working on the same task/challenge to share findings
    mid-run without requiring active polling.
    """
    def __init__(self):
        self._lock = threading.Lock()
        # task_id -> list of finding dicts
        self._findings: Dict[str, List[Dict[str, Any]]] = {}
        # task_id -> {agent_id -> cursor index}
        self._cursors: Dict[str, Dict[str, int]] = {}
        # task_id -> {normalized_finding -> timestamp}
        self._recent_fingerprints: Dict[str, Dict[str, float]] = {}
        self.max_history = 200
        self.dedupe_ttl_s = 1800

    @staticmethod
    def _normalize_content(content: str) -> str:
        normalized = " ".join((content or "").strip().split()).lower()
        if len(normalized) > 500:
            normalized = normalized[:500]
        return normalized

    def get_unread_for(self, task_id: str, agent_id: str) -> List[Dict[str, Any]]:
        """Fetch all findings the agent hasn't read yet, and advance its cursor."""
        with self._lock:
            if task_id not in self._findings:
                return []
            
            if task_id not in self._cursors:
                self._cursors[task_id] = {}
                
            cursor = self._cursors[task_id].get(agent_id, 0)
            all_task_findings = self._findings[task_id]
            
            # Get strictly unread findings from OTHER agents
            unread = [
                f for f in all_task_findings[cursor:] 
                if f["source_agent"] != agent_id
            ]
            
            # Advance cursor
            self._cursors[task_id][agent_id] = len(all_task_findings)
            return unread

    def post_finding(self, task_id: str, agent_id: str, content: str) -> bool:
        """Append a new breakthrough or finding to the ledger."""
        with self._lock:
            normalized = self._normalize_content(content)
            if not normalized:
                return False

            if task_id not in self._findings:
                self._findings[task_id] = []
                self._cursors[task_id] = {}
                self._recent_fingerprints[task_id] = {}

            now = time.time()
            recent = self._recent_fingerprints[task_id]
            for fingerprint, timestamp in list(recent.items()):
                if now - timestamp > self.dedupe_ttl_s:
                    recent.pop(fingerprint, None)

            if normalized in recent:
                return False

            recent[normalized] = now
            self._findings[task_id].append({
                "source_agent": agent_id,
                "content": (content or "").strip(),
                "timestamp": now
            })
            
            # Trim if needed to prevent memory leaks in massive swarms
            if len(self._findings[task_id]) > self.max_history:
                trim = len(self._findings[task_id]) - self.max_history
                self._findings[task_id] = self._findings[task_id][trim:]
                # Adjust cursors backwards
                for a_id in self._cursors[task_id]:
                    self._cursors[task_id][a_id] = max(0, self._cursors[task_id][a_id] - trim)
            return True

    def cleanup_task(self, task_id: str):
        """Removes a task from the bus once completed."""
        with self._lock:
            if task_id in self._findings:
                del self._findings[task_id]
            if task_id in self._cursors:
                del self._cursors[task_id]
            if task_id in self._recent_fingerprints:
                del self._recent_fingerprints[task_id]

# Singleton instance for the whole application
MESSAGE_BUS = MessageBus()
