import hashlib
import re
from collections import defaultdict, deque
from typing import Deque, Dict


class ResponseLoopDetector:
    def __init__(self, window: int = 3):
        self.window = max(2, window)
        self._recent: Dict[str, Deque[str]] = defaultdict(lambda: deque(maxlen=self.window))

    @staticmethod
    def _fingerprint(text: str) -> str:
        normalized = re.sub(r"\s+", " ", (text or "").strip().lower())
        if len(normalized) > 1000:
            normalized = normalized[:1000]
        return hashlib.sha1(normalized.encode("utf-8", errors="ignore")).hexdigest()

    def record(self, backend_id: str, text: str) -> str:
        fingerprint = self._fingerprint(text)
        self._recent[backend_id].append(fingerprint)
        return fingerprint

    def should_pivot(self, backend_id: str) -> bool:
        history = self._recent.get(backend_id)
        if not history or len(history) < 2:
            return False
        return len(set(history)) == 1
