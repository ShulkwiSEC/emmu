import re
import time
from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class SharedFinding:
    source: str
    role: str
    content: str
    timestamp: float = field(default_factory=time.time)


class EmmuaterasuBus:
    def __init__(self):
        self.findings: List[SharedFinding] = []
        self._fingerprints: Dict[str, float] = {}
        self.max_history = 40
        self.dedupe_ttl_s = 1800

    @staticmethod
    def _normalize(text: str) -> str:
        normalized = re.sub(r"\s+", " ", (text or "").strip().lower())
        if len(normalized) > 320:
            normalized = normalized[:320]
        return normalized

    def post(self, source: str, role: str, content: str) -> bool:
        normalized = self._normalize(content)
        if not normalized:
            return False

        now = time.time()
        for fingerprint, timestamp in list(self._fingerprints.items()):
            if now - timestamp > self.dedupe_ttl_s:
                self._fingerprints.pop(fingerprint, None)

        if normalized in self._fingerprints:
            return False

        self._fingerprints[normalized] = now
        self.findings.append(SharedFinding(source=source, role=role, content=content.strip()))
        if len(self.findings) > self.max_history:
            self.findings = self.findings[-self.max_history :]
        return True

    def format_for_prompt(self, limit: int = 8) -> str:
        if not self.findings:
            return "No shared findings yet."
        lines = [
            f"- [{finding.role} via {finding.source}] {finding.content}"
            for finding in self.findings[-limit:]
        ]
        return "\n".join(lines)
