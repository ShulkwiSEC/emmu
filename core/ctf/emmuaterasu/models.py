from dataclasses import dataclass, field
from typing import Any, List


@dataclass
class EmmuaterasuBackend:
    backend_id: str
    display_name: str
    backend_type: str
    handle: Any


@dataclass
class EmmuaterasuTurn:
    phase: str
    role: str
    backend_id: str
    backend_name: str
    response: str
    findings: str = ""
    candidates: List[str] = field(default_factory=list)
    fingerprint: str = ""


@dataclass
class EmmuaterasuResult:
    turns: List[EmmuaterasuTurn] = field(default_factory=list)
    candidate_flags: List[tuple[str, str]] = field(default_factory=list)
    summary: str = ""
