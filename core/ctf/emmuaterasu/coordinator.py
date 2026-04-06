import asyncio
import os
import re
from typing import List

from core.ctf.emmuaterasu.backends import execute_backend, get_max_emmuaterasu_workers
from core.ctf.emmuaterasu.loop_detect import ResponseLoopDetector
from core.ctf.emmuaterasu.message_bus import EmmuaterasuBus
from core.ctf.emmuaterasu.models import EmmuaterasuBackend, EmmuaterasuResult, EmmuaterasuTurn
from core.ctf.emmuaterasu.prompts import (
    build_critic_prompt,
    build_manager_prompt,
    build_role_prompt,
    phase_plan,
)


class EmmuaterasuCoordinator:
    def __init__(
        self,
        challenge_id: str,
        base_prompt: str,
        backends: List[EmmuaterasuBackend],
        campaign_index: int = 1,
    ):
        self.challenge_id = challenge_id
        self.base_prompt = base_prompt
        self.backends = backends[: get_max_emmuaterasu_workers()]
        self.campaign_index = campaign_index
        self.bus = EmmuaterasuBus()
        self.loop_detector = ResponseLoopDetector()

    @staticmethod
    def _get_max_phases() -> int:
        try:
            configured = int(os.getenv("EMMU_CTF_EMMUATERASU_MAX_PHASES", "3"))
        except (TypeError, ValueError):
            configured = 3
        return max(1, min(4, configured))

    @staticmethod
    def _extract_report_section(response: str, *section_names: str) -> str:
        for section_name in section_names:
            match = re.search(
                rf"(?ims)^\[{re.escape(section_name)}\]\s*(.*?)(?=^\[[A-Z_]+\]|\Z)",
                response or "",
            )
            if match:
                return match.group(1).strip()
        return ""

    @classmethod
    def _extract_findings(cls, response: str) -> str:
        parts: List[str] = []
        for label, section_names in (
            ("Findings", ("FINDINGS", "KEY_FINDINGS")),
            ("Hypothesis", ("HYPOTHESIS",)),
            ("Next", ("NEXT",)),
        ):
            block = cls._extract_report_section(response, *section_names)
            if not block:
                continue
            line = re.sub(r"\s+", " ", block.strip())
            if len(line) > 260:
                line = line[:257].rstrip() + "..."
            parts.append(f"{label}: {line}")
        return " ".join(parts).strip()

    @staticmethod
    def _sanitize_candidate(candidate: str) -> str:
        candidate = (candidate or "").strip().strip("`").strip().strip("\"'")
        return candidate.strip()

    @classmethod
    def _extract_candidates(cls, response: str) -> List[str]:
        seen: List[str] = []
        for pattern in (
            r"^(?:FINAL\s+)?FLAG\s*:\s*(.+)$",
            r"^CANDIDATE\s*:\s*(.+)$",
        ):
            for match in re.finditer(pattern, response or "", flags=re.IGNORECASE | re.MULTILINE):
                candidate = cls._sanitize_candidate(match.group(1))
                if candidate and candidate not in seen:
                    seen.append(candidate)
        return seen

    @staticmethod
    def _recent_turn_summary(turns: List[EmmuaterasuTurn], limit: int = 6) -> str:
        if not turns:
            return "No prior team outputs yet."
        lines = []
        for turn in turns[-limit:]:
            summary = turn.findings or re.sub(r"\s+", " ", turn.response.strip())
            if len(summary) > 200:
                summary = summary[:197].rstrip() + "..."
            lines.append(f"- [{turn.phase}/{turn.role} via {turn.backend_id}] {summary}")
        return "\n".join(lines)

    @staticmethod
    def _recent_role_summary(turns: List[EmmuaterasuTurn], role: str, limit: int = 4) -> str:
        filtered = [turn for turn in turns if turn.role == role]
        if not filtered:
            return "No prior critic guidance yet."
        lines = []
        for turn in filtered[-limit:]:
            summary = turn.findings or re.sub(r"\s+", " ", turn.response.strip())
            if len(summary) > 220:
                summary = summary[:217].rstrip() + "..."
            lines.append(f"- [{turn.phase}/{turn.backend_id}] {summary}")
        return "\n".join(lines)

    async def _run_role(
        self,
        phase: str,
        role: str,
        backend: EmmuaterasuBackend,
        turns: List[EmmuaterasuTurn],
        turn_index: int,
    ) -> EmmuaterasuTurn:
        prompt = build_role_prompt(
            self.base_prompt,
            phase,
            role,
            self.bus.format_for_prompt(),
            self._recent_turn_summary(turns),
            critic_guidance=self._recent_role_summary(turns, "critic"),
            pivot_warning="repeat" if self.loop_detector.should_pivot(backend.backend_id) else "",
        )
        try:
            response = await execute_backend(
                backend,
                prompt,
                session_id=(
                    f"emmuaterasu_{self.challenge_id}_campaign_{self.campaign_index}_"
                    f"{phase}_{role}_{backend.backend_id}_{turn_index}"
                ),
            )
        except Exception as exc:
            response = f"Error: backend {backend.backend_id} failed during {phase}/{role}: {exc}"
        findings = self._extract_findings(response)
        fingerprint = self.loop_detector.record(backend.backend_id, response)
        candidates = self._extract_candidates(response)
        return EmmuaterasuTurn(
            phase=phase,
            role=role,
            backend_id=backend.backend_id,
            backend_name=backend.display_name,
            response=response,
            findings=findings,
            candidates=candidates,
            fingerprint=fingerprint,
        )

    async def _run_critic(
        self,
        phase: str,
        backend: EmmuaterasuBackend,
        all_turns: List[EmmuaterasuTurn],
        phase_turns: List[EmmuaterasuTurn],
        turn_index: int,
    ) -> EmmuaterasuTurn:
        prompt = build_critic_prompt(
            self.base_prompt,
            phase,
            self.bus.format_for_prompt(limit=12),
            self._recent_turn_summary(phase_turns, limit=8),
            self._recent_turn_summary(all_turns, limit=12),
            prior_critic_guidance=self._recent_role_summary(all_turns, "critic"),
            pivot_warning="repeat" if self.loop_detector.should_pivot(backend.backend_id) else "",
        )
        try:
            response = await execute_backend(
                backend,
                prompt,
                session_id=(
                    f"emmuaterasu_{self.challenge_id}_campaign_{self.campaign_index}_"
                    f"{phase}_critic_{backend.backend_id}_{turn_index}"
                ),
            )
        except Exception as exc:
            response = f"Error: backend {backend.backend_id} failed during {phase}/critic: {exc}"
        findings = self._extract_findings(response)
        fingerprint = self.loop_detector.record(backend.backend_id, response)
        candidates = self._extract_candidates(response)
        return EmmuaterasuTurn(
            phase=phase,
            role="critic",
            backend_id=backend.backend_id,
            backend_name=backend.display_name,
            response=response,
            findings=findings,
            candidates=candidates,
            fingerprint=fingerprint,
        )

    @staticmethod
    def _collect_candidates(
        turns: List[EmmuaterasuTurn],
        unique_candidates: List[tuple[str, str]],
        seen_candidates: set[str],
    ) -> None:
        for turn in turns:
            for candidate in turn.candidates:
                if candidate in seen_candidates:
                    continue
                seen_candidates.add(candidate)
                unique_candidates.append((candidate, turn.backend_id))

    async def run(self) -> EmmuaterasuResult:
        result = EmmuaterasuResult()
        if not self.backends:
            result.summary = "Emmuaterasu had no available backends."
            return result

        phases = phase_plan(len(self.backends))[: self._get_max_phases()]
        unique_candidates: List[tuple[str, str]] = []
        seen_candidates: set[str] = set()
        turn_counter = 0

        for phase_name, roles in phases:
            assignments = []
            for index, role in enumerate(roles):
                backend = self.backends[index % len(self.backends)]
                turn_counter += 1
                assignments.append(self._run_role(phase_name, role, backend, result.turns, turn_counter))

            phase_turns = await asyncio.gather(*assignments)
            for turn in phase_turns:
                result.turns.append(turn)
                if turn.findings:
                    self.bus.post(turn.backend_id, turn.role, turn.findings)
            self._collect_candidates(phase_turns, unique_candidates, seen_candidates)

            critic_backend = self.backends[turn_counter % len(self.backends)]
            turn_counter += 1
            critic_turn = await self._run_critic(
                phase_name,
                critic_backend,
                result.turns,
                phase_turns,
                turn_counter,
            )
            result.turns.append(critic_turn)
            if critic_turn.findings:
                self.bus.post(critic_turn.backend_id, critic_turn.role, critic_turn.findings)
            self._collect_candidates([critic_turn], unique_candidates, seen_candidates)

        manager_backend = self.backends[0]
        turn_counter += 1
        manager_prompt = build_manager_prompt(
            self.base_prompt,
            self.bus.format_for_prompt(limit=12),
            self._recent_turn_summary(result.turns, limit=12),
        )
        manager_response = await execute_backend(
            manager_backend,
            manager_prompt,
            session_id=(
                f"emmuaterasu_{self.challenge_id}_campaign_{self.campaign_index}_"
                f"final_manager_{manager_backend.backend_id}_{turn_counter}"
            ),
        )
        manager_turn = EmmuaterasuTurn(
            phase="synthesis",
            role="manager",
            backend_id=manager_backend.backend_id,
            backend_name=manager_backend.display_name,
            response=manager_response,
            findings=self._extract_findings(manager_response),
            candidates=self._extract_candidates(manager_response),
            fingerprint=self.loop_detector.record(manager_backend.backend_id, manager_response),
        )
        result.turns.append(manager_turn)
        if manager_turn.findings:
            self.bus.post(manager_turn.backend_id, manager_turn.role, manager_turn.findings)
        for candidate in manager_turn.candidates:
            if candidate in seen_candidates:
                continue
            seen_candidates.add(candidate)
            unique_candidates.append((candidate, manager_turn.backend_id))

        result.candidate_flags = unique_candidates[:2]
        result.summary = (
            f"Emmuaterasu ran {len(result.turns)} role turns across {len(self.backends)} backend(s) "
            f"and prepared {len(result.candidate_flags)} candidate flag(s)."
        )
        return result
