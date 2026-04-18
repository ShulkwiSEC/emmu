import asyncio
import hashlib
import logging
import os
import shlex
import sys
import uuid
import time
import subprocess
import threading
import re
import shutil
from typing import List, Dict, Any, Optional, Tuple, Set

from core.core.database import SessionLocal, CTFEvent, CTFChallenge, CTFPromptTemplate
from core.core.config import Config
from core.core.bridges.manager import BRIDGE_MANAGER
from core.core.notifications import NOTIFICATION_MANAGER
from core.ctf.api_clients.ctfd import CTFdClient
from core.ctf.api_clients.rctf import RCTFClient
from core.ctf.emmuaterasu import EmmuaterasuCoordinator, resolve_enabled_backends
from core.ctf.playbooks import get_category_playbook, infer_tactic_tags
from core.ctf.prompt_engine import build_challenge_prompt, build_round_prompt
from core.core.orchestrator import run_prompt_with_fallback

logger = logging.getLogger("emmu-ctf-manager")

class CTFManager:
    """
    Manages CTF competitions, challenges, and automated solving.
    """
    
    def __init__(self):
        """Initialise the CTF manager."""
        self.workspace_root = os.path.join(Config.WORKSPACE_DIR, "ctf")
        os.makedirs(self.workspace_root, exist_ok=True)
        self._active_tasks: dict[str, tuple[asyncio.Task, asyncio.AbstractEventLoop]] = {}
        self._launching: set[str] = set()
        self._stop_requested: set[str] = set()
        self._single_bridge_cursor = 0
        self._single_bridge_lock = threading.Lock()
        self._event_campaigns: dict[str, dict[str, Any]] = {}
        self._event_campaign_lock = threading.Lock()
        # Per-challenge async locks to prevent duplicate Discord thread creation
        self._discord_thread_locks: dict[str, asyncio.Lock] = {}
        self._discord_message_lock = threading.Lock()
        self._discord_message_cache: dict[str, dict[str, float]] = {}
        self._leaderboard_cache_lock = threading.Lock()
        self._leaderboard_cache: dict[str, dict[str, Any]] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._scheduler_running = True
        self._submission_state_lock = threading.Lock()
        self._submitted_flags: dict[str, set[str]] = {}
        self._in_flight_flags: dict[str, set[str]] = {}
        self._submit_count: dict[str, dict[str, int]] = {}
        self._last_submit_time: dict[str, dict[str, float]] = {}
        self._confirmed_flags: dict[str, str] = {}
        self._operator_followup_lock = threading.Lock()
        self._operator_followups: set[str] = set()
        logger.info(f"✨ CTFManager instance {id(self)} created in process {os.getpid()}")

    SUBMISSION_COOLDOWNS = [0, 30, 120, 300, 600]
    DEFAULT_AUTOSOLVE_CONFIG = {
        "enabled": False,
        "max_concurrent_challenges": 3,
        "refresh_interval_s": 30,
        "retry_failed_after_s": 900,
    }
    DEFAULT_SWARM_ROUNDS = 3
    DEFAULT_SOLVER_WORKFLOW = "collaborative_swarm"
    VALID_SOLVER_WORKFLOWS = {"collaborative_swarm", "single_bridge", "emmuaterasu"}
    DISCORD_DEDUPE_TTL_S = 900
    MAX_FLAG_CANDIDATES_PER_RUN = 2
    MAX_DISCORD_SUMMARY_LEN = 220
    MAX_SWARM_FINDING_LEN = 320
    LEADERBOARD_CACHE_TTL_S = 15
    MAX_VERIFY_CYCLES_PER_SOLVE = 2
    MAX_AUTOVERIFY_COOLDOWN_WAIT_S = 45
    HOST_AUTOEXEC_TIMEOUT_S = 75

    def _get_client(self, event: CTFEvent):
        if event.platform == "ctfd":
            return CTFdClient(event.api_endpoint, event.api_token, event.config)
        elif event.platform == "rctf":
            return RCTFClient(event.api_endpoint, event.api_token, event.config)
        return None

    def _load_event_by_id(self, event_id: Optional[str]) -> Optional[CTFEvent]:
        if not event_id:
            return None
        with SessionLocal() as session:
            return session.query(CTFEvent).filter_by(id=event_id).first()

    @staticmethod
    def _normalize_flag(flag: str) -> str:
        return (flag or "").strip()

    @classmethod
    def normalize_solver_workflow(cls, workflow: Optional[str] = None) -> str:
        candidate = (workflow or cls.DEFAULT_SOLVER_WORKFLOW).strip().lower()
        return candidate if candidate in cls.VALID_SOLVER_WORKFLOWS else cls.DEFAULT_SOLVER_WORKFLOW

    @classmethod
    def normalize_autosolve_config(cls, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Clamp and normalize persisted autosolve settings."""
        raw = dict(cls.DEFAULT_AUTOSOLVE_CONFIG)
        raw.update(config or {})

        def _coerce_int(value: Any, default: int, minimum: int, maximum: int) -> int:
            try:
                return max(minimum, min(maximum, int(value)))
            except (TypeError, ValueError):
                return default

        return {
            "enabled": bool(raw.get("enabled", False)),
            "max_concurrent_challenges": _coerce_int(
                raw.get("max_concurrent_challenges"),
                cls.DEFAULT_AUTOSOLVE_CONFIG["max_concurrent_challenges"],
                1,
                12,
            ),
            "refresh_interval_s": _coerce_int(
                raw.get("refresh_interval_s"),
                cls.DEFAULT_AUTOSOLVE_CONFIG["refresh_interval_s"],
                5,
                300,
            ),
            "retry_failed_after_s": _coerce_int(
                raw.get("retry_failed_after_s"),
                cls.DEFAULT_AUTOSOLVE_CONFIG["retry_failed_after_s"],
                0,
                86400,
            ),
        }

    @classmethod
    def normalize_event_config(cls, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        normalized = dict(config or {})
        normalized["autosolve"] = cls.normalize_autosolve_config(normalized.get("autosolve"))
        normalized["solver_workflow"] = cls.normalize_solver_workflow(normalized.get("solver_workflow"))
        normalized["discord_channel_id"] = str(normalized.get("discord_channel_id") or "").strip()
        normalized["team_name"] = str(normalized.get("team_name") or "").strip()
        normalized["discord_verbose_threads"] = bool(normalized.get("discord_verbose_threads", True))
        normalized["discord_threads"] = (
            dict(normalized.get("discord_threads"))
            if isinstance(normalized.get("discord_threads"), dict)
            else {}
        )
        return normalized

    @staticmethod
    def _normalize_team_name(team_name: Optional[str]) -> str:
        return re.sub(r"\s+", " ", str(team_name or "").strip()).casefold()

    def _resolve_team_name(self, event: Optional[CTFEvent]) -> str:
        if not event:
            return ""
        return str(self._get_event_config(event).get("team_name") or "").strip()

    @classmethod
    def _find_team_rank(
        cls,
        leaderboard: List[Dict[str, Any]],
        team_name: str,
    ) -> Dict[str, Any]:
        normalized_target = cls._normalize_team_name(team_name)
        if not normalized_target:
            return {"current_rank": None, "current_score": None, "matched_name": ""}

        for index, entry in enumerate(leaderboard, start=1):
            candidate_name = str(entry.get("name") or "").strip()
            if cls._normalize_team_name(candidate_name) != normalized_target:
                continue
            pos = entry.get("pos")
            return {
                "current_rank": pos if pos is not None else index,
                "current_score": entry.get("score"),
                "matched_name": candidate_name,
            }

        return {"current_rank": None, "current_score": None, "matched_name": ""}

    async def get_event_leaderboard_snapshot(self, event_id: str, force_refresh: bool = False) -> Dict[str, Any]:
        now = time.time()
        with self._leaderboard_cache_lock:
            cached = self._leaderboard_cache.get(event_id)
            if cached and not force_refresh and now - cached.get("fetched_at", 0) < self.LEADERBOARD_CACHE_TTL_S:
                return dict(cached)

        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event:
                snapshot = {
                    "entries": [],
                    "team_name": "",
                    "current_rank": None,
                    "current_score": None,
                    "matched_name": "",
                    "fetched_at": now,
                }
                with self._leaderboard_cache_lock:
                    self._leaderboard_cache[event_id] = snapshot
                return dict(snapshot)
            client = self._get_client(event)
            team_name = self._resolve_team_name(event)

        entries = await client.get_leaderboard() if client else []
        rank_info = self._find_team_rank(entries, team_name)
        snapshot = {
            "entries": entries,
            "team_name": team_name,
            "current_rank": rank_info["current_rank"],
            "current_score": rank_info["current_score"],
            "matched_name": rank_info["matched_name"],
            "fetched_at": now,
        }
        with self._leaderboard_cache_lock:
            self._leaderboard_cache[event_id] = snapshot
        return dict(snapshot)

    def get_event_leaderboard_snapshot_sync(self, event_id: str, force_refresh: bool = False) -> Dict[str, Any]:
        # Never block synchronous Flask page renders on live leaderboard requests.
        # Async routes can fetch fresh data explicitly via get_event_leaderboard_snapshot().
        with self._leaderboard_cache_lock:
            cached = self._leaderboard_cache.get(event_id)
            if cached:
                return dict(cached)
        return {
            "entries": [],
            "team_name": "",
            "current_rank": None,
            "current_score": None,
            "matched_name": "",
            "fetched_at": 0,
        }

    def _get_event_config(self, event: CTFEvent) -> Dict[str, Any]:
        return self.normalize_event_config(event.config or {})

    @staticmethod
    def _status_rank(status: str) -> int:
        ranks = {
            "Unsolved": 0,
            "Failed": 1,
            "Solving": 2,
            "Solved": 3,
        }
        return ranks.get(status or "Unsolved", 99)

    def _select_event_candidates(
        self,
        challenges: List[CTFChallenge],
        active_ids: Set[str],
        launching_ids: Set[str],
        retry_failed_after_s: int,
        limit: int,
        now: Optional[float] = None,
    ) -> List[CTFChallenge]:
        """Pick the next challenges to launch for an event autosolve pass."""
        if limit <= 0:
            return []

        now = now or time.time()
        blocked_ids = set(active_ids) | set(launching_ids)
        eligible: List[CTFChallenge] = []
        for chall in challenges:
            if chall.id in blocked_ids:
                continue
            if chall.status in {"Solved", "Solving"}:
                continue
            if chall.status == "Failed" and retry_failed_after_s > 0 and chall.last_attempt:
                if now - chall.last_attempt < retry_failed_after_s:
                    continue
            eligible.append(chall)

        eligible.sort(
            key=lambda chall: (
                self._status_rank(chall.status),
                -(chall.points or 0),
                (chall.name or "").lower(),
            )
        )
        return eligible[:limit]

    def _event_runtime_snapshot(self, event_id: str) -> Dict[str, Any]:
        with self._event_campaign_lock:
            runtime = self._event_campaigns.get(event_id) or {}
            return {
                "running": bool(runtime.get("running")),
                "last_cycle_at": runtime.get("last_cycle_at"),
                "last_refresh_at": runtime.get("last_refresh_at"),
                "last_error": runtime.get("last_error"),
                "last_launches": list(runtime.get("last_launches", [])),
                "task": runtime.get("task"),
                "stopped_at": runtime.get("stopped_at"),
            }

    def _upsert_event_runtime(self, event_id: str, **fields):
        with self._event_campaign_lock:
            runtime = self._event_campaigns.setdefault(
                event_id,
                {
                    "running": False,
                    "last_cycle_at": None,
                    "last_refresh_at": None,
                    "last_error": None,
                    "last_launches": [],
                    "task": None,
                    "stopped_at": None,
                },
            )
            runtime.update(fields)

    async def _ensure_persistent_loop(self):
        if self._loop:
            return

        logger.warning("CTF Persistent Loop not initialized! Starting scheduler...")
        self.start_scheduler()
        for _ in range(50):
            if self._loop:
                return
            await asyncio.sleep(0.1)

        raise RuntimeError("CTF Event Loop could not be initialized.")

    def prepare_flag_submission(self, challenge_id: str, flag: str, agent_id: str = "solver") -> tuple[bool, str]:
        """Gate duplicate or overly frequent flag submissions for one challenge."""
        normalized = self._normalize_flag(flag)
        if not normalized:
            return False, "Error: Empty flag."

        with self._submission_state_lock:
            confirmed = self._confirmed_flags.get(challenge_id)
            if confirmed:
                return False, f"ALREADY SOLVED — flag already confirmed: {confirmed}"

            submitted = self._submitted_flags.setdefault(challenge_id, set())
            in_flight = self._in_flight_flags.setdefault(challenge_id, set())
            if normalized in submitted or normalized in in_flight:
                return False, "INCORRECT — already tried this exact flag."

            wrong_count = self._submit_count.setdefault(challenge_id, {}).get(agent_id, 0)
            cooldown_idx = min(wrong_count, len(self.SUBMISSION_COOLDOWNS) - 1)
            cooldown = self.SUBMISSION_COOLDOWNS[cooldown_idx]
            if cooldown > 0:
                last_time = self._last_submit_time.setdefault(challenge_id, {}).get(agent_id, 0.0)
                elapsed = time.monotonic() - last_time
                if elapsed < cooldown:
                    remaining = int(cooldown - elapsed)
                    return (
                        False,
                        f"COOLDOWN — wait {remaining}s before submitting again. "
                        f"You have {wrong_count} incorrect submissions.",
                    )

            in_flight.add(normalized)
            return True, normalized

    def complete_flag_submission(self, challenge_id: str, flag: str, agent_id: str, is_correct: bool):
        """Record the result of a flag submission attempt."""
        normalized = self._normalize_flag(flag)
        if not normalized:
            return

        with self._submission_state_lock:
            self._in_flight_flags.setdefault(challenge_id, set()).discard(normalized)
            self._submitted_flags.setdefault(challenge_id, set()).add(normalized)
            if is_correct:
                self._confirmed_flags[challenge_id] = normalized
                return

            submit_count = self._submit_count.setdefault(challenge_id, {})
            submit_count[agent_id] = submit_count.get(agent_id, 0) + 1
            self._last_submit_time.setdefault(challenge_id, {})[agent_id] = time.monotonic()

    def abort_flag_submission(self, challenge_id: str, flag: str):
        """Release an in-flight submission after a transport or API error."""
        normalized = self._normalize_flag(flag)
        if not normalized:
            return

        with self._submission_state_lock:
            self._in_flight_flags.setdefault(challenge_id, set()).discard(normalized)

    def get_swarm_findings(self, challenge_id: str, agent_id: str) -> str:
        """Return unread findings from other swarm agents for one challenge."""
        from core.core.message_bus import MESSAGE_BUS

        unread = MESSAGE_BUS.get_unread_for(challenge_id, agent_id)
        if not unread:
            return "No new findings from other swarm agents."

        parts = [f"[{entry['source_agent']}] {entry['content']}" for entry in unread]
        return "Findings from other contributors:\n" + "\n".join(parts)

    @staticmethod
    def _format_unread_findings(unread: List[Dict[str, Any]]) -> str:
        if not unread:
            return ""
        parts = [f"[{entry['source_agent']}] {entry['content']}" for entry in unread]
        return "\n".join(parts)

    def _mark_operator_followup(self, challenge_id: str):
        with self._operator_followup_lock:
            self._operator_followups.add(challenge_id)

    def _has_operator_followup(self, challenge_id: str) -> bool:
        with self._operator_followup_lock:
            return challenge_id in self._operator_followups

    def _consume_operator_followup(self, challenge_id: str) -> bool:
        with self._operator_followup_lock:
            if challenge_id not in self._operator_followups:
                return False
            self._operator_followups.discard(challenge_id)
            return True

    def _inject_unread_findings_into_prompt(self, challenge_id: str, agent_id: str, prompt: str) -> str:
        """Attach unread swarm/operator guidance directly to a solver round prompt."""
        from core.core.message_bus import MESSAGE_BUS

        unread = MESSAGE_BUS.get_unread_for(challenge_id, agent_id)
        if not unread:
            return prompt

        return (
            f"{prompt}\n\n"
            "Unread guidance from other contributors:\n"
            f"{self._format_unread_findings(unread)}\n"
            "Use these notes to avoid duplication and incorporate the latest operator guidance."
        )

    async def post_operator_message(self, challenge_id: str, message: str, author: str = "operator") -> tuple[bool, str]:
        """Post an operator message into the live challenge context."""
        normalized = (message or "").strip()
        if not normalized:
            return False, "Message is empty."

        timestamp = time.strftime("%H:%M:%S")
        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall:
                return False, "Challenge not found."

            chall.solver_logs += f"\n[{timestamp}] [OPERATOR] {normalized}\n"
            session.commit()

        self.record_swarm_finding(challenge_id, author, normalized)
        await self._send_discord_challenge_message(
            challenge_id,
            f"[{timestamp}] [OPERATOR] {normalized}",
        )

        is_active = challenge_id in self._active_tasks or challenge_id in self._launching
        if is_active:
            self._mark_operator_followup(challenge_id)
            return True, "Operator message queued for the current solver and will trigger follow-up if needed."

        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall:
                return False, "Challenge not found."
            if chall.status == "Solved":
                return True, "Challenge is already solved. Operator note saved to logs."

        await self.launch_solver(challenge_id, preserve_context=True)
        return True, "Operator message queued and a follow-up solver attempt with preserved context was launched."

    def cleanup_challenge_state(self, challenge_id: str, preserve_bus: bool = False):
        """Drop per-challenge transient swarm state after completion."""
        from core.core.message_bus import MESSAGE_BUS

        with self._submission_state_lock:
            self._submitted_flags.pop(challenge_id, None)
            self._in_flight_flags.pop(challenge_id, None)
            self._submit_count.pop(challenge_id, None)
            self._last_submit_time.pop(challenge_id, None)
            self._confirmed_flags.pop(challenge_id, None)

        with self._discord_message_lock:
            self._discord_message_cache.pop(challenge_id, None)

        if not preserve_bus:
            MESSAGE_BUS.cleanup_task(challenge_id)

    @classmethod
    def _get_max_flag_candidates_per_run(cls) -> int:
        try:
            configured = int(os.getenv("EMMU_MAX_FLAG_CANDIDATES_PER_RUN", str(cls.MAX_FLAG_CANDIDATES_PER_RUN)))
        except (TypeError, ValueError):
            configured = cls.MAX_FLAG_CANDIDATES_PER_RUN
        return max(1, min(5, configured))

    @classmethod
    def _get_max_verify_cycles_per_solve(cls) -> int:
        try:
            configured = int(os.getenv("EMMU_CTF_MAX_VERIFY_CYCLES", str(cls.MAX_VERIFY_CYCLES_PER_SOLVE)))
        except (TypeError, ValueError):
            configured = cls.MAX_VERIFY_CYCLES_PER_SOLVE
        return max(1, min(3, configured))

    @staticmethod
    def _parse_submission_cooldown_seconds(status: str) -> int:
        match = re.search(r"wait\s+(\d+)s", status or "", flags=re.IGNORECASE)
        if not match:
            return 0
        try:
            return max(0, int(match.group(1)))
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _normalize_response_fingerprint(response: str) -> str:
        normalized = re.sub(r"\s+", " ", (response or "").strip().lower())
        if len(normalized) > 1500:
            normalized = normalized[:1500]
        return hashlib.sha1(normalized.encode("utf-8", errors="ignore")).hexdigest()

    @classmethod
    def _summarize_agent_response(cls, response: str) -> str:
        lines: List[str] = []
        for raw_line in (response or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            lowered = line.lower()
            if line.startswith("[") and "]" in line:
                continue
            if lowered.startswith("analysis report"):
                continue
            if lowered.startswith("flag:"):
                continue
            lines.append(line)
            if len(lines) >= 2:
                break

        summary = " ".join(lines) if lines else "No useful result reported."
        summary = re.sub(r"\s+", " ", summary).strip()
        if len(summary) > cls.MAX_DISCORD_SUMMARY_LEN:
            summary = summary[: cls.MAX_DISCORD_SUMMARY_LEN - 3].rstrip() + "..."
        return summary

    @staticmethod
    def _extract_report_section(response: str, *section_names: str) -> str:
        if not response:
            return ""
        for section_name in section_names:
            pattern = rf"(?ims)^\[{re.escape(section_name)}\]\s*(.*?)(?=^\[[A-Z_]+\]|\Z)"
            match = re.search(pattern, response)
            if match:
                return match.group(1).strip()
        return ""

    @classmethod
    def _normalize_swarm_finding(cls, finding: str) -> str:
        cleaned_lines: List[str] = []
        for raw_line in (finding or "").splitlines():
            line = re.sub(r"^[\s\-*•\d\.\)\(]+", "", raw_line).strip()
            if not line:
                continue
            lowered = line.lower()
            if lowered.startswith(("flag:", "candidate:", "analysis report")):
                continue
            if any(marker in lowered for marker in (
                "no useful result",
                "nothing found",
                "still investigating",
                "need more analysis",
            )):
                continue
            cleaned_lines.append(re.sub(r"\s+", " ", line))
            if len(cleaned_lines) >= 3:
                break

        if not cleaned_lines:
            return ""

        normalized = " | ".join(cleaned_lines)
        if len(normalized) > cls.MAX_SWARM_FINDING_LEN:
            normalized = normalized[: cls.MAX_SWARM_FINDING_LEN - 3].rstrip() + "..."
        return normalized

    @classmethod
    def _extract_swarm_finding_from_response(cls, response: str) -> str:
        finding_block = cls._extract_report_section(response, "FINDINGS", "KEY_FINDINGS")
        hypothesis_block = cls._extract_report_section(response, "HYPOTHESIS", "CURRENT_HYPOTHESIS")
        next_block = cls._extract_report_section(response, "NEXT", "NEXT_STEP")

        finding_parts: List[str] = []
        normalized_findings = cls._normalize_swarm_finding(finding_block)
        normalized_hypothesis = cls._normalize_swarm_finding(hypothesis_block)
        normalized_next = cls._normalize_swarm_finding(next_block)

        if normalized_findings:
            finding_parts.append(f"Findings: {normalized_findings}")
        if normalized_hypothesis:
            finding_parts.append(f"Hypothesis: {normalized_hypothesis}")
        if normalized_next:
            finding_parts.append(f"Next: {normalized_next}")

        return " ".join(finding_parts).strip()

    def record_swarm_finding(self, challenge_id: str, agent_id: str, finding: str) -> bool:
        from core.core.message_bus import MESSAGE_BUS

        normalized = self._normalize_swarm_finding(finding)
        if not normalized:
            return False
        return MESSAGE_BUS.post_finding(challenge_id, agent_id, normalized)

    @staticmethod
    def _bundled_ctf_sandbox_dockerfile() -> str:
        return os.path.join(Config.BASE_DIR, "sandbox", "Dockerfile.sandbox")

    @staticmethod
    def _bundled_ctf_sandbox_context() -> str:
        return Config.BASE_DIR

    @staticmethod
    def _docker_image_exists(image_name: str) -> bool:
        result = subprocess.run(
            ["docker", "image", "inspect", image_name],
            capture_output=True,
            text=True,
            check=False,
        )
        return result.returncode == 0

    def _ensure_ctf_sandbox_image(self) -> str:
        preferred_image = Config.CTF_SANDBOX_IMAGE
        fallback_image = Config.CTF_SANDBOX_FALLBACK_IMAGE

        if self._docker_image_exists(preferred_image):
            return preferred_image

        dockerfile_path = self._bundled_ctf_sandbox_dockerfile()
        if not Config.CTF_SANDBOX_AUTOBUILD or not os.path.isfile(dockerfile_path):
            logger.warning(
                "Bundled CTF sandbox image unavailable; falling back to %s",
                fallback_image,
            )
            return fallback_image

        logger.info("Building bundled CTF sandbox image: %s", preferred_image)
        result = subprocess.run(
            [
                "docker",
                "build",
                "-f",
                dockerfile_path,
                "-t",
                preferred_image,
                self._bundled_ctf_sandbox_context(),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0:
            return preferred_image

        logger.warning(
            "Failed to build bundled CTF sandbox image %s: %s",
            preferred_image,
            (result.stderr or result.stdout or "").strip()[:500],
        )
        return fallback_image

    @staticmethod
    def _start_ctf_sandbox_container(
        sandbox_id: str,
        distfiles_dir: str,
        workspace_dir: str,
        sandbox_image: str,
    ) -> None:
        run_variants = [
            [
                "docker", "run", "-d", "--rm", "--name", sandbox_id,
                "--add-host", "host.docker.internal:host-gateway",
                "-v", f"{distfiles_dir}:/challenge/distfiles:ro",
                "-v", f"{workspace_dir}:/challenge/workspace",
                sandbox_image, "sleep", "infinity",
            ],
            [
                "docker", "run", "-d", "--rm", "--name", sandbox_id,
                "-v", f"{distfiles_dir}:/challenge/distfiles:ro",
                "-v", f"{workspace_dir}:/challenge/workspace",
                sandbox_image, "sleep", "infinity",
            ],
        ]
        last_error = ""
        for cmd in run_variants:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if result.returncode == 0:
                return
            last_error = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(last_error or f"Failed to start sandbox container {sandbox_id}")

    def _should_send_discord_message(self, challenge_id: str, message: str) -> bool:
        normalized = (message or "").strip()
        if not normalized:
            return False

        now = time.monotonic()
        digest = hashlib.sha1(normalized.encode("utf-8", errors="ignore")).hexdigest()
        with self._discord_message_lock:
            recent = self._discord_message_cache.setdefault(challenge_id, {})
            expired = [
                key for key, sent_at in recent.items()
                if now - sent_at > self.DISCORD_DEDUPE_TTL_S
            ]
            for key in expired:
                recent.pop(key, None)

            if digest in recent:
                return False

            recent[digest] = now
            return True

    async def _send_discord_event_message(self, event_id: str, message: str) -> bool:
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event:
                return False
            config = self._get_event_config(event)
            channel_id = config.get("discord_channel_id")
        if not channel_id:
            return False
        try:
            payload = await NOTIFICATION_MANAGER.send_discord_channel_message(channel_id, message)
            return bool(payload)
        except Exception as e:
            logger.warning(f"Discord channel message failed for event {event_id}: {e}")
            return False

    async def _ensure_discord_challenge_thread(
        self,
        event_id: str,
        challenge_id: str,
        event_name: str,
        challenge_name: str,
    ) -> Optional[str]:
        if not NOTIFICATION_MANAGER.discord_enabled:
            return None
        # Use a per-challenge async lock to avoid concurrent creations
        lock = self._discord_thread_locks.setdefault(challenge_id, asyncio.Lock())

        async with lock:
            with SessionLocal() as session:
                event = session.query(CTFEvent).filter_by(id=event_id).first()
                if not event:
                    return None
                config = self._get_event_config(event)
                channel_id = config.get("discord_channel_id")
                threads = dict(config.get("discord_threads") or {})
                existing_thread = threads.get(challenge_id)
                if existing_thread:
                    return existing_thread

            if not channel_id:
                return None

            try:
                thread_name = f"{event_name} / {challenge_name}"
                existing_thread_id = await NOTIFICATION_MANAGER.get_discord_thread_by_name(channel_id, thread_name)
                
                if existing_thread_id:
                    thread_id = existing_thread_id
                else:
                    root_message = await NOTIFICATION_MANAGER.send_discord_channel_message(
                        channel_id,
                        f"CTF challenge opened: {thread_name}",
                    )
                    if not root_message:
                        return None

                    thread = await NOTIFICATION_MANAGER.create_discord_thread(
                        channel_id,
                        root_message.get("id"),
                        thread_name,
                    )
                    if not thread:
                        return None

                    thread_id = thread.get("id")
                    if not thread_id:
                        return None
            except Exception as e:
                logger.warning(
                    f"Discord thread ensure failed for event {event_id} challenge {challenge_id}: {e}"
                )
                return None

            # Persist mapping
            with SessionLocal() as session:
                event = session.query(CTFEvent).filter_by(id=event_id).first()
                if not event:
                    return thread_id
                config = self._get_event_config(event)
                threads = dict(config.get("discord_threads") or {})
                threads[challenge_id] = thread_id
                config["discord_threads"] = threads
                event.config = config
                session.commit()

            return thread_id

    async def _send_discord_challenge_message(self, challenge_id: str, message: str) -> bool:
        if not NOTIFICATION_MANAGER.discord_enabled:
            return False

        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall:
                return False
            event = chall.event
            if not event:
                return False
            event_config = self._get_event_config(event)
            if not event_config.get("discord_verbose_threads", True):
                return False
            event_name = event.name
            challenge_name = chall.name
            event_id = event.id

        if not self._should_send_discord_message(challenge_id, message):
            return False

        try:
            thread_id = await self._ensure_discord_challenge_thread(
                event_id,
                challenge_id,
                event_name,
                challenge_name,
            )
            if not thread_id:
                return False
            return await NOTIFICATION_MANAGER.send_discord_thread_message(thread_id, message)
        except Exception as e:
            logger.warning(f"Discord thread message failed for challenge {challenge_id}: {e}")
            return False

    @staticmethod
    def _reset_solver_attempt_state(chall: CTFChallenge, preserve_history: bool = False):
        """Start a solver attempt for one challenge, optionally preserving prior logs."""
        timestamp = time.strftime('%H:%M:%S')
        chall.status = "Solving"
        chall.last_attempt = time.time()
        chall.found_flag = None
        if preserve_history and chall.solver_logs:
            chall.solver_logs = chall.solver_logs.rstrip() + (
                f"\n\n[{timestamp}] Starting follow-up solver attempt with preserved context.\n"
            )
        else:
            chall.solver_logs = f"[{timestamp}] Starting solver attempt.\n"

    @staticmethod
    def _build_attempt_context(logs: Optional[str], max_chars: int = 5000) -> str:
        logs = (logs or "").strip()
        if not logs:
            return ""
        if len(logs) <= max_chars:
            return logs
        return "... prior solver context truncated ...\n" + logs[-max_chars:]

    def _mark_challenge_stopped_or_failed(self, challenge_id: str, status: str, message: str):
        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall:
                return
            if chall.status == "Solved":
                chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] {message}\n"
                session.commit()
                return
            chall.status = status
            chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] {message}\n"
            session.commit()

    def _append_challenge_log(self, challenge_id: str, message: str):
        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall:
                return
            chall.solver_logs = (chall.solver_logs or "") + message
            session.commit()

    def get_all_events(self) -> List[Dict[str, Any]]:
        from urllib.parse import urlparse
        with SessionLocal() as session:
            events = session.query(CTFEvent).all()
            result = []
            for e in events:
                config = self._get_event_config(e)
                leaderboard_snapshot = self.get_event_leaderboard_snapshot_sync(e.id)
                domain = ""
                try:
                    domain = urlparse(e.api_endpoint).netloc or e.api_endpoint
                except Exception:
                    domain = e.api_endpoint or ""
                result.append({
                    "id": e.id,
                    "name": e.name,
                    "platform": e.platform,
                    "status": e.status,
                    "challenge_count": len(e.challenges),
                    "solved_count": len([c for c in e.challenges if c.status == "Solved"]),
                    "scheduled_at": e.scheduled_at,
                    "api_endpoint": e.api_endpoint,
                    "domain": domain,
                    "team_name": config.get("team_name") or "",
                    "current_rank": leaderboard_snapshot.get("current_rank"),
                    "current_score": leaderboard_snapshot.get("current_score"),
                    "stats": self.get_event_stats(e.id)
                })
            return result

    def get_event_stats(self, event_id: str) -> Dict[str, Any]:
        """Calculates granular stats for a single event card."""
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            challs = session.query(CTFChallenge).filter_by(event_id=event_id).all()
            
            downloaded = 0
            for c in challs:
                if c.files and any(f.get("local_path") for f in c.files):
                    downloaded += 1
            
            active_solvers = sum(1 for c in challs if c.id in self._active_tasks or c.id in self._launching)
            runtime = self._event_runtime_snapshot(event_id)
            config = self._get_event_config(event) if event else self.normalize_event_config()
            autosolve = config.get("autosolve", self.DEFAULT_AUTOSOLVE_CONFIG)
            leaderboard_snapshot = self.get_event_leaderboard_snapshot_sync(event_id)

            return {
                "downloaded": downloaded,
                "active": active_solvers,
                "total": len(challs),
                "solved": len([c for c in challs if c.status == "Solved"]),
                "team_name": config.get("team_name") or "",
                "current_rank": leaderboard_snapshot.get("current_rank"),
                "current_score": leaderboard_snapshot.get("current_score"),
                "autosolve": {
                    "enabled": autosolve.get("enabled", False),
                    "running": runtime["running"],
                    "active_count": active_solvers,
                    "last_error": runtime["last_error"],
                },
            }

    def add_event(
        self,
        name: str,
        platform: str,
        endpoint: str,
        token: str = None,
        flag_format: str = None,
        enabled_agents: List[str] = None,
        scheduled_at: float = None,
        event_config: Optional[Dict[str, Any]] = None,
    ):
        event_id = str(uuid.uuid4())
        with SessionLocal() as session:
            new_event = CTFEvent(
                id=event_id,
                name=name,
                platform=platform,
                api_endpoint=endpoint,
                api_token=token,
                flag_format=flag_format,
                config=self.normalize_event_config(event_config),
                enabled_agents=enabled_agents or [],
                scheduled_at=scheduled_at,
                status="Scheduled" if scheduled_at and scheduled_at > time.time() else "Active"
            )
            session.add(new_event)
            session.commit()
        return event_id

    def update_event(
        self,
        event_id: str,
        name: str,
        endpoint: str,
        token: str = None,
        flag_format: str = None,
        enabled_agents: List[str] = None,
        platform: Optional[str] = None,
        event_config: Optional[Dict[str, Any]] = None,
    ):
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if event:
                event.name = name
                if platform:
                    event.platform = platform
                event.api_endpoint = endpoint
                event.api_token = token
                event.flag_format = flag_format
                event.enabled_agents = enabled_agents or []
                if event_config is not None:
                    event.config = self.normalize_event_config(event_config)
                else:
                    event.config = self.normalize_event_config(event.config)
                session.commit()
                return True
            return False

    def start_scheduler(self):
        """Starts the scheduler loop in a background thread."""
        def _thread_target():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop.run_until_complete(self.run_scheduler_loop())
            loop.close()
        
        t = threading.Thread(target=_thread_target, daemon=True, name="ctf-scheduler")
        t.start()
        logger.info("🚀 CTF Scheduler background thread spawned.")

    async def run_scheduler_loop(self):
        """A long-running background coroutine to launch scheduled events."""
        logger.info("✅ CTF Event Scheduler Started.")
        self._loop = asyncio.get_running_loop() # Capture the persistent loop
        while self._scheduler_running:
            try:
                now = time.time()
                with SessionLocal() as session:
                    pending = session.query(CTFEvent).filter(
                        CTFEvent.status == "Scheduled",
                        CTFEvent.scheduled_at <= now
                    ).all()
                    
                    for event in pending:
                        logger.info(f"⏰ Launching scheduled event: {event.name}")
                        event.status = "Active"
                        session.commit()
                        asyncio.create_task(self.refresh_event_challenges(event.id))
                        if self._get_event_config(event).get("autosolve", {}).get("enabled"):
                            asyncio.create_task(self.launch_event_campaign(event.id))
            except Exception as e:
                logger.error(f"Scheduler Loop Error: {e}")
            
            await asyncio.sleep(30)

    async def refresh_event_challenges(self, event_id: str):
        """Fetch challenges from API and sync with DB."""
        new_challenge_names: List[str] = []
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event:
                return
            
            client = self._get_client(event)
            if not client:
                return
            
            remote_challs = await client.get_challenges()
            for rc in remote_challs:
                ext_id = rc["external_id"]
                existing = session.query(CTFChallenge).filter_by(event_id=event_id, external_id=ext_id).first()
                
                if not existing:
                    details = await client.get_challenge_details(ext_id)
                    new_chall = CTFChallenge(
                        id=str(uuid.uuid4()),
                        event_id=event_id,
                        external_id=ext_id,
                        name=details.get("name", rc["name"]),
                        category=details.get("category", rc["category"]),
                        description=details.get("description", ""),
                        points=details.get("points", rc["points"]),
                        files=details.get("files", []),
                        challenge_meta=details.get("metadata", {}),
                        status="Solved" if rc.get("status") == "Solved" else "Unsolved"
                    )
                    session.add(new_chall)
                    new_challenge_names.append(new_chall.name)
                else:
                    existing.name = rc.get("name", existing.name)
                    existing.category = rc.get("category", existing.category)
                    existing.points = rc.get("points", existing.points)
                    # FIX: A task in _active_tasks OR _launching means we just started or
                    # are actively solving. Never cancel based on a stale "Unsolved" DB status —
                    # the task may not have had a chance to write "Solving" yet.
                    task_is_live = existing.id in self._active_tasks or existing.id in self._launching

                    if not task_is_live and rc.get("status") == "Solved" and existing.status != "Solved":
                        existing.status = "Solved"
                        existing.solver_logs += (
                            f"\n[{time.strftime('%H:%M:%S')}] Synced solved state from platform.\n"
                        )
                    elif task_is_live and existing.status == "Solving":
                        # Actively solving and platform now shows Solved — let our task finish
                        # its own submission flow rather than yanking it mid-flight.
                        logger.info(
                            f"ℹ️  Challenge '{existing.name}' solved on platform, "
                            f"but local solver is still BUSY. Letting it finish."
                        )
                    elif task_is_live:
                        # FIX: status is "Unsolved" (or anything non-Solving) but a task exists.
                        # This is the race window — the task was just created and hasn't written
                        # "Solving" to the DB yet. DO NOT cancel here; it would kill a healthy solver.
                        logger.info(
                            f"ℹ️  Challenge '{existing.name}' has a live task but status is "
                            f"'{existing.status}' — likely still initialising. Not cancelling."
                        )
                    # If no task is live, nothing to cancel — just leave the DB as-is.

            session.commit()

        if new_challenge_names:
            joined = ", ".join(new_challenge_names[:10])
            suffix = "" if len(new_challenge_names) <= 10 else f" and {len(new_challenge_names) - 10} more"
            await self._send_discord_event_message(
                event_id,
                f"New CTF challenges discovered: {joined}{suffix}",
            )

    async def launch_solver(self, challenge_id: str, preserve_context: bool = False):
        """Launches a solver task for a specific challenge on the persistent loop."""
        if challenge_id in self._active_tasks or challenge_id in self._launching:
            logger.info(f"Solver already active for {challenge_id}")
            return

        await self._ensure_persistent_loop()

        # Schedule on the PERSISTENT loop to survive HTTP request completion
        logger.info(f"🚀 Scheduling solver for challenge {challenge_id} on persistent loop (PID {os.getpid()})")
        
        self._launching.add(challenge_id)
        try:
            # Use call_soon_threadsafe because we are calling from Flask/Waitress thread (likely)
            self._loop.call_soon_threadsafe(
                lambda: asyncio.create_task(self._task_wrapper(challenge_id, preserve_context))
            )
        except Exception:
            self._launching.discard(challenge_id)
            raise
        return True

    async def _task_wrapper(self, challenge_id: str, preserve_context: bool = False):
        """Wrapper to track tasks in the persistent loop."""
        task = asyncio.current_task()
        self._active_tasks[challenge_id] = (task, self._loop)
        self._launching.discard(challenge_id)
        try:
            if challenge_id in self._stop_requested:
                self._stop_requested.discard(challenge_id)
                self._mark_challenge_stopped_or_failed(
                    challenge_id,
                    "Failed",
                    "Solver stopped by user before execution started.",
                )
                return
            await self.solve_challenge(challenge_id, preserve_context=preserve_context)
        except asyncio.CancelledError:
            logger.info(f"Task wrapper: Solver for {challenge_id} was cancelled.")
            raise
        except Exception as e:
            logger.exception(f"Task wrapper error for {challenge_id}")
            detail = str(e).strip() or e.__class__.__name__
            self._mark_challenge_stopped_or_failed(
                challenge_id,
                "Failed",
                f"Solver stopped after internal error: {detail}",
            )
        finally:
            self._stop_requested.discard(challenge_id)
            self._launching.discard(challenge_id)
            if challenge_id in self._active_tasks:
                task_data = self._active_tasks.get(challenge_id)
                if task_data and task_data[0] == task:
                    del self._active_tasks[challenge_id]
                    logger.info(f"Task wrapper: Cleaned up task for {challenge_id}")
            if self._consume_operator_followup(challenge_id):
                with SessionLocal() as session:
                    chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                    should_resume = bool(chall and chall.status != "Solved")
                if should_resume:
                    logger.info(f"Scheduling follow-up solver attempt for {challenge_id} after operator guidance")
                    await self.launch_solver(challenge_id, preserve_context=True)

    def stop_solver_threadsafe(self, challenge_id: str):
        """Thread-safe way to cancel a solver task from any event loop or thread."""
        if challenge_id in self._active_tasks:
            task, loop = self._active_tasks[challenge_id]
            loop.call_soon_threadsafe(task.cancel)
            return
        if challenge_id in self._launching:
            self._stop_requested.add(challenge_id)

    async def stop_solver(self, challenge_id: str):
        """Cancels a running solver task."""
        if challenge_id in self._active_tasks:
            task, _ = self._active_tasks[challenge_id]
            task.cancel()

            self._mark_challenge_stopped_or_failed(
                challenge_id,
                "Failed",
                "Solver stopped by user.",
            )
            self._active_tasks.pop(challenge_id, None)
            self._launching.discard(challenge_id)
            self._stop_requested.discard(challenge_id)
            return True
        if challenge_id in self._launching:
            self._stop_requested.add(challenge_id)
            self._mark_challenge_stopped_or_failed(
                challenge_id,
                "Failed",
                "Solver stop requested while task was still launching.",
            )
            self._launching.discard(challenge_id)
            return True
        return False

    async def launch_event_campaign(
        self,
        event_id: str,
        max_concurrent_challenges: Optional[int] = None,
        refresh_interval_s: Optional[int] = None,
        retry_failed_after_s: Optional[int] = None,
        solver_workflow: Optional[str] = None,
    ) -> bool:
        """Start or resume autosolve orchestration for an event."""
        await self._ensure_persistent_loop()

        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event:
                raise ValueError(f"Event '{event_id}' not found.")

            config = self._get_event_config(event)
            autosolve = dict(config.get("autosolve") or {})
            if max_concurrent_challenges is not None:
                autosolve["max_concurrent_challenges"] = max_concurrent_challenges
            if refresh_interval_s is not None:
                autosolve["refresh_interval_s"] = refresh_interval_s
            if retry_failed_after_s is not None:
                autosolve["retry_failed_after_s"] = retry_failed_after_s
            autosolve["enabled"] = True
            config["autosolve"] = self.normalize_autosolve_config(autosolve)
            if solver_workflow is not None:
                config["solver_workflow"] = self.normalize_solver_workflow(solver_workflow)
            event.config = config
            session.commit()

        snapshot = self._event_runtime_snapshot(event_id)
        task = snapshot.get("task")
        if snapshot.get("running") and task and not task.done():
            return False

        def _schedule():
            campaign_task = asyncio.create_task(self._event_campaign_loop(event_id))
            self._upsert_event_runtime(
                event_id,
                task=campaign_task,
                running=True,
                stopped_at=None,
                last_error=None,
            )

        self._upsert_event_runtime(event_id, running=True, stopped_at=None, last_error=None)
        self._loop.call_soon_threadsafe(_schedule)
        return True

    async def stop_event_campaign(self, event_id: str) -> bool:
        """Stop the event autosolve coordinator without killing active challenge tasks."""
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if event:
                config = self._get_event_config(event)
                autosolve = dict(config.get("autosolve") or {})
                autosolve["enabled"] = False
                config["autosolve"] = self.normalize_autosolve_config(autosolve)
                event.config = config
                session.commit()

        snapshot = self._event_runtime_snapshot(event_id)
        task = snapshot.get("task")
        if task and not task.done():
            self._upsert_event_runtime(event_id, running=False, stopped_at=time.time())
            task.get_loop().call_soon_threadsafe(task.cancel)
            return True

        self._upsert_event_runtime(event_id, running=False, stopped_at=time.time())
        return False

    async def _event_campaign_loop(self, event_id: str):
        """Keep refreshing a live event and fill available solver slots."""
        logger.info(f"Starting event autosolve campaign for {event_id}")
        task = asyncio.current_task()
        self._upsert_event_runtime(event_id, task=task, running=True, stopped_at=None)
        try:
            while True:
                now = time.time()
                self._upsert_event_runtime(event_id, last_cycle_at=now, last_launches=[])

                with SessionLocal() as session:
                    event = session.query(CTFEvent).filter_by(id=event_id).first()
                    if not event:
                        logger.info(f"Stopping autosolve campaign for deleted event {event_id}")
                        break

                    config = self._get_event_config(event)
                    autosolve = config["autosolve"]
                    if not autosolve.get("enabled"):
                        logger.info(f"Autosolve disabled for event {event_id}.")
                        break

                    is_waiting_for_schedule = (
                        event.status == "Scheduled"
                        and event.scheduled_at
                        and event.scheduled_at > now
                    )

                if not is_waiting_for_schedule:
                    try:
                        await self.refresh_event_challenges(event_id)
                        self._upsert_event_runtime(event_id, last_refresh_at=time.time(), last_error=None)
                    except Exception as exc:
                        logger.error(f"Autosolve refresh failed for event {event_id}: {exc}")
                        self._upsert_event_runtime(event_id, last_error=str(exc))

                    with SessionLocal() as session:
                        event = session.query(CTFEvent).filter_by(id=event_id).first()
                        if not event:
                            break

                        config = self._get_event_config(event)
                        autosolve = config["autosolve"]
                        challenges = session.query(CTFChallenge).filter_by(event_id=event_id).all()

                    event_challenge_ids = {chall.id for chall in challenges}
                    active_ids = {chall_id for chall_id in self._active_tasks if chall_id in event_challenge_ids}
                    launching_ids = {chall_id for chall_id in self._launching if chall_id in event_challenge_ids}
                    available_slots = max(
                        0,
                        autosolve["max_concurrent_challenges"] - len(active_ids | launching_ids),
                    )
                    candidates = self._select_event_candidates(
                        challenges,
                        active_ids,
                        launching_ids,
                        autosolve["retry_failed_after_s"],
                        available_slots,
                        now=time.time(),
                    )

                    launched_ids: List[str] = []
                    for chall in candidates:
                        try:
                            started = await self.launch_solver(chall.id)
                            if started:
                                launched_ids.append(chall.id)
                        except Exception as exc:
                            logger.error(f"Failed to launch solver for {chall.id}: {exc}")
                            self._upsert_event_runtime(event_id, last_error=str(exc))

                    self._upsert_event_runtime(event_id, last_launches=launched_ids)

                await asyncio.sleep(autosolve["refresh_interval_s"])
        except asyncio.CancelledError:
            logger.info(f"Event autosolve campaign cancelled for {event_id}")
            raise
        finally:
            snapshot = self._event_runtime_snapshot(event_id)
            current_task = snapshot.get("task")
            if current_task is task or current_task is None:
                self._upsert_event_runtime(
                    event_id,
                    running=False,
                    task=None,
                    stopped_at=time.time(),
                )

    def get_event_runtime_status(self, event_id: str) -> Dict[str, Any]:
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event:
                return {"event_id": event_id, "exists": False}

            config = self._get_event_config(event)
            challenges = session.query(CTFChallenge).filter_by(event_id=event_id).all()
            team_name = config.get("team_name") or ""

        event_challenge_ids = {chall.id for chall in challenges}
        active_challenges = [
            {
                "id": chall.id,
                "name": chall.name,
                "status": chall.status,
                "points": chall.points,
            }
            for chall in challenges
            if chall.id in self._active_tasks or chall.id in self._launching
        ]
        snapshot = self._event_runtime_snapshot(event_id)
        leaderboard_snapshot = self.get_event_leaderboard_snapshot_sync(event_id)
        eligible = self._select_event_candidates(
            challenges,
            {chall_id for chall_id in self._active_tasks if chall_id in event_challenge_ids},
            {chall_id for chall_id in self._launching if chall_id in event_challenge_ids},
            config["autosolve"]["retry_failed_after_s"],
            len(challenges),
            now=time.time(),
        )

        return {
            "event_id": event_id,
            "exists": True,
            "event_status": event.status,
            "autosolve": config["autosolve"],
            "running": snapshot["running"],
            "last_cycle_at": snapshot["last_cycle_at"],
            "last_refresh_at": snapshot["last_refresh_at"],
            "last_error": snapshot["last_error"],
            "last_launches": snapshot["last_launches"],
            "stopped_at": snapshot["stopped_at"],
            "active_count": len(active_challenges),
            "eligible_count": len(eligible),
            "team_name": team_name,
            "current_rank": leaderboard_snapshot.get("current_rank"),
            "current_score": leaderboard_snapshot.get("current_score"),
            "challenge_counts": {
                "total": len(challenges),
                "solved": len([chall for chall in challenges if chall.status == "Solved"]),
                "failed": len([chall for chall in challenges if chall.status == "Failed"]),
                "solving": len([chall for chall in challenges if chall.status == "Solving"]),
                "unsolved": len([chall for chall in challenges if chall.status == "Unsolved"]),
            },
            "active_challenges": active_challenges,
        }

    def get_global_stats(self) -> Dict[str, Any]:
        """Calculate detailed statistics across all competitions."""
        with SessionLocal() as session:
            events = session.query(CTFEvent).all()
            challenges = session.query(CTFChallenge).all()
            
            total_points = sum([c.points for c in challenges])
            earned_points = sum([c.points for c in challenges if c.status == "Solved"])
            
            cat_stats = {}
            for c in challenges:
                cat = c.category or "Unknown"
                if cat not in cat_stats:
                    cat_stats[cat] = {"total": 0, "solved": 0}
                cat_stats[cat]["total"] += 1
                if c.status == "Solved":
                    cat_stats[cat]["solved"] += 1
            
            top_cats = sorted(cat_stats.items(), key=lambda x: x[1]["solved"], reverse=True)[:5]

            return {
                "event_count": len(events),
                "total_challenges": len(challenges),
                "solved_challenges": len([c for c in challenges if c.status == "Solved"]),
                "total_points": total_points,
                "earned_points": earned_points,
                "active_solvers": len(self._active_tasks),
                "top_categories": [{"name": k, "solved": v["solved"], "total": v["total"]} for k, v in top_cats]
            }

    def get_all_templates(self) -> List[Dict[str, Any]]:
        with SessionLocal() as session:
            temps = session.query(CTFPromptTemplate).all()
            return [{
                "id": t.id,
                "category": t.category,
                "template": t.template,
                "description": t.description
            } for t in temps]

    def save_prompt_template(self, category: str, template: str, description: str = ""):
        with SessionLocal() as session:
            existing = session.query(CTFPromptTemplate).filter_by(category=category.lower()).first()
            if existing:
                existing.template = template
                existing.description = description
            else:
                new_temp = CTFPromptTemplate(
                    category=category.lower(),
                    template=template,
                    description=description
                )
                session.add(new_temp)
            session.commit()

    def get_template_for_category(self, category: str) -> str:
        """Fetch the specific template for a category or fallback to default."""
        with SessionLocal() as session:
            temp = session.query(CTFPromptTemplate).filter_by(category=category.lower()).first()
            if temp:
                return temp.template
            
            default = session.query(CTFPromptTemplate).filter_by(category="default").first()
            if default:
                return default.template
            
            return (
                "CTF CHALLENGE SOLVER MODE\n"
                "Challenge: {challenge_name}\n"
                "Category: {category}\n"
                "Description: {description}\n"
                "Flag Format: {flag_format}\n\n"
                "Workspace: {workspace_path}\n"
                "Task: Solve this challenge and find the flag. Use your tools to analyze files. "
                "When found, output: FLAG: <flag_value>"
            )

    @staticmethod
    def _build_workspace_snapshot(chall: CTFChallenge, workspace_path: str) -> str:
        snapshot_lines: List[str] = []
        expected_files = getattr(chall, "files", None) or []
        if expected_files:
            expected_names = [f.get("name") or os.path.basename(f.get("local_path") or "") for f in expected_files]
            expected_names = [name for name in expected_names if name][:6]
            snapshot_lines.append(
                "Platform attachments recorded: "
                + (", ".join(expected_names) if expected_names else "yes")
            )
        else:
            snapshot_lines.append("Platform attachments recorded: none")

        local_files: List[str] = []
        html_like: List[str] = []
        workspace_exists = os.path.isdir(workspace_path)
        if workspace_exists:
            for root, _, files in os.walk(workspace_path):
                for name in files:
                    rel_path = os.path.relpath(os.path.join(root, name), workspace_path).replace("\\", "/")
                    local_files.append(rel_path)
                    if len(local_files) >= 12:
                        break
                if len(local_files) >= 12:
                    break

            for rel_path in local_files[:5]:
                abs_path = os.path.join(workspace_path, rel_path)
                try:
                    with open(abs_path, "r", encoding="utf-8", errors="ignore") as handle:
                        sample = handle.read(512)
                    lowered = sample.lower()
                    if "<html" in lowered or "403 forbidden" in lowered or "ctfd" in lowered:
                        html_like.append(rel_path)
                except OSError:
                    continue

        if not workspace_exists:
            snapshot_lines.append("Local workspace status: missing")
        elif not local_files:
            snapshot_lines.append("Local workspace status: empty")
        else:
            snapshot_lines.append(f"Local workspace files ({len(local_files)} sampled): {', '.join(local_files[:8])}")

        if html_like:
            snapshot_lines.append(
                "Possible bad downloads detected: "
                + ", ".join(html_like[:4])
                + " look like saved HTML/error pages instead of real artifacts"
            )

        return "\n".join(snapshot_lines)

    @staticmethod
    def _summarize_similar_solves(chall: CTFChallenge) -> str:
        if SessionLocal is None:
            return "No recent solved-history examples recorded for this category."
        with SessionLocal() as session:
            query = (
                session.query(CTFChallenge, CTFEvent)
                .join(CTFEvent, CTFChallenge.event_id == CTFEvent.id)
                .filter(CTFChallenge.status == "Solved", CTFChallenge.id != chall.id)
            )
            if chall.category:
                query = query.filter(CTFChallenge.category == chall.category)

            rows = query.order_by(CTFChallenge.last_attempt.desc(), CTFChallenge.created_at.desc()).limit(4).all()

        if not rows:
            return "No recent solved-history examples recorded for this category."

        history_lines: List[str] = []
        for solved_chall, solved_event in rows:
            tags = infer_tactic_tags([
                solved_chall.description or "",
                solved_chall.solver_logs or "",
            ])
            tag_text = ", ".join(tags[:4]) if tags else "general analysis"
            history_lines.append(
                f"- {solved_event.name} / {solved_chall.name}: tactics seen -> {tag_text}"
            )
        return "\n".join(history_lines)

    def _build_prompt(self, chall, event, workspace_path, sandbox_id=None, prior_context=""):
        challenge_meta = dict(getattr(chall, "challenge_meta", None) or {})
        return build_challenge_prompt(
            challenge_id=chall.id,
            challenge_name=chall.name,
            category=chall.category or "misc",
            description=chall.description or "",
            points=chall.points,
            flag_format=event.flag_format or "",
            event_name=event.name,
            workspace_path=workspace_path,
            files_meta=chall.files or [],
            sandbox_id=sandbox_id,
            connection_info=challenge_meta.get("connection_info", ""),
            hints=challenge_meta.get("hints", []),
            tags=challenge_meta.get("tags", []),
            solves=challenge_meta.get("solves"),
            prior_context=prior_context,
            similar_solves=self._summarize_similar_solves(chall),
        )

    @staticmethod
    def _build_scope_manifest_text(chall, event, local_dir: str) -> str:
        challenge_meta = dict(getattr(chall, "challenge_meta", None) or {})
        hints = challenge_meta.get("hints", []) or []
        visible_hints: List[str] = []
        for hint in hints:
            if isinstance(hint, dict):
                content = str(hint.get("content") or "").strip()
                if content:
                    visible_hints.append(content)
            else:
                content = str(hint).strip()
                if content:
                    visible_hints.append(content)

        connection_info = str(challenge_meta.get("connection_info") or "").strip() or "none"
        files = getattr(chall, "files", None) or []
        attachment_names = [f.get("name") or os.path.basename(f.get("local_path") or "") for f in files]
        attachment_names = [name for name in attachment_names if name]
        lines = [
            "EMMU CHALLENGE SCOPE",
            f"Event: {getattr(event, 'name', 'unknown')}",
            f"Challenge: {getattr(chall, 'name', 'unknown')}",
            f"Category: {getattr(chall, 'category', 'unknown') or 'unknown'}",
            f"Points: {getattr(chall, 'points', 'unknown')}",
            f"Challenge root: {local_dir}",
            f"Primary artifact directory: {os.path.join(local_dir, 'distfiles')}",
            f"Primary scratch directory: {os.path.join(local_dir, 'workspace')}",
            f"Connection info: {connection_info}",
            "Platform attachments: " + (", ".join(attachment_names[:8]) if attachment_names else "none"),
            "",
            "DESCRIPTION:",
            str(getattr(chall, "description", "") or "No description provided.").strip(),
            "",
            "WORKSPACE LAYOUT:",
            "- distfiles/ contains the original challenge attachments downloaded from the platform.",
            "- EMMU_SCOPE.txt is the main scope brief for this challenge.",
            "- workspace/ is only for generated notes, scripts, exploits, and scratch files.",
            "- workspace/EMMU_SCOPE.txt is a mirrored copy of the same scope brief for tools/scripts launched from workspace/.",
            "",
            "LAYOUT EXAMPLE:",
            "<challenge_root>/",
            "|-- distfiles/",
            "|-- EMMU_SCOPE.txt",
            "`-- workspace/",
            "    `-- EMMU_SCOPE.txt",
            "",
            "RULES:",
            "- Stay inside this challenge directory only.",
            "- Do not inspect sibling challenge folders under the event root.",
            "- Read EMMU_SCOPE.txt before saying the challenge has no context.",
            "- If distfiles is empty and platform attachments are none, the challenge surface is likely in the description, hints, or remote service.",
            "- Generated helper scripts belong in the workspace directory for this challenge.",
            "- If the challenge has a remote instance, a local solve is only an intermediate step. Move your solver/exploit to the remote target before calling it done.",
        ]
        if visible_hints:
            lines.extend(["", "VISIBLE HINTS:"])
            lines.extend([f"- {hint}" for hint in visible_hints[:8]])
        return "\n".join(lines).strip() + "\n"

    def _write_challenge_scope_manifest(self, chall, event, local_dir: str) -> None:
        manifest = self._build_scope_manifest_text(chall, event, local_dir)
        for path in (
            os.path.join(local_dir, "EMMU_SCOPE.txt"),
            os.path.join(local_dir, "workspace", "EMMU_SCOPE.txt"),
        ):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(manifest)

    @staticmethod
    def _prepare_host_solver_command(command: str, local_dir: str) -> Optional[Tuple[List[str], Dict[str, str], str]]:
        raw = (command or "").strip()
        if not raw:
            return None
        if any(meta in raw for meta in ("&&", "||", ";", "|", ">", "<")):
            return None
        try:
            tokens = shlex.split(raw, posix=os.name != "nt")
        except ValueError:
            return None
        if not tokens:
            return None

        env_overrides: Dict[str, str] = {}
        while tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*$", tokens[0]):
            key, _, value = tokens.pop(0).partition("=")
            env_overrides[key] = value
        if not tokens:
            return None

        interpreter = os.path.basename(tokens[0]).lower()
        script_index = 0
        if interpreter in {"python", "python3", "py"}:
            tokens[0] = sys.executable or tokens[0]
            script_index = 1
        elif interpreter in {"bash", "sh"}:
            script_index = 1

        if script_index >= len(tokens):
            return None

        script_token = tokens[script_index]
        if script_token.startswith("-"):
            return None

        local_root = os.path.abspath(local_dir)
        candidates = []
        if os.path.isabs(script_token):
            candidates.append(script_token)
        else:
            candidates.append(os.path.join(local_root, script_token))
            candidates.append(os.path.join(local_root, "workspace", script_token))

        script_path = None
        for candidate in candidates:
            resolved = os.path.abspath(candidate)
            try:
                if os.path.commonpath([local_root, resolved]) != local_root:
                    continue
            except ValueError:
                continue
            if os.path.isfile(resolved):
                script_path = resolved
                break
        if not script_path:
            return None

        tokens[script_index] = script_path
        return tokens, env_overrides, script_path

    async def run_ctf_solver_command(
        self,
        challenge_id: str,
        command: str,
        timeout_s: Optional[int] = None,
    ) -> Dict[str, Any]:
        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall or not chall.event:
                return {"ok": False, "error": "Challenge not found."}
            local_dir = os.path.join(
                self.workspace_root,
                chall.event.name.replace(" ", "_"),
                chall.name.replace(" ", "_"),
            )
            flag_format = chall.event.flag_format

        prepared = self._prepare_host_solver_command(command, local_dir)
        if not prepared:
            self._append_challenge_log(
                challenge_id,
                f"\n[{time.strftime('%H:%M:%S')}] [SOLVER-RUN] Rejected unsafe or out-of-scope command: {command}\n",
            )
            return {"ok": False, "error": "Unsafe or out-of-scope command."}

        argv, env_overrides, script_path = prepared
        timeout_s = max(1, min(300, int(timeout_s or self.HOST_AUTOEXEC_TIMEOUT_S)))
        cwd = os.path.dirname(script_path) or local_dir
        script_name = os.path.basename(script_path)
        self._append_challenge_log(
            challenge_id,
            f"\n[{time.strftime('%H:%M:%S')}] [SOLVER-RUN] Running host-side solver command: {' '.join(argv)}\n",
        )
        env = os.environ.copy()
        env.update(env_overrides)

        try:
            completed = await asyncio.to_thread(
                subprocess.run,
                argv,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                env=env,
            )
        except subprocess.TimeoutExpired:
            self._append_challenge_log(
                challenge_id,
                f"\n[{time.strftime('%H:%M:%S')}] [SOLVER-RUN] Timed out after {timeout_s}s while running {script_name}.\n",
            )
            return {"ok": False, "error": f"Timed out after {timeout_s}s.", "script": script_name}
        except Exception as exc:
            self._append_challenge_log(
                challenge_id,
                f"\n[{time.strftime('%H:%M:%S')}] [SOLVER-RUN] Command failed: {exc}\n",
            )
            return {"ok": False, "error": str(exc), "script": script_name}

        raw_output = "\n".join(
            part for part in ((completed.stdout or "").strip(), (completed.stderr or "").strip()) if part
        ).strip()
        public_output = self._sanitize_response_for_logs(raw_output) if raw_output else "[no output]"
        self._append_challenge_log(
            challenge_id,
            (
                f"\n[{time.strftime('%H:%M:%S')}] [SOLVER-RUN] Output from {script_name}:\n"
                f"{public_output}\n"
            ),
        )

        candidates = self._extract_verification_candidates(raw_output, flag_format)
        if not candidates:
            fallback = self._extract_flag_from_response(raw_output, flag_format)
            candidates = [fallback] if fallback else []
        if not candidates:
            raw_candidates = []
            for candidate in self._find_flag_candidates(raw_output):
                if flag_format:
                    try:
                        if not re.fullmatch(flag_format, candidate):
                            continue
                    except re.error:
                        pass
                raw_candidates.append(candidate)
            candidates = raw_candidates[:1] if len(raw_candidates) == 1 else []

        return {
            "ok": True,
            "script": script_name,
            "returncode": completed.returncode,
            "output": public_output,
            "candidates": candidates,
        }

    @staticmethod
    def _swarm_role_hint(agent_id: str) -> str:
        role_map = {
            "agent_1": "Primary role: inspect files, metadata, encodings, and static artifacts first.",
            "agent_2": "Primary role: try alternate transforms, crypto/decode paths, and logic pivots.",
            "agent_3": "Primary role: focus on runtime interaction, service probing, or exploit execution paths.",
        }
        return role_map.get(agent_id, "Primary role: pursue a unique technical path and avoid duplication.")

    @staticmethod
    def _filter_bridges_by_event_selection(bridges: List[Any], enabled_agents: Optional[List[str]] = None) -> List[Any]:
        selected_ids = {
            str(agent_id).strip()
            for agent_id in (enabled_agents or [])
            if str(agent_id).strip()
        }
        if not selected_ids:
            return bridges

        selected_bridge_ids = {
            agent_id for agent_id in selected_ids if BRIDGE_MANAGER.get_bridge(agent_id) is not None
        }
        if not selected_bridge_ids:
            return []

        return [bridge for bridge in bridges if bridge.bridge_id in selected_bridge_ids]

    def _select_solver_bridges(self, event_config: Dict[str, Any], enabled_agents: Optional[List[str]] = None):
        bridges = self._filter_bridges_by_event_selection(
            BRIDGE_MANAGER.get_preferred_bridges(),
            enabled_agents,
        )
        workflow = self.normalize_solver_workflow(event_config.get("solver_workflow"))
        if workflow != "single_bridge" or len(bridges) <= 1:
            return workflow, bridges

        with self._single_bridge_lock:
            bridge = bridges[self._single_bridge_cursor % len(bridges)]
            self._single_bridge_cursor += 1
        return workflow, [bridge]

    @staticmethod
    def _select_emmuaterasu_backends(enabled_agents: Optional[List[str]] = None):
        return resolve_enabled_backends(enabled_agents)

    @classmethod
    def _get_swarm_rounds(cls) -> int:
        try:
            configured = int(os.getenv("EMMU_CTF_SWARM_ROUNDS", str(cls.DEFAULT_SWARM_ROUNDS)))
        except (TypeError, ValueError):
            configured = cls.DEFAULT_SWARM_ROUNDS
        return max(1, min(5, configured))

    @staticmethod
    def _build_swarm_round_prompt(base_prompt, agent_id, round_index, 
                                   workflow="collaborative_swarm", prior_logs=""):
        return build_round_prompt(base_prompt, agent_id, round_index, workflow, prior_logs)

    @staticmethod
    def _sanitize_flag_candidate(flag: str) -> str:
        candidate = (flag or "").strip()
        candidate = candidate.strip("`")
        candidate = candidate.strip()
        candidate = candidate.strip("`")
        candidate = candidate.strip("\"'")
        candidate = re.sub(r"^[`'\"]+|[`'\"]+$", "", candidate).strip()
        return candidate

    @staticmethod
    def _looks_like_flag(candidate: str) -> bool:
        if not candidate:
            return False
        lowered = candidate.lower()
        if "..." in candidate or "<flag" in lowered or "flag_value" in lowered:
            return False
        if "{" not in candidate or "}" not in candidate:
            return False
        return re.fullmatch(r"[A-Za-z0-9_!@#$%^&*+=:./\\-]{2,64}\{[^{}\n]{1,256}\}", candidate) is not None

    @classmethod
    def _find_flag_candidates(cls, text: str) -> List[str]:
        seen: List[str] = []
        for match in re.finditer(r"([A-Za-z0-9_!@#$%^&*+=:./\\-]{2,64}\{[^{}\n]{1,256}\})", text or ""):
            candidate = cls._sanitize_flag_candidate(match.group(1))
            if cls._looks_like_flag(candidate) and candidate not in seen:
                seen.append(candidate)
        return seen

    @staticmethod
    def _sanitize_response_for_logs(response: str) -> str:
        if not response:
            return response

        sanitized = response
        workspace_root = os.path.normpath(Config.WORKSPACE_DIR).replace("\\", "/").rstrip("/")
        if workspace_root:
            sanitized = sanitized.replace(workspace_root, "[workspace]")
        sanitized = sanitized.replace("/challenge/distfiles", "[sandbox files]")

        sanitized = re.sub(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
            "[challenge-id]",
            sanitized,
        )

        tool_names = [
            "get_ctf_challenge_logs",
            "get_swarm_findings",
            "broadcast_finding",
            "verify_flag",
            "search_skills_knowledge",
            "list_mcp_resources",
            "list_mcp_resource_templates",
            "read_mcp_resource",
        ]
        for tool_name in tool_names:
            sanitized = re.sub(rf"\b{re.escape(tool_name)}\b", "internal tool", sanitized)

        replacements = {
            "unknown MCP server 'emmu'": "internal tool bridge unavailable",
            "The required emmu MCP tools are not exposed here.": "The internal verification bridge is unavailable in this session.",
            "The requested emmu MCP tools, including `verify_flag`, are not exposed in this session, so MCP-side verification was not possible here.": "The internal verification bridge was unavailable in this session, so platform verification could not be performed from inside the agent response.",
            "The requested emmu MCP actions (`get_ctf_challenge_logs`, `get_swarm_findings`, `broadcast_finding`, `verify_flag`) are not exposed in this session, so MCP-side verification could not be performed here.": "The internal verification bridge was unavailable in this session, so platform verification could not be performed from inside the agent response.",
            "Empty MCP resource/template listings are not evidence that emmu tools are unavailable.": "Empty internal resource listings do not prove the verification bridge is unavailable.",
        }
        for old, new in replacements.items():
            sanitized = sanitized.replace(old, new)

        sanitized_lines: List[str] = []
        for raw_line in sanitized.splitlines():
            line = raw_line
            lowered = line.lower()

            if line.strip().startswith("FLAG:"):
                sanitized_lines.append(line)
                continue

            if "internal tool" in line or "mcp" in lowered:
                sanitized_lines.append("Internal tool bridge unavailable in this session.")
                continue

            if "docker daemon socket" in lowered or "operation not permitted" in lowered:
                sanitized_lines.append("Direct sandbox or outbound network access was blocked in this session.")
                continue

            sanitized_lines.append(line)

        return "\n".join(sanitized_lines)

    @classmethod
    def _extract_explicit_flag_candidates(
        cls,
        response: str,
        flag_format: Optional[str],
    ) -> List[str]:
        seen: List[str] = []
        for raw_line in (response or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue

            match = re.match(r"^(?:FINAL\s+)?FLAG\s*:\s*(.+)$", line, flags=re.IGNORECASE)
            if not match:
                continue

            candidate = cls._sanitize_flag_candidate(match.group(1))
            if not candidate or not cls._looks_like_flag(candidate):
                continue

            if flag_format:
                try:
                    if not re.fullmatch(flag_format, candidate):
                        continue
                except re.error:
                    pass

            if candidate not in seen:
                seen.append(candidate)

        return seen

    @classmethod
    def _extract_structured_flag_candidates(
        cls,
        response: str,
        flag_format: Optional[str],
    ) -> List[str]:
        current_section = ""
        structured_sections = {"CMD", "FINDINGS", "KEY_FINDINGS", "HYPOTHESIS"}
        blocked_markers = (
            "placeholder",
            "example",
            "not emitting",
            "not outputting",
            "not submitting",
            "withheld",
            "redacted",
        )
        seen: List[str] = []

        for raw_line in (response or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if re.fullmatch(r"\[[A-Z_]+\]", line):
                current_section = line.strip("[]").upper()
                continue
            if current_section not in structured_sections:
                continue

            lowered = line.lower()
            if any(marker in lowered for marker in blocked_markers):
                continue

            for candidate in cls._find_flag_candidates(line):
                if flag_format:
                    try:
                        if not re.fullmatch(flag_format, candidate):
                            continue
                    except re.error:
                        pass
                if candidate not in seen:
                    seen.append(candidate)

        return seen if len(seen) == 1 else []

    @classmethod
    def _extract_verification_candidates(
        cls,
        response: str,
        flag_format: Optional[str],
    ) -> List[str]:
        explicit = cls._extract_explicit_flag_candidates(response, flag_format)
        if explicit:
            return explicit
        return cls._extract_structured_flag_candidates(response, flag_format)

    @classmethod
    def _extract_flag_from_response(cls, response: str, flag_format: Optional[str]) -> Optional[str]:
        candidates = cls._extract_verification_candidates(response, flag_format)
        return candidates[0] if candidates else None

    @staticmethod
    def _is_already_solved_status(status: str) -> bool:
        return (status or "").startswith("ALREADY SOLVED")

    async def _run_swarm_campaign(
        self,
        challenge_id: str,
        prompt: str,
        bridges: List[Any],
        workflow: str,
        campaign_index: int = 1,
    ) -> List[Tuple[str, str]]:
        candidate_flags: List[Tuple[str, str]] = []
        seen_candidates: Set[str] = set()
        swarm_rounds = self._get_swarm_rounds()
        previous_fingerprints: Dict[str, str] = {}
        stagnant_rounds = 0

        for round_index in range(1, swarm_rounds + 1):
            prior_logs = ""
            if round_index > 1:
                with SessionLocal() as _s:
                    _c = _s.query(CTFChallenge).filter_by(id=challenge_id).first()
                    prior_logs = (_c.solver_logs or "") if _c else ""

            swarm_tasks: Dict[str, str] = {}
            session_to_agent: Dict[str, str] = {}
            for i in range(1, len(bridges) + 1):
                agent_id = f"agent_{i}"
                round_prompt = self._build_swarm_round_prompt(
                    prompt, agent_id, round_index, workflow, prior_logs
                )
                session_id = f"ctf_{challenge_id}_campaign_{campaign_index}_{agent_id}_round_{round_index}"
                session_to_agent[session_id] = agent_id
                swarm_tasks[session_id] = self._inject_unread_findings_into_prompt(
                    challenge_id,
                    agent_id,
                    round_prompt,
                )

            results = await BRIDGE_MANAGER.run_swarm_with_bridges(swarm_tasks, bridges)
            round_summaries: List[str] = []
            current_fingerprints: Dict[str, str] = {}
            round_findings = 0

            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if not chall:
                    return candidate_flags
                flag_format = chall.event.flag_format if chall.event else None

            for session_id, response in results.items():
                agent_id = session_to_agent.get(session_id, session_id)
                response = (response or "").strip()
                if not response:
                    response = "[ERROR] Bridge returned an empty response."
                public_response = self._sanitize_response_for_logs(response)
                current_fingerprints[agent_id] = self._normalize_response_fingerprint(public_response)

                self._append_challenge_log(
                    challenge_id,
                    f"\n[{time.strftime('%H:%M:%S')}] {agent_id} Response:\n{public_response}\n",
                )
                extracted_finding = self._extract_swarm_finding_from_response(public_response)
                if extracted_finding and self.record_swarm_finding(challenge_id, agent_id, extracted_finding):
                    round_findings += 1
                explicit_candidates = self._extract_verification_candidates(
                    response,
                    flag_format,
                )
                for candidate in explicit_candidates:
                    if candidate in seen_candidates:
                        continue
                    seen_candidates.add(candidate)
                    candidate_flags.append((candidate, agent_id))

                summary = self._summarize_agent_response(public_response)
                if explicit_candidates:
                    summary = f"{summary} Candidate flag reported for verification."
                round_summaries.append(f"- {agent_id}: {summary}")

            repeated_agents = sum(
                1
                for agent_id, fingerprint in current_fingerprints.items()
                if previous_fingerprints.get(agent_id) == fingerprint
            )
            previous_fingerprints = current_fingerprints

            discord_summary = [f"[Round {round_index}] Solver summary"]
            discord_summary.extend(round_summaries)
            if round_findings:
                discord_summary.append(f"Shared {round_findings} new high-signal finding(s) across the swarm.")
            if candidate_flags:
                discord_summary.append(
                    f"Verification queue prepared with {min(len(candidate_flags), self._get_max_flag_candidates_per_run())} candidate flag(s)."
                )
            elif repeated_agents == len(current_fingerprints) and current_fingerprints:
                discord_summary.append("No new progress versus the previous round; stopping early to avoid loop spam.")
            elif repeated_agents:
                self.record_swarm_finding(
                    challenge_id,
                    "coordinator",
                    (
                        f"Round {round_index}: repeated output detected for {repeated_agents} agent(s). "
                        "Pivot to a different tool class, attack surface, or hypothesis before the next round."
                    ),
                )

            await self._send_discord_challenge_message(challenge_id, "\n".join(discord_summary))

            if candidate_flags:
                break
            if repeated_agents == len(current_fingerprints) and current_fingerprints:
                stagnant_rounds += 1
            else:
                stagnant_rounds = 0
            if stagnant_rounds >= 1:
                self._append_challenge_log(
                    challenge_id,
                    (
                        f"\n[{time.strftime('%H:%M:%S')}] [LOOP-DETECT] "
                        "All swarm agents repeated the prior round response. Stopping early.\n"
                    ),
                )
                break

        return candidate_flags

    async def _run_emmuaterasu_campaign(
        self,
        challenge_id: str,
        prompt: str,
        backends: List[Any],
        campaign_index: int = 1,
    ) -> List[Tuple[str, str]]:
        coordinator = EmmuaterasuCoordinator(
            challenge_id=challenge_id,
            base_prompt=prompt,
            backends=backends,
            campaign_index=campaign_index,
        )
        result = await coordinator.run()
        candidate_flags: List[Tuple[str, str]] = []
        seen_candidates: Set[str] = set()
        round_findings = 0
        round_summaries: List[str] = []

        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall:
                return candidate_flags
            flag_format = chall.event.flag_format if chall.event else None

        for turn in result.turns:
            response = (turn.response or "").strip() or "[ERROR] Backend returned an empty response."
            public_response = self._sanitize_response_for_logs(response)
            self._append_challenge_log(
                challenge_id,
                (
                    f"\n[{time.strftime('%H:%M:%S')}] "
                    f"[EMMUATERASU/{turn.phase}/{turn.role}] "
                    f"{turn.backend_id} Response:\n{public_response}\n"
                ),
            )

            extracted_finding = self._extract_swarm_finding_from_response(public_response) or turn.findings
            if extracted_finding and self.record_swarm_finding(
                challenge_id,
                f"{turn.role}:{turn.backend_id}",
                extracted_finding,
            ):
                round_findings += 1

            explicit_candidates = self._extract_verification_candidates(
                response,
                flag_format,
            )
            if not explicit_candidates:
                explicit_candidates = [candidate for candidate in turn.candidates if candidate]

            for candidate in explicit_candidates:
                if candidate in seen_candidates:
                    continue
                seen_candidates.add(candidate)
                candidate_flags.append((candidate, turn.backend_id))

            summary = self._summarize_agent_response(public_response)
            if explicit_candidates:
                summary = f"{summary} Candidate flag queued."
            round_summaries.append(
                f"- {turn.phase}/{turn.role} via {turn.backend_id}: {summary}"
            )

        discord_summary = [f"[Emmuaterasu campaign {campaign_index}] {result.summary or 'Advanced solver summary'}"]
        discord_summary.extend(round_summaries[:8])
        if round_findings:
            discord_summary.append(
                f"Shared {round_findings} new high-signal finding(s) across Emmuaterasu."
            )
        if candidate_flags:
            discord_summary.append(
                f"Verification queue prepared with {min(len(candidate_flags), self._get_max_flag_candidates_per_run())} candidate flag(s)."
            )
        await self._send_discord_challenge_message(challenge_id, "\n".join(discord_summary))
        return candidate_flags

    async def _refresh_challenge_details(self, challenge_id: str):
        """Refresh full challenge metadata before solving."""
        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall:
                return
            event = chall.event
            client = self._get_client(event) if event else None
            if not client or not chall.external_id:
                return

        try:
            details = await client.get_challenge_details(chall.external_id)
        except Exception as exc:
            logger.warning(f"Challenge detail refresh failed for {challenge_id}: {exc}")
            return

        if not details:
            return

        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall:
                return
            chall.name = details.get("name", chall.name)
            chall.category = details.get("category", chall.category)
            chall.description = details.get("description", chall.description)
            chall.points = details.get("points", chall.points)
            if details.get("files") is not None:
                chall.files = details.get("files", [])
            merged_meta = dict(chall.challenge_meta or {})
            merged_meta.update(details.get("metadata") or {})
            chall.challenge_meta = merged_meta
            session.commit()

    def _build_followup_prompt(
        self,
        challenge_id: str,
        local_dir: str,
        sandbox_id: Optional[str],
    ) -> str:
        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall or not chall.event:
                return ""
            prior_context = self._build_attempt_context(chall.solver_logs)
            return self._build_prompt(
                chall,
                chall.event,
                local_dir,
                sandbox_id,
                prior_context=prior_context,
            )

    async def solve_challenge(self, challenge_id: str, preserve_context: bool = False):
        """Launch the EMMU AI solver on a challenge."""
        sandbox_id = None
        try:
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if not chall:
                    return
                
                event = chall.event
                event_config = self._get_event_config(event)

                # FIX: Write "Solving" status to DB immediately, before any awaits.
                # This ensures refresh_event_challenges sees the correct status even if
                # it runs concurrently right after the task is created.
                prior_context = self._build_attempt_context(chall.solver_logs) if preserve_context else ""
                self._reset_solver_attempt_state(chall, preserve_history=preserve_context)
                session.commit()

                event_name = event.name
                chall_name = chall.name
                chall_id = chall.id

            await self._send_discord_challenge_message(
                challenge_id,
                f"[{time.strftime('%H:%M:%S')}] Starting solver attempt for {event_name} / {chall_name}",
            )

            await self._refresh_challenge_details(challenge_id)

            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if not chall:
                    return
                event_name = chall.event.name if chall.event else event_name
                chall_name = chall.name

            # 1. Download files to workspace
            local_dir = os.path.join(self.workspace_root, event_name.replace(" ", "_"), chall_name.replace(" ", "_"))
            os.makedirs(local_dir, exist_ok=True)
            os.makedirs(os.path.join(local_dir, "distfiles"), exist_ok=True)
            os.makedirs(os.path.join(local_dir, "workspace"), exist_ok=True)
            
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                await self._download_challenge_files(chall, local_dir)
                self._write_challenge_scope_manifest(chall, chall.event, local_dir)
                session.commit()
            
            # 2. Setup Docker Sandbox
            # FIX: Shield the docker rm + docker run calls so that an external CancelledError
            # arriving during sandbox startup doesn't leave a zombie container — the subprocess
            # still completes, then CancelledError is re-raised and caught by the finally block.
            sandbox_id = f"ctf-sandbox-{chall_id[:8]}"
            logger.info(f"Starting Docker sandbox: {sandbox_id}")

            await asyncio.shield(
                asyncio.to_thread(
                    subprocess.run,
                    ["docker", "rm", "-f", sandbox_id],
                    capture_output=True
                )
            )
            sandbox_image = await asyncio.shield(asyncio.to_thread(self._ensure_ctf_sandbox_image))
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if chall:
                    chall.solver_logs += (
                        f"\n[{time.strftime('%H:%M:%S')}] [SANDBOX] Using image: {sandbox_image}\n"
                    )
                    session.commit()
            distfiles_dir = os.path.join(local_dir, "distfiles").replace("\\", "/")
            workspace_dir = os.path.join(local_dir, "workspace").replace("\\", "/")
            await asyncio.shield(
                asyncio.to_thread(
                    self._start_ctf_sandbox_container,
                    sandbox_id,
                    distfiles_dir,
                    workspace_dir,
                    sandbox_image,
                )
            )
            
            # 3. Prepare Solver Prompt
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                prompt = self._build_prompt(
                    chall,
                    chall.event,
                    local_dir,
                    sandbox_id,
                    prior_context=prior_context,
                )
                event_enabled_agents = list(chall.event.enabled_agents or []) if chall and chall.event else []
                logger.info(f"CTF solver using enabled_agents for event: {event_enabled_agents}")
                # Log detailed agent info from the manager for debugging agent-selection mismatches
                available_agents_info = []
                try:
                    for a in getattr(EMMU_MANAGER, "agents", []):
                        available_agents_info.append({
                            "id": getattr(a, "id", None),
                            "name": getattr(a, "name", None),
                            "bridge_id": getattr(a, "bridge_id", None),
                        })
                except Exception:
                    available_agents_info = []
                logger.info("Available internal agents: %s", available_agents_info)
                session.commit()

            # 4. Select the execution backend strategy
            workflow = self.normalize_solver_workflow(event_config.get("solver_workflow"))
            bridges = []
            emmuaterasu_backends = []
            if workflow == "emmuaterasu":
                emmuaterasu_backends = self._select_emmuaterasu_backends(event_enabled_agents)
            else:
                workflow, bridges = self._select_solver_bridges(event_config, event_enabled_agents)
            if workflow != "emmuaterasu" and not bridges:
                # No external bridges configured — fall back to internal orchestrator/agents
                logger.info("No bridges enabled for CTF solver; falling back to orchestrator agents.")
                try:
                    ok, reply, provider = await run_prompt_with_fallback(prompt, prompt, allowed_agent_ids=event_enabled_agents)
                except Exception as e:
                    logger.error(f"Fallback orchestrator error: {e}")
                    with SessionLocal() as session:
                        chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                        chall.status = "Failed"
                        chall.solver_logs += f"\n[ERROR] No bridge available and orchestrator fallback failed: {e}"
                        session.commit()
                    return

                with SessionLocal() as session:
                    chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                    chall.solver_logs += f"\n[BRIDGE FALLBACK -> {provider}]\n{reply}\n"
                    # Attempt to extract a flag from the single-agent reply
                    event = chall.event
                    flag = None
                    try:
                        flag = self._extract_flag_from_response(reply or "", (event.flag_format if event else None))
                    except Exception:
                        flag = None

                    if flag:
                        chall.found_flag = flag
                        session.commit()
                        logger.info(f"CTF solver fallback found flag for {challenge_id}: {flag}")
                        # Try to auto-verify / submit via event API client if available
                        event_obj = chall.event
                        client = self._get_client(event_obj) if event_obj else None
                        if client:
                            allowed, status = self.prepare_flag_submission(challenge_id, flag, provider or "solver")
                            chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] [FALLBACK-AUTO-VERIFY] {status}\n"
                            session.commit()
                            if allowed:
                                try:
                                    submission = await client.submit_flag(chall.external_id, flag)
                                except Exception as exc:
                                    self.abort_flag_submission(challenge_id, flag)
                                    chall.status = "Failed"
                                    chall.solver_logs += f"\n[FALLBACK-AUTO-VERIFY] Error submitting flag: {exc}\n"
                                    session.commit()
                                    return
                                else:
                                    if submission.is_error:
                                        self.abort_flag_submission(challenge_id, flag)
                                        chall.status = "Failed"
                                        chall.solver_logs += f"\n[FALLBACK-AUTO-VERIFY] Submission error: {submission.display or submission.message}\n"
                                        session.commit()
                                        return
                                    # successful submission
                                    self.complete_flag_submission(challenge_id, flag, provider or "solver", submission.is_correct)
                                    chall.found_flag = chall.found_flag or flag
                                    if submission.is_correct:
                                        chall.status = "Solved"
                                        chall.solver_logs += f"\n[FALLBACK-AUTO-VERIFY] {submission.display or 'CORRECT - flag accepted.'}\n"
                                        session.commit()
                                        await self._send_discord_challenge_message(
                                            challenge_id,
                                            f"[FALLBACK-AUTO-VERIFY] {submission.display or 'CORRECT - flag accepted.'}",
                                        )
                                        await self._send_discord_event_message(
                                            event_obj.id,
                                            f"✅ Solved: {chall.name} (Done) @{chall.category} (||{chall.found_flag or found_flag}||)",
                                        )
                                        return
                                    else:
                                        chall.status = "Solving"
                                        chall.solver_logs += f"\n[FALLBACK-AUTO-VERIFY] {submission.display or 'INCORRECT - flag rejected.'}\n"
                                        session.commit()
                                        return
                        else:
                            # No client available; mark solved locally
                            chall.status = "Solved"
                            session.commit()
                            return

                    chall.status = "Failed"
                    session.commit()
                return

            if workflow == "emmuaterasu" and not emmuaterasu_backends:
                logger.info("No execution backends enabled for Emmuaterasu; falling back to orchestrator agents.")
                try:
                    ok, reply, provider = await run_prompt_with_fallback(prompt, prompt, allowed_agent_ids=event_enabled_agents)
                except Exception as e:
                    logger.error(f"Fallback orchestrator error: {e}")
                    with SessionLocal() as session:
                        chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                        chall.status = "Failed"
                        chall.solver_logs += f"\n[ERROR] No Emmuaterasu backend available and orchestrator fallback failed: {e}"
                        session.commit()
                    return

                with SessionLocal() as session:
                    chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                    chall.solver_logs += f"\n[EMMUATERASU FALLBACK -> {provider}]\n{reply}\n"
                    chall.status = "Failed"
                    session.commit()
                return

            event_id = None
            challenge_external_id = None
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if workflow == "emmuaterasu":
                    backend_ids = ", ".join(backend.backend_id for backend in emmuaterasu_backends)
                    workflow_label = "Emmuaterasu"
                    workflow_size = len(emmuaterasu_backends)
                else:
                    backend_ids = ", ".join(bridge.bridge_id for bridge in bridges)
                    workflow_label = "swarm" if workflow == "collaborative_swarm" else "single-bridge run"
                    workflow_size = len(bridges)
                chall.solver_logs += (
                    f"\n[{time.strftime('%H:%M:%S')}] Started solver "
                    f"{workflow_label} "
                    f"(size {workflow_size}) using backends: {backend_ids}\n"
                )
                event_id = chall.event_id
                challenge_external_id = chall.external_id
                session.commit()

            max_attempts = self._get_max_flag_candidates_per_run()
            max_verify_cycles = self._get_max_verify_cycles_per_solve()
            verified_success = False
            had_rejected_candidate = False
            latest_candidate = "none"
            event = self._load_event_by_id(event_id) if event_id else None
            client = self._get_client(event) if event else None
            current_prompt = prompt
            campaign_index = 1
            verify_attempt = 0

            while campaign_index <= max_verify_cycles and verify_attempt < max_attempts:
                if workflow == "emmuaterasu":
                    candidate_flags = await self._run_emmuaterasu_campaign(
                        challenge_id,
                        current_prompt,
                        emmuaterasu_backends,
                        campaign_index=campaign_index,
                    )
                else:
                    candidate_flags = await self._run_swarm_campaign(
                        challenge_id,
                        current_prompt,
                        bridges,
                        workflow,
                        campaign_index=campaign_index,
                    )
                if not candidate_flags:
                    break

                incorrect_submission = False
                latest_rejected_flag = None

                for found_flag, successful_agent in candidate_flags:
                    if verify_attempt >= max_attempts:
                        break

                    latest_candidate = found_flag or latest_candidate
                    with SessionLocal() as session:
                        chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                        if chall:
                            chall.found_flag = found_flag
                            session.commit()

                    if not client:
                        break

                    allowed, status = self.prepare_flag_submission(
                        challenge_id,
                        found_flag,
                        successful_agent or "solver",
                    )
                    while not allowed and not self._is_already_solved_status(status):
                        cooldown_wait = self._parse_submission_cooldown_seconds(status)
                        if cooldown_wait <= 0 or cooldown_wait > self.MAX_AUTOVERIFY_COOLDOWN_WAIT_S:
                            break
                        with SessionLocal() as session:
                            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                            if chall:
                                chall.solver_logs += (
                                    f"\n[{time.strftime('%H:%M:%S')}] [AUTO-VERIFY] Waiting {cooldown_wait}s for submission cooldown before retrying {found_flag}.\n"
                                )
                                session.commit()
                        await asyncio.sleep(cooldown_wait)
                        allowed, status = self.prepare_flag_submission(
                            challenge_id,
                            found_flag,
                            successful_agent or "solver",
                        )
                    with SessionLocal() as session:
                        chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                        if not chall:
                            return
                        if allowed:
                            chall.solver_logs += (
                                f"\n[{time.strftime('%H:%M:%S')}] [AUTO-VERIFY] Attempt {verify_attempt + 1}: {status}\n"
                            )
                        else:
                            chall.solver_logs += (
                                f"\n[{time.strftime('%H:%M:%S')}] [AUTO-VERIFY] {status}\n"
                            )
                        session.commit()

                    if not allowed:
                        if self._is_already_solved_status(status):
                            with SessionLocal() as session:
                                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                                if chall:
                                    chall.status = "Solved"
                                    chall.found_flag = chall.found_flag or found_flag
                                    chall.solver_logs += (
                                        f"\n[{time.strftime('%H:%M:%S')}] Challenge already solved via verify_flag: {chall.found_flag}\n"
                                    )
                                    session.commit()
                            verified_success = True
                            break
                        continue

                    verify_attempt += 1
                    try:
                        submission = await client.submit_flag(challenge_external_id, found_flag)
                    except Exception as exc:
                        self.abort_flag_submission(challenge_id, found_flag)
                        with SessionLocal() as session:
                            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                            if chall:
                                chall.status = "Failed"
                                chall.solver_logs += f"\n[AUTO-VERIFY] Error submitting flag: {exc}\n"
                                session.commit()
                        break
                    else:
                        if submission.is_error:
                            self.abort_flag_submission(challenge_id, found_flag)
                            with SessionLocal() as session:
                                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                                if chall:
                                    chall.status = "Solving"
                                    chall.solver_logs += (
                                        f"\n[AUTO-VERIFY] Submission error: {submission.display or submission.message}\n"
                                    )
                                    session.commit()
                            continue

                        self.complete_flag_submission(
                            challenge_id,
                            found_flag,
                            successful_agent or "solver",
                            submission.is_correct,
                        )
                        with SessionLocal() as session:
                            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                            if not chall:
                                return
                            chall.found_flag = found_flag
                            if submission.is_correct:
                                chall.status = "Solved"
                                chall.solver_logs += (
                                    f"\n[AUTO-VERIFY] {submission.display or 'CORRECT - flag accepted.'}\n"
                                )
                                session.commit()
                                await self._send_discord_challenge_message(
                                    challenge_id,
                                    f"[AUTO-VERIFY] {submission.display or 'CORRECT - flag accepted.'}",
                                )
                                await self._send_discord_event_message(
                                    event_id,
                                    f"✅ Solved: {chall.name} (Done) @{chall.category} (||{chall.found_flag or found_flag}||)",
                                )
                                verified_success = True
                                break
                            chall.status = "Solving"
                            chall.solver_logs += (
                                f"\n[AUTO-VERIFY] {submission.display or 'INCORRECT - flag rejected.'}\n"
                            )
                            session.commit()
                        had_rejected_candidate = True
                        incorrect_submission = True
                        latest_rejected_flag = found_flag

                if verified_success or not client or verify_attempt >= max_attempts:
                    break

                if incorrect_submission and campaign_index < max_verify_cycles:
                    rejected_flag = latest_rejected_flag or latest_candidate
                    self.record_swarm_finding(
                        challenge_id,
                        "coordinator",
                        (
                            f"Platform rejected {rejected_flag}. "
                            "Do not resubmit it or cosmetic variants. "
                            "Pivot the solve path and re-check the extraction/transcription logic."
                        ),
                    )
                    with SessionLocal() as session:
                        chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                        if chall:
                            chall.solver_logs += (
                                f"\n[{time.strftime('%H:%M:%S')}] [FOLLOW-UP] "
                                f"Platform rejected {rejected_flag}. "
                                f"Launching bounded re-analysis cycle {campaign_index + 1}/{max_verify_cycles}.\n"
                            )
                            session.commit()
                    await self._send_discord_challenge_message(
                        challenge_id,
                        (
                            f"[FOLLOW-UP] Platform rejected {rejected_flag}. "
                            f"Launching bounded re-analysis cycle {campaign_index + 1}/{max_verify_cycles}."
                        ),
                    )
                    followup_prompt = self._build_followup_prompt(challenge_id, local_dir, sandbox_id)
                    if not followup_prompt:
                        break
                    current_prompt = followup_prompt
                    campaign_index += 1
                    continue
                break

            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if not chall:
                    return
                if verified_success:
                    return
                latest_candidate = chall.found_flag or latest_candidate
                if chall.status == "Solved" and chall.found_flag:
                    chall.solver_logs += (
                        f"\n[{time.strftime('%H:%M:%S')}] Challenge already solved via verify_flag: {chall.found_flag}\n"
                    )
                elif had_rejected_candidate:
                    chall.status = "Failed"
                    chall.solver_logs += (
                        "\n[INFO] Verified candidate(s) were rejected and bounded follow-up analysis did not produce a new valid flag.\n"
                    )
                elif chall.found_flag:
                    chall.status = "Failed"
                    chall.solver_logs += (
                        f"\n[INFO] Flag candidate was found but could not be verified: {chall.found_flag}\n"
                    )
                else:
                    chall.status = "Failed"
                    chall.solver_logs += "\n[INFO] No flag found in any swarm response.\n"
                session.commit()
            if verified_success:
                return
            await self._send_discord_challenge_message(
                challenge_id,
                (
                    "[FINAL] Challenge status: Failed. "
                    + (
                        "Verified candidate flags were rejected and bounded follow-up analysis did not produce a new valid flag."
                        if had_rejected_candidate
                        else (
                            "One or more candidate flags were rejected by the platform."
                            if latest_candidate != "none"
                            else "No candidate flag met verification requirements."
                        )
                    )
                ),
            )
            return

        except asyncio.CancelledError:
            logger.warning(f"Solver for {challenge_id} was forcefully cancelled.")
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if chall:
                    chall.status = "Failed"
                    chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] Solver execution forcefully terminated by user.\n"
                    session.commit()
            raise
        except Exception as exc:
            logger.error("Solver for %s failed: %s", challenge_id, exc, exc_info=True)
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if chall:
                    chall.status = "Failed"
                    chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] [ERROR] Solver failed: {exc}\n"
                    session.commit()
            await self._send_discord_challenge_message(
                challenge_id,
                f"[ERROR] Solver failed before completion: {exc}",
            )
        finally:
            self.cleanup_challenge_state(
                challenge_id,
                preserve_bus=self._has_operator_followup(challenge_id),
            )
            if sandbox_id:
                logger.info(f"Force terminating Docker sandbox: {sandbox_id}")
                threading.Thread(
                    target=lambda: subprocess.run(["docker", "rm", "-f", sandbox_id], capture_output=True),
                    daemon=True
                ).start()

    async def _download_challenge_files(self, chall: CTFChallenge, local_dir: str):
        """Download files using curl for reliability."""
        updated_files = []
        distfiles_dir = os.path.join(local_dir, "distfiles")
        os.makedirs(distfiles_dir, exist_ok=True)
        for f in chall.files:
            name = f.get("name")
            url = f.get("url")
            local_path = os.path.join(distfiles_dir, name)
            
            logger.info(f"Downloading {name} from {url} to {local_path}")
            try:
                await asyncio.to_thread(
                    subprocess.run,
                    ["curl", "-k", "-L", "-o", local_path, url],
                    check=True
                )
                updated_files.append({"name": name, "url": url, "local_path": local_path})
            except Exception as e:
                logger.error(f"Failed to download {name}: {e}")
                updated_files.append({"name": name, "url": url, "error": str(e)})
        
        chall.files = updated_files

    def delete_event(self, event_id: str):
        """Delete an event, its challenges, and all associated files/folders."""
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event:
                return
            
            event_dir = os.path.join(self.workspace_root, event.name.replace(" ", "_"))
            if os.path.exists(event_dir):
                shutil.rmtree(event_dir, ignore_errors=True)
            
            session.delete(event)
            session.commit()
            logger.info(f"Event {event_id} and all data deleted.")

    async def get_event_leaderboard(self, event_id: str) -> List[Dict[str, Any]]:
        snapshot = await self.get_event_leaderboard_snapshot(event_id)
        return list(snapshot.get("entries") or [])

    async def get_event_notifications(self, event_id: str) -> List[Dict[str, Any]]:
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event:
                return []
            client = self._get_client(event)
            if not client:
                return []
            return await client.get_notifications()


# Global instance
CTF_MANAGER = CTFManager()



