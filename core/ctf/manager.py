import asyncio
import logging
import os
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
    VALID_SOLVER_WORKFLOWS = {"collaborative_swarm", "single_bridge"}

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
        normalized["discord_threads"] = (
            dict(normalized.get("discord_threads"))
            if isinstance(normalized.get("discord_threads"), dict)
            else {}
        )
        return normalized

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
        from core.core.message_bus import MESSAGE_BUS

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

        MESSAGE_BUS.post_finding(challenge_id, author, normalized)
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

        if not preserve_bus:
            MESSAGE_BUS.cleanup_task(challenge_id)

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
            event_name = event.name
            challenge_name = chall.name
            event_id = event.id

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

    def get_all_events(self) -> List[Dict[str, Any]]:
        from urllib.parse import urlparse
        with SessionLocal() as session:
            events = session.query(CTFEvent).all()
            result = []
            for e in events:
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
            autosolve = self._get_event_config(event).get("autosolve", self.DEFAULT_AUTOSOLVE_CONFIG) if event else self.DEFAULT_AUTOSOLVE_CONFIG

            return {
                "downloaded": downloaded,
                "active": active_solvers,
                "total": len(challs),
                "solved": len([c for c in challs if c.status == "Solved"]),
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
            prior_context=prior_context,
            similar_solves=self._summarize_similar_solves(chall),
        )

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
    def _extract_flag_from_response(cls, response: str, flag_format: Optional[str]) -> Optional[str]:
        if not response:
            return None

        for raw_line in response.splitlines():
            line = raw_line.strip()
            if not line.startswith("FLAG:"):
                continue

            candidate = cls._sanitize_flag_candidate(line.split("FLAG:", 1)[1])
            if not candidate:
                continue
            if not cls._looks_like_flag(candidate):
                continue
            if flag_format:
                try:
                    if not re.fullmatch(flag_format, candidate):
                        pass
                    else:
                        return candidate
                except re.error:
                    return candidate
            else:
                return candidate

        fallback_keywords = ("candidate", "recovered", "found", "contains", "returned", "confirmed")
        scored_candidates: List[str] = []
        generic_candidates: List[str] = []
        for raw_line in response.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            candidates = cls._find_flag_candidates(line)
            if not candidates:
                continue
            lowered = line.lower()
            if any(keyword in lowered for keyword in fallback_keywords):
                scored_candidates.extend(candidates)
            else:
                generic_candidates.extend(candidates)

        for pool in (scored_candidates, generic_candidates):
            for candidate in pool:
                if flag_format:
                    try:
                        if re.fullmatch(flag_format, candidate):
                            return candidate
                    except re.error:
                        return candidate
                else:
                    return candidate

        if scored_candidates:
            return scored_candidates[0]
        if generic_candidates:
            return generic_candidates[0]

        return None

    @staticmethod
    def _is_already_solved_status(status: str) -> bool:
        return (status or "").startswith("ALREADY SOLVED")

    async def _run_swarm_campaign(
        self,
        challenge_id: str,
        prompt: str,
        bridges: List[Any],
        workflow: str,
    ) -> tuple[Optional[str], Optional[str]]:
        found_flag = None
        successful_agent = None
        swarm_rounds = self._get_swarm_rounds()

        for round_index in range(1, swarm_rounds + 1):
            prior_logs = ""
            if round_index > 1:
                with SessionLocal() as _s:
                    _c = _s.query(CTFChallenge).filter_by(id=challenge_id).first()
                    prior_logs = (_c.solver_logs or "") if _c else ""

            swarm_tasks = {}
            for i in range(1, len(bridges) + 1):
                agent_id = f"agent_{i}"
                round_prompt = self._build_swarm_round_prompt(
                    prompt, agent_id, round_index, workflow, prior_logs
                )
                swarm_tasks[agent_id] = self._inject_unread_findings_into_prompt(
                    challenge_id,
                    agent_id,
                    round_prompt,
                )

            results = await BRIDGE_MANAGER.run_swarm_with_bridges(swarm_tasks, bridges)
            discord_messages: List[str] = []

            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if not chall:
                    return found_flag, successful_agent

                for agent_id, response in results.items():
                    response = (response or "").strip()
                    if not response:
                        response = "[ERROR] Bridge returned an empty response."
                    public_response = self._sanitize_response_for_logs(response)

                    chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] {agent_id} Response:\n{public_response}\n"
                    discord_messages.append(
                        f"[{time.strftime('%H:%M:%S')}] {agent_id} Response\n{public_response}"
                    )

                    candidate_flag = self._extract_flag_from_response(response, chall.event.flag_format if chall.event else None)
                    if candidate_flag and not found_flag:
                        found_flag = candidate_flag
                        successful_agent = agent_id

                session.commit()

            for message in discord_messages:
                await self._send_discord_challenge_message(challenge_id, message)

            if found_flag:
                break

        return found_flag, successful_agent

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

            # 1. Download files to workspace
            local_dir = os.path.join(self.workspace_root, event_name.replace(" ", "_"), chall_name.replace(" ", "_"))
            os.makedirs(local_dir, exist_ok=True)
            
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                await self._download_challenge_files(chall, local_dir)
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
            wsl_dir = local_dir.replace("\\", "/")
            await asyncio.shield(
                asyncio.to_thread(
                    subprocess.run,
                    [
                        "docker", "run", "-d", "--rm", "--name", sandbox_id,
                        "-v", f"{wsl_dir}:/challenge/distfiles",
                        "kalilinux/kali-rolling", "sleep", "infinity"
                    ],
                    check=False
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

            # 4. Run through enabled bridges
            workflow, bridges = self._select_solver_bridges(event_config, event_enabled_agents)
            if not bridges:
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
                                            f"✅ Solved: {chall.name} (Done) @{chall.category}",
                                        )
                                        return
                                    else:
                                        chall.status = "Solving"
                                        chall.solver_logs += f"\n[FALLBACK-AUTO-VERIFY] {submission.display or 'INCORRECT - flag rejected.'}\n"
                                        session.commit()
                                        await self._send_discord_challenge_message(
                                            challenge_id,
                                            f"[FALLBACK-AUTO-VERIFY] {submission.display or 'INCORRECT - flag rejected.'}",
                                        )
                                        return
                        else:
                            # No client available; mark solved locally
                            chall.status = "Solved"
                            session.commit()
                            return

                    chall.status = "Failed"
                    session.commit()
                return

            event_id = None
            challenge_external_id = None
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                bridge_ids = ", ".join(bridge.bridge_id for bridge in bridges)
                chall.solver_logs += (
                    f"\n[{time.strftime('%H:%M:%S')}] Started solver "
                    f"{'swarm' if workflow == 'collaborative_swarm' else 'single-bridge run'} "
                    f"(size {len(bridges)}) using bridges: {bridge_ids}\n"
                )
                event_id = chall.event_id
                challenge_external_id = chall.external_id
                session.commit()

            max_attempts = max(1, int(os.getenv("EMMU_VERIFY_FLAG_ATTEMPTS", "3")))
            verify_attempt = 0
            verified_success = False
            event = self._load_event_by_id(event_id) if event_id else None
            client = self._get_client(event) if event else None
            candidate_agent = None

            while verify_attempt < max_attempts:
                found_flag, successful_agent = await self._run_swarm_campaign(
                    challenge_id,
                    prompt,
                    bridges,
                    workflow,
                )
                if not found_flag:
                    break
                candidate_agent = successful_agent

                with SessionLocal() as session:
                    chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                    if chall:
                        chall.found_flag = chall.found_flag or found_flag
                        session.commit()

                if not client:
                    break

                allowed, status = self.prepare_flag_submission(challenge_id, found_flag, successful_agent or "solver")
                with SessionLocal() as session:
                    chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                    if not chall:
                        return
                    chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] [AUTO-VERIFY] Attempt {verify_attempt + 1}: {status}\n"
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
                    verify_attempt += 1
                    continue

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
                        verify_attempt += 1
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
                        chall.found_flag = chall.found_flag or found_flag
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
                                f"✅ Solved: {chall.name} (Done) @{chall.category}",
                            )
                            verified_success = True
                            break
                        chall.status = "Solving"
                        chall.solver_logs += (
                            f"\n[AUTO-VERIFY] {submission.display or 'INCORRECT - flag rejected, continuing search.'}\n"
                        )
                        session.commit()
                        await self._send_discord_challenge_message(
                            challenge_id,
                            f"[AUTO-VERIFY] {submission.display or 'INCORRECT - flag rejected, continuing search.'}",
                        )

                verify_attempt += 1

            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if not chall:
                    return
                if verified_success:
                    return
                latest_candidate = chall.found_flag or "none"
                if chall.status == "Solved" and chall.found_flag:
                    chall.solver_logs += (
                        f"\n[{time.strftime('%H:%M:%S')}] Challenge already solved via verify_flag: {chall.found_flag}\n"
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
                f"[FINAL] Challenge status: Failed. Latest candidate: {latest_candidate}",
            )
            return
            
            # 5. Swarm Parallel Execution
            swarm_tasks = {
                f"agent_{i}": prompt + f"\n\n[Swarm ID: agent_{i}]. Priority: Explore a unique path." for i in range(1, 4)
            }
            results = await BRIDGE_MANAGER.run_swarm(swarm_tasks)
            
            # 6. Process Response
            found_flag = None
            successful_agent = None
            
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                
                for agent_id, response in results.items():
                    response = (response or "").strip()
                    if not response:
                        response = "[ERROR] Bridge returned an empty response."

                    chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] {agent_id} Response:\n{response}\n"
                    
                    flag_match = re.search(r"FLAG:\s*([^\s\n]+)", response)
                    if flag_match and not found_flag:
                        found_flag = flag_match.group(1).strip()
                        successful_agent = agent_id

                if found_flag:
                    chall.found_flag = found_flag
                    chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] Potential flag found by {successful_agent}: {found_flag}\n"
                    
                    event = self._load_event_by_id(chall.event_id)
                    client = self._get_client(event) if event else None
                    if client:
                        allowed, status = self.prepare_flag_submission(challenge_id, found_flag, successful_agent or "solver")
                        if not allowed:
                            chall.status = "Failed"
                            chall.solver_logs += f"\n[AUTO-VERIFY] {status}"
                        else:
                            try:
                                submission = await client.submit_flag(chall.external_id, found_flag)
                            except Exception as exc:
                                self.abort_flag_submission(challenge_id, found_flag)
                                chall.status = "Failed"
                                chall.solver_logs += f"\n[AUTO-VERIFY] Error submitting flag: {exc}"
                            else:
                                if submission.is_error:
                                    self.abort_flag_submission(challenge_id, found_flag)
                                    chall.status = "Failed"
                                    chall.solver_logs += f"\n[AUTO-VERIFY] Submission error: {submission.display or submission.message}"
                                else:
                                    self.complete_flag_submission(
                                        challenge_id,
                                        found_flag,
                                        successful_agent or "solver",
                                        submission.is_correct,
                                    )
                                    if submission.is_correct:
                                        chall.status = "Solved"
                                        chall.solver_logs += f"\n[AUTO-VERIFY] {submission.display or 'CORRECT - flag accepted.'}"
                                    else:
                                        chall.status = "Failed"
                                        chall.solver_logs += f"\n[AUTO-VERIFY] {submission.display or 'INCORRECT - flag rejected.'}"
                else:
                    chall.status = "Failed"
                    chall.solver_logs += "\n[INFO] No flag found in any swarm response."
                
                session.commit()

        except asyncio.CancelledError:
            logger.warning(f"Solver for {challenge_id} was forcefully cancelled.")
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if chall:
                    chall.status = "Failed"
                    chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] Solver execution forcefully terminated by user.\n"
                    session.commit()
            raise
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
        for f in chall.files:
            name = f.get("name")
            url = f.get("url")
            local_path = os.path.join(local_dir, name)
            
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
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event:
                return []
            client = self._get_client(event)
            if not client:
                return []
            return await client.get_leaderboard()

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



