import asyncio
import logging
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from core.core.database import Mission, SessionLocal, init_db
from core.core.manager import EMMU_MANAGER
from core.core.orchestrator import run_prompt_with_fallback

logger = logging.getLogger("emmu-missions")


class MissionManager:
    def __init__(self):
        init_db()

    def get_all_missions(self) -> List[Dict]:
        session = SessionLocal()
        try:
            missions = session.query(Mission).order_by(Mission.scheduled_at.asc()).all()
            return [self._mission_to_dict(m) for m in missions]
        finally:
            session.close()

    def add_mission(self, prompt: str, scheduled_at: float, interval_seconds: int = 0, is_enabled: bool = True) -> Dict:
        session = SessionLocal()
        try:
            m_id = str(uuid.uuid4())
            new_mission = Mission(
                id=m_id,
                prompt=prompt,
                scheduled_at=scheduled_at,
                interval_seconds=interval_seconds,
                is_enabled=int(is_enabled),
                status="Pending",
            )
            session.add(new_mission)
            session.commit()
            return self._mission_to_dict(new_mission)
        finally:
            session.close()

    def get_mission(self, mission_id: str) -> Optional[Dict]:
        session = SessionLocal()
        try:
            mission = session.query(Mission).filter(Mission.id == mission_id).first()
            if mission:
                return self._mission_to_dict(mission)
            return None
        finally:
            session.close()

    def update_mission(
        self, mission_id: str, prompt: str, scheduled_at: float, interval_seconds: int, is_enabled: bool
    ) -> Optional[Dict]:
        session = SessionLocal()
        try:
            m = session.query(Mission).filter(Mission.id == mission_id).first()
            if m:
                m.prompt = prompt
                m.scheduled_at = scheduled_at
                m.interval_seconds = interval_seconds
                m.is_enabled = int(is_enabled)
                # Also reset old field for consistency
                m.interval_days = 0
                session.commit()
                return self._mission_to_dict(m)
            return None
        finally:
            session.close()

    def delete_mission(self, mission_id: str):
        session = SessionLocal()
        try:
            m = session.query(Mission).filter(Mission.id == mission_id).first()
            if m:
                session.delete(m)
                session.commit()
        finally:
            session.close()

    def _mission_to_dict(self, m: Mission) -> Dict:
        interval_sec = m.interval_seconds or (m.interval_days * 86400)
        interval_str = "One-time"
        interval_val = 0
        interval_unit = "days"

        if interval_sec > 0:
            if interval_sec % 86400 == 0:
                days = interval_sec // 86400
                interval_str = f"Every {days} day(s)"
                interval_val = days
                interval_unit = "days"
            elif interval_sec % 3600 == 0:
                hours = interval_sec // 3600
                interval_str = f"Every {hours} hour(s)"
                interval_val = hours
                interval_unit = "hours"
            else:
                mins = interval_sec // 60
                interval_str = f"Every {mins} minute(s)"
                interval_val = mins
                interval_unit = "minutes"
        
        return {
            "id": m.id,
            "prompt": m.prompt,
            "scheduled_at": m.scheduled_at,
            "scheduled_at_str": datetime.fromtimestamp(m.scheduled_at).strftime(
                "%Y-%m-%d %H:%M"
            ),
            "interval_seconds": interval_sec,
            "interval_str": interval_str,
            "interval_value": interval_val,
            "interval_unit": interval_unit,
            "is_enabled": bool(m.is_enabled),
            "last_run_at": m.last_run_at,
            "status": m.status,
            "created_at": m.created_at,
            "result": m.result,
        }

    async def run_pending_missions(self):
        """Worker loop to check and execute missions."""
        logger.info("📅 Mission worker loop activated.")
        while True:
            try:
                now = datetime.now().timestamp()
                session = SessionLocal()
                pending = (
                    session.query(Mission)
                    .filter(
                        Mission.status == "Pending",
                        Mission.scheduled_at <= now,
                        Mission.is_enabled == 1,
                    )
                    .all()
                )

                for mission in pending:
                    mission.status = "Running"
                    session.commit()

                    # Execute
                    asyncio.create_task(
                        self._execute_mission(mission.id, mission.prompt)
                    )

                session.close()
            except Exception as e:
                logger.error(f"❌ Mission worker error: {e}")

            await asyncio.sleep(30)  # Check every 30 seconds

    async def _execute_mission(self, mission_id: str, prompt: str):
        logger.info(f"🚀 Executing mission {mission_id}...")

        # Wait for agents to be ready if called too early
        attempts = 0
        while not EMMU_MANAGER.agents and attempts < 10:
            await asyncio.sleep(5)
            attempts += 1

        if not EMMU_MANAGER.agents:
            logger.warning("⚠️ No agents available to run mission.")
            self._update_mission_status(mission_id, "Failed", "No agents available")
            return
        
        # Run prompt through the orchestrator to get fallback logic
        # We pass the prompt as both the full prompt and original text
        # since missions don't have file context.
        ok, reply, provider = await run_prompt_with_fallback(prompt, prompt)

        if ok:
            logger.info(f"✅ Mission {mission_id} completed via {provider}.")
            self._update_mission_status(mission_id, "Completed", reply)
        else:
            logger.error(f"❌ Mission {mission_id} failed after trying all providers. Final error: {reply}")
            self._update_mission_status(mission_id, "Failed", reply)

    def _update_mission_status(self, mission_id: str, status: str, result: str = None):
        session = SessionLocal()
        try:
            m = session.query(Mission).filter(Mission.id == mission_id).first()
            if m:
                m.status = status
                if result:
                    m.result = result

                # Only reschedule on success
                if status == "Completed":
                    now = datetime.now()
                    m.last_run_at = now.timestamp()
                    
                    # Use new flexible interval
                    interval_sec = m.interval_seconds or (m.interval_days * 86400)

                    if interval_sec > 0:
                        next_run = now + timedelta(seconds=interval_sec)
                        m.scheduled_at = next_run.timestamp()
                        m.status = "Pending"  # Set back to pending for next run
                
                session.commit()
        finally:
            session.close()

    def toggle_mission_enabled(self, mission_id: str):
        session = SessionLocal()
        try:
            m = session.query(Mission).filter(Mission.id == mission_id).first()
            if m:
                m.is_enabled = 0 if m.is_enabled == 1 else 1
                session.commit()
        finally:
            session.close()


MISSION_MANAGER = MissionManager()
