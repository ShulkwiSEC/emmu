import asyncio
import logging
import os
import uuid
import time
import subprocess
from typing import List, Dict, Any, Optional

from core.core.database import SessionLocal, CTFEvent, CTFChallenge, CTFPromptTemplate
from core.core.config import Config
from core.core.bridges.manager import BRIDGE_MANAGER
from core.ctf.api_clients.ctfd import CTFdClient
from core.ctf.api_clients.rctf import RCTFClient

logger = logging.getLogger("emmu-ctf-manager")

class CTFManager:
    """
    Manages CTF competitions, challenges, and automated solving.
    """
    
    def __init__(self):
        self.workspace_root = os.path.join(Config.WORKSPACE_DIR, "ctf")
        os.makedirs(self.workspace_root, exist_ok=True)
        self._active_tasks: Dict[str, asyncio.Task] = {} # challenge_id -> task

    def _get_client(self, event: CTFEvent):
        if event.platform == "ctfd":
            return CTFdClient(event.api_endpoint, event.api_token, event.config)
        elif event.platform == "rctf":
            return RCTFClient(event.api_endpoint, event.api_token, event.config)
        return None

    def get_all_events(self) -> List[Dict[str, Any]]:
        with SessionLocal() as session:
            events = session.query(CTFEvent).all()
            return [
                {
                    "id": e.id,
                    "name": e.name,
                    "platform": e.platform,
                    "status": e.status,
                    "challenge_count": len(e.challenges),
                    "solved_count": len([c for c in e.challenges if c.status == "Solved"]),
                    "scheduled_at": e.scheduled_at,
                    # Real-time Stats for the card
                    "stats": self.get_event_stats(e.id)
                } for e in events
            ]

    def get_event_stats(self, event_id: str) -> Dict[str, Any]:
        """Calculates granular stats for a single event card."""
        with SessionLocal() as session:
            challs = session.query(CTFChallenge).filter_by(event_id=event_id).all()
            
            downloaded = 0
            for c in challs:
                if c.files and any(f.get("local_path") for f in c.files):
                    downloaded += 1
            
            active_solvers = 0
            for c in challs:
                if c.id in self._active_tasks:
                    active_solvers += 1

            return {
                "downloaded": downloaded,
                "active": active_solvers,
                "total": len(challs),
                "solved": len([c for c in challs if c.status == "Solved"])
            }

    def add_event(self, name: str, platform: str, endpoint: str, token: str = None, flag_format: str = None, enabled_agents: List[str] = None, scheduled_at: float = None):
        event_id = str(uuid.uuid4())
        with SessionLocal() as session:
            new_event = CTFEvent(
                id=event_id,
                name=name,
                platform=platform,
                api_endpoint=endpoint,
                api_token=token,
                flag_format=flag_format,
                enabled_agents=enabled_agents or [],
                scheduled_at=scheduled_at,
                status="Scheduled" if scheduled_at and scheduled_at > time.time() else "Active"
            )
            session.add(new_event)
            session.commit()
            
            # If not scheduled for later, refresh now
            if not scheduled_at or scheduled_at <= time.time():
                # This needs to be called from an async context. The UI handler does this.
                pass
                
            return event_id

    def start_scheduler(self):
        """Starts the scheduler loop in a background thread."""
        def _thread_target():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop.run_until_complete(self.run_scheduler_loop())
            loop.close()
        
        import threading
        t = threading.Thread(target=_thread_target, daemon=True, name="ctf-scheduler")
        t.start()
        logger.info("🚀 CTF Scheduler background thread spawned.")

    async def run_scheduler_loop(self):
        """A long-running background coroutine to launch scheduled events."""
        logger.info("✅ CTF Event Scheduler Started.")
        while True:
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
                        # Trigger refresh
                        asyncio.create_task(self.refresh_event_challenges(event.id))
            except Exception as e:
                logger.error(f"Scheduler Loop Error: {e}")
            
            await asyncio.sleep(30) # Check every 30s

    async def refresh_event_challenges(self, event_id: str):
        """Fetch challenges from API and sync with DB."""
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event: return
            
            client = self._get_client(event)
            if not client: return
            
            remote_challs = await client.get_challenges()
            for rc in remote_challs:
                ext_id = rc["external_id"]
                existing = session.query(CTFChallenge).filter_by(event_id=event_id, external_id=ext_id).first()
                
                if not existing:
                    # Fetch full details for new challenges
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
                        status="Unsolved"
                    )
                    session.add(new_chall)
            session.commit()

    async def launch_solver(self, challenge_id: str):
        """Starts the solver task and tracks it."""
        if challenge_id in self._active_tasks:
            return # Already running
        
        task = asyncio.create_task(self.solve_challenge(challenge_id))
        self._active_tasks[challenge_id] = task
        
        # Cleanup task on completion
        def _cleanup(t):
            if challenge_id in self._active_tasks:
                del self._active_tasks[challenge_id]
        
        task.add_done_callback(_cleanup)

    async def stop_solver(self, challenge_id: str):
        """Cancels a running solver task."""
        if challenge_id in self._active_tasks:
            task = self._active_tasks[challenge_id]
            task.cancel()
            
            # Update DB status
            with SessionLocal() as session:
                chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
                if chall:
                    chall.status = "Failed"
                    chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] Solver stopped by user.\n"
                    session.commit()
            
            if challenge_id in self._active_tasks:
                del self._active_tasks[challenge_id]
            return True
        return False

    def get_global_stats(self) -> Dict[str, Any]:
        """Calculate detailed statistics across all competitions."""
        with SessionLocal() as session:
            events = session.query(CTFEvent).all()
            challenges = session.query(CTFChallenge).all()
            
            total_points = sum([c.points for c in challenges])
            earned_points = sum([c.points for c in challenges if c.status == "Solved"])
            
            # Category breakdown
            cat_stats = {}
            for c in challenges:
                cat = c.category or "Unknown"
                if cat not in cat_stats:
                    cat_stats[cat] = {"total": 0, "solved": 0}
                cat_stats[cat]["total"] += 1
                if c.status == "Solved":
                    cat_stats[cat]["solved"] += 1
            
            # Sort categories by solved count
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
            # 1. Try exact match
            temp = session.query(CTFPromptTemplate).filter_by(category=category.lower()).first()
            if temp: return temp.template
            
            # 2. Try 'default'
            default = session.query(CTFPromptTemplate).filter_by(category="default").first()
            if default: return default.template
            
            # 3. Hardcoded system default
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

    def _build_prompt(self, chall: CTFChallenge, event: CTFEvent, workspace_path: str) -> str:
        template = self.get_template_for_category(chall.category or "default")
        
        # Replace variables
        prompt = template.replace("{challenge_name}", chall.name)
        prompt = prompt.replace("{category}", chall.category or "Unknown")
        prompt = prompt.replace("{description}", chall.description or "No description provided.")
        prompt = prompt.replace("{flag_format}", event.flag_format or "Unknown")
        prompt = prompt.replace("{workspace_path}", workspace_path)
        prompt = prompt.replace("{event_name}", event.name)
        prompt = prompt.replace("{points}", str(chall.points))
        
        return prompt

    async def solve_challenge(self, challenge_id: str):
        """Launch the EMMU AI solver on a challenge."""
        with SessionLocal() as session:
            chall = session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall: return
            
            event = chall.event
            chall.status = "Solving"
            chall.last_attempt = time.time()
            session.commit()
            
            # 1. Download files to workspace
            local_dir = os.path.join(self.workspace_root, event.name.replace(" ", "_"), chall.name.replace(" ", "_"))
            os.makedirs(local_dir, exist_ok=True)
            
            await self._download_challenge_files(chall, local_dir)
            
            # 2. Prepare Solver Prompt using templates
            prompt = self._build_prompt(chall, event, local_dir)

            # 3. Run through Master Bridge
            bridge = BRIDGE_MANAGER.master_bridge
            if not bridge:
                chall.status = "Failed"
                chall.solver_logs += "\n[ERROR] No bridge available."
                session.commit()
                return

            chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] Started solver with agents: {event.enabled_agents}\n"
            session.commit()
            
            success, response = await bridge.run(prompt, specialist_key=chall.category.lower() if chall.category else "ctf")
            
            # 4. Process Response
            chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] Agent Response:\n{response}\n"
            
            import re
            flag_match = re.search(r"FLAG:\s*([^\s\n]+)", response)
            if flag_match:
                flag = flag_match.group(1).strip()
                chall.found_flag = flag
                chall.solver_logs += f"\n[{time.strftime('%H:%M:%S')}] Potential flag found: {flag}\n"
                
                # Try auto-submit
                client = self._get_client(event)
                if client:
                    is_correct = await client.submit_flag(chall.external_id, flag)
                    if is_correct:
                        chall.status = "Solved"
                        chall.solver_logs += "✅ FLAG CORRECT! Challenge solved."
                    else:
                        chall.status = "Failed"
                        chall.solver_logs += "❌ Flag submission rejected."
            else:
                chall.status = "Failed"
                chall.solver_logs += "\n[INFO] No flag found in response."
            
            session.commit()

    async def _download_challenge_files(self, chall: CTFChallenge, local_dir: str):
        """Download files using curl.exe for reliability."""
        updated_files = []
        for f in chall.files:
            name = f.get("name")
            url = f.get("url")
            local_path = os.path.join(local_dir, name)
            
            logger.info(f"Downloading {name} from {url} to {local_path}")
            try:
                # Use curl.exe -k (insecure) for self-signed CTF certs
                subprocess.run(["curl", "-k", "-L", "-o", local_path, url], check=True)
                updated_files.append({"name": name, "url": url, "local_path": local_path})
            except Exception as e:
                logger.error(f"Failed to download {name}: {e}")
                updated_files.append({"name": name, "url": url, "error": str(e)})
        
        chall.files = updated_files

    def delete_event(self, event_id: str):
        """Delete an event, its challenges, and all associated files/folders."""
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event: return
            
            # 1. Path cleanup
            event_dir = os.path.join(self.workspace_root, event.name.replace(" ", "_"))
            if os.path.exists(event_dir):
                import shutil
                shutil.rmtree(event_dir, ignore_errors=True)
            
            # 2. Database cleanup (Cascade delete should handle challenges)
            session.delete(event)
            session.commit()
            logger.info(f"Event {event_id} and all data deleted.")

    async def get_event_leaderboard(self, event_id: str) -> List[Dict[str, Any]]:
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event: return []
            client = self._get_client(event)
            if not client: return []
            return await client.get_leaderboard()

    async def get_event_notifications(self, event_id: str) -> List[Dict[str, Any]]:
        with SessionLocal() as session:
            event = session.query(CTFEvent).filter_by(id=event_id).first()
            if not event: return []
            client = self._get_client(event)
            if not client: return []
            return await client.get_notifications()

# Global instance
CTF_MANAGER = CTFManager()
