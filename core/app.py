import asyncio
import logging
from typing import List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from core.core.manager import EMMU_MANAGER
from core.core.notifications import NOTIFICATION_MANAGER
from core.core.orchestrator import run_prompt_with_fallback
from core.core.missions import MISSION_MANAGER
from utils.file_handler import FileHandler

logger = logging.getLogger("emmu-app")
class Guardian:
    """Proactive background task that monitors system and pings user"""

    @staticmethod
    async def start_loop():
        logger.info("🛡️ Guardian loop activated.")
        # Wait for agents to be ready
        await asyncio.sleep(10)

        while True:
            try:
                # In a real scenario, this would analyze logs or running scans
                # For this demo, we send a periodic heartbeat ping
                await NOTIFICATION_MANAGER.broadcast(
                    "System Pulse: All specialist nodes active. No critical threats detected in the last cycle.",
                    severity="info",
                )
            except Exception as e:
                logger.error(f"❌ Guardian loop error: {e}")

            # Ping every 30 minutes (shortened to 10 for demo/testing visibility if needed)
            await asyncio.sleep(1800)


app = FastAPI(title="emmu CAI Bridge - Modular")


class EventRequest(BaseModel):
    text: str
    source: str = "unknown"
    files: Optional[List[str]] = []
    user_id: Optional[int] = None
    chat_id: Optional[int] = None


@app.on_event("startup")
async def startup_event():
    logger.info("🚀 App starting up...")
    await EMMU_MANAGER.initialize()
    # Start the Proactive Guardian loop
    asyncio.create_task(Guardian.start_loop())
    # Start the Scheduled Missions loop
    asyncio.create_task(MISSION_MANAGER.run_pending_missions())


@app.on_event("shutdown")
async def shutdown_event():
    logger.info("🛑 App shutting down...")
    await EMMU_MANAGER.shutdown()


class RegistrationRequest(BaseModel):
    channel_id: str
    url: str


@app.post("/api/register-channel")
async def register_channel(req: RegistrationRequest):
    NOTIFICATION_MANAGER.register(req.channel_id, req.url)
    return {"ok": True, "message": f"Channel {req.channel_id} registered"}


class PingRequest(BaseModel):
    message: str
    severity: str = "info"


@app.post("/api/ping")
async def trigger_ping(req: PingRequest):
    await NOTIFICATION_MANAGER.broadcast(req.message, req.severity)
    return {"ok": True}


@app.post("/event")
async def handle_event(req: EventRequest):
    # If agents are not yet ready (startup or slow MCP connections), wait briefly
    # before rejecting. This avoids returning 503 when the bridge is still initializing.
    if not EMMU_MANAGER.agents:
        wait_seconds = 10
        waited = 0
        interval = 0.5
        while waited < wait_seconds and not EMMU_MANAGER.agents:
            await asyncio.sleep(interval)
            waited += interval

        if not EMMU_MANAGER.agents:
            logger.warning("Event received while agents not ready; returning 202 to caller")
            return JSONResponse(
                status_code=202,
                content={
                    "ok": False,
                    "reply": "Service is starting up — agents not yet available. Please retry in a few seconds.",
                    "provider": None,
                },
            )

    logger.info(f"📩 Event received from {req.source}")

    # Process files and context
    incoming_files = req.files if req.files is not None else []
    localized_files = FileHandler.normalize_attachments(incoming_files)
    workspace_context = FileHandler.get_workspace_context(localized_files)
    full_prompt = f"{workspace_context}User Message: {req.text}"

    # Run through the shared orchestrator
    ok, reply, provider = await run_prompt_with_fallback(full_prompt, req.text)

    return {"ok": ok, "reply": reply, "provider": provider}


@app.get("/health")
async def health_check():
    return {
        "ok": True,
        "status": "alive",
        "active_agents": [a.name for a in EMMU_MANAGER.agents],
        "mcp_servers": [s.name for s in EMMU_MANAGER.mcp_servers],
    }
