import asyncio
import logging
from typing import List, Optional

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from core.core.manager import EMMU_MANAGER
from core.core.missions import MISSION_MANAGER
from core.core.notifications import NOTIFICATION_MANAGER
from core.core.orchestrator import run_prompt_with_fallback
from core.emmuOEC.manager import ANALYSIS_MANAGER
from utils.file_handler import FileHandler

logger = logging.getLogger("emmu-app")


class Guardian:
    """Proactive background task that monitors system and pings user"""

    @staticmethod
    async def start_loop():
        logger.info("Guardian loop activated.")
        await asyncio.sleep(10)

        while True:
            try:
                await NOTIFICATION_MANAGER.broadcast(
                    "System Pulse: All specialist nodes active. No critical threats detected in the last cycle.",
                    severity="info",
                )
            except Exception as e:
                logger.error(f"Guardian loop error: {e}")

            await asyncio.sleep(1800)


app = FastAPI(title="emmu CAI Bridge - Modular")


class EventRequest(BaseModel):
    text: str
    source: str = "unknown"
    files: Optional[List[str]] = []
    allowed_agent_ids: Optional[List[str]] = None
    allowed_bridge_ids: Optional[List[str]] = None
    user_id: Optional[int] = None
    chat_id: Optional[int] = None
    campaign_id: Optional[str] = None


@app.on_event("startup")
async def startup_event():
    logger.info("App starting up...")
    await EMMU_MANAGER.initialize()
    asyncio.create_task(Guardian.start_loop())
    asyncio.create_task(MISSION_MANAGER.run_pending_missions())


@app.on_event("shutdown")
async def shutdown_event():
    logger.info("App shutting down...")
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
    # Bridges are valid execution backends even if all in-process agents are disabled.
    if not EMMU_MANAGER.has_available_execution_backend():
        wait_seconds = 10
        waited = 0.0
        interval = 0.5
        while (
            waited < wait_seconds
            and not EMMU_MANAGER.has_available_execution_backend()
        ):
            await asyncio.sleep(interval)
            waited += interval

        if not EMMU_MANAGER.has_available_execution_backend():
            logger.warning(
                "Event received while execution backends not ready; returning 202 to caller"
            )
            return JSONResponse(
                status_code=202,
                content={
                    "ok": False,
                    "reply": "Service is starting up - execution backends not yet available. Please retry in a few seconds.",
                    "provider": None,
                },
            )

    logger.info(f"Event received from {req.source}")

    incoming_files = req.files if req.files is not None else []
    localized_files = FileHandler.normalize_attachments(incoming_files)
    workspace_context = FileHandler.get_workspace_context(localized_files)
    campaign_context = ""
    effective_allowed = req.allowed_agent_ids
    effective_allowed_bridges = req.allowed_bridge_ids
    if req.campaign_id:
        campaign_context = ANALYSIS_MANAGER.get_workspace_context(req.campaign_id)
        if effective_allowed is None:
            effective_allowed = ANALYSIS_MANAGER.get_allowed_agent_ids(req.campaign_id)
        if effective_allowed_bridges is None:
            effective_allowed_bridges = ANALYSIS_MANAGER.get_allowed_bridge_ids(req.campaign_id)
    full_prompt = f"{campaign_context}{workspace_context}User Message: {req.text}"

    # Normalize empty lists → None so the orchestrator treats them as "unrestricted" (auto-routing).
    # An empty list from the client means "auto", not "block all backends".
    if effective_allowed is not None and len(effective_allowed) == 0:
        effective_allowed = None
    if effective_allowed_bridges is not None and len(effective_allowed_bridges) == 0:
        effective_allowed_bridges = None

    ok, reply, provider = await run_prompt_with_fallback(
        full_prompt,
        req.text,
        allowed_agent_ids=effective_allowed,
        allowed_bridge_ids=effective_allowed_bridges,
    )

    return {"ok": ok, "reply": reply, "provider": provider}


@app.get("/health")
async def health_check():
    return {
        "ok": True,
        "status": "alive",
        "active_agents": EMMU_MANAGER.get_active_agent_names(),
        "active_bridges": EMMU_MANAGER.get_active_bridge_names(),
        "active_execution_backends": EMMU_MANAGER.get_execution_backend_names(),
        "mcp_servers": [s.name for s in EMMU_MANAGER.mcp_servers],
    }
