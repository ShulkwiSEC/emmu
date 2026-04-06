import os
import sys
import types
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


async def _noop(*_args, **_kwargs):
    return None


manager_mock = types.ModuleType("core.core.manager")
manager_mock.EMMU_MANAGER = SimpleNamespace(
    agents=[],
    mcp_servers=[],
    initialize=_noop,
    shutdown=_noop,
    has_available_execution_backend=lambda: False,
    get_active_agent_names=lambda: [],
    get_active_bridge_names=lambda: [],
    get_execution_backend_names=lambda: [],
)
sys.modules.setdefault("core.core.manager", manager_mock)

notifications_mock = types.ModuleType("core.core.notifications")
notifications_mock.NOTIFICATION_MANAGER = SimpleNamespace(
    register=lambda *_args, **_kwargs: None,
    broadcast=_noop,
)
sys.modules.setdefault("core.core.notifications", notifications_mock)

missions_mock = types.ModuleType("core.core.missions")
missions_mock.MISSION_MANAGER = SimpleNamespace(run_pending_missions=_noop)
sys.modules.setdefault("core.core.missions", missions_mock)

orchestrator_mock = types.ModuleType("core.core.orchestrator")


async def _run_prompt_with_fallback(*_args, **_kwargs):
    return True, "ok", "test-backend"


orchestrator_mock.run_prompt_with_fallback = _run_prompt_with_fallback
sys.modules.setdefault("core.core.orchestrator", orchestrator_mock)

file_handler_mock = types.ModuleType("utils.file_handler")
file_handler_mock.FileHandler = SimpleNamespace(
    normalize_attachments=lambda files: files,
    get_workspace_context=lambda _files: "",
)
sys.modules.setdefault("utils.file_handler", file_handler_mock)

from core.app import EventRequest, handle_event, health_check

for module_name in [
    "core.core.manager",
    "core.core.notifications",
    "core.core.missions",
    "core.core.orchestrator",
    "utils.file_handler",
]:
    sys.modules.pop(module_name, None)


class TestAppExecutionBackends(unittest.IsolatedAsyncioTestCase):
    async def test_handle_event_runs_when_only_bridge_backend_is_available(self):
        req = EventRequest(text="hello", files=[])
        manager = SimpleNamespace(
            has_available_execution_backend=lambda: True,
            get_active_agent_names=lambda: [],
            get_active_bridge_names=lambda: ["claude-code"],
            get_execution_backend_names=lambda: ["claude-code"],
            mcp_servers=[],
        )

        with patch("core.app.EMMU_MANAGER", new=manager), \
             patch("core.app.FileHandler.normalize_attachments", return_value=[]), \
             patch("core.app.FileHandler.get_workspace_context", return_value=""), \
             patch("core.app.run_prompt_with_fallback", AsyncMock(return_value=(True, "bridge ok", "claude-code"))):
            response = await handle_event(req)

        self.assertEqual(response["reply"], "bridge ok")
        self.assertEqual(response["provider"], "claude-code")

    async def test_handle_event_forwards_allowed_agent_ids(self):
        req = EventRequest(
            text="hello",
            files=[],
            allowed_agent_ids=["codex-bridge"],
        )
        manager = SimpleNamespace(
            has_available_execution_backend=lambda: True,
            get_active_agent_names=lambda: [],
            get_active_bridge_names=lambda: ["codex-bridge"],
            get_execution_backend_names=lambda: ["codex-bridge"],
            mcp_servers=[],
        )

        with patch("core.app.EMMU_MANAGER", new=manager), \
             patch("core.app.FileHandler.normalize_attachments", return_value=[]), \
             patch("core.app.FileHandler.get_workspace_context", return_value=""), \
             patch("core.app.run_prompt_with_fallback", AsyncMock(return_value=(True, "bridge ok", "codex-bridge"))) as orchestrator_mock:
            response = await handle_event(req)

        self.assertEqual(response["provider"], "codex-bridge")
        self.assertEqual(orchestrator_mock.await_args.kwargs["allowed_agent_ids"], ["codex-bridge"])

    async def test_health_lists_bridges_as_execution_backends(self):
        manager = SimpleNamespace(
            get_active_agent_names=lambda: [],
            get_active_bridge_names=lambda: ["claude-code"],
            get_execution_backend_names=lambda: ["claude-code"],
            mcp_servers=[SimpleNamespace(name="hexstrike-ai")],
        )

        with patch("core.app.EMMU_MANAGER", new=manager):
            health = await health_check()

        self.assertEqual(health["active_agents"], [])
        self.assertEqual(health["active_bridges"], ["claude-code"])
        self.assertEqual(health["active_execution_backends"], ["claude-code"])
        self.assertEqual(health["mcp_servers"], ["hexstrike-ai"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
