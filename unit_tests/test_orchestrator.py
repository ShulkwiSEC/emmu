import os
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

dotenv_mock = types.ModuleType("dotenv")
dotenv_mock.load_dotenv = lambda *args, **kwargs: None  # type: ignore
sys.modules.setdefault("dotenv", dotenv_mock)

mcp_mock = types.ModuleType("cai.sdk.agents.mcp")
mcp_mock.MCPServerStdio = object  # type: ignore
mcp_mock.MCPServerSse = object  # type: ignore
sys.modules.setdefault("cai.sdk.agents.mcp", mcp_mock)

agents_mock = types.ModuleType("cai.sdk.agents")
agents_mock.Runner = object  # type: ignore
sys.modules.setdefault("cai.sdk.agents", agents_mock)

items_mock = types.ModuleType("cai.sdk.agents.items")
items_mock.ItemHelpers = object  # type: ignore
sys.modules.setdefault("cai.sdk.agents.items", items_mock)

manager_mock = types.ModuleType("core.core.manager")
manager_mock.EMMU_MANAGER = types.SimpleNamespace(agents=[], mcp_servers=[])  # type: ignore
sys.modules.setdefault("core.core.manager", manager_mock)

router_mock = types.ModuleType("core.core.router")
router_mock.SpecialistRouter = types.SimpleNamespace(
    find_best_specialist_key=lambda *_args, **_kwargs: None,
    route_query=lambda *_args, **_kwargs: None,
)  # type: ignore
sys.modules.setdefault("core.core.router", router_mock)

bridge_manager_mock = types.ModuleType("core.core.bridges.manager")
bridge_manager_mock.BRIDGE_MANAGER = types.SimpleNamespace(
    master_bridge=None,
    get_preferred_bridges=lambda: [],
    get_preferred_bridges_for_ids=lambda allowed_ids=None: [],
)  # type: ignore
sys.modules.setdefault("core.core.bridges.manager", bridge_manager_mock)

prompt_utils_mock = types.ModuleType("core.core.prompt_utils")
prompt_utils_mock.compress_task_prompt = lambda prompt: prompt  # type: ignore
sys.modules.setdefault("core.core.prompt_utils", prompt_utils_mock)

import core.core.orchestrator as orchestrator_module
from core.core.orchestrator import normalize_agent_reply, run_prompt_with_fallback

for module_name in [
    "core.core.manager",
    "core.core.router",
    "core.core.bridges.manager",
    "core.core.prompt_utils",
]:
    sys.modules.pop(module_name, None)


class TestOrchestratorReplyNormalization(unittest.TestCase):
    def test_notify_user_pseudo_tool_returns_message_only(self):
        raw = '<notify_user> {"message": "Hello. How can I assist you today?", "severity": "info"} </notify_user>'
        self.assertEqual(normalize_agent_reply(raw), "Hello. How can I assist you today?")

    def test_generic_pseudo_tool_prefers_text_like_payload(self):
        raw = '<final_output> {"content": "Recovered candidate: flag{demo}"} </final_output>'
        self.assertEqual(normalize_agent_reply(raw), "Recovered candidate: flag{demo}")

    def test_normalizer_strips_inline_think_blocks(self):
        raw = "<think>private reasoning</think>\nVisible answer"
        self.assertEqual(normalize_agent_reply(raw), "Visible answer")


class _FakeBridge:
    def __init__(self, bridge_id, name, response):
        self.bridge_id = bridge_id
        self.name = name
        self.response = response
        self.calls = 0
        self.is_enabled = True

    async def run(self, prompt, specialist_key=None, session_id="default"):
        self.calls += 1
        return True, self.response


class _FakeAgent:
    def __init__(self, name, agent_id="agent-1"):
        self.name = name
        self.id = agent_id
        self.bridge_id = None


class _FakeRunnerResult:
    def __init__(self, final_output):
        self.final_output = final_output


class TestOrchestratorRouting(unittest.IsolatedAsyncioTestCase):
    async def test_selected_bridge_is_used_instead_of_global_master_preference(self):
        gemini = _FakeBridge("gemini-cli", "Gemini", "[SUMMARY] gemini")
        codex = _FakeBridge("codex-bridge", "Codex", "[SUMMARY] codex")
        fake_bridge_manager = types.SimpleNamespace(
            get_preferred_bridges=lambda: [gemini, codex],
            get_preferred_bridges_for_ids=lambda allowed_ids=None: [codex] if allowed_ids == ["codex-bridge"] else [gemini, codex],
        )
        fake_manager = types.SimpleNamespace(agents=[], mcp_servers=[])

        fake_router = types.SimpleNamespace(
            find_best_specialist_key=lambda *_args, **_kwargs: "rce",
            route_query=mock.AsyncMock(return_value=None),
        )
        with mock.patch.object(orchestrator_module, "BRIDGE_MANAGER", new=fake_bridge_manager, create=True), \
             mock.patch.object(orchestrator_module, "EMMU_MANAGER", new=fake_manager, create=True), \
             mock.patch.object(orchestrator_module, "SpecialistRouter", new=fake_router, create=True):
            ok, reply, provider = await run_prompt_with_fallback(
                "prompt",
                "prompt",
                allowed_agent_ids=[],
                allowed_bridge_ids=["codex-bridge"],
            )

        self.assertTrue(ok)
        self.assertEqual(reply, "[SUMMARY] codex")
        self.assertIn("codex-bridge".title(), provider)
        self.assertEqual(gemini.calls, 0)
        self.assertEqual(codex.calls, 1)

    async def test_explicit_empty_allowlists_block_all_execution(self):
        gemini = _FakeBridge("gemini-cli", "Gemini", "[SUMMARY] gemini")
        fake_bridge_manager = types.SimpleNamespace(
            get_preferred_bridges=lambda: [gemini],
            get_preferred_bridges_for_ids=lambda allowed_ids=None: [],
        )
        fake_manager = types.SimpleNamespace(agents=[], mcp_servers=[])

        fake_router = types.SimpleNamespace(
            find_best_specialist_key=lambda *_args, **_kwargs: None,
            route_query=mock.AsyncMock(return_value=None),
        )
        with mock.patch.object(orchestrator_module, "BRIDGE_MANAGER", new=fake_bridge_manager, create=True), \
             mock.patch.object(orchestrator_module, "EMMU_MANAGER", new=fake_manager, create=True), \
             mock.patch.object(orchestrator_module, "SpecialistRouter", new=fake_router, create=True):
            ok, reply, provider = await run_prompt_with_fallback(
                "prompt",
                "prompt",
                allowed_agent_ids=[],
                allowed_bridge_ids=[],
            )

        self.assertFalse(ok)
        self.assertIn("No allowed agents or bridges", reply)
        self.assertIsNone(provider)
        self.assertEqual(gemini.calls, 0)

    async def test_prefer_internal_agents_uses_agent_before_bridge(self):
        codex = _FakeBridge("codex-bridge", "Codex", "[SUMMARY] codex")
        local_agent = _FakeAgent("Local Agent", "local-agent")
        fake_bridge_manager = types.SimpleNamespace(
            get_preferred_bridges=lambda: [codex],
            get_preferred_bridges_for_ids=lambda allowed_ids=None: [codex],
        )
        fake_manager = types.SimpleNamespace(agents=[local_agent], mcp_servers=[])
        fake_router = types.SimpleNamespace(
            find_best_specialist_key=lambda *_args, **_kwargs: None,
            route_query=mock.AsyncMock(return_value=None),
        )
        fake_runner = types.SimpleNamespace(
            run=mock.AsyncMock(return_value=_FakeRunnerResult("[SUMMARY] internal"))
        )

        with mock.patch.object(orchestrator_module, "BRIDGE_MANAGER", new=fake_bridge_manager, create=True), \
             mock.patch.object(orchestrator_module, "EMMU_MANAGER", new=fake_manager, create=True), \
             mock.patch.object(orchestrator_module, "SpecialistRouter", new=fake_router, create=True), \
             mock.patch.object(agents_mock, "Runner", new=fake_runner, create=True):
            ok, reply, provider = await run_prompt_with_fallback(
                "prompt",
                "prompt",
                prefer_internal_agents=True,
            )

        self.assertTrue(ok)
        self.assertEqual(reply, "[SUMMARY] internal")
        self.assertEqual(provider, "Local Agent")
        self.assertEqual(codex.calls, 0)
        fake_runner.run.assert_awaited_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
