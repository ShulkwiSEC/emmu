import os
import sys
import types
import unittest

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
bridge_manager_mock.BRIDGE_MANAGER = types.SimpleNamespace(master_bridge=None)  # type: ignore
sys.modules.setdefault("core.core.bridges.manager", bridge_manager_mock)

prompt_utils_mock = types.ModuleType("core.core.prompt_utils")
prompt_utils_mock.compress_task_prompt = lambda prompt: prompt  # type: ignore
sys.modules.setdefault("core.core.prompt_utils", prompt_utils_mock)

from core.core.orchestrator import normalize_agent_reply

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
