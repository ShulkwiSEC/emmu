import unittest
import sys
import types
from unittest import mock

rich_console_mock = types.ModuleType("rich.console")


class _Console:
    def print(self, *_args, **_kwargs):
        return None


rich_console_mock.Console = _Console  # type: ignore
sys.modules.setdefault("rich.console", rich_console_mock)

rich_panel_mock = types.ModuleType("rich.panel")
rich_panel_mock.Panel = lambda *args, **kwargs: (args, kwargs)  # type: ignore
sys.modules.setdefault("rich.panel", rich_panel_mock)

rich_table_mock = types.ModuleType("rich.table")


class _Table:
    def __init__(self, *args, **kwargs):
        self.rows = []

    def add_column(self, *args, **kwargs):
        return None

    def add_row(self, *args, **kwargs):
        self.rows.append((args, kwargs))


rich_table_mock.Table = _Table  # type: ignore
sys.modules.setdefault("rich.table", rich_table_mock)

from core.cli import CliSessionState, PlanItem, TodoItem, _dispatch_command, _normalize_domain, build_chat_prompt, parse_slash_name
from run import build_arg_parser


class TestCliPromptBuilding(unittest.TestCase):
    def test_build_chat_prompt_without_history(self):
        prompt = build_chat_prompt([], "hello")
        self.assertIn("User Message: hello", prompt)
        self.assertNotIn("Conversation History:", prompt)

    def test_build_chat_prompt_with_recent_history_limit(self):
        history = [
            {"role": "user", "text": "first"},
            {"role": "assistant", "text": "reply one"},
            {"role": "user", "text": "second"},
            {"role": "assistant", "text": "reply two"},
        ]
        prompt = build_chat_prompt(history, "third", history_limit=2)
        self.assertIn("User: second", prompt)
        self.assertIn("emmu: reply two", prompt)
        self.assertNotIn("User: first", prompt)
        self.assertIn("User Message: third", prompt)

    def test_build_chat_prompt_mentions_tool_usage_for_emmu_management(self):
        prompt = build_chat_prompt([], "start a scan")
        self.assertIn("use the available emmu tools", prompt)

    def test_build_chat_prompt_includes_plan_and_todos(self):
        prompt = build_chat_prompt(
            [],
            "continue",
            plan_items=[PlanItem("Investigate target", "in_progress")],
            todo_items=[TodoItem("Review scan output", "open")],
        )
        self.assertIn("Active Plan:", prompt)
        self.assertIn("Tracked Todos:", prompt)


class TestCliSlashParsing(unittest.TestCase):
    def test_parse_slash_name_parses_name_and_rest(self):
        name, rest, offset = parse_slash_name("/scan sageone.com")
        self.assertEqual(name, "scan")
        self.assertEqual(rest, "sageone.com")
        self.assertEqual("/scan sageone.com"[offset:], "sageone.com")


class TestCliHelpers(unittest.TestCase):
    def test_normalize_domain_strips_scheme_and_path(self):
        self.assertEqual(_normalize_domain("https://sageone.com/login"), "sageone.com")


class TestRunArgumentParser(unittest.TestCase):
    def test_default_mode_is_cli(self):
        parser = build_arg_parser()
        args = parser.parse_args([])
        self.assertFalse(args.web)
        self.assertFalse(args.server)
        self.assertFalse(args.cli)
        self.assertEqual(args.history_limit, 12)

    def test_server_arguments_parse(self):
        parser = build_arg_parser()
        args = parser.parse_args(["--server", "--port", "9000", "--host", "127.0.0.1"])
        self.assertTrue(args.server)
        self.assertEqual(args.port, 9000)
        self.assertEqual(args.host, "127.0.0.1")

    def test_cli_host_and_ui_port_arguments_parse(self):
        parser = build_arg_parser()
        args = parser.parse_args(["--host", "127.0.0.1", "--port", "9900", "--ui-port", "5500"])
        self.assertEqual(args.host, "127.0.0.1")
        self.assertEqual(args.port, 9900)
        self.assertEqual(args.ui_port, 5500)

    def test_repeatable_allowlists_parse(self):
        parser = build_arg_parser()
        args = parser.parse_args(
            ["--allow-agent", "agent-a", "--allow-agent", "agent-b", "--allow-bridge", "gemini-cli"]
        )
        self.assertEqual(args.allowed_agent_ids, ["agent-a", "agent-b"])
        self.assertEqual(args.allowed_bridge_ids, ["gemini-cli"])

    def test_bridge_first_argument_parses(self):
        parser = build_arg_parser()
        args = parser.parse_args(["--bridge-first"])
        self.assertTrue(args.bridge_first)

    def test_verbose_debug_argument_parses(self):
        parser = build_arg_parser()
        args = parser.parse_args(["--verbose-debug"])
        self.assertTrue(args.verbose_debug)


class TestCliCommands(unittest.IsolatedAsyncioTestCase):
    async def test_targets_command_invokes_function_tool(self):
        tools_module = types.ModuleType("core.emmu.tools")

        class _FakeFunctionTool:
            async def on_invoke_tool(self, _ctx, payload):
                self.payload = payload
                return "Active Web Bug Bounty Targets:\n- sageone.com"

        fake_tool = _FakeFunctionTool()
        tools_module.get_active_targets = fake_tool  # type: ignore
        tools_module.start_target_scan = fake_tool  # type: ignore

        with mock.patch.dict(sys.modules, {"core.emmu.tools": tools_module}):
            result = await _dispatch_command("/targets", CliSessionState())

        self.assertTrue(result)

    async def test_clear_all_clears_local_state(self):
        state = CliSessionState(
            history=[{"role": "user", "text": "hi"}],
            plan_items=[PlanItem("one", "pending")],
            todo_items=[TodoItem("two", "open")],
            last_provider="bridge",
        )
        result = await _dispatch_command("/clear all", state)
        self.assertTrue(result)
        self.assertEqual(state.history, [])
        self.assertEqual(state.plan_items, [])
        self.assertEqual(state.todo_items, [])
        self.assertIsNone(state.last_provider)

    async def test_web_status_command_handles_missing_runtime(self):
        with mock.patch("core.cli._load_web_runtime", return_value={}):
            result = await _dispatch_command("/web status", CliSessionState())
        self.assertTrue(result)

    async def test_web_start_command_uses_runtime_launcher(self):
        state = CliSessionState(host="127.0.0.1", port=8765, ui_port=5000)
        fake_runtime = {
            "pid": 4242,
            "host": "127.0.0.1",
            "port": 8765,
            "ui_port": 5000,
            "stdout_log": "stdout.log",
            "stderr_log": "stderr.log",
            "already_running": False,
        }
        with mock.patch("core.cli._start_web_process", return_value=fake_runtime) as launcher:
            result = await _dispatch_command("/web start", state)
        self.assertTrue(result)
        launcher.assert_called_once()


if __name__ == "__main__":
    unittest.main()
