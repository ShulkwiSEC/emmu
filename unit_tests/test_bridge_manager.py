import os
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.modules.setdefault("dotenv", types.SimpleNamespace(load_dotenv=lambda *args, **kwargs: None))

from core.core.bridges.cli_utils import build_cli_env, resolve_cli_binary
from core.core.bridges.manager import BridgeManager
from core.core.bridges.codex import CodexBridge
from core.core.bridges.claude import ClaudeCodeBridge
from core.core.bridges.gemini import GeminiCLIBridge


class TestBridgeManager(unittest.TestCase):
    @patch.dict(
        os.environ,
        {
            "GEMINI_BRIDGE_ENABLED": "true",
            "CODEX_BRIDGE_ENABLED": "true",
            "CLAUDE_CODE_ENABLED": "true",
            "EMMU_MASTER_BRIDGE": "codex-bridge",
        },
        clear=False,
    )
    def test_master_bridge_uses_env_preference(self):
        manager = BridgeManager()
        self.assertIsNotNone(manager.master_bridge)
        self.assertEqual(manager.master_bridge.bridge_id, "codex-bridge")


class TestCodexBridgeEnv(unittest.TestCase):
    @patch.dict(os.environ, {"CODEX_USE_LM_STUDIO": "false"}, clear=False)
    def test_codex_bridge_keeps_native_env_by_default(self):
        bridge = CodexBridge()
        env = bridge._build_env()
        self.assertNotEqual(env.get("OPENAI_API_KEY"), "lm-studio")
        self.assertIn(".local", env["PATH"])

    @patch.dict(os.environ, {"CODEX_USE_LM_STUDIO": "false", "OPENAI_API_KEY": "test-key"}, clear=False)
    @patch("core.core.bridges.codex.os.path.isfile", return_value=True)
    def test_codex_bridge_prefers_native_auth_over_openai_api_key(self, _mock_isfile):
        bridge = CodexBridge()
        env = bridge._build_env()
        self.assertNotIn("OPENAI_API_KEY", env)

    @patch.dict(
        os.environ,
        {
            "CODEX_USE_LM_STUDIO": "false",
            "OPENAI_API_KEY": "test-key",
            "CODEX_FORCE_OPENAI_API_ENV": "true",
        },
        clear=False,
    )
    @patch("core.core.bridges.codex.os.path.isfile", return_value=True)
    def test_codex_bridge_preserves_openai_api_key_when_forced(self, _mock_isfile):
        bridge = CodexBridge()
        env = bridge._build_env()
        self.assertEqual(env.get("OPENAI_API_KEY"), "test-key")

    @patch.dict(os.environ, {"CODEX_USE_LM_STUDIO": "false", "CODEX_MODEL": ""}, clear=False)
    def test_codex_command_uses_stable_cli_flags(self):
        bridge = CodexBridge()
        cmd = bridge._build_command("solve this")
        self.assertTrue(cmd[0].endswith("codex"))
        self.assertEqual(cmd[1:6], ["-s", "workspace-write", "-a", "never", "exec"])
        self.assertIn("--json", cmd)
        self.assertIn("--skip-git-repo-check", cmd)

    def test_codex_parser_prefers_last_jsonl_message(self):
        raw = "\n".join(
            [
                '{"item":{"item_type":"assistant_message","text":"Exploring the workspace"}}',
                '{"item":{"item_type":"assistant_message","text":"FLAG: flag{final}"}}',
            ]
        )
        self.assertEqual(CodexBridge._extract_response(raw), "FLAG: flag{final}")


class TestClaudeBridgeEnv(unittest.TestCase):
    @patch.dict(os.environ, {"CLAUDE_USE_LM_STUDIO": "false", "CLAUDE_CODE_MODEL": ""}, clear=False)
    def test_claude_bridge_keeps_native_env_by_default(self):
        bridge = ClaudeCodeBridge()
        env = bridge._build_env()
        self.assertNotIn("ANTHROPIC_BASE_URL", env)
        self.assertNotIn("ANTHROPIC_AUTH_TOKEN", env)
        self.assertIn(".local", env["PATH"])

    @patch.dict(os.environ, {"CLAUDE_USE_LM_STUDIO": "false", "CLAUDE_CODE_MODEL": ""}, clear=False)
    def test_claude_command_uses_json_and_permission_mode(self):
        bridge = ClaudeCodeBridge()
        cmd = bridge._build_command("solve this")
        self.assertIn("--print", cmd)
        self.assertIn("--output-format", cmd)
        self.assertIn("text", cmd)
        self.assertIn("--permission-mode", cmd)
        self.assertIn("bypassPermissions", cmd)
        self.assertIn("--add-dir", cmd)
        self.assertIn(bridge.workspace_dir, cmd)
        self.assertEqual(cmd[-1], "solve this")

    def test_claude_parser_prefers_last_jsonl_message(self):
        raw = "\n".join(
            [
                '{"message":{"content":"initial analysis"}}',
                '{"message":{"content":"FLAG: flag{claude-final}"}}',
            ]
        )
        self.assertEqual(ClaudeCodeBridge._extract_response(raw), "FLAG: flag{claude-final}")

    def test_claude_command_includes_mcp_config(self):
        bridge = ClaudeCodeBridge()
        cmd = bridge._build_command("solve this")
        self.assertIn("--mcp-config", cmd)
        self.assertIn("--strict-mcp-config", cmd)


class TestGeminiBridgeCommand(unittest.TestCase):
    @patch.dict(os.environ, {"GEMINI_BRIDGE_MODEL": ""}, clear=False)
    def test_gemini_command_does_not_force_model_when_unset(self):
        bridge = GeminiCLIBridge()
        cmd = bridge._build_command("solve this")
        self.assertIn("--output-format", cmd)
        self.assertIn("json", cmd)
        self.assertIn("--include-directories", cmd)
        self.assertNotIn("--model", cmd)

    @patch.dict(os.environ, {"GEMINI_ENABLE_INTERNAL_AGENTS": "false"}, clear=False)
    def test_gemini_settings_disable_internal_agents_by_default(self):
        bridge = GeminiCLIBridge()
        settings = bridge._apply_settings_overrides({})
        self.assertFalse(settings["experimental"]["enableAgents"])


class TestCliUtils(unittest.TestCase):
    @patch("core.core.bridges.cli_utils._native_search_dirs", return_value=["/home/kali/.nvm/versions/node/v24.14.1/bin", "/mnt/c/Users/shulkwi/AppData/Local/npm"])
    @patch("core.core.bridges.cli_utils._path_entries", return_value=["/usr/bin"])
    @patch("core.core.bridges.cli_utils.os.access")
    @patch("core.core.bridges.cli_utils.os.path.isfile")
    def test_resolve_cli_binary_prefers_native_linux_path(self, mock_isfile, mock_access, *_):
        valid = {
            "/home/kali/.nvm/versions/node/v24.14.1/bin/codex",
            "/mnt/c/Users/shulkwi/AppData/Local/npm/codex",
        }
        mock_isfile.side_effect = lambda path: path.replace("\\", "/") in valid
        mock_access.side_effect = lambda path, mode: path.replace("\\", "/") in valid

        resolved = resolve_cli_binary(["codex"], env={"PATH": "/usr/bin"})

        self.assertEqual(resolved.replace("\\", "/"), "/home/kali/.nvm/versions/node/v24.14.1/bin/codex")

    @patch("core.core.bridges.cli_utils._native_search_dirs", return_value=["/home/kali/.local/bin", "/home/kali/.nvm/versions/node/v24.14.1/bin"])
    @patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}, clear=False)
    def test_build_cli_env_prepends_native_search_dirs(self, *_):
        env = build_cli_env()
        entries = [entry.replace("\\", "/") for entry in env["PATH"].split(os.pathsep)]
        self.assertEqual(entries[0], "/home/kali/.local/bin")
        self.assertIn("/home/kali/.nvm/versions/node/v24.14.1/bin", entries)

    @patch("core.core.bridges.cli_utils.os.name", "nt")
    def test_resolve_cli_binary_handles_windows_cmd_wrappers(self):
        with patch("core.core.bridges.cli_utils._native_search_dirs", return_value=["C:\\Users\\test\\AppData\\Roaming\\npm"]), \
             patch("core.core.bridges.cli_utils._path_entries", return_value=[]), \
             patch("core.core.bridges.cli_utils._is_executable", side_effect=lambda path: path.endswith("codex.cmd")):
            resolved = resolve_cli_binary(["codex"], env={"PATH": ""})
        self.assertTrue(resolved.endswith("codex.cmd"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
