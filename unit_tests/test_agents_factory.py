"""
unit_tests/test_agents_factory.py
Tests for agent creation and the multi-provider fallback chain.
"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.core.config import Config


class TestAgentFactory(unittest.TestCase):
    """Tests for AgentFactory creating agents with correct provider configs."""

    def setUp(self):
        """Import after path setup to ensure correct module resolution."""
        try:
            from core.emmu.agents.factory import AgentFactory

            self.AgentFactory = AgentFactory
            self.factory_available = True
        except Exception as e:
            self.factory_available = False
            self.factory_error = str(e)

    def test_factory_importable(self):
        """AgentFactory module should be importable."""
        if not self.factory_available:
            self.skipTest(f"AgentFactory not available: {self.factory_error}")
        self.assertIsNotNone(self.AgentFactory)

    def test_primary_agent_uses_correct_provider(self):
        """Primary agent model should match the configured fallback priority."""
        if not self.factory_available:
            self.skipTest("AgentFactory not available")

        model, api_key, base_url = Config.get_primary_config()

        # Model name must have a provider prefix
        self.assertIn("/", model, f"Model must contain a provider prefix, got: {model}")

        # URL must be a valid HTTP endpoint
        self.assertTrue(base_url.startswith("http"), f"Invalid base URL: {base_url}")

    def test_fallback_priority_order(self):
        """OpenRouter should be preferred over Groq, which should be preferred over Ollama."""
        # Simulate: only OpenRouter configured
        with patch.dict(
            os.environ,
            {
                "OPENROUTER_API_KEY": "sk-or-test-key",
                "GROQ_API_KEY": "",
                "GEMINI_API_KEY": "",
                "GOOGLE_API_KEY": "",
                "OLLAMA_BASE_URI": "",
            },
        ):
            # Reload config values
            from importlib import reload

            import core.core.config as config_module

            reload(config_module)
            from core.core.config import Config as FreshConfig

            model, key, url = FreshConfig.get_primary_config()
            self.assertTrue(
                model.startswith("openrouter/"),
                f"With OpenRouter key set, expected openrouter/ prefix, got: {model}",
            )

    def test_groq_fallback_when_openrouter_absent(self):
        """When OpenRouter key is missing, Groq should be used."""
        with patch.dict(
            os.environ,
            {
                "OPENROUTER_API_KEY": "",
                "GROQ_API_KEY": "gsk_testkey",
                "GEMINI_API_KEY": "",
                "GOOGLE_API_KEY": "",
                "OLLAMA_BASE_URI": "",
            },
        ):
            from importlib import reload

            import core.core.config as config_module

            reload(config_module)
            from core.core.config import Config as FreshConfig

            model, key, url = FreshConfig.get_primary_config()
            self.assertTrue(
                model.startswith("groq/"),
                f"With only Groq key set, expected groq/ prefix, got: {model}",
            )

    def test_ollama_final_fallback(self):
        """When no cloud API keys are set, Ollama should be used as final fallback."""
        with patch.dict(
            os.environ,
            {
                "OPENROUTER_API_KEY": "",
                "OPENAROUTER_API_KEY": "",
                "GROQ_API_KEY": "",
                "GEMINI_API_KEY": "",
                "GOOGLE_API_KEY": "",
                "OPENAI_API_KEY": "",
                "LMSTUDIO_API_BASE": "",
                "OLLAMA_API_BASE": "http://localhost:11434",
            },
        ):
            from importlib import reload

            import core.core.config as config_module

            reload(config_module)
            from core.core.config import Config as FreshConfig

            with patch.object(FreshConfig, "get_local_agent_profiles", return_value=[]):
                model, key, url = FreshConfig.get_primary_config()
            self.assertTrue(
                model.startswith("ollama/"),
                f"With only Ollama configured, expected ollama/ prefix, got: {model}",
            )

    def test_custom_local_profile_is_added_to_fallback_agents(self):
        if not self.factory_available:
            self.skipTest("AgentFactory not available")

        profile = {
            "id": "local-agent-qwen",
            "name": "Local Qwen",
            "service": "lm-studio",
            "base_url": "http://localhost:1234/v1",
            "model": "qwen2.5-coder",
            "api_key": "local-llm",
            "enabled": True,
            "use_think_stripping": True,
        }

        with patch.object(Config, "GROQ_API_KEY", ""), \
             patch.object(Config, "OPENROUTER_API_KEY", ""), \
             patch.object(Config, "OPENAI_API_KEY", ""), \
             patch.object(Config, "APIFREE_API_KEY", ""), \
             patch.object(Config, "LMSTUDIO_API_BASE", ""), \
             patch.object(Config, "get_local_agent_profiles", return_value=[profile]), \
             patch.object(Config, "is_agent_disabled", return_value=False), \
             patch.object(self.AgentFactory, "create_agent", return_value=SimpleNamespace(name="local-agent-qwen")) as create_agent_mock:
            agents = self.AgentFactory.create_fallback_agents()

        self.assertTrue(any(agent.name == "local-agent-qwen" for agent in agents))
        create_agent_mock.assert_any_call(
            "local-agent-qwen",
            "qwen2.5-coder",
            "local-llm",
            "http://localhost:1234/v1",
            Config.CAI_INSTRUCTIONS,
            None,
            use_think_stripping=True,
        )


class TestLogDirectoryStructure(unittest.TestCase):
    """Tests to verify log directory structure is correct after ensure_dirs()."""

    def test_logs_dir_not_in_root(self):
        """emmu_logs/ should be inside project, not floating in CWD."""
        logs_dir = Config.LOGS_DIR
        self.assertTrue(
            logs_dir.endswith("emmu_logs") or "emmu_logs" in logs_dir,
            f"LOGS_DIR should be emmu_logs/, got: {logs_dir}",
        )

    def test_logs_dir_created_on_init(self):
        """Calling ensure_dirs() should create emmu_logs/ if it doesn't exist."""
        Config.ensure_dirs()
        self.assertTrue(
            os.path.isdir(Config.LOGS_DIR),
            f"emmu_logs/ dir was not created at: {Config.LOGS_DIR}",
        )

    def test_unit_tests_dir_correct(self):
        """unit_tests/ dir should be inside project root."""
        self.assertIn("unit_tests", Config.UNIT_TESTS_DIR)


if __name__ == "__main__":
    unittest.main(verbosity=2)
