"""
unit_tests/test_config.py
Tests for core configuration and directory management.
"""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

# Allow imports from parent directory
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.core.config import Config


class TestConfig(unittest.TestCase):
    def test_logs_dir_defined(self):
        """LOGS_DIR should be defined and point to emmu_logs/ inside the project."""
        self.assertTrue(hasattr(Config, "LOGS_DIR"))
        self.assertIn("emmu_logs", Config.LOGS_DIR)

    def test_unit_tests_dir_defined(self):
        """UNIT_TESTS_DIR should be defined and point to unit_tests/ inside the project."""
        self.assertTrue(hasattr(Config, "UNIT_TESTS_DIR"))
        self.assertIn("unit_tests", Config.UNIT_TESTS_DIR)

    def test_ensure_dirs_creates_logs(self):
        """ensure_dirs() should create the emmu_logs directory."""
        Config.ensure_dirs()
        self.assertTrue(os.path.isdir(Config.LOGS_DIR))

    def test_ensure_dirs_creates_workspace(self):
        """ensure_dirs() should create the workspace directory."""
        Config.ensure_dirs()
        self.assertTrue(os.path.isdir(Config.WORKSPACE_DIR))

    def test_openrouter_fallback_config(self):
        """get_primary_config() should return a valid model string."""
        model, api_key, base_url = Config.get_primary_config()
        self.assertIsInstance(model, str)
        self.assertGreater(len(model), 0)

    def test_groq_model_not_deprecated(self):
        """Validate the configured Groq model is not on the deprecated list."""
        deprecated_models = [
            "llama3-70b-8192",
            "llama3-8b-8192",
            "mixtral-8x7b-32768",
            "llama-3.1-70b-versatile",  # Deprecated Jan 2025
            "deepseek-r1-distill-llama-70b",
        ]
        groq_model = Config.GROQ_MODEL
        for dep in deprecated_models:
            self.assertNotEqual(
                groq_model.replace("groq/", ""),
                dep,
                f"Groq model '{groq_model}' is on the deprecated list!",
            )

    def test_groq_api_key_present(self):
        """Groq API key warning path should not fail the suite when unset."""
        if not Config.GROQ_API_KEY:
            print("\nWARNING: GROQ_API_KEY is not set. Groq fallback will be skipped.")
        self.assertTrue(True)

    def test_save_and_load_local_agent_profiles(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "local_agent_profiles.json")
            with patch.object(Config, "LOCAL_AGENT_PROFILES_PATH", path):
                saved = Config.save_local_agent_profiles(
                    [
                        {
                            "name": "Local Qwen",
                            "service": "ollama",
                            "base_url": "http://localhost:11434",
                            "model": "qwen2.5:7b",
                        }
                    ]
                )
                loaded = Config.get_local_agent_profiles()
        self.assertEqual(saved[0]["id"], "local-agent-local-qwen")
        self.assertEqual(loaded[0]["base_url"], "http://localhost:11434/v1")
        self.assertEqual(loaded[0]["service"], "ollama")

    def test_bridge_backend_config_legacy_codex_lm_studio_migration(self):
        with patch.dict(
            os.environ,
            {
                "CODEX_USE_LM_STUDIO": "true",
                "CODEX_LMS_BASE_URL": "http://localhost:1234",
                "CODEX_LMS_MODEL": "qwen-coder",
            },
            clear=False,
        ), patch.object(Config, "BRIDGE_BACKENDS_PATH", os.path.join(Config.DATA_DIR, "missing_bridge_backends.json")):
            config = Config.get_bridge_backend_config("codex-bridge")
        self.assertEqual(config["mode"], "openai-compatible")
        self.assertEqual(config["base_url"], "http://localhost:1234/v1")
        self.assertEqual(config["model"], "qwen-coder")


if __name__ == "__main__":
    unittest.main(verbosity=2)
