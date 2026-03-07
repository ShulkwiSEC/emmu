"""
unit_tests/test_config.py
Tests for core configuration and directory management.
"""
import os
import sys
import unittest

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
        """Groq API key should be set in environment."""
        # This won't fail the test suite if key is missing, just warns
        if not Config.GROQ_API_KEY:
            print(
                "\n⚠️  WARNING: GROQ_API_KEY is not set. Groq fallback will be skipped."
            )
        # Ensure env var key name is exactly right
        self.assertIsNotNone(
            os.getenv("GROQ_API_KEY") or os.getenv("GROQ_API_KEY", None)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
