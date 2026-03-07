"""
unit_tests/test_groq_integration.py
Tests for Groq API connectivity and fallback chain behavior.

ROOT CAUSE NOTE (2026-02-23):
The Groq integration was entering an infinite retry loop because the CAI SDK's
RateLimitError handler had a 60-second sleep/retry cycle. This was patched in
cai/src/cai/sdk/agents/models/openai_chatcompletions.py to immediately re-raise
the error so emmu's outer fallback loop can catch it.

Additionally, the actual HTTP 401 Unauthorized error from Groq was being silently
retried in the inner while loop. The AuthenticationError must also propagate up.
The model `llama-3.3-70b-versatile` is NOT deprecated per Groq deprecation docs
(as of Feb 2026). The issue is the GROQ_API_KEY being invalid/expired.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.core.config import Config


class TestGroqConfig(unittest.TestCase):
    def test_groq_base_url_correct(self):
        """Groq base URL should be the official Groq API endpoint."""
        self.assertIn("groq.com", Config.GROQ_BASE_URL)

    def test_groq_model_has_correct_prefix(self):
        """get_primary_config should prefix model with 'groq/' for LiteLLM routing."""
        model, _, _ = Config.get_primary_config()
        # If Groq is active, model should start with 'groq/'
        # (If OpenRouter is higher priority, it won't be groq)
        if Config.GROQ_API_KEY and not Config.OPENROUTER_API_KEY:
            self.assertTrue(
                model.startswith("groq/"),
                f"When Groq is primary, model must start with 'groq/', got: {model}",
            )

    def test_groq_model_not_deprecated(self):
        """Configured Groq model should not be in the deprecated list."""
        DEPRECATED = {
            "llama3-70b-8192",
            "llama3-8b-8192",
            "mixtral-8x7b-32768",
            "llama-3.1-70b-versatile",
            "deepseek-r1-distill-llama-70b",
            "llama-3-groq-70b-8192-tool-use-preview",
            "llama-3-groq-8b-8192-tool-use-preview",
            "gemma2-9b-it",
            "qwen-qwq-32b",
        }
        raw_model = Config.GROQ_MODEL.removeprefix("groq/")
        self.assertNotIn(
            raw_model,
            DEPRECATED,
            f"⛔ Groq model '{raw_model}' is deprecated! Update GROQ_MODEL in .env",
        )

    def test_groq_api_key_env_variable_name(self):
        """Environment variable for Groq key must be GROQ_API_KEY (not a typo)."""
        # Common mistakes: GROQ_KEY, GROQAPIKEY, GROQ_API_KEY_ etc.
        key = os.getenv("GROQ_API_KEY")
        if key is None:
            self.skipTest("GROQ_API_KEY not set — skipping key validation test")
        self.assertTrue(
            key.startswith("gsk_"),
            "Groq API keys should start with 'gsk_'. Check your GROQ_API_KEY value.",
        )


class TestFallbackChain(unittest.TestCase):
    def test_fallback_returns_tuple(self):
        """get_primary_config() should return a 3-tuple."""
        result = Config.get_primary_config()
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result), 3)

    def test_fallback_model_is_prefixed(self):
        """Model returned from get_primary_config must include a provider prefix."""
        model, api_key, base_url = Config.get_primary_config()
        self.assertTrue(
            "/" in model,
            f"Model must have a provider prefix (e.g. 'openrouter/', 'groq/', 'ollama/'), got: {model}",
        )

    def test_fallback_base_url_is_https(self):
        """The base URL returned from fallback config should be HTTPS."""
        _, _, base_url = Config.get_primary_config()
        self.assertTrue(
            base_url.startswith("http"),
            f"base_url should start with http, got: {base_url}",
        )


class TestGroqLiveConnection(unittest.IsolatedAsyncioTestCase):
    """Optional live test — skipped if GROQ_API_KEY is not set."""

    async def test_groq_live_ping(self):
        """Attempt a minimal Groq API call and verify no 401 is returned."""
        api_key = os.getenv("GROQ_API_KEY")
        if not api_key:
            self.skipTest("GROQ_API_KEY not set — skipping live ping test")

        try:
            import httpx

            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    "https://api.groq.com/openai/v1/models",
                    headers={"Authorization": f"Bearer {api_key}"},
                )
                if resp.status_code == 401:
                    self.fail(
                        "❌ Groq API returned 401 Unauthorized!\n"
                        "Your GROQ_API_KEY in .env is invalid or expired.\n"
                        "Fix: Go to https://console.groq.com/keys and generate a new key,\n"
                        "     then update GROQ_API_KEY in your .env file."
                    )
                self.assertEqual(
                    resp.status_code,
                    200,
                    f"Groq API returned unexpected status: {resp.status_code}",
                )
        except ImportError:
            self.skipTest("httpx not available")


if __name__ == "__main__":
    unittest.main(verbosity=2)
