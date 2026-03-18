import asyncio
import json
import os
import sys
import time
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

# ── path setup ──────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))


# ── helpers ─────────────────────────────────────────────────────────────────

def make_mock_completion(content: str, tool_calls=None):
    """Build a minimal ChatCompletion-like mock."""
    msg = MagicMock()
    msg.content = content
    msg.tool_calls = tool_calls or []

    choice = MagicMock()
    choice.message = msg
    choice.finish_reason = "stop"

    usage = MagicMock()
    usage.prompt_tokens = 10
    usage.completion_tokens = 20
    usage.total_tokens = 30

    completion = MagicMock()
    completion.choices = [choice]
    completion.usage = usage
    return completion


def make_think_completion(think_content: str, real_content: str):
    """Build a completion whose content contains <think> blocks."""
    raw = f"<think>{think_content}</think>{real_content}"
    return make_mock_completion(raw)


# ── test suite ───────────────────────────────────────────────────────────────

class TestLMStudioAgent(unittest.TestCase):

    # ── factory / config ────────────────────────────────────────────────────

    def test_lmstudio_agent_created_when_env_set(self):
        """Agent list must contain lmstudio-agent when LMSTUDIO_API_BASE is set."""
        with patch("core.core.config.Config.LMSTUDIO_API_BASE", "http://localhost:25553"), \
             patch("core.core.config.Config.LMSTUDIO_MODEL", "deepseek/deepseek-r1-0528-qwen3-8b"), \
             patch("core.core.config.Config.GROQ_API_KEY", ""):
            from core.emmu.agents.factory import AgentFactory
            agents = AgentFactory.create_fallback_agents()
            names = [a.name for a in agents]
            self.assertIn("lmstudio-agent", names)

    def test_lmstudio_agent_not_created_when_env_missing(self):
        """No lmstudio-agent when LMSTUDIO_API_BASE is empty."""
        with patch("core.core.config.Config.LMSTUDIO_API_BASE", ""), \
             patch("core.core.config.Config.GROQ_API_KEY", ""):
            from core.emmu.agents.factory import AgentFactory
            agents = AgentFactory.create_fallback_agents()
            names = [a.name for a in agents]
            self.assertNotIn("lmstudio-agent", names)

    def test_lmstudio_url_gets_v1_appended(self):
        """Base URL without /v1 suffix must have it appended."""
        with patch("core.core.config.Config.LMSTUDIO_API_BASE", "http://localhost:25553"), \
             patch("core.core.config.Config.LMSTUDIO_MODEL", "deepseek/deepseek-r1-0528-qwen3-8b"), \
             patch("core.core.config.Config.GROQ_API_KEY", ""):
            from core.emmu.agents.factory import AgentFactory
            agents = AgentFactory.create_fallback_agents()
            lmstudio = next(a for a in agents if a.name == "lmstudio-agent")
            base_url = str(lmstudio.model._client.base_url)
            self.assertTrue(base_url.endswith("/v1") or "/v1" in base_url)

    def test_lmstudio_url_no_double_v1(self):
        """If base URL already ends with /v1, don't append again."""
        with patch("core.core.config.Config.LMSTUDIO_API_BASE", "http://localhost:25553/v1"), \
             patch("core.core.config.Config.LMSTUDIO_MODEL", "deepseek/deepseek-r1-0528-qwen3-8b"), \
             patch("core.core.config.Config.GROQ_API_KEY", ""):
            from core.emmu.agents.factory import AgentFactory
            agents = AgentFactory.create_fallback_agents()
            lmstudio = next(a for a in agents if a.name == "lmstudio-agent")
            base_url = str(lmstudio.model._client.base_url)
            self.assertNotIn("/v1/v1", base_url)

    def test_lmstudio_model_name_set_correctly(self):
        """Model name on the agent must match LMSTUDIO_MODEL config."""
        model_name = "deepseek/deepseek-r1-0528-qwen3-8b"
        with patch("core.core.config.Config.LMSTUDIO_API_BASE", "http://localhost:25553"), \
             patch("core.core.config.Config.LMSTUDIO_MODEL", model_name), \
             patch("core.core.config.Config.GROQ_API_KEY", ""):
            from core.emmu.agents.factory import AgentFactory
            agents = AgentFactory.create_fallback_agents()
            lmstudio = next(a for a in agents if a.name == "lmstudio-agent")
            self.assertEqual(str(lmstudio.model.model), model_name)

    # ── ThinkStrippingClient ─────────────────────────────────────────────────

    def test_think_stripping_client_patches_completions(self):
        """ThinkStrippingClient.chat.completions must be a ThinkStrippingCompletions instance."""
        from core.emmu.agents.factory import ThinkStrippingClient, ThinkStrippingCompletions
        client = ThinkStrippingClient(
            api_key="lm-studio",
            base_url="http://localhost:25553/v1",
        )
        self.assertIsInstance(client.chat.completions, ThinkStrippingCompletions)

    def test_strip_think_blocks_basic(self):
        """<think>...</think> must be removed, leaving only real content."""
        from core.emmu.agents.factory import ThinkStrippingClient
        client = ThinkStrippingClient(
            api_key="lm-studio",
            base_url="http://localhost:25553/v1",
        )
        completion = make_think_completion(
            think_content="internal reasoning here",
            real_content="Hello! How can I help?",
        )
        result = asyncio.get_event_loop().run_until_complete(
            client._strip_think(completion)
        )
        self.assertEqual(result.choices[0].message.content, "Hello! How can I help?")

    def test_strip_think_blocks_multiline(self):
        """Multi-line <think> blocks must be fully stripped."""
        from core.emmu.agents.factory import ThinkStrippingClient
        client = ThinkStrippingClient(
            api_key="lm-studio",
            base_url="http://localhost:25553/v1",
        )
        completion = make_think_completion(
            think_content="line1\nline2\nline3",
            real_content="Final answer.",
        )
        result = asyncio.get_event_loop().run_until_complete(
            client._strip_think(completion)
        )
        self.assertEqual(result.choices[0].message.content, "Final answer.")

    def test_strip_think_blocks_no_think(self):
        """Content without <think> blocks must be returned unchanged."""
        from core.emmu.agents.factory import ThinkStrippingClient
        client = ThinkStrippingClient(
            api_key="lm-studio",
            base_url="http://localhost:25553/v1",
        )
        completion = make_mock_completion("Clean response with no think blocks.")
        result = asyncio.get_event_loop().run_until_complete(
            client._strip_think(completion)
        )
        self.assertEqual(result.choices[0].message.content, "Clean response with no think blocks.")

    def test_strip_think_blocks_multiple_think_tags(self):
        """Multiple <think> blocks must all be stripped."""
        from core.emmu.agents.factory import ThinkStrippingClient
        client = ThinkStrippingClient(
            api_key="lm-studio",
            base_url="http://localhost:25553/v1",
        )
        completion = make_mock_completion(
            "<think>first</think>real content<think>second</think> more content"
        )
        result = asyncio.get_event_loop().run_until_complete(
            client._strip_think(completion)
        )
        self.assertNotIn("<think>", result.choices[0].message.content)
        self.assertIn("real content", result.choices[0].message.content)
        self.assertIn("more content", result.choices[0].message.content)

    def test_strip_think_empty_content_after_strip(self):
        """Content that is only <think> blocks must not crash — returns empty string or None."""
        from core.emmu.agents.factory import ThinkStrippingClient
        client = ThinkStrippingClient(
            api_key="lm-studio",
            base_url="http://localhost:25553/v1",
        )
        completion = make_mock_completion("<think>only thinking, no output</think>")
        result = asyncio.get_event_loop().run_until_complete(
            client._strip_think(completion)
        )
        # Should be empty string or None — not crash
        content = result.choices[0].message.content
        self.assertTrue(content is None or content == "")

    def test_strip_think_none_content_unchanged(self):
        """None content must not raise — pass through safely."""
        from core.emmu.agents.factory import ThinkStrippingClient
        client = ThinkStrippingClient(
            api_key="lm-studio",
            base_url="http://localhost:25553/v1",
        )
        completion = make_mock_completion(None)
        result = asyncio.get_event_loop().run_until_complete(
            client._strip_think(completion)
        )
        self.assertIsNone(result.choices[0].message.content)

    # ── live ping (skipped if server down) ──────────────────────────────────

    def test_lmstudio_server_reachable(self):
        """Optional: ping LM Studio server at localhost:25553."""
        import urllib.request
        try:
            urllib.request.urlopen("http://localhost:25553/v1/models", timeout=2)
            reachable = True
        except Exception:
            reachable = False

        if not reachable:
            self.skipTest("LM Studio server not running at localhost:25553 — skipping live test")

        import urllib.request
        import json as _json
        resp = urllib.request.urlopen("http://localhost:25553/v1/models", timeout=5)
        data = _json.loads(resp.read())
        self.assertIn("data", data)
        print(f"\n✅ LM Studio running — models: {[m['id'] for m in data['data']]}")

    def test_lmstudio_live_completion(self):
        """Optional: send a real completion request to LM Studio."""
        import urllib.request
        try:
            urllib.request.urlopen("http://localhost:25553/v1/models", timeout=2)
        except Exception:
            self.skipTest("LM Studio server not running — skipping live completion test")

        import urllib.request
        import json as _json

        payload = _json.dumps({
            "model": "deepseek/deepseek-r1-0528-qwen3-8b",
            "messages": [{"role": "user", "content": "say: EMMU_TEST_OK"}],
            "max_tokens": 50,
        }).encode()

        req = urllib.request.Request(
            "http://localhost:25553/v1/chat/completions",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        resp = urllib.request.urlopen(req, timeout=60)
        data = _json.loads(resp.read())
        content = data["choices"][0]["message"]["content"]
        print(f"\n✅ Live completion response: {content[:200]}")
        self.assertIsInstance(content, str)
        self.assertGreater(len(content.strip()), 0)

    def test_lmstudio_live_think_stripped(self):
        """Optional: verify <think> blocks are stripped from a real DeepSeek R1 response."""
        import urllib.request
        try:
            urllib.request.urlopen("http://localhost:25553/v1/models", timeout=2)
        except Exception:
            self.skipTest("LM Studio server not running — skipping live strip test")

        import urllib.request
        import json as _json

        payload = _json.dumps({
            "model": "deepseek/deepseek-r1-0528-qwen3-8b",
            "messages": [{"role": "user", "content": "What is 2+2? Answer briefly."}],
            "max_tokens": 200,
        }).encode()

        req = urllib.request.Request(
            "http://localhost:25553/v1/chat/completions",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        resp = urllib.request.urlopen(req, timeout=60)
        data = _json.loads(resp.read())
        raw_content = data["choices"][0]["message"]["content"]

        # Now run through ThinkStrippingClient
        from core.emmu.agents.factory import ThinkStrippingClient
        client = ThinkStrippingClient(
            api_key="lm-studio",
            base_url="http://localhost:25553/v1",
        )
        completion = make_mock_completion(raw_content)
        result = asyncio.get_event_loop().run_until_complete(
            client._strip_think(completion)
        )
        stripped = result.choices[0].message.content or ""

        print(f"\n📥 Raw:     {raw_content[:300]}")
        print(f"✂️  Stripped: {stripped[:300]}")

        self.assertNotIn("<think>", stripped)
        self.assertNotIn("</think>", stripped)
        self.assertGreater(len(stripped.strip()), 0)


# ── entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    unittest.main(verbosity=2)