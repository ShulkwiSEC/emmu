import os
import sys
import types
import json
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.modules.setdefault("dotenv", types.SimpleNamespace(load_dotenv=lambda *args, **kwargs: None))

from core.core.bridges.gemini import GeminiCLIBridge


class FakeProc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self._stdout = stdout.encode("utf-8")
        self._stderr = stderr.encode("utf-8")

    async def communicate(self):
        return self._stdout, self._stderr


class TestGeminiBridgeParsing(unittest.TestCase):
    def test_extracts_top_level_response(self):
        raw = '{"response":"FLAG: flag{parsed}"}'
        self.assertEqual(
            GeminiCLIBridge._extract_response_text(raw),
            "FLAG: flag{parsed}",
        )

    def test_extracts_candidates_parts_text(self):
        raw = (
            '{"candidates":[{"content":{"parts":['
            '{"text":"analysis"},{"text":"FLAG: flag{from-parts}"}]}}]}'
        )
        self.assertEqual(
            GeminiCLIBridge._extract_response_text(raw),
            "analysis\nFLAG: flag{from-parts}",
        )

    def test_extracts_jsonl_assistant_message(self):
        raw = "\n".join(
            [
                '{"type":"item.completed","item":{"item_type":"tool_call","text":"ignored"}}',
                '{"type":"item.completed","item":{"item_type":"assistant_message","text":"FLAG: flag{jsonl}"}}',
            ]
        )
        self.assertEqual(
            GeminiCLIBridge._extract_response_text(raw),
            "FLAG: flag{jsonl}",
        )

    def test_extracts_output_text(self):
        raw = '{"output_text":"FLAG: flag{output-text}"}'
        self.assertEqual(
            GeminiCLIBridge._extract_response_text(raw),
            "FLAG: flag{output-text}",
        )

    def test_extracts_nested_message_content(self):
        raw = '{"message":{"content":"FLAG: flag{message-content}"}}'
        self.assertEqual(
            GeminiCLIBridge._extract_response_text(raw),
            "FLAG: flag{message-content}",
        )

    def test_extracts_parts_list(self):
        raw = '{"parts":["one","two","three"]}'
        self.assertEqual(
            GeminiCLIBridge._extract_response_text(raw),
            "one\ntwo\nthree",
        )

    def test_falls_back_to_raw_output_when_not_json(self):
        raw = "plain bridge output"
        self.assertEqual(GeminiCLIBridge._extract_response_text(raw), raw)

    def test_empty_output_stays_empty(self):
        self.assertEqual(GeminiCLIBridge._extract_response_text(""), "")

    def test_parse_json_payloads_handles_jsonl(self):
        raw = "\n".join(
            [
                '{"response":"first"}',
                '{"response":"second"}',
            ]
        )
        payloads = GeminiCLIBridge._parse_json_payloads(raw)
        self.assertTrue(any(isinstance(p, dict) and p.get("response") == "first" for p in payloads))
        self.assertTrue(any(isinstance(p, dict) and p.get("response") == "second" for p in payloads))

    def test_extracts_gemini_api_error_summary(self):
        raw = (
            '{"response":"","stats":{"models":{"gemini-3-flash-preview":'
            '{"api":{"totalRequests":5,"totalErrors":5}}}}}'
        )
        payloads = GeminiCLIBridge._parse_json_payloads(raw)
        self.assertEqual(
            GeminiCLIBridge._extract_api_error_summary(payloads),
            "gemini-3-flash-preview: totalErrors=5, totalRequests=5",
        )

    def test_extracts_multiple_api_error_summaries(self):
        payloads = [
            {
                "stats": {
                    "models": {
                        "gemini-a": {"api": {"totalRequests": 4, "totalErrors": 1}},
                        "gemini-b": {"api": {"totalRequests": 8, "totalErrors": 2}},
                    }
                }
            }
        ]
        summary = GeminiCLIBridge._extract_api_error_summary(payloads)
        self.assertIn("gemini-a: totalErrors=1, totalRequests=4", summary)
        self.assertIn("gemini-b: totalErrors=2, totalRequests=8", summary)


class TestGeminiBridgeRun(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.bridge = GeminiCLIBridge()
        self.bridge._get_history = lambda session_id: ""
        self.bridge._save_history = lambda session_id, prompt, response: None
        self.bridge._log = lambda message: None
        self.bridge._build_env = lambda: {}
        self.bridge._resolve_binary = lambda: "/usr/bin/gemini-cli"
        self.bridge._ensure_installed = AsyncMock()

    async def test_run_success_first_try(self):
        proc = FakeProc(returncode=0, stdout='{"response":"done"}', stderr="")

        with patch(
            "core.core.bridges.gemini.asyncio.create_subprocess_exec",
            new=AsyncMock(return_value=proc),
        ):
            ok, text = await self.bridge.run("test prompt", session_id="s1")

        self.assertTrue(ok)
        self.assertEqual(text, "done")

    async def test_run_retries_on_empty_top_level_response_then_succeeds(self):
        procs = [
            FakeProc(returncode=0, stdout='{"response":"   "}', stderr=""),
            FakeProc(returncode=0, stdout='{"response":"fixed"}', stderr=""),
        ]

        async def fake_create(*args, **kwargs):
            return procs.pop(0)

        with patch("core.core.bridges.gemini.asyncio.create_subprocess_exec", new=fake_create), \
             patch("core.core.bridges.gemini.asyncio.sleep", new=AsyncMock()) as mock_sleep:
            ok, text = await self.bridge.run("test prompt", session_id="s1")

        self.assertTrue(ok)
        self.assertEqual(text, "fixed")
        mock_sleep.assert_awaited_once_with(2)

    async def test_run_retries_on_api_error_summary_plus_empty_response_then_succeeds(self):
        bad_payload = {
            "response": "   ",
            "stats": {
                "models": {
                    "gemini-3-flash-preview": {
                        "api": {
                            "totalRequests": 5,
                            "totalErrors": 5,
                        }
                    }
                }
            },
        }
        good_payload = {"response": "real answer"}

        procs = [
            FakeProc(returncode=0, stdout=json.dumps(bad_payload), stderr=""),
            FakeProc(returncode=0, stdout=json.dumps(good_payload), stderr=""),
        ]

        async def fake_create(*args, **kwargs):
            return procs.pop(0)

        with patch("core.core.bridges.gemini.asyncio.create_subprocess_exec", new=fake_create), \
             patch("core.core.bridges.gemini.asyncio.sleep", new=AsyncMock()) as mock_sleep:
            ok, text = await self.bridge.run("test prompt", session_id="s2")

        self.assertTrue(ok)
        self.assertEqual(text, "real answer")
        mock_sleep.assert_awaited_once_with(2)

    async def test_run_retries_on_429_then_succeeds(self):
        procs = [
            FakeProc(returncode=1, stdout="", stderr="429 RESOURCE_EXHAUSTED"),
            FakeProc(returncode=0, stdout='{"response":"ok after retry"}', stderr=""),
        ]

        async def fake_create(*args, **kwargs):
            return procs.pop(0)

        with patch("core.core.bridges.gemini.asyncio.create_subprocess_exec", new=fake_create), \
             patch("core.core.bridges.gemini.asyncio.sleep", new=AsyncMock()) as mock_sleep:
            ok, text = await self.bridge.run("test prompt", session_id="s3")

        self.assertTrue(ok)
        self.assertEqual(text, "ok after retry")
        mock_sleep.assert_awaited_once_with(2)

    async def test_run_fails_after_max_retries_of_empty_response(self):
        async def fake_create(*args, **kwargs):
            return FakeProc(returncode=0, stdout='{"response":"   "}', stderr="")

        with patch("core.core.bridges.gemini.asyncio.create_subprocess_exec", new=fake_create), \
             patch("core.core.bridges.gemini.asyncio.sleep", new=AsyncMock()):
            ok, text = await self.bridge.run("still empty", session_id="s4")

        self.assertFalse(ok)
        self.assertIn("empty", text)
        self.assertIn("STDOUT", text)

    async def test_run_returns_failure_for_non_retryable_nonzero_exit(self):
        proc = FakeProc(returncode=9, stdout="", stderr="fatal error")

        with patch(
            "core.core.bridges.gemini.asyncio.create_subprocess_exec",
            new=AsyncMock(return_value=proc),
        ):
            ok, text = await self.bridge.run("bad prompt", session_id="s5")

        self.assertFalse(ok)
        self.assertIn("gemini-cli failed (rc=9)", text)
        self.assertIn("fatal error", text)

    async def test_run_retries_once_without_configured_model_when_model_not_found(self):
        self.bridge.model = "gemini-2.0-pro"
        seen_commands = []
        procs = [
            FakeProc(returncode=1, stdout="", stderr="ModelNotFoundError: Requested entity was not found."),
            FakeProc(returncode=0, stdout='{"response":"ok with default model"}', stderr=""),
        ]

        async def fake_create(*args, **kwargs):
            seen_commands.append(list(args))
            return procs.pop(0)

        with patch("core.core.bridges.gemini.asyncio.create_subprocess_exec", new=fake_create):
            ok, text = await self.bridge.run("test prompt", session_id="s-model-fallback")

        self.assertTrue(ok)
        self.assertEqual(text, "ok with default model")
        self.assertTrue(any("--model" in cmd for cmd in seen_commands))
        self.assertTrue(any("--model" not in cmd for cmd in seen_commands[1:]))

    async def test_run_returns_failure_when_binary_missing(self):
        self.bridge._resolve_binary = lambda: None

        ok, text = await self.bridge.run("prompt", session_id="s6")

        self.assertFalse(ok)
        self.assertIn("gemini-cli not found", text.lower())

    async def test_run_retries_on_exception_then_succeeds(self):
        state = {"count": 0}

        async def fake_create(*args, **kwargs):
            state["count"] += 1
            if state["count"] == 1:
                raise RuntimeError("temporary subprocess crash")
            return FakeProc(returncode=0, stdout='{"response":"recovered"}', stderr="")

        with patch("core.core.bridges.gemini.asyncio.create_subprocess_exec", new=fake_create), \
             patch("core.core.bridges.gemini.asyncio.sleep", new=AsyncMock()) as mock_sleep:
            ok, text = await self.bridge.run("prompt", session_id="s7")

        self.assertTrue(ok)
        self.assertEqual(text, "recovered")
        mock_sleep.assert_awaited_once_with(2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
