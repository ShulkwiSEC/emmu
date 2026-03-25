import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.modules.setdefault("dotenv", types.SimpleNamespace(load_dotenv=lambda *args, **kwargs: None))

from core.core.bridges.gemini import GeminiCLIBridge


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

    def test_falls_back_to_raw_output_when_not_json(self):
        raw = "plain bridge output"
        self.assertEqual(GeminiCLIBridge._extract_response_text(raw), raw)

    def test_empty_output_stays_empty(self):
        self.assertEqual(GeminiCLIBridge._extract_response_text(""), "")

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
