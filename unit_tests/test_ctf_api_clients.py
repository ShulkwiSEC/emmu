import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.ctf.api_clients.ctfd import CTFdClient
from core.ctf.api_clients.rctf import RCTFClient


class TestCTFdClient(unittest.TestCase):
    def test_token_auth_uses_ctfd_token_header(self):
        client = CTFdClient("https://ctfd.local", "abc123")
        headers = client._build_headers()
        self.assertEqual(headers["Authorization"], "Token abc123")
        self.assertNotIn("Cookie", headers)

    def test_cookie_auth_uses_cookie_header(self):
        client = CTFdClient("https://ctfd.local", "session=abc123")
        headers = client._build_headers()
        self.assertEqual(headers["Cookie"], "session=abc123")
        self.assertNotIn("Authorization", headers)

    def test_normalize_submit_result_handles_correct(self):
        result = CTFdClient._normalize_submit_result(
            {"data": {"status": "correct", "message": "well done"}}
        )
        self.assertEqual(result.status, "correct")
        self.assertTrue(result.is_correct)
        self.assertIn("CORRECT", result.display)

    def test_normalize_submit_result_handles_incorrect(self):
        result = CTFdClient._normalize_submit_result(
            {"data": {"status": "incorrect", "message": "nope"}}
        )
        self.assertEqual(result.status, "incorrect")
        self.assertFalse(result.is_correct)
        self.assertFalse(result.is_error)

    def test_normalize_submit_result_handles_unknown_as_error(self):
        result = CTFdClient._normalize_submit_result({"data": {"message": "unexpected"}})
        self.assertEqual(result.status, "error")
        self.assertTrue(result.is_error)


class TestRCTFClient(unittest.IsolatedAsyncioTestCase):
    async def test_submit_flag_returns_error_for_non_200(self):
        class FakeResponse:
            status = 500

            async def text(self):
                return "broken"

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

        class FakeSession:
            def __init__(self, *args, **kwargs):
                pass

            def post(self, *args, **kwargs):
                return FakeResponse()

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

        from unittest.mock import patch

        client = RCTFClient("https://rctf.local", "token")
        with patch("core.ctf.api_clients.rctf.aiohttp.ClientSession", FakeSession):
            result = await client.submit_flag("1", "flag{test}")

        self.assertEqual(result.status, "error")
        self.assertTrue(result.is_error)


if __name__ == "__main__":
    unittest.main(verbosity=2)
