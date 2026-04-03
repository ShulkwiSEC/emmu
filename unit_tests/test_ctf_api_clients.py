import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

aiohttp_mock = types.ModuleType("aiohttp")
aiohttp_mock.ClientSession = object  # type: ignore
sys.modules.setdefault("aiohttp", aiohttp_mock)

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


class TestCTFdClientAsync(unittest.IsolatedAsyncioTestCase):
    async def test_get_challenge_details_includes_metadata(self):
        class FakeResponse:
            status = 200

            async def json(self):
                return {
                    "data": {
                        "id": 7,
                        "name": "Web 1",
                        "description": "desc",
                        "category": "web",
                        "value": 100,
                        "connection_info": "http://svc.local",
                        "tags": [{"value": "web"}],
                        "hints": [{"content": "look at robots.txt"}],
                        "solves": 9,
                        "files": ["/files/chal.zip"],
                    }
                }

            async def text(self):
                return ""

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

        class FakeSession:
            def __init__(self, *args, **kwargs):
                pass

            def get(self, *args, **kwargs):
                return FakeResponse()

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

        from unittest.mock import patch

        client = CTFdClient("https://ctfd.local", "abc123")
        with patch("core.ctf.api_clients.ctfd.aiohttp.ClientSession", FakeSession):
            details = await client.get_challenge_details("7")

        self.assertEqual(details["metadata"]["connection_info"], "http://svc.local")
        self.assertEqual(details["metadata"]["solves"], 9)
        self.assertEqual(details["metadata"]["hints"][0]["content"], "look at robots.txt")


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
