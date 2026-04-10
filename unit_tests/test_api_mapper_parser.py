import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

dotenv_mock = types.ModuleType("dotenv")
dotenv_mock.load_dotenv = lambda *args, **kwargs: None  # type: ignore
sys.modules.setdefault("dotenv", dotenv_mock)

aiohttp_mock = types.ModuleType("aiohttp")
aiohttp_mock.ClientTimeout = lambda *args, **kwargs: object()  # type: ignore
aiohttp_mock.ClientSession = object  # type: ignore
aiohttp_mock.TCPConnector = object  # type: ignore
sys.modules.setdefault("aiohttp", aiohttp_mock)

from core.bugbounty.web.scanner.steps.deep import _parse_api_calls_from_source


class TestApiMapperParser(unittest.TestCase):
    def test_parser_extracts_node_method_auth_params_and_body(self):
        source = """
        const api = axios.create({ baseURL: "https://api.example.com" });
        api.post(`/v1/users/${userId}?invite=${inviteToken}`, {
          email: profile.email,
          password: creds.password
        }, {
          headers: { Authorization: token, "X-API-Key": apiKey },
          params: { locale: lang, access_token: bearerToken }
        });
        """

        records = _parse_api_calls_from_source(source, "https://app.example.com/static/app.js")
        self.assertEqual(len(records), 1)

        record = records[0]
        self.assertEqual(record["node"], "https://api.example.com")
        self.assertEqual(record["methods"], ["POST"])
        self.assertIn("userId", record["parameters"])
        self.assertIn("inviteToken", record["parameters"])
        self.assertIn("locale", record["parameters"])
        self.assertIn("email", record["body_fields"])
        self.assertIn("password", record["body_fields"])
        self.assertIn("Authorization", record["auth_headers"])
        self.assertIn("X-API-Key", record["auth_headers"])
        self.assertIn("access_token", record["auth_parameters"])
        self.assertEqual(record["auth_mode"], "auth")
        self.assertTrue(record["source_fragment_url"].startswith("view-source:https://app.example.com/static/app.js#:~:text="))

    def test_absolute_request_url_becomes_its_own_node(self):
        source = """
        fetch("https://api.partner.example/v2/projects?id=42", {
          method: "GET",
          headers: { Authorization: token }
        });
        """

        records = _parse_api_calls_from_source(source, "https://app.example.com/static/app.js")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["node"], "https://api.partner.example")
        self.assertEqual(records[0]["url"], "https://api.partner.example/v2/projects?id=42")


if __name__ == "__main__":
    unittest.main(verbosity=2)
