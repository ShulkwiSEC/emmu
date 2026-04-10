import os
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

dotenv_mock = types.ModuleType("dotenv")
dotenv_mock.load_dotenv = lambda *args, **kwargs: None  # type: ignore
sys.modules.setdefault("dotenv", dotenv_mock)

aiohttp_mock = types.ModuleType("aiohttp")
aiohttp_mock.ClientTimeout = lambda *args, **kwargs: object()  # type: ignore
aiohttp_mock.ClientSession = object  # type: ignore
sys.modules.setdefault("aiohttp", aiohttp_mock)

from core.bugbounty.web.scanner.steps.active import _resolve_spider_targets
from core.bugbounty.web.scanner.util import build_cross_platform_command


class TestWebScannerRuntime(unittest.TestCase):
    def test_windows_commands_are_wrapped_through_wsl(self):
        with patch.object(sys, "platform", "win32"):
            cmd = build_cross_platform_command(
                ["httpx-toolkit", "-l", "/tmp/hosts.txt"],
                "/home/kali/go/bin",
            )

        self.assertEqual(cmd[:3], ["wsl", "bash", "-lc"])
        self.assertIn("export PATH=$PATH:/home/kali/go/bin;", cmd[3])
        self.assertIn("httpx-toolkit", cmd[3])
        self.assertIn("/tmp/hosts.txt", cmd[3])

    def test_spider_targets_prefer_live_endpoints(self):
        targets = _resolve_spider_targets(
            ["app.example.com", "admin.example.com"],
            ["https://app.example.com", "https://admin.example.com"],
        )
        self.assertEqual(
            targets,
            ["https://app.example.com", "https://admin.example.com"],
        )

    def test_spider_targets_fall_back_to_http_hosts(self):
        targets = _resolve_spider_targets(["app.example.com", "https://admin.example.com"], [])
        self.assertEqual(
            targets,
            ["http://app.example.com", "https://admin.example.com"],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
