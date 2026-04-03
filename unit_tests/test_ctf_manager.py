import os
import sys
import types
import unittest
import time
from types import SimpleNamespace
from unittest.mock import patch, MagicMock

# --- Mocking environment before imports ---
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

dotenv_mock = types.ModuleType("dotenv")
dotenv_mock.load_dotenv = lambda *args, **kwargs: None  # type: ignore
sys.modules.setdefault("dotenv", dotenv_mock)

mcp_mock = types.ModuleType("cai.sdk.agents.mcp")
mcp_mock.MCPServerStdio = MagicMock()  # type: ignore
mcp_mock.MCPServerSse = MagicMock()  # type: ignore
sys.modules.setdefault("cai.sdk.agents.mcp", mcp_mock)

# Improved Database Mocks to prevent AttributeError in joins
class MockDBModel:
    id = MagicMock()
    event_id = MagicMock()

db_mock = types.ModuleType("core.core.database")
db_mock.SessionLocal = MagicMock()  # type: ignore
db_mock.CTFEvent = MockDBModel  # type: ignore
db_mock.CTFChallenge = MockDBModel  # type: ignore
db_mock.CTFPromptTemplate = object  # type: ignore
sys.modules.setdefault("core.core.database", db_mock)

ctfd_mock = types.ModuleType("core.ctf.api_clients.ctfd")
ctfd_mock.CTFdClient = object  # type: ignore
sys.modules.setdefault("core.ctf.api_clients.ctfd", ctfd_mock)

rctf_mock = types.ModuleType("core.ctf.api_clients.rctf")
rctf_mock.RCTFClient = object  # type: ignore
sys.modules.setdefault("core.ctf.api_clients.rctf", rctf_mock)

from core.core.message_bus import MESSAGE_BUS
from core.ctf.manager import CTFManager

class _DummyBridge:
    def __init__(self, bridge_id: str):
        self.bridge_id = bridge_id

class TestCTFManagerSubmissionControls(unittest.TestCase):
    def setUp(self):
        self.manager = CTFManager()
        self.challenge_id = "test-challenge"
        self.manager.cleanup_challenge_state(self.challenge_id)

    def tearDown(self):
        self.manager.cleanup_challenge_state(self.challenge_id)

    def test_duplicate_flag_is_blocked_after_wrong_submission(self):
        allowed, _ = self.manager.prepare_flag_submission(self.challenge_id, "flag{dup}", "agent_1")
        self.assertTrue(allowed)
        self.manager.complete_flag_submission(self.challenge_id, "flag{dup}", "agent_1", False)
        allowed, status = self.manager.prepare_flag_submission(self.challenge_id, "flag{dup}", "agent_1")
        self.assertFalse(allowed)
        self.assertIn("already tried this exact flag", status)

class TestCTFManagerSwarmFindings(unittest.TestCase):
    def setUp(self):
        self.manager = CTFManager()
        self.challenge_id = "findings-challenge"
        self.manager.cleanup_challenge_state(self.challenge_id)

    def tearDown(self):
        self.manager.cleanup_challenge_state(self.challenge_id)

    def test_get_swarm_findings_excludes_self_and_consumes_unread(self):
        MESSAGE_BUS.post_finding(self.challenge_id, "agent_1", "my own lead")
        MESSAGE_BUS.post_finding(self.challenge_id, "agent_2", "check the png metadata")
        unread = self.manager.get_swarm_findings(self.challenge_id, "agent_1")
        self.assertIn("agent_2", unread)
        second_read = self.manager.get_swarm_findings(self.challenge_id, "agent_1")
        self.assertEqual(second_read, "No new findings from other swarm agents.")

class TestCTFManagerSolverReset(unittest.TestCase):
    def test_reset_solver_attempt_state_clears_logs_and_flag(self):
        manager = CTFManager()
        chall = SimpleNamespace(status="Failed", last_attempt=None, solver_logs="old logs", found_flag="flag{old}")
        with patch("core.ctf.manager.time.time", return_value=1234.5), \
             patch("core.ctf.manager.time.strftime", return_value="14:40:52"):
            manager._reset_solver_attempt_state(chall)
        self.assertEqual(chall.status, "Solving")
        self.assertIsNone(chall.found_flag)
        self.assertEqual(chall.solver_logs, "[14:40:52] Starting solver attempt.\n")

    def test_build_swarm_round_prompt_uses_continuation_after_round_one(self):
        manager = CTFManager()
        first = manager._build_swarm_round_prompt("base prompt", "agent_1", 1)
        second = manager._build_swarm_round_prompt("base prompt", "agent_1", 2)
        self.assertIn("base prompt", first)
        self.assertNotIn("base prompt", second)
        self.assertIn("Continuation round 2", second)

    def test_build_swarm_round_prompt_assigns_first_round_role(self):
        manager = CTFManager()
        first = manager._build_swarm_round_prompt("base prompt", "agent_2", 1, "collaborative_swarm")
        self.assertIn("EXPLOIT / EXTRACTION SPECIALIST", first)

    def test_build_prompt_requires_mcp_handshake(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-1", name="Challenge One", category="crypto", 
            description="desc", points=100, files=[]
        )
        event = SimpleNamespace(name="Event", flag_format=r"LSE\{.*\}")
        
        with patch.object(manager, "get_template_for_category", return_value="Task in {workspace_path}"), \
             patch.object(manager, "_summarize_similar_solves", return_value=""):
            prompt = manager._build_prompt(chall, event, "/tmp/workspace")
        
        # UPDATED: Look for the new advanced tool headers instead of the old string
        self.assertIn("EMMU MCP TOOLS", prompt)
        self.assertIn("get_ctf_challenge_snapshot", prompt)
        self.assertIn("verify_flag", prompt)
        self.assertIn("PLAYBOOK", prompt.upper())
        self.assertIn("MANDATORY ANALYSIS REPORT", prompt)

    def test_build_prompt_includes_prior_context_when_provided(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-1", name="Challenge One", category="crypto", 
            description="desc", points=100, files=[]
        )
        event = SimpleNamespace(name="Event", flag_format=r"LSE\{.*\}")

        with patch.object(manager, "get_template_for_category", return_value="Task in {workspace_path}"), \
             patch.object(manager, "_summarize_similar_solves", return_value=""):
            prompt = manager._build_prompt(chall, event, "/tmp/workspace", prior_context="[old] prior logs")
        
        self.assertIn("[old] prior logs", prompt)

    def test_sanitize_response_for_logs_redacts_internal_details(self):
        manager = CTFManager()
        # Corrected: ZeroDays{visible_flag} as literal text
        response = f"Workspace: {manager.workspace_root}/Event/Challenge\nFLAG: ZeroDays{{visible_flag}}"
        sanitized = manager._sanitize_response_for_logs(response)
        self.assertNotIn(manager.workspace_root.replace("\\", "/"), sanitized)
        self.assertIn("FLAG: ZeroDays{visible_flag}", sanitized)

if __name__ == "__main__":
    unittest.main(verbosity=2)