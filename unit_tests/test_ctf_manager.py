import os
import sys
import types
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.modules.setdefault("dotenv", types.SimpleNamespace(load_dotenv=lambda *args, **kwargs: None))
sys.modules.setdefault(
    "core.core.database",
    types.SimpleNamespace(
        SessionLocal=None,
        CTFEvent=object,
        CTFChallenge=object,
        CTFPromptTemplate=object,
    ),
)
sys.modules.setdefault("core.ctf.api_clients.ctfd", types.SimpleNamespace(CTFdClient=object))
sys.modules.setdefault("core.ctf.api_clients.rctf", types.SimpleNamespace(RCTFClient=object))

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

    def test_cooldown_applies_to_new_flag_after_wrong_submission(self):
        allowed, _ = self.manager.prepare_flag_submission(self.challenge_id, "flag{one}", "agent_1")
        self.assertTrue(allowed)

        self.manager.complete_flag_submission(self.challenge_id, "flag{one}", "agent_1", False)

        allowed, status = self.manager.prepare_flag_submission(self.challenge_id, "flag{two}", "agent_1")
        self.assertFalse(allowed)
        self.assertIn("COOLDOWN", status)

    def test_abort_flag_submission_releases_inflight_flag(self):
        allowed, _ = self.manager.prepare_flag_submission(self.challenge_id, "flag{retry}", "agent_1")
        self.assertTrue(allowed)

        self.manager.abort_flag_submission(self.challenge_id, "flag{retry}")

        allowed, normalized = self.manager.prepare_flag_submission(self.challenge_id, "flag{retry}", "agent_1")
        self.assertTrue(allowed)
        self.assertEqual(normalized, "flag{retry}")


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
        self.assertNotIn("my own lead", unread)

        second_read = self.manager.get_swarm_findings(self.challenge_id, "agent_1")
        self.assertEqual(second_read, "No new findings from other swarm agents.")

    def test_inject_unread_findings_into_prompt_includes_operator_guidance(self):
        MESSAGE_BUS.post_finding(self.challenge_id, "operator", "Try XOR with a single-byte key")
        MESSAGE_BUS.post_finding(self.challenge_id, "agent_2", "I found base64 padding anomalies")

        prompt = self.manager._inject_unread_findings_into_prompt(
            self.challenge_id,
            "agent_1",
            "base prompt",
        )

        self.assertIn("Unread guidance from other contributors", prompt)
        self.assertIn("[operator] Try XOR with a single-byte key", prompt)
        self.assertIn("[agent_2] I found base64 padding anomalies", prompt)

    def test_cleanup_challenge_state_can_preserve_message_bus(self):
        MESSAGE_BUS.post_finding(self.challenge_id, "operator", "keep this note")

        self.manager.cleanup_challenge_state(self.challenge_id, preserve_bus=True)

        preserved = MESSAGE_BUS.get_unread_for(self.challenge_id, "agent_1")
        self.assertEqual(len(preserved), 1)
        self.assertEqual(preserved[0]["content"], "keep this note")

    def test_operator_followup_marker_roundtrip(self):
        self.assertFalse(self.manager._has_operator_followup(self.challenge_id))
        self.manager._mark_operator_followup(self.challenge_id)
        self.assertTrue(self.manager._has_operator_followup(self.challenge_id))
        self.assertTrue(self.manager._consume_operator_followup(self.challenge_id))
        self.assertFalse(self.manager._has_operator_followup(self.challenge_id))


class TestCTFManagerAutosolve(unittest.TestCase):
    def setUp(self):
        self.manager = CTFManager()

    def test_normalize_autosolve_config_clamps_values(self):
        config = self.manager.normalize_autosolve_config(
            {
                "enabled": True,
                "max_concurrent_challenges": 99,
                "refresh_interval_s": 1,
                "retry_failed_after_s": -20,
            }
        )
        self.assertTrue(config["enabled"])
        self.assertEqual(config["max_concurrent_challenges"], 12)
        self.assertEqual(config["refresh_interval_s"], 5)
        self.assertEqual(config["retry_failed_after_s"], 0)

    def test_normalize_event_config_keeps_supported_solver_workflow(self):
        config = self.manager.normalize_event_config({"solver_workflow": "single_bridge"})
        self.assertEqual(config["solver_workflow"], "single_bridge")

    def test_select_solver_bridges_respects_event_bridge_allowlist(self):
        codex = _DummyBridge("codex-bridge")
        gemini = _DummyBridge("gemini-cli")
        claude = _DummyBridge("claude-code")

        with (
            patch("core.ctf.manager.BRIDGE_MANAGER.get_preferred_bridges", return_value=[codex, gemini, claude]),
            patch("core.ctf.manager.BRIDGE_MANAGER.get_bridge", side_effect=lambda bridge_id: {"codex-bridge": codex, "gemini-cli": gemini, "claude-code": claude}.get(bridge_id)),
        ):
            workflow, bridges = self.manager._select_solver_bridges(
                {"solver_workflow": "collaborative_swarm"},
                ["codex-bridge"],
            )

        self.assertEqual(workflow, "collaborative_swarm")
        self.assertEqual([bridge.bridge_id for bridge in bridges], ["codex-bridge"])

    def test_select_solver_bridges_returns_none_when_only_internal_agents_selected(self):
        codex = _DummyBridge("codex-bridge")
        gemini = _DummyBridge("gemini-cli")

        with (
            patch("core.ctf.manager.BRIDGE_MANAGER.get_preferred_bridges", return_value=[codex, gemini]),
            patch("core.ctf.manager.BRIDGE_MANAGER.get_bridge", return_value=None),
        ):
            workflow, bridges = self.manager._select_solver_bridges(
                {"solver_workflow": "collaborative_swarm"},
                ["internal-cai-agent"],
            )

        self.assertEqual(workflow, "collaborative_swarm")
        self.assertEqual(bridges, [])

    def test_select_event_candidates_prioritizes_unsolved_and_respects_retry_backoff(self):
        now = 1_000.0
        challenges = [
            SimpleNamespace(id="solved", status="Solved", points=500, name="Solved", last_attempt=None),
            SimpleNamespace(id="solving", status="Solving", points=400, name="Solving", last_attempt=None),
            SimpleNamespace(id="failed_recent", status="Failed", points=450, name="Failed Recent", last_attempt=950.0),
            SimpleNamespace(id="failed_old", status="Failed", points=200, name="Failed Old", last_attempt=10.0),
            SimpleNamespace(id="unsolved_low", status="Unsolved", points=100, name="Unsolved Low", last_attempt=None),
            SimpleNamespace(id="unsolved_high", status="Unsolved", points=300, name="Unsolved High", last_attempt=None),
        ]

        selected = self.manager._select_event_candidates(
            challenges,
            active_ids={"solving"},
            launching_ids=set(),
            retry_failed_after_s=100,
            limit=3,
            now=now,
        )

        self.assertEqual([chall.id for chall in selected], ["unsolved_high", "unsolved_low", "failed_old"])


class TestCTFManagerSolverReset(unittest.TestCase):
    def test_reset_solver_attempt_state_clears_logs_and_flag(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            status="Failed",
            last_attempt=None,
            solver_logs="old logs",
            found_flag="flag{old}",
        )

        with (
            patch("core.ctf.manager.time.time", return_value=1234.5),
            patch("core.ctf.manager.time.strftime", return_value="14:40:52"),
        ):
            manager._reset_solver_attempt_state(chall)

        self.assertEqual(chall.status, "Solving")
        self.assertEqual(chall.last_attempt, 1234.5)
        self.assertIsNone(chall.found_flag)
        self.assertEqual(chall.solver_logs, "[14:40:52] Starting solver attempt.\n")

    def test_reset_solver_attempt_state_can_preserve_logs_for_followup(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            status="Failed",
            last_attempt=None,
            solver_logs="[14:40:52] old logs\n[14:41:00] blocker",
            found_flag="flag{old}",
        )

        with (
            patch("core.ctf.manager.time.time", return_value=1234.5),
            patch("core.ctf.manager.time.strftime", return_value="15:10:11"),
        ):
            manager._reset_solver_attempt_state(chall, preserve_history=True)

        self.assertEqual(chall.status, "Solving")
        self.assertIsNone(chall.found_flag)
        self.assertIn("[14:40:52] old logs", chall.solver_logs)
        self.assertIn("[15:10:11] Starting follow-up solver attempt with preserved context.", chall.solver_logs)

    def test_build_swarm_round_prompt_uses_continuation_after_round_one(self):
        manager = CTFManager()
        first = manager._build_swarm_round_prompt("base prompt", "agent_1", 1)
        second = manager._build_swarm_round_prompt("base prompt", "agent_1", 2)

        self.assertIn("base prompt", first)
        self.assertIn("[Swarm ID: agent_1]", first)
        self.assertNotIn("base prompt", second)
        self.assertIn("Continue from your previous work", second)
        self.assertIn("summarize that blocker generically", second)

    def test_build_swarm_round_prompt_assigns_first_round_role(self):
        manager = CTFManager()
        first = manager._build_swarm_round_prompt("base prompt", "agent_2", 1, "collaborative_swarm")
        self.assertIn("alternate transforms", first)

    def test_extract_flag_from_response_requires_explicit_flag_line(self):
        manager = CTFManager()
        response = "I cannot honestly output `FLAG: ...` from this environment."
        self.assertIsNone(manager._extract_flag_from_response(response, r"LSE\{.*\}"))

    def test_extract_flag_from_response_falls_back_to_candidate_in_prose(self):
        manager = CTFManager()
        response = "The locally recovered candidate is zerodays{file_friends}, but I could not verify it here."
        self.assertEqual(
            manager._extract_flag_from_response(response, r"ZeroDays\{.*\}"),
            "zerodays{file_friends}",
        )

    def test_extract_flag_from_response_strips_markdown_ticks(self):
        manager = CTFManager()
        response = "FLAG: `LSE{1a_JAVa_D_bomb_Atomik}`"
        self.assertEqual(
            manager._extract_flag_from_response(response, r"LSE\{.*\}"),
            "LSE{1a_JAVa_D_bomb_Atomik}",
        )

    def test_sanitize_response_for_logs_redacts_internal_details(self):
        manager = CTFManager()
        response = (
            "list_mcp_resources(server=\"emmu\") -> unknown MCP server 'emmu'\n"
            f"Workspace: {manager.workspace_root}/Event/Challenge\n"
            "Use verify_flag(challenge_id='123e4567-e89b-12d3-a456-426614174000') next.\n"
            "FLAG: ZeroDays{visible_flag}"
        )
        sanitized = manager._sanitize_response_for_logs(response)

        self.assertNotIn("list_mcp_resources", sanitized)
        self.assertNotIn("verify_flag", sanitized)
        self.assertNotIn(manager.workspace_root.replace("\\", "/"), sanitized)
        self.assertNotIn("123e4567-e89b-12d3-a456-426614174000", sanitized)
        self.assertIn("Internal tool bridge unavailable in this session.", sanitized)
        self.assertIn("FLAG: ZeroDays{visible_flag}", sanitized)

    def test_already_solved_status_is_detected(self):
        manager = CTFManager()
        self.assertTrue(manager._is_already_solved_status("ALREADY SOLVED — flag already confirmed"))
        self.assertFalse(manager._is_already_solved_status("INCORRECT — already tried this exact flag."))

    def test_build_prompt_requires_mcp_handshake(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-1",
            name="Challenge One",
            category="crypto",
            description="desc",
            points=100,
        )
        event = SimpleNamespace(name="Event", flag_format=r"LSE\{.*\}")

        with patch.object(manager, "get_template_for_category", return_value="Task in {workspace_path}"):
            prompt = manager._build_prompt(chall, event, "/tmp/workspace")

        self.assertIn("First confirm the emmu MCP connection", prompt)
        self.assertIn("get_ctf_challenge_snapshot", prompt)
        self.assertIn("verify_flag", prompt)
        self.assertIn("CATEGORY PLAYBOOK", prompt)
        self.assertIn("WORKSPACE SNAPSHOT", prompt)

    def test_build_prompt_includes_prior_context_when_provided(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-1",
            name="Challenge One",
            category="crypto",
            description="desc",
            points=100,
        )
        event = SimpleNamespace(name="Event", flag_format=r"LSE\{.*\}")

        with patch.object(manager, "get_template_for_category", return_value="Task in {workspace_path}"):
            prompt = manager._build_prompt(chall, event, "/tmp/workspace", prior_context="[old] prior logs")

        self.assertIn("PREVIOUS ATTEMPT CONTEXT", prompt)
        self.assertIn("[old] prior logs", prompt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
