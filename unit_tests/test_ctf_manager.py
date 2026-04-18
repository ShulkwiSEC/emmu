import os
import sys
import types
import tempfile
import unittest
import time
import shutil
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch, MagicMock

# --- Mocking environment before imports ---
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

dotenv_mock = types.ModuleType("dotenv")
dotenv_mock.load_dotenv = lambda *args, **kwargs: None  # type: ignore
sys.modules.setdefault("dotenv", dotenv_mock)
aiohttp_mock = types.ModuleType("aiohttp")
aiohttp_mock.ClientSession = MagicMock()  # type: ignore
sys.modules.setdefault("aiohttp", aiohttp_mock)

mcp_mock = types.ModuleType("cai.sdk.agents.mcp")
mcp_mock.MCPServerStdio = MagicMock()  # type: ignore
mcp_mock.MCPServerSse = MagicMock()  # type: ignore
sys.modules.setdefault("cai.sdk.agents.mcp", mcp_mock)

agents_mock = types.ModuleType("cai.sdk.agents")
agents_mock.Runner = MagicMock()  # type: ignore
sys.modules.setdefault("cai.sdk.agents", agents_mock)

items_mock = types.ModuleType("cai.sdk.agents.items")
items_mock.ItemHelpers = MagicMock()  # type: ignore
sys.modules.setdefault("cai.sdk.agents.items", items_mock)

orchestrator_mock = types.ModuleType("core.core.orchestrator")
async def _fake_run_prompt_with_fallback(*args, **kwargs):
    return True, "FLAG: flag{stub}", "stub-provider"
orchestrator_mock.run_prompt_with_fallback = _fake_run_prompt_with_fallback  # type: ignore
orchestrator_mock.normalize_agent_reply = lambda raw: str(raw or "").strip()  # type: ignore
sys.modules.setdefault("core.core.orchestrator", orchestrator_mock)

manager_mock = types.ModuleType("core.core.manager")
manager_mock.EMMU_MANAGER = SimpleNamespace(agents=[], mcp_servers=[])  # type: ignore
sys.modules.setdefault("core.core.manager", manager_mock)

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

from core.core.message_bus import MESSAGE_BUS
from core.ctf.manager import CTFManager

sys.modules.pop("core.core.orchestrator", None)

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

    def test_record_swarm_finding_dedupes_duplicate_content(self):
        first = self.manager.record_swarm_finding(self.challenge_id, "agent_1", "admin cookie is base64 jwt")
        second = self.manager.record_swarm_finding(self.challenge_id, "agent_2", "admin cookie is base64 jwt")
        self.assertTrue(first)
        self.assertFalse(second)

class TestCTFManagerSolverReset(unittest.TestCase):
    def test_normalize_event_config_preserves_team_name(self):
        config = CTFManager.normalize_event_config({"team_name": "  My Team  "})
        self.assertEqual(config["team_name"], "My Team")

    def test_normalize_event_config_defaults_verbose_discord_threads_enabled(self):
        config = CTFManager.normalize_event_config({})
        self.assertTrue(config["discord_verbose_threads"])

    def test_find_team_rank_matches_case_insensitively(self):
        rank = CTFManager._find_team_rank(
            [
                {"pos": 1, "name": "Alpha", "score": 1000},
                {"pos": 2, "name": "My Team", "score": 900},
            ],
            "my team",
        )
        self.assertEqual(rank["current_rank"], 2)
        self.assertEqual(rank["current_score"], 900)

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

    def test_build_swarm_round_prompt_encourages_scripting_and_installing_deps(self):
        manager = CTFManager()
        continuation = manager._build_swarm_round_prompt("base prompt", "agent_1", 2)
        self.assertIn("write a small solver script now", continuation)
        self.assertIn("install it and continue", continuation)

    def test_normalize_solver_workflow_accepts_emmuaterasu(self):
        self.assertEqual(CTFManager.normalize_solver_workflow("emmuaterasu"), "emmuaterasu")

    def test_build_prompt_requires_mcp_handshake(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-1", name="Challenge One", category="crypto", 
            description="desc", points=100, files=[], challenge_meta={}
        )
        event = SimpleNamespace(name="Event", flag_format=r"LSE\{.*\}")
        
        with patch.object(manager, "get_template_for_category", return_value="Task in {workspace_path}"), \
             patch.object(manager, "_summarize_similar_solves", return_value=""):
            prompt = manager._build_prompt(chall, event, "/tmp/workspace")
        
        # UPDATED: Look for the new advanced tool headers instead of the old string
        self.assertIn("EMMU MCP TOOLS", prompt)
        self.assertIn("get_ctf_challenge_snapshot", prompt)
        self.assertIn("verify_flag", prompt)
        self.assertIn("run_ctf_solver_command", prompt)
        self.assertIn("PLAYBOOK", prompt.upper())
        self.assertIn("MANDATORY RESPONSE CONTRACT", prompt)
        self.assertIn("[FINDINGS]", prompt)
        self.assertIn("write a script immediately", prompt)
        self.assertIn("install the package or library", prompt)

    def test_build_prompt_includes_prior_context_when_provided(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-1", name="Challenge One", category="crypto", 
            description="desc", points=100, files=[], challenge_meta={}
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

    def test_extract_flag_from_response_requires_explicit_flag_line(self):
        manager = CTFManager()
        implicit = "I think the recovered value is flag{not-submitted-yet}"
        explicit = "Analysis done.\nFLAG: flag{real_submission}"
        self.assertIsNone(manager._extract_flag_from_response(implicit, None))
        self.assertEqual(manager._extract_flag_from_response(explicit, None), "flag{real_submission}")

    def test_extract_flag_from_structured_cmd_evidence(self):
        manager = CTFManager()
        structured = (
            "[KEY_FINDINGS]\n"
            "[CMD] Raw bytes decode directly to `zerodays{file_friends}`.\n"
            "[FINDINGS] The secret is embedded in the file body itself.\n"
        )
        self.assertEqual(
            manager._extract_flag_from_response(structured, r"zerodays\{.*\}"),
            "zerodays{file_friends}",
        )

    def test_parse_submission_cooldown_seconds(self):
        manager = CTFManager()
        self.assertEqual(
            manager._parse_submission_cooldown_seconds("COOLDOWN — wait 27s before submitting again."),
            27,
        )
        self.assertEqual(manager._parse_submission_cooldown_seconds("INCORRECT — already tried this exact flag."), 0)

    def test_get_event_leaderboard_snapshot_sync_uses_cache_only(self):
        manager = CTFManager()
        manager._leaderboard_cache["event-1"] = {
            "entries": [],
            "team_name": "Team",
            "current_rank": 4,
            "current_score": 900,
            "matched_name": "Team",
            "fetched_at": time.time(),
        }
        with patch("core.ctf.manager.asyncio.run", side_effect=AssertionError("sync dashboard should not fetch leaderboard live")):
            snapshot = manager.get_event_leaderboard_snapshot_sync("event-1", force_refresh=True)
        self.assertEqual(snapshot["current_rank"], 4)

    def test_build_prompt_includes_connection_info_and_hints(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-1",
            name="Challenge One",
            category="web",
            description="desc",
            points=250,
            files=[],
            challenge_meta={
                "connection_info": "http://challenge.local",
                "tags": ["web", "auth"],
                "hints": [{"content": "Check the admin path"}],
                "solves": 12,
            },
        )
        event = SimpleNamespace(name="Event", flag_format=r"flag\{.*\}")
        with patch.object(manager, "_summarize_similar_solves", return_value=""):
            prompt = manager._build_prompt(chall, event, "/tmp/workspace")
        self.assertIn("SERVICE CONNECTION", prompt)
        self.assertIn("http://challenge.local", prompt)
        self.assertIn("VISIBLE HINTS", prompt)
        self.assertIn("Check the admin path", prompt)
        self.assertIn("Tags:", prompt)
        self.assertIn("Solves:", prompt)

    def test_build_prompt_for_attachmentless_challenge_locks_scope_and_mentions_remote_surface(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-1",
            name="No Files",
            category="misc",
            description="Connect to the instance and inspect the response.",
            points=150,
            files=[],
            challenge_meta={
                "connection_info": "nc challenge.local 31337",
                "hints": [{"content": "Everything you need is in the prompt and service"}],
            },
        )
        event = SimpleNamespace(name="Event", flag_format=r"ZeroDays\{.*\}")
        with patch.object(manager, "_summarize_similar_solves", return_value=""):
            prompt = manager._build_prompt(chall, event, "/tmp/workspace")
        self.assertIn("No downloadable attachments were recorded", prompt)
        self.assertIn("EMMU_SCOPE.txt", prompt)
        self.assertIn("CHALLENGE SCOPE GUARD", prompt)
        self.assertIn("Do not inspect sibling challenge folders", prompt)
        self.assertIn("remote service", prompt.lower())
        self.assertIn("remote target", prompt)

    def test_build_prompt_rewrites_localhost_connection_info(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-1",
            name="Challenge One",
            category="web",
            description="desc",
            points=250,
            files=[],
            challenge_meta={"connection_info": "http://localhost:8080"},
        )
        event = SimpleNamespace(name="Event", flag_format=r"flag\{.*\}")
        with patch.object(manager, "_summarize_similar_solves", return_value=""):
            prompt = manager._build_prompt(chall, event, "/tmp/workspace")
        self.assertIn("host.docker.internal:8080", prompt)

    def test_extract_swarm_finding_from_structured_response(self):
        manager = CTFManager()
        response = (
            "[FINDINGS]\n"
            "- admin cookie decodes to JWT with alg none accepted\n"
            "[HYPOTHESIS]\n"
            "- forge a token with role=admin\n"
            "[NEXT]\n"
            "- send forged JWT to /admin/export\n"
        )
        finding = manager._extract_swarm_finding_from_response(response)
        self.assertIn("Findings:", finding)
        self.assertIn("Hypothesis:", finding)
        self.assertIn("Next:", finding)

    def test_ensure_ctf_sandbox_image_prefers_bundled_build(self):
        manager = CTFManager()
        success = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch.object(manager, "_docker_image_exists", return_value=False), \
             patch("core.ctf.manager.os.path.isfile", return_value=True), \
             patch("core.ctf.manager.subprocess.run", return_value=success) as run_mock:
            image = manager._ensure_ctf_sandbox_image()
        self.assertEqual(image, "emmu-ctf-sandbox")
        self.assertIn("docker", run_mock.call_args.args[0][0])

    def test_prepare_host_solver_command_rejects_out_of_scope_paths(self):
        manager = CTFManager()
        with tempfile.TemporaryDirectory() as tmpdir:
            self.assertIsNone(manager._prepare_host_solver_command("python3 ../evil.py", tmpdir))

    def test_prepare_host_solver_command_falls_back_to_workspace_subdir(self):
        manager = CTFManager()
        with tempfile.TemporaryDirectory() as tmpdir:
            os.makedirs(os.path.join(tmpdir, "workspace"), exist_ok=True)
            script_path = os.path.join(tmpdir, "workspace", "solve.py")
            with open(script_path, "w", encoding="utf-8") as handle:
                handle.write("print('ok')\n")
            prepared = manager._prepare_host_solver_command("python3 solve.py REMOTE", tmpdir)
            self.assertIsNotNone(prepared)
            argv, _, resolved = prepared
            self.assertEqual(argv[1], resolved)
            self.assertEqual(resolved, script_path)

    def test_build_scope_manifest_mentions_no_attachments_rule(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            name="Scope Test",
            category="misc",
            points=10,
            description="desc",
            files=[],
            challenge_meta={"connection_info": "http://challenge.local"},
        )
        event = SimpleNamespace(name="Event")
        manifest = manager._build_scope_manifest_text(chall, event, "/tmp/workspace")
        self.assertIn("EMMU_SCOPE.txt is the main scope brief", manifest)
        self.assertIn("workspace/EMMU_SCOPE.txt", manifest)
        self.assertIn("If distfiles is empty and platform attachments are none", manifest)
        self.assertIn("Do not inspect sibling challenge folders", manifest)
        self.assertIn("remote target", manifest)


class TestCTFManagerAsync(unittest.IsolatedAsyncioTestCase):
    async def test_run_ctf_solver_command_extracts_flag_from_script_output(self):
        manager = CTFManager()
        challenge_id = "challenge-runner"
        manager.cleanup_challenge_state(challenge_id)
        event = SimpleNamespace(id="event-1", name="Event", flag_format=r"ZeroDays\{.*\}")
        chall = SimpleNamespace(
            id=challenge_id,
            event=event,
            name="Challenge",
        )
        session = MagicMock()
        session.__enter__.return_value = session
        session.__exit__.return_value = False
        session.query.return_value.filter_by.return_value.first.return_value = chall
        with tempfile.TemporaryDirectory() as tmpdir:
            manager.workspace_root = tmpdir
            event_dir = os.path.join(tmpdir, "Event", "Challenge")
            os.makedirs(event_dir, exist_ok=True)
            script_path = os.path.join(tmpdir, "exploit.py")
            with open(script_path, "w", encoding="utf-8") as handle:
                handle.write("print('ZeroDays{auto_exec_success}')\n")
            shutil.copy(script_path, os.path.join(event_dir, "exploit.py"))
            with patch("core.ctf.manager.SessionLocal", return_value=session), \
                 patch.object(manager, "_append_challenge_log", return_value=None):
                result = await manager.run_ctf_solver_command(
                    challenge_id,
                    "python3 exploit.py REMOTE=1",
                    timeout_s=10,
                )
        self.assertTrue(result["ok"])
        self.assertEqual(result["script"], "exploit.py")
        self.assertEqual(result["candidates"], ["ZeroDays{auto_exec_success}"])
        manager.cleanup_challenge_state(challenge_id)

    async def test_run_ctf_solver_command_rejects_out_of_scope_command(self):
        manager = CTFManager()
        challenge_id = "challenge-runner-reject"
        manager.cleanup_challenge_state(challenge_id)
        event = SimpleNamespace(
            id="event-1",
            name="Event",
            flag_format=r"ZeroDays\{.*\}",
        )
        chall = SimpleNamespace(
            id=challenge_id,
            event=event,
            name="Challenge",
        )
        session = MagicMock()
        session.__enter__.return_value = session
        session.__exit__.return_value = False
        session.query.return_value.filter_by.return_value.first.return_value = chall
        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.object(manager, "workspace_root", tmpdir), \
             patch("core.ctf.manager.SessionLocal", return_value=session), \
             patch.object(manager, "_append_challenge_log", return_value=None):
            result = await manager.run_ctf_solver_command(
                challenge_id,
                "python3 ../evil.py",
                timeout_s=10,
            )
        self.assertFalse(result["ok"])
        self.assertIn("Unsafe", result["error"])
        manager.cleanup_challenge_state(challenge_id)

    async def test_send_discord_challenge_message_respects_verbose_toggle(self):
        manager = CTFManager()
        chall = SimpleNamespace(
            id="challenge-123",
            name="Challenge",
            event=SimpleNamespace(
                id="event-1",
                name="Event",
                config={"discord_channel_id": "123", "discord_verbose_threads": False},
            ),
        )
        session = MagicMock()
        session.__enter__.return_value = session
        session.__exit__.return_value = False
        session.query.return_value.filter_by.return_value.first.return_value = chall

        with patch("core.ctf.manager.SessionLocal", return_value=session), \
             patch.object(manager, "_ensure_discord_challenge_thread", new=AsyncMock(return_value="thread-1")) as ensure_mock, \
             patch.object(manager, "_should_send_discord_message", return_value=True), \
             patch.object(manager, "_get_event_config", return_value={"discord_verbose_threads": False}), \
             patch("core.ctf.manager.Config.DISCORD_BOT_TOKEN", "token"), \
             patch.object(
                 __import__("core.ctf.manager", fromlist=["NOTIFICATION_MANAGER"]).NOTIFICATION_MANAGER,
                 "send_discord_thread_message",
                 new=AsyncMock(return_value=True),
             ) as send_mock:
            sent = await manager._send_discord_challenge_message("challenge-123", "hello")

        self.assertFalse(sent)
        ensure_mock.assert_not_awaited()
        send_mock.assert_not_awaited()

    async def test_run_swarm_campaign_uses_challenge_scoped_sessions(self):
        manager = CTFManager()
        calls = {}

        async def fake_run_swarm(tasks, bridges):
            calls["task_ids"] = list(tasks.keys())
            return {
                task_id: "[bridge:test]\nAgent summary only."
                for task_id in tasks
            }

        chall = SimpleNamespace(
            id="challenge-123",
            event=SimpleNamespace(flag_format=r"flag\{.*\}"),
            solver_logs="",
        )
        session = MagicMock()
        query = session.query.return_value
        query.filter_by.return_value.first.return_value = chall
        session.__enter__.return_value = session
        session.__exit__.return_value = False

        with patch("core.ctf.manager.SessionLocal", return_value=session), \
             patch("core.ctf.manager.BRIDGE_MANAGER.run_swarm_with_bridges", side_effect=fake_run_swarm), \
             patch.object(manager, "_send_discord_challenge_message", new=AsyncMock(return_value=True)):
            candidates = await manager._run_swarm_campaign(
                "challenge-123",
                "base prompt",
                [_DummyBridge("bridge-a"), _DummyBridge("bridge-b")],
                "collaborative_swarm",
            )

        self.assertEqual(candidates, [])
        self.assertTrue(all(task_id.startswith("ctf_challenge-123_campaign_1_agent_") for task_id in calls["task_ids"]))

    async def test_solve_challenge_retries_with_followup_after_incorrect_flag(self):
        manager = CTFManager()
        challenge_id = "challenge-123"
        manager.cleanup_challenge_state(challenge_id)
        event = SimpleNamespace(
            id="event-1",
            name="Event",
            flag_format=r"flag\{.*\}",
            enabled_agents=[],
            config={},
        )
        chall = SimpleNamespace(
            id=challenge_id,
            event=event,
            event_id=event.id,
            external_id="7",
            name="Challenge",
            category="forensics",
            points=100,
            files=[],
            challenge_meta={},
            status="Unsolved",
            solver_logs="",
            found_flag=None,
        )
        session = MagicMock()
        session.__enter__.return_value = session
        session.__exit__.return_value = False
        session.query.return_value.filter_by.return_value.first.return_value = chall
        client = SimpleNamespace(
            submit_flag=AsyncMock(
                side_effect=[
                    SimpleNamespace(
                        is_error=False,
                        is_correct=False,
                        display="INCORRECT - Incorrect",
                        message="Incorrect",
                    ),
                    SimpleNamespace(
                        is_error=False,
                        is_correct=True,
                        display="CORRECT - Accepted",
                        message="Accepted",
                    ),
                ]
            )
        )

        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.object(CTFManager, "SUBMISSION_COOLDOWNS", [0, 0, 0, 0, 0]), \
             patch.object(manager, "workspace_root", tmpdir), \
             patch("core.ctf.manager.SessionLocal", return_value=session), \
             patch("core.ctf.manager.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")), \
             patch.object(manager, "_send_discord_challenge_message", new=AsyncMock(return_value=True)) as challenge_msg_mock, \
             patch.object(manager, "_send_discord_event_message", new=AsyncMock(return_value=True)), \
             patch.object(manager, "_refresh_challenge_details", new=AsyncMock(return_value=None)), \
             patch.object(manager, "_download_challenge_files", new=AsyncMock(return_value=None)), \
             patch.object(manager, "_ensure_ctf_sandbox_image", return_value="emmu-ctf-sandbox"), \
             patch.object(manager, "_start_ctf_sandbox_container", return_value=None), \
             patch.object(manager, "_select_solver_bridges", return_value=("collaborative_swarm", [_DummyBridge("bridge-a")])), \
             patch.object(manager, "_build_prompt", side_effect=["prompt-1", "prompt-2"]), \
             patch.object(manager, "_load_event_by_id", return_value=event), \
             patch.object(manager, "_get_client", return_value=client), \
             patch.object(
                 manager,
                 "_run_swarm_campaign",
                 new=AsyncMock(
                     side_effect=[
                         [("flag{wrong}", "agent_1")],
                         [("flag{right}", "agent_1")],
                     ]
                 ),
             ) as run_swarm_mock:
            await manager.solve_challenge(challenge_id)

        self.assertEqual(chall.status, "Solved")
        self.assertEqual(chall.found_flag, "flag{right}")
        self.assertEqual(client.submit_flag.await_count, 2)
        self.assertEqual(run_swarm_mock.await_count, 2)
        self.assertEqual(run_swarm_mock.await_args_list[0].kwargs["campaign_index"], 1)
        self.assertEqual(run_swarm_mock.await_args_list[1].kwargs["campaign_index"], 2)
        followup_messages = [call.args[1] for call in challenge_msg_mock.await_args_list if len(call.args) > 1]
        self.assertTrue(any("[FOLLOW-UP]" in message for message in followup_messages))
        manager.cleanup_challenge_state(challenge_id)

    async def test_solve_challenge_uses_emmuaterasu_workflow(self):
        manager = CTFManager()
        challenge_id = "challenge-emmuaterasu"
        manager.cleanup_challenge_state(challenge_id)
        event = SimpleNamespace(
            id="event-1",
            name="Event",
            flag_format=r"flag\{.*\}",
            enabled_agents=["codex-bridge"],
            config={"solver_workflow": "emmuaterasu"},
        )
        chall = SimpleNamespace(
            id=challenge_id,
            event=event,
            event_id=event.id,
            external_id="7",
            name="Challenge",
            category="forensics",
            points=100,
            files=[],
            challenge_meta={},
            status="Unsolved",
            solver_logs="",
            found_flag=None,
        )
        session = MagicMock()
        session.__enter__.return_value = session
        session.__exit__.return_value = False
        session.query.return_value.filter_by.return_value.first.return_value = chall
        client = SimpleNamespace(
            submit_flag=AsyncMock(
                return_value=SimpleNamespace(
                    is_error=False,
                    is_correct=True,
                    display="CORRECT - Accepted",
                    message="Accepted",
                )
            )
        )
        backend = SimpleNamespace(backend_id="codex-bridge")

        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.object(manager, "workspace_root", tmpdir), \
             patch("core.ctf.manager.SessionLocal", return_value=session), \
             patch("core.ctf.manager.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")), \
             patch.object(manager, "_send_discord_challenge_message", new=AsyncMock(return_value=True)), \
             patch.object(manager, "_send_discord_event_message", new=AsyncMock(return_value=True)), \
             patch.object(manager, "_refresh_challenge_details", new=AsyncMock(return_value=None)), \
             patch.object(manager, "_download_challenge_files", new=AsyncMock(return_value=None)), \
             patch.object(manager, "_ensure_ctf_sandbox_image", return_value="emmu-ctf-sandbox"), \
             patch.object(manager, "_start_ctf_sandbox_container", return_value=None), \
             patch.object(manager, "_select_emmuaterasu_backends", return_value=[backend]), \
             patch.object(manager, "_run_emmuaterasu_campaign", new=AsyncMock(return_value=[("flag{right}", "codex-bridge")])) as emmuaterasu_mock, \
             patch.object(manager, "_run_swarm_campaign", new=AsyncMock(return_value=[])) as swarm_mock, \
             patch.object(manager, "_build_prompt", return_value="prompt-1"), \
             patch.object(manager, "_load_event_by_id", return_value=event), \
             patch.object(manager, "_get_client", return_value=client):
            await manager.solve_challenge(challenge_id)

        emmuaterasu_mock.assert_awaited()
        swarm_mock.assert_not_called()
        self.assertEqual(client.submit_flag.await_count, 1)
        self.assertEqual(chall.status, "Solved")
        self.assertEqual(chall.found_flag, "flag{right}")
        manager.cleanup_challenge_state(challenge_id)

if __name__ == "__main__":
    unittest.main(verbosity=2)
