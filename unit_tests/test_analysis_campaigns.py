import asyncio
import importlib
import os
import sys
import tempfile
import types
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


class _FakeUpload:
    def __init__(self, filename: str, content: bytes):
        self.filename = filename
        self._content = content

    def save(self, path):
        with open(path, "wb") as handle:
            handle.write(self._content)


class TestAnalysisCampaigns(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "analysis.db")
        self.ws_path = os.path.join(self.tmpdir.name, "workspace")
        self._env = {
            "EMMU_DB_PATH": self.db_path,
            "EMMU_MAIN_WORKSPACE": self.ws_path,
        }
        self._old_env = {key: os.environ.get(key) for key in self._env}
        os.environ.update(self._env)

        orchestrator_stub = types.ModuleType("core.core.orchestrator")

        async def _fake_run_prompt_with_fallback(prompt, original_text, allowed_agent_ids=None, allowed_bridge_ids=None):
            if "[PROPOSED_ANALYSIS]" in prompt:
                return (
                    True,
                    "[SUMMARY] Reviewed internal asset triage.\n"
                    "[FINDING] high|reviewed|Reviewer Confirmed Secret|artifacts/source.py|Supported by triage|token literal",
                    "stub",
                )
            return (
                True,
                "[SUMMARY] Initial analysis complete.\n"
                "[FINDING] medium|triage|Interesting service manifest|Dockerfile|Service definition discovered|EXPOSE 8080",
                "stub",
            )

        orchestrator_stub.run_prompt_with_fallback = _fake_run_prompt_with_fallback
        sys.modules["core.core.orchestrator"] = orchestrator_stub

        import core.core.config as config_mod
        import core.core.database as database_mod
        import core.emmuOEC.manager as manager_mod
        import core.emmuOEC.pipeline as pipeline_mod

        self.config_mod = importlib.reload(config_mod)
        self.database_mod = importlib.reload(database_mod)
        self.manager_mod = importlib.reload(manager_mod)
        self.pipeline_mod = importlib.reload(pipeline_mod)

        self.manager = self.manager_mod.AnalysisCampaignManager()
        self.pipeline = self.pipeline_mod.AnalysisPipeline()

    def tearDown(self):
        try:
            self.manager.stop()
        except Exception:
            pass
        try:
            self.pipeline.stop()
        except Exception:
            pass
        for key, value in self._old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmpdir.cleanup()

    def test_create_campaign_initializes_workspace_and_defaults(self):
        campaign = self.manager.create_campaign(
            "Internal Review",
            allowed_agent_ids=["reviewer", "re_binary"],
            config={"authorization_confirmed": True},
        )
        self.assertEqual(campaign["name"], "Internal Review")
        self.assertEqual(campaign["allowed_agent_ids"], ["reviewer", "re_binary"])
        self.assertTrue(os.path.isdir(os.path.join(self.ws_path, "analysis", campaign["id"], "artifacts")))
        self.assertTrue(os.path.isdir(os.path.join(self.ws_path, "analysis", campaign["id"], "reports")))

    def test_create_campaign_preserves_explicit_empty_agent_selection(self):
        campaign = self.manager.create_campaign(
            "Bridge Only Review",
            allowed_agent_ids=[],
            config={"authorization_confirmed": True, "allowed_bridge_ids": ["codex-bridge"]},
        )
        self.assertEqual(campaign["allowed_agent_ids"], [])

    def test_pipeline_triages_source_artifacts_and_records_reviewer_findings(self):
        campaign = self.manager.create_campaign(
            "Source Review",
            allowed_agent_ids=["reviewer"],
            config={"authorization_confirmed": True, "workflow_loop_max": 2},
        )
        self.manager.add_upload_artifact(
            campaign["id"],
            _FakeUpload(
                "source.py",
                b"import os\nTOKEN = 'ghp_abcdefghijklmnopqrstuvwxyz123456'\n",
            ),
        )
        self.manager.add_upload_artifact(
            campaign["id"],
            _FakeUpload(
                "Dockerfile",
                b"FROM python:3.12\nEXPOSE 8080\n",
            ),
        )

        asyncio.run(self.pipeline._run(campaign["id"]))
        refreshed = self.manager.get_campaign(campaign["id"])

        self.assertEqual(refreshed["status"], "Completed")
        self.assertGreaterEqual(len(refreshed["findings"]), 2)
        self.assertGreaterEqual(len(refreshed["secrets"]), 1)
        self.assertGreaterEqual(len(refreshed["manifests"]), 1)
        self.assertIn("Reviewed internal asset triage", refreshed["summary"])
        self.assertGreaterEqual(len(refreshed["memory_items"]), 1)
        self.assertGreaterEqual(len(refreshed["memory_snapshots"]), 3)
        self.assertTrue(any(task["id"] == "campaign:lifecycle" for task in refreshed["agent_tasks"]))
        self.assertTrue(any(task["task_type"] == "todo" for task in refreshed["agent_tasks"]))
        self.assertTrue(any(item["memory_type"] == "secret" for item in refreshed["memory_items"]))
        self.assertIn("memory_stream", refreshed["plugin_data"])
        searched = self.manager.search_memory(campaign["id"], "token")
        self.assertTrue(searched)

    def test_secret_triage_filters_ci_placeholders_and_test_fixtures(self):
        real_secret = self.pipeline._extract_secrets(
            "repo/app/.env",
            "API_KEY = 'supersecret12345'\n",
        )
        workflow_secret = self.pipeline._extract_secrets(
            "repo/app/.github/workflows/check.yml",
            "repo-token: '${{ secrets.GITHUB_TOKEN }}'\n",
        )
        test_secret = self.pipeline._extract_secrets(
            "repo/app/tests/ftpserver.pl",
            'my $TEXT_PASSWORD = "secret";\n',
        )
        pwd_noise = self.pipeline._extract_secrets(
            "repo/app/tests/servers.pm",
            "my $posix_pwd = build_sys_abs_path($pwd);\n",
        )

        self.assertGreaterEqual(len(real_secret), 1)
        self.assertEqual(workflow_secret, [])
        self.assertEqual(test_secret, [])
        self.assertEqual(pwd_noise, [])

    def test_loop_stops_early_after_repeated_no_issue_passes(self):
        campaign = self.manager.create_campaign(
            "Stagnation Review",
            allowed_agent_ids=["reviewer"],
            config={"authorization_confirmed": True, "workflow_loop_max": 10},
        )

        async def _fake_generate_todos(*args, **kwargs):
            return [{"status": "in_progress", "priority": 10, "title": "Review", "details": "No-op"}]

        async def _fake_specialist_review(*args, **kwargs):
            return True, "No substantiated security issues are directly supported by the supplied context.", [], ""

        self.pipeline._generate_todos = _fake_generate_todos
        self.pipeline._run_specialist_review = _fake_specialist_review

        summary = asyncio.run(self.pipeline._run_investigation_loops(campaign["id"], campaign, {}, []))
        self.manager_mod.ANALYSIS_MANAGER.flush_logs()
        refreshed = self.manager_mod.ANALYSIS_MANAGER.get_campaign(campaign["id"])
        loop_tasks = [task for task in refreshed["agent_tasks"] if task["task_type"] == "loop"]

        self.assertIn("No substantiated security issues", summary)
        self.assertLessEqual(len(loop_tasks), 2)
        self.assertIn("early stop after 2 consecutive no-issue review passes", refreshed["logs"])

    def test_binary_artifact_records_runtime_skip(self):
        campaign = self.manager.create_campaign(
            "Binary Review",
            allowed_agent_ids=["reviewer"],
            config={"authorization_confirmed": True, "workflow_loop_max": 1},
        )
        self.manager.add_upload_artifact(
            campaign["id"],
            _FakeUpload("sample.exe", b"MZ" + (b"A" * 128)),
        )

        asyncio.run(self.pipeline._run(campaign["id"]))
        refreshed = self.manager.get_campaign(campaign["id"])

        self.assertEqual(refreshed["status"], "Completed")
        self.assertEqual(refreshed["runtime_events"][0]["status"], "skipped")
        self.assertIn("Native binary execution disabled", refreshed["runtime_events"][0]["reason"])
        self.assertTrue(any(item["memory_type"] == "runtime_decision" for item in refreshed["memory_items"]))

    def test_bridge_only_campaign_errors_when_specialist_review_fails(self):
        async def _failing_run_prompt_with_fallback(prompt, original_text, allowed_agent_ids=None, allowed_bridge_ids=None):
            return False, "gemini-cli failed (rc=1) ModelNotFoundError: Requested entity was not found.", None

        self.pipeline_mod.run_prompt_with_fallback = _failing_run_prompt_with_fallback
        campaign = self.manager.create_campaign(
            "Bridge Failure Review",
            allowed_agent_ids=[],
            config={
                "authorization_confirmed": True,
                "workflow_loop_max": 1,
                "allowed_bridge_ids": ["gemini-cli"],
            },
        )
        self.manager.add_upload_artifact(
            campaign["id"],
            _FakeUpload("Dockerfile", b"FROM python:3.12\nEXPOSE 8080\n"),
        )

        asyncio.run(self.pipeline._run(campaign["id"]))
        refreshed = self.manager.get_campaign(campaign["id"])

        self.assertEqual(refreshed["status"], "Error")
        self.assertIn("Specialist analysis failed", refreshed["logs"])
        self.assertIn("gemini-cli failed", refreshed["logs"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
