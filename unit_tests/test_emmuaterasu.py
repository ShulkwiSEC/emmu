import os
import sys
import types
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

bridge_manager_mock = types.ModuleType("core.core.bridges.manager")
bridge_manager_mock.BRIDGE_MANAGER = SimpleNamespace(
    get_preferred_bridges=lambda: [],
    run_swarm_with_bridges=lambda *args, **kwargs: {},
)  # type: ignore
sys.modules.setdefault("core.core.bridges.manager", bridge_manager_mock)

manager_mock = types.ModuleType("core.core.manager")
manager_mock.EMMU_MANAGER = SimpleNamespace(agents=[])  # type: ignore
sys.modules.setdefault("core.core.manager", manager_mock)

prompt_utils_mock = types.ModuleType("core.core.prompt_utils")
prompt_utils_mock.compress_task_prompt = lambda prompt: prompt  # type: ignore
sys.modules.setdefault("core.core.prompt_utils", prompt_utils_mock)

router_mock = types.ModuleType("core.core.router")
router_mock.SpecialistRouter = SimpleNamespace(
    find_best_specialist_key=lambda *_args, **_kwargs: None,
    route_query=lambda *_args, **_kwargs: None,
)  # type: ignore
sys.modules.setdefault("core.core.router", router_mock)

agents_mock = types.ModuleType("cai.sdk.agents")
agents_mock.Runner = MagicMock()  # type: ignore
sys.modules.setdefault("cai.sdk.agents", agents_mock)

items_mock = types.ModuleType("cai.sdk.agents.items")
items_mock.ItemHelpers = MagicMock()  # type: ignore
sys.modules.setdefault("cai.sdk.agents.items", items_mock)

from core.ctf.emmuaterasu.coordinator import EmmuaterasuCoordinator
from core.ctf.emmuaterasu.models import EmmuaterasuBackend
from core.ctf.emmuaterasu.prompts import build_critic_prompt, build_role_prompt, phase_plan

for module_name in [
    "core.core.bridges.manager",
    "core.core.manager",
    "core.core.prompt_utils",
    "core.core.router",
]:
    sys.modules.pop(module_name, None)


class TestEmmuaterasuPrompts(unittest.TestCase):
    def test_build_role_prompt_includes_anti_stall_rules_and_critic_guidance(self):
        prompt = build_role_prompt(
            "base prompt",
            "investigation",
            "investigator",
            "shared findings",
            "recent turns",
            critic_guidance="critic says stop pretending you are blocked",
        )
        self.assertIn("[ANTI-STALL RULES]", prompt)
        self.assertIn("I don't have browser", prompt)
        self.assertIn("[CRITIC GUIDANCE]", prompt)
        self.assertIn("[AUTOMATION EXPECTATION]", prompt)
        self.assertIn("Python3, Bash", prompt)
        self.assertIn("install the package or library", prompt)
        self.assertIn("run_ctf_solver_command", prompt)

    def test_build_critic_prompt_targets_excuse_patterns(self):
        prompt = build_critic_prompt(
            "base prompt",
            "triage",
            "shared findings",
            "phase turns",
            "recent turns",
        )
        self.assertIn("[EMMUATERASU CRITIC]", prompt)
        self.assertIn("I don't have browser", prompt)
        self.assertIn("fake blockers", prompt)
        self.assertIn("writing scripts", prompt)
        self.assertIn("dependency should be created next", prompt)
        self.assertIn("run_ctf_solver_command", prompt)

    def test_phase_plan_keeps_manager_for_final_synthesis_only(self):
        phases = phase_plan(2)
        self.assertEqual(phases[2][0], "review")
        self.assertEqual(phases[2][1], ["reviewer"])


class TestEmmuaterasuCoordinator(unittest.IsolatedAsyncioTestCase):
    async def test_coordinator_runs_critic_after_each_phase_and_feeds_guidance_forward(self):
        prompts = []

        async def fake_execute_backend(backend, prompt, session_id):
            prompts.append((session_id, prompt))
            if "_critic_" in session_id:
                return (
                    "[KEY_FINDINGS]\n"
                    "[FINDINGS]\n"
                    "The team is acting blocked without evidence. Stop tool excuses and verify locally.\n"
                    "[HYPOTHESIS]\n"
                    "The next phase should push direct extraction.\n"
                    "[NEXT]\n"
                    "Use the strongest local inspection or decoding path immediately.\n"
                )
            if "final_manager" in session_id:
                return (
                    "[KEY_FINDINGS]\n"
                    "[FINDINGS]\n"
                    "Best supported candidate identified.\n"
                    "[HYPOTHESIS]\n"
                    "The team has converged.\n"
                    "[NEXT]\n"
                    "FLAG: flag{done}\n"
                )
            return (
                "[KEY_FINDINGS]\n"
                "[FINDINGS]\n"
                "Artifact is local and solvable without external browsing.\n"
                "[HYPOTHESIS]\n"
                "Direct local analysis should work.\n"
                "[NEXT]\n"
                "Run the next local inspection path.\n"
            )

        backends = [
            EmmuaterasuBackend("backend-a", "Backend A", "bridge", object()),
            EmmuaterasuBackend("backend-b", "Backend B", "bridge", object()),
        ]

        with patch("core.ctf.emmuaterasu.coordinator.execute_backend", side_effect=fake_execute_backend):
            coordinator = EmmuaterasuCoordinator(
                challenge_id="challenge-1",
                base_prompt="Solve the challenge.",
                backends=backends,
            )
            result = await coordinator.run()

        critic_turns = [turn for turn in result.turns if turn.role == "critic"]
        self.assertEqual(len(critic_turns), 3)
        self.assertEqual(result.candidate_flags, [("flag{done}", "backend-a")])

        investigation_prompt = next(
            prompt for session_id, prompt in prompts if "_investigation_" in session_id and "_critic_" not in session_id
        )
        self.assertIn("[CRITIC GUIDANCE]", investigation_prompt)
        self.assertIn("acting blocked without evidence", investigation_prompt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
