from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from jinja2 import Environment, StrictUndefined

from core.bugbounty.ai_session import (
    append_workspace_chat_entry,
    build_target_ai_prompt,
    normalize_target_ai_session,
    persist_session_snapshot,
)
from core.bugbounty.targets import TARGET_MANAGER, normalize_web_target_config
from core.core.bridges.manager import BRIDGE_MANAGER
from core.core.config import Config
from core.core.orchestrator import run_prompt_with_fallback
from core.emmuOEC.manager import ANALYSIS_MANAGER

logger = logging.getLogger(__name__)

_PROMPT_TEMPLATE_PATH = os.path.join(
    Config.BASE_DIR,
    "templates",
    "system_propmts",
    "WEB_BUG_BOUNTY_INSTRUCTIONS.md",
)

AGENTS_CONTEXT_FILES = {
    "claude": "CLAUDE.md",
    "gemini": "GEMINI.md",
    "chatgpt": "AGENTS.md",       # OpenAI Codex uses AGENTS.md, not CHATGPT.md
    "external": "EXTERNAL_AGENT.md"
}

class WebAIWorkflowManager:
    def __init__(self):
        self._loop = asyncio.new_event_loop()
        self._active: Dict[str, asyncio.Future] = {}
        self._pending: Dict[str, List[Dict[str, str]]] = {}
        self._lock = threading.Lock()

        def _run_loop():
            asyncio.set_event_loop(self._loop)
            self._loop.run_forever()

        self._thread = threading.Thread(target=_run_loop, daemon=True, name="web-ai-workflow-loop")
        self._thread.start()

    def is_active(self, target_id: str) -> bool:
        with self._lock:
            future = self._active.get(target_id)
            return bool(future and not future.done())

    def start_workflow(self, target_id: str, operator_message: str = "", reason: str = "continue") -> bool:
        clean_message = str(operator_message or "").strip()
        with self._lock:
            existing = self._active.get(target_id)
            if existing and not existing.done():
                if clean_message:
                    queue = self._pending.setdefault(target_id, [])
                    queue.append({"text": clean_message, "reason": str(reason or "chat")})
                    try:
                        TARGET_MANAGER.update_ai_session(
                            target_id,
                            {
                                "status": "running",
                                "queued_messages": len(queue),
                            },
                        )
                    except Exception:
                        pass
                return True
            future = asyncio.run_coroutine_threadsafe(
                self._run(target_id, operator_message=clean_message, reason=reason),
                self._loop,
            )
            self._active[target_id] = future
            return True

    def submit_operator_message(self, target_id: str, text: str) -> Dict[str, Any]:
        clean_text = str(text or "").strip()
        if not clean_text:
            raise ValueError("Message text is required.")

        target = TARGET_MANAGER.get_target(target_id)
        if not target:
            raise ValueError(f"Target {target_id} not found.")
        workspace_root = target.get("workspace_root") or TARGET_MANAGER.get_workspace_root(target_id)
        self.ensure_workspace_layout(workspace_root)

        TARGET_MANAGER.append_ai_session_message(target_id, "user", clean_text, kind="chat")
        TARGET_MANAGER.append_log(target_id, f"[ai-chat] Operator: {clean_text}")
        TARGET_MANAGER.flush_logs()
        append_workspace_chat_entry(workspace_root, role="user", text=clean_text)

        started_now = not self.is_active(target_id)
        self.start_workflow(target_id, operator_message=clean_text, reason="chat")
        refreshed = TARGET_MANAGER.get_target(target_id) or target
        persist_session_snapshot(workspace_root, refreshed.get("ai_session") or {})
        return {
            "queued": not started_now,
            "active": self.is_active(target_id),
            "session": refreshed.get("ai_session") or {},
        }

    def stop_workflow(self, target_id: str) -> bool:
        with self._lock:
            future = self._active.pop(target_id, None)
        if not future:
            return False
        future.cancel()
        return True

    @staticmethod
    def ensure_workspace_layout(workspace_root: str) -> Dict[str, str]:
        mapping = {"root": workspace_root}
        for folder in ("ai", "reports", "notes", "terminal"):
            path = os.path.join(workspace_root, folder)
            os.makedirs(path, exist_ok=True)
            mapping[folder] = path
        return mapping

    @staticmethod
    def _write_text(path: str, content: str):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)

    @staticmethod
    def _append_text(path: str, content: str):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(content)

    def _render_prompt(self, target: Dict[str, Any], workspace_root: str, config: Dict[str, Any]) -> str:
        with open(_PROMPT_TEMPLATE_PATH, "r", encoding="utf-8") as handle:
            template_text = handle.read()
        env = Environment(undefined=StrictUndefined, autoescape=False, trim_blocks=False, lstrip_blocks=False)
        template = env.from_string(template_text)
        return template.render(
            target_name=target.get("domain") or target.get("package_name") or target.get("id"),
            target_id=target.get("id"),
            work_dir=workspace_root,
            discord_main_reports_channel=config.get("discord_main_reports_channel", ""),
            discord_logs_channel=config.get("discord_logs_channel", ""),
            operator_notes=config.get("operator_notes", ""),
        )

    @staticmethod
    def _default_allowed_bridge_ids() -> List[str]:
        return [bridge.bridge_id for bridge in BRIDGE_MANAGER.get_enabled_bridges()]

    def _effective_allowlists(self, config: Dict[str, Any]) -> Tuple[List[str], List[str]]:
        if config.get("allowed_agent_ids_explicit"):
            allowed_agents = list(config.get("allowed_agent_ids") or [])
        else:
            allowed_agents = list(config.get("allowed_agent_ids") or []) or ANALYSIS_MANAGER.get_default_allowed_agent_ids()

        if config.get("allowed_bridge_ids_explicit"):
            allowed_bridges = list(config.get("allowed_bridge_ids") or [])
        else:
            allowed_bridges = list(config.get("allowed_bridge_ids") or []) or self._default_allowed_bridge_ids()
        return allowed_agents, allowed_bridges

    async def _run_standard(
        self,
        prompt: str,
        *,
        session_id: str,
        allowed_agent_ids: List[str],
        allowed_bridge_ids: List[str],
        cwd: str,
    ) -> Tuple[bool, str, Optional[str]]:
        return await run_prompt_with_fallback(
            prompt,
            prompt,
            allowed_agent_ids=allowed_agent_ids,
            allowed_bridge_ids=allowed_bridge_ids,
            session_id=session_id,
            cwd=cwd,
        )

    async def _execute_mode(
        self,
        mode: str,
        prompt: str,
        *,
        target_name: str,
        session_id: str,
        allowed_agent_ids: List[str],
        allowed_bridge_ids: List[str],
        cwd: str,
    ) -> Tuple[bool, str, Optional[str]]:
        # All extra workflows removed. Always run standard.
        return await self._run_standard(
            prompt,
            session_id=session_id,
            allowed_agent_ids=allowed_agent_ids,
            allowed_bridge_ids=allowed_bridge_ids,
            cwd=cwd,
        )

    def _write_agent_contexts(
        self,
        target_name: str,
        workspace_root: str,
        session_id: str,
        base_prompt: str,
    ):
        """
        Build and write concise, tailored context files for each CLI agent.
        """
        common_header = (
            f"# Emmu Target Context\n\n"
            f"- Target: {target_name}\n"
            f"- Session ID: {session_id}\n"
            f"- Workspace Root: {workspace_root}\n\n"
            f"The full system prompt is in `ai/prompt.md` and ineligible findings are in `ai/EMMU_CORE_INELIGIBLE_FINDINGS.md`.\n"
            f"Before taking action, review `ai/prompt.md` and any existing state in `Research/`.\n\n"
        )

        claude_context = common_header + (
            f"## Claude Code Specific Best Practices\n"
            f"1. **Tool Usage**: Use your internal memory and shell execution tools to map the workspace. Rely on `emmu_core` MCP for API mentoring.\n"
            f"2. **Mentorship**: If you hit a complex scenario or require bug bounty insights, use the MCP tools to query API-based agents as your mentors.\n"
            f"3. **Evidence**: When exploiting, use your browser/terminal tools directly, and capture raw requests/responses to the `evidence/` folder.\n"
        )
        self._write_text(os.path.join(workspace_root, "CLAUDE.md"), claude_context)

        gemini_context = common_header + (
            f"## Gemini CLI Specific Best Practices\n"
            f"1. **Context Window Efficiency**: Do not repeatedly output massive command traces. Summarize tool executions internally and only save definitive findings to disk.\n"
            f"2. **Mentorship**: Leverage the `emmu_core` API agents if you need strategic guidance on a vulnerability.\n"
            f"3. **Speed**: Move efficiently through the phases. Focus on confirming high-severity findings directly.\n"
        )
        self._write_text(os.path.join(workspace_root, "GEMINI.md"), gemini_context)

        codex_context = common_header + (
            f"## Agent / Codex Specific Best Practices\n"
            f"1. **Methodology**: Follow the phases strictly. Never fabricate credentials. Authenticate first if needed.\n"
            f"2. **Tools**: Utilize any local bug bounty CLI tools through shell execution. Consult API agents if you are unsure of payload syntax.\n"
        )
        self._write_text(os.path.join(workspace_root, "AGENTS.md"), codex_context)
        self._write_text(os.path.join(workspace_root, "EXTERNAL_AGENT.md"), common_header)

    async def _run(self, target_id: str, operator_message: str = "", reason: str = "continue"):
        try:
            target = TARGET_MANAGER.get_target(target_id)
            if not target or target.get("target_type") != "web":
                return

            workspace_root = target.get("workspace_root") or TARGET_MANAGER.get_workspace_root(target_id)
            dirs = self.ensure_workspace_layout(workspace_root)
            config = normalize_web_target_config(target.get("config") or {})
            target_name = target.get("domain") or target.get("id") or target_id
            ineligible_path = os.path.join(Config.BASE_DIR, "templates", "system_propmts", "EMMU_CORE_INELIGIBLE_FINDINGS.md")
            with open(ineligible_path, "r", encoding="utf-8") as fh:
                EMMU_CORE_INELIGIBLE_FINDINGS = fh.read()
            base_prompt = self._render_prompt(target, workspace_root, config)
            allowed_agents, allowed_bridges = self._effective_allowlists(config)
            session_data = normalize_target_ai_session(
                target.get("ai_session") or {},
                target_id=target_id,
                target_type="web",
            )
            session_id = str(session_data.get("session_id") or f"target:web:{target_id}").strip()
            queued_count = len(self._pending.get(target_id, []))

            if config.get("operator_notes", "").strip():
                self._write_text(os.path.join(dirs["notes"], "operator_notes.md"), config["operator_notes"].strip() + "\n")

            session_data = TARGET_MANAGER.update_ai_session(
                target_id,
                {
                    "session_id": session_id,
                    "status": "running",
                    "workflow_mode": config.get("workflow_mode", "standard"),
                    "last_started_at": time.time(),
                    "last_error": "",
                    "queued_messages": queued_count,
                },
            ) or session_data
            persist_session_snapshot(workspace_root, session_data)

            prompt = build_target_ai_prompt(
                base_prompt=base_prompt,
                target=target,
                session_data=session_data,
                workspace_root=workspace_root,
                operator_message=operator_message,
                reason=reason,
            )


            meta = {
                "target_id": target_id,
                "target_name": target_name,
                "workspace_root": workspace_root,
                "workflow_mode": config.get("workflow_mode", "standard"),
                "session_id": session_id,
                "reason": reason,
                "operator_message": operator_message,
                "allowed_agent_ids": allowed_agents,
                "allowed_bridge_ids": allowed_bridges,
                "started_at": time.time(),
            }
            self._write_text(os.path.join(dirs["ai"], "run_meta.json"), json.dumps(meta, indent=2))
            self._write_text(os.path.join(dirs["ai"], "prompt.md"), prompt)
            self._write_text(os.path.join(dirs["ai"], "EMMU_CORE_INELIGIBLE_FINDINGS.md"), EMMU_CORE_INELIGIBLE_FINDINGS)
            self._write_agent_contexts(
                target_name=target_name,
                workspace_root=workspace_root,
                session_id=session_id,
                base_prompt=base_prompt,
            )

            TARGET_MANAGER.update_target_status(target_id, "AI Processing")
            TARGET_MANAGER.update_target_phase(target_id, "AI Processing", "Rendering workflow prompt", progress=100)
            TARGET_MANAGER.append_log(target_id, f"[ai] Post-scan workflow started in {workspace_root}")
            TARGET_MANAGER.flush_logs()

            TARGET_MANAGER.update_target_phase(
                target_id,
                "AI Processing",
                f"Running workflow: {config.get('workflow_mode', 'standard')}",
                progress=100,
            )
            ok, reply, provider = await self._execute_mode(
                config.get("workflow_mode", "standard"),
                prompt,
                target_name=target_name,
                session_id=session_id,
                allowed_agent_ids=allowed_agents,
                allowed_bridge_ids=allowed_bridges,
                cwd=workspace_root,
            )

            transcript = (
                f"# Web AI Workflow Turn\n\n"
                f"- Target: {target_name}\n"
                f"- Target ID: {target_id}\n"
                f"- Provider: {provider or 'unknown'}\n"
                f"- Workflow: {config.get('workflow_mode', 'standard')}\n"
                f"- Reason: {reason}\n"
                f"- Success: {'yes' if ok else 'no'}\n\n"
                f"## Operator Message\n\n{operator_message or 'Initial autonomous run.'}\n\n"
                f"## Prompt\n\n{prompt}\n\n"
                f"## Reply\n\n{reply}\n"
            )
            self._append_text(os.path.join(dirs["ai"], "transcript.md"), transcript + "\n\n---\n\n")
            self._write_text(os.path.join(dirs["ai"], "final_reply.md"), reply or "")
            self._write_text(os.path.join(dirs["reports"], "ai_summary.md"), reply or "")
            TARGET_MANAGER.append_ai_session_message(
                target_id,
                "assistant",
                reply or "",
                provider=provider or "",
                kind=reason or "chat",
            )
            append_workspace_chat_entry(
                workspace_root,
                role="assistant",
                text=reply or "",
                provider=provider or "",
            )
            updated_session = TARGET_MANAGER.update_ai_session(
                target_id,
                {
                    "status": "idle" if ok else "error",
                    "last_provider": provider or "",
                    "last_reply": reply or "",
                    "last_error": "" if ok else str(reply or "").strip(),
                    "last_completed_at": time.time(),
                    "run_count": int(session_data.get("run_count") or 0) + 1,
                    "queued_messages": len(self._pending.get(target_id, [])),
                },
            ) or {}
            persist_session_snapshot(workspace_root, updated_session or session_data)

            if not ok:
                self._append_text(os.path.join(dirs["ai"], "error.log"), f"{time.strftime('%Y-%m-%d %H:%M:%S')} {reply}\n")
                TARGET_MANAGER.append_log(target_id, f"[ai] Workflow failed: {reply}")
                TARGET_MANAGER.update_target_phase(target_id, "Error", "AI workflow failed", progress=100)
                TARGET_MANAGER.update_target_status(target_id, "Error")
                TARGET_MANAGER.flush_logs()
                return

            TARGET_MANAGER.append_log(target_id, f"[ai] Workflow finished via {provider or 'unknown'}")
            TARGET_MANAGER.update_target_phase(target_id, "Completed", "AI workflow finished", progress=100)
            TARGET_MANAGER.update_target_status(target_id, "Completed")
            TARGET_MANAGER.flush_logs()
        except asyncio.CancelledError:
            TARGET_MANAGER.append_log(target_id, "[ai] Workflow cancelled.")
            TARGET_MANAGER.flush_logs()
            raise
        except Exception as exc:
            logger.exception("Web AI workflow failed for %s", target_id)
            try:
                target = TARGET_MANAGER.get_target(target_id) or {}
                workspace_root = target.get("workspace_root") or TARGET_MANAGER.get_workspace_root(target_id)
                dirs = self.ensure_workspace_layout(workspace_root)
                self._append_text(
                    os.path.join(dirs["ai"], "error.log"),
                    f"{time.strftime('%Y-%m-%d %H:%M:%S')} {exc}\n",
                )
                TARGET_MANAGER.update_ai_session(
                    target_id,
                    {
                        "status": "error",
                        "last_error": str(exc),
                        "last_completed_at": time.time(),
                        "queued_messages": len(self._pending.get(target_id, [])),
                    },
                )
                TARGET_MANAGER.append_log(target_id, f"[ai] Fatal workflow error: {exc}")
                TARGET_MANAGER.update_target_phase(target_id, "Error", "AI workflow error", progress=100)
                TARGET_MANAGER.update_target_status(target_id, "Error")
                TARGET_MANAGER.flush_logs()
            except Exception:
                pass
        finally:
            next_item: Optional[Dict[str, str]] = None
            with self._lock:
                self._active.pop(target_id, None)
                queue = self._pending.get(target_id) or []
                if queue:
                    next_item = queue.pop(0)
                    if queue:
                        self._pending[target_id] = queue
                    else:
                        self._pending.pop(target_id, None)
                    future = asyncio.run_coroutine_threadsafe(
                        self._run(
                            target_id,
                            operator_message=str(next_item.get("text") or "").strip(),
                            reason=str(next_item.get("reason") or "chat"),
                        ),
                        self._loop,
                    )
                    self._active[target_id] = future
            if next_item:
                try:
                    TARGET_MANAGER.update_ai_session(
                        target_id,
                        {
                            "status": "running",
                            "queued_messages": len(self._pending.get(target_id, [])),
                        },
                    )
                except Exception:
                    pass


AI_WORKFLOW_MANAGER = WebAIWorkflowManager()
