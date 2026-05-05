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
from core.bugbounty.mobile.lab_runtime import MOBILE_LAB_MANAGER
from core.bugbounty.target_config import normalize_target_config
from core.bugbounty.targets import TARGET_MANAGER
from core.core.bridges.manager import BRIDGE_MANAGER
from core.core.config import Config
from core.core.orchestrator import run_prompt_with_fallback
from core.emmuOEC.manager import ANALYSIS_MANAGER

logger = logging.getLogger(__name__)

_PROMPT_TEMPLATE_PATH = os.path.join(
    Config.BASE_DIR,
    "templates",
    "system_propmts",
    "MOBILE_BUG_BOUNTY_INSTRUCTIONS.md",
)


class MobileAIWorkflowManager:
    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._active: Dict[str, asyncio.Future] = {}
        self._pending: Dict[str, List[Dict[str, str]]] = {}
        self._lock = threading.Lock()

        def _run_loop() -> None:
            asyncio.set_event_loop(self._loop)
            self._loop.run_forever()

        self._thread = threading.Thread(target=_run_loop, daemon=True, name="mobile-ai-workflow-loop")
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
        TARGET_MANAGER.append_log(target_id, f"[mobile-ai-chat] Operator: {clean_text}")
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
        for folder in ("ai", "reports", "notes", "terminal", "lab"):
            path = os.path.join(workspace_root, folder)
            os.makedirs(path, exist_ok=True)
            mapping[folder] = path
        return mapping

    @staticmethod
    def _write_text(path: str, content: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)

    @staticmethod
    def _append_text(path: str, content: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(content)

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

    def _render_prompt(
        self,
        target: Dict[str, Any],
        workspace_root: str,
        config: Dict[str, Any],
        runtime: Dict[str, Any],
        app_context: Dict[str, Any],
    ) -> str:
        with open(_PROMPT_TEMPLATE_PATH, "r", encoding="utf-8") as handle:
            template_text = handle.read()
        env = Environment(undefined=StrictUndefined, autoescape=False, trim_blocks=False, lstrip_blocks=False)
        template = env.from_string(template_text)
        novnc_url = str(runtime.get("novnc_url") or "").strip()
        if not novnc_url and runtime.get("novnc_port"):
            novnc_url = f"host-port:{runtime.get('novnc_port')}{runtime.get('vnc_path') or '/vnc.html'}"
        active_serial = str(runtime.get("adb_serial") or config.get("mobile_ai_device_serial") or "").strip()
        apk_path = str(app_context.get("apk_path") or "").strip()
        source_dir = os.path.join(workspace_root, "source")
        frida_example_path = "notes/frida_runtime_probe.js"
        exploit_example_path = "notes/mobile_exploit_template.py"
        install_example = (
            f'mobile_app_action(target_id="{target.get("id")}", action="install_apk", value="{apk_path}")'
            if apk_path
            else 'mobile_app_action(target_id="<target_id>", action="install_apk", value="<absolute_apk_path>")'
        )
        uninstall_example = (
            f'mobile_app_action(target_id="{target.get("id")}", action="uninstall", value="{target.get("package_name") or ""}")'
        )
        launch_example = (
            f'mobile_app_action(target_id="{target.get("id")}", action="launch", value="{target.get("package_name") or ""}")'
        )
        stop_example = (
            f'mobile_app_action(target_id="{target.get("id")}", action="force_stop", value="{target.get("package_name") or ""}")'
        )
        clear_example = (
            f'mobile_app_action(target_id="{target.get("id")}", action="clear_data", value="{target.get("package_name") or ""}")'
        )
        pm_path_example = (
            f'mobile_adb_command(target_id="{target.get("id")}", command="shell pm path {target.get("package_name") or ""}")'
        )
        frida_ps_example = f'mobile_frida_command(target_id="{target.get("id")}", action="ps")'
        frida_attach_example = (
            f'mobile_frida_command(target_id="{target.get("id")}", action="attach-script", script_path="{frida_example_path}", package_name="{target.get("package_name") or ""}")'
        )
        return template.render(
            target_name=target.get("package_name") or target.get("id"),
            package_name=target.get("package_name") or "",
            target_id=target.get("id"),
            work_dir=workspace_root,
            source_dir=source_dir,
            discord_main_reports_channel=config.get("discord_main_reports_channel", ""),
            discord_logs_channel=config.get("discord_logs_channel", ""),
            operator_notes=config.get("operator_notes", ""),
            novnc_url=novnc_url,
            lab_profile=config.get("mobile_ai_lab_profile", "usb_device"),
            runtime_base=config.get("mobile_ai_runtime_base", "wsl2_linux"),
            device_serial=config.get("mobile_ai_device_serial", ""),
            active_device_serial=active_serial,
            apk_path=apk_path,
            app_installed=bool(app_context.get("installed")),
            device_package_path=str(app_context.get("device_package_path") or ""),
            app_runtime_suggestion=str(app_context.get("suggestion") or ""),
            install_example=install_example,
            uninstall_example=uninstall_example,
            launch_example=launch_example,
            stop_example=stop_example,
            clear_example=clear_example,
            pm_path_example=pm_path_example,
            frida_ps_example=frida_ps_example,
            frida_attach_example=frida_attach_example,
            frida_example_path=frida_example_path,
            exploit_example_path=exploit_example_path,
        )

    @staticmethod
    def _write_default_runtime_templates(workspace_root: str) -> None:
        notes_dir = os.path.join(workspace_root, "notes")
        os.makedirs(notes_dir, exist_ok=True)
        frida_path = os.path.join(notes_dir, "frida_runtime_probe.js")
        exploit_path = os.path.join(notes_dir, "mobile_exploit_template.py")
        if not os.path.exists(frida_path):
            with open(frida_path, "w", encoding="utf-8") as handle:
                handle.write(
                    """Java.perform(function () {\n"""
                    """  console.log("[emmu] Frida runtime probe loaded");\n"""
                    """  var ActivityThread = Java.use("android.app.ActivityThread");\n"""
                    """  console.log("[emmu] currentPackage=" + ActivityThread.currentPackageName());\n"""
                    """});\n"""
                )
        if not os.path.exists(exploit_path):
            with open(exploit_path, "w", encoding="utf-8") as handle:
                handle.write(
                    """#!/usr/bin/env python3\n"""
                    """\"\"\"EMMU mobile exploit verification template.\n"""
                    """Use this file for reproducible exploit/debug logic tied to one finding.\n"""
                    """\"\"\"\n\n"""
                    """def main():\n"""
                    """    print("Fill in runtime exploit verification steps here.")\n\n"""
                    """if __name__ == "__main__":\n"""
                    """    main()\n"""
                )

    def _create_log_callback(self, target_id: str):
        def _callback(chunk: str, is_err: bool = False):
            # Update mobile_ai_runtime with bridge logs
            # We use bridge_logs for readable output and bridge_logs_raw for everything
            runtime = TARGET_MANAGER.get_target(target_id).get("mobile_ai_runtime") or {}
            current_raw = runtime.get("bridge_logs_raw", "")
            current_clean = runtime.get("bridge_logs", "")
            
            new_raw = (current_raw + chunk)[-100000:] # Keep last 100k
            
            # Clean chunk: remove terminal escape codes and some noise
            clean_chunk = chunk
            # Basic ANSI removal
            import re
            clean_chunk = re.sub(r'\x1b\[[0-9;]*[mGJK]', '', clean_chunk)
            
            new_clean = (current_clean + clean_chunk)[-50000:] # Keep last 50k
            
            TARGET_MANAGER.update_mobile_ai_runtime(target_id, {
                "bridge_logs_raw": new_raw,
                "bridge_logs": new_clean
            })
        return _callback

    async def _run_standard(
        self,
        prompt: str,
        *,
        target_id: str,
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
            on_log_chunk=self._create_log_callback(target_id),
        )

    async def _run_single_bridge(
        self,
        prompt: str,
        *,
        target_id: str,
        session_id: str,
        allowed_agent_ids: List[str],
        allowed_bridge_ids: List[str],
        cwd: str,
    ) -> Tuple[bool, str, Optional[str]]:
        if allowed_bridge_ids:
            return await run_prompt_with_fallback(
                prompt,
                prompt,
                allowed_agent_ids=[],
                allowed_bridge_ids=[allowed_bridge_ids[0]],
                session_id=session_id,
                cwd=cwd,
                on_log_chunk=self._create_log_callback(target_id),
            )
        return await self._run_standard(
            prompt,
            target_id=target_id,
            session_id=session_id,
            allowed_agent_ids=allowed_agent_ids,
            allowed_bridge_ids=[],
            cwd=cwd,
        )

    async def _run_collaborative_swarm(
        self,
        prompt: str,
        *,
        target_id: str,
        target_name: str,
        session_id: str,
        allowed_agent_ids: List[str],
        allowed_bridge_ids: List[str],
        cwd: str,
    ) -> Tuple[bool, str, Optional[str]]:
        prompts = {
            "runtime": f"{prompt}\n\nFocus Thread: runtime manipulation, app interaction, and instrumentation for {target_name}.",
            "surface": f"{prompt}\n\nFocus Thread: findings review, source mapping, and exploit path prioritization for {target_name}.",
            "reporting": f"{prompt}\n\nFocus Thread: evidence quality, report structure, and reproducible notes for {target_name}.",
        }
        results = await asyncio.gather(
            *[
                run_prompt_with_fallback(
                    sub_prompt,
                    sub_prompt,
                    allowed_agent_ids=allowed_agent_ids,
                    allowed_bridge_ids=allowed_bridge_ids,
                    session_id=f"{session_id}:{key}",
                    cwd=cwd,
                    on_log_chunk=self._create_log_callback(target_id),
                )
                for key, sub_prompt in prompts.items()
            ],
            return_exceptions=True,
        )
        chunks: List[str] = []
        providers: List[str] = []
        for key, result in zip(prompts.keys(), results):
            if isinstance(result, Exception):
                chunks.append(f"[{key}] Error: {result}")
                continue
            ok, reply, provider = result
            providers.append(provider or "")
            chunks.append(f"[{key}]\n{reply if ok else f'Error: {reply}'}")
        synthesis_prompt = (
            f"{prompt}\n\n"
            "You are synthesizing the outputs of a collaborative mobile bounty run.\n"
            "Merge the thread outputs below into one concrete operator-facing execution report.\n\n"
            + "\n\n".join(chunks)
        )
        ok, reply, provider = await run_prompt_with_fallback(
            synthesis_prompt,
            synthesis_prompt,
            allowed_agent_ids=allowed_agent_ids,
            allowed_bridge_ids=allowed_bridge_ids,
            session_id=f"{session_id}:synthesis",
            cwd=cwd,
            on_log_chunk=self._create_log_callback(target_id),
        )
        provider_label = provider or ", ".join([p for p in providers if p]) or "collaborative_swarm"
        return ok, reply, provider_label

    async def _run_emmuaterasu(
        self,
        prompt: str,
        *,
        target_id: str,
        target_name: str,
        session_id: str,
        allowed_agent_ids: List[str],
        allowed_bridge_ids: List[str],
        cwd: str,
    ) -> Tuple[bool, str, Optional[str]]:
        planning_prompt = (
            f"{prompt}\n\n"
            f"Mode: EMMUATERASU for {target_name}.\n"
            "First produce a concise mobile attack plan covering source review, emulator actions, instrumentation, evidence capture, and reporting."
        )
        ok_plan, plan_reply, plan_provider = await run_prompt_with_fallback(
            planning_prompt,
            planning_prompt,
            allowed_agent_ids=allowed_agent_ids,
            allowed_bridge_ids=allowed_bridge_ids,
            prefer_internal_agents=True,
            session_id=f"{session_id}:plan",
            cwd=cwd,
            on_log_chunk=self._create_log_callback(target_id),
        )
        if not ok_plan:
            return ok_plan, plan_reply, plan_provider

        execution_prompt = (
            f"{prompt}\n\n"
            "Execution Mode: follow this plan while operating entirely inside the provided work_dir.\n\n"
            f"{plan_reply}"
        )
        ok_exec, exec_reply, exec_provider = await run_prompt_with_fallback(
            execution_prompt,
            execution_prompt,
            allowed_agent_ids=allowed_agent_ids,
            allowed_bridge_ids=allowed_bridge_ids,
            session_id=f"{session_id}:exec",
            cwd=cwd,
            on_log_chunk=self._create_log_callback(target_id),
        )
        if not ok_exec:
            return ok_exec, exec_reply, exec_provider

        final_reply = (
            "EMMUATERASU PLAN\n"
            f"{plan_reply}\n\n"
            "EMMUATERASU EXECUTION\n"
            f"{exec_reply}"
        )
        return True, final_reply, exec_provider or plan_provider or "emmuaterasu"

    async def _execute_mode(
        self,
        mode: str,
        prompt: str,
        *,
        target_id: str,
        target_name: str,
        session_id: str,
        allowed_agent_ids: List[str],
        allowed_bridge_ids: List[str],
        cwd: str,
    ) -> Tuple[bool, str, Optional[str]]:
        clean_mode = str(mode or "standard").strip().lower()
        if clean_mode == "single_bridge":
            return await self._run_single_bridge(
                prompt,
                target_id=target_id,
                session_id=session_id,
                allowed_agent_ids=allowed_agent_ids,
                allowed_bridge_ids=allowed_bridge_ids,
                cwd=cwd,
            )
        if clean_mode == "collaborative_swarm":
            return await self._run_collaborative_swarm(
                prompt,
                target_id=target_id,
                target_name=target_name,
                session_id=session_id,
                allowed_agent_ids=allowed_agent_ids,
                allowed_bridge_ids=allowed_bridge_ids,
                cwd=cwd,
            )
        if clean_mode == "emmuaterasu":
            return await self._run_emmuaterasu(
                prompt,
                target_id=target_id,
                target_name=target_name,
                session_id=session_id,
                allowed_agent_ids=allowed_agent_ids,
                allowed_bridge_ids=allowed_bridge_ids,
                cwd=cwd,
            )
        return await self._run_standard(
            prompt,
            target_id=target_id,
            session_id=session_id,
            allowed_agent_ids=allowed_agent_ids,
            allowed_bridge_ids=allowed_bridge_ids,
            cwd=cwd,
        )

    async def _run(self, target_id: str, operator_message: str = "", reason: str = "continue") -> None:
        try:
            target = TARGET_MANAGER.get_target(target_id)
            if not target or target.get("target_type") != "mobile":
                return

            config = normalize_target_config(target.get("config") or {})
            if not config.get("mobile_ai_enabled"):
                return

            workspace_root = target.get("workspace_root") or TARGET_MANAGER.get_workspace_root(target_id)
            dirs = self.ensure_workspace_layout(workspace_root)
            target_name = target.get("package_name") or target.get("id") or target_id
            self._write_default_runtime_templates(workspace_root)

            apk_path = os.path.join(Config.BASE_DIR, "workspace", "uploads", f"{target_id}.apk")
            apk_path = apk_path if os.path.isfile(apk_path) else ""

            runtime = await asyncio.to_thread(MOBILE_LAB_MANAGER.start_lab, target_id)
            app_context = await asyncio.to_thread(
                MOBILE_LAB_MANAGER.describe_target_app,
                target_id,
                str(target.get("package_name") or ""),
                apk_path,
            )
            base_prompt = self._render_prompt(target, workspace_root, config, runtime, app_context)
            allowed_agents, allowed_bridges = self._effective_allowlists(config)
            session_data = normalize_target_ai_session(
                target.get("ai_session") or {},
                target_id=target_id,
                target_type="mobile",
            )
            session_id = str(session_data.get("session_id") or f"target:mobile:{target_id}").strip()
            queued_count = len(self._pending.get(target_id, []))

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
                "lab_runtime": runtime,
                "app_context": app_context,
                "started_at": time.time(),
            }
            self._write_text(os.path.join(dirs["ai"], "run_meta.json"), json.dumps(meta, indent=2))
            self._write_text(os.path.join(dirs["ai"], "prompt.md"), prompt)
            if config.get("operator_notes", "").strip():
                self._write_text(os.path.join(dirs["notes"], "operator_notes.md"), config["operator_notes"].strip() + "\n")

            TARGET_MANAGER.update_target_status(target_id, "AI Processing")
            TARGET_MANAGER.update_target_phase(target_id, "AI Processing", "Mobile AI workflow started", progress=100)
            TARGET_MANAGER.update_mobile_ai_runtime(
                target_id,
                {
                    "current_action": "rendering workflow prompt",
                    "current_tool": "orchestrator",
                    "last_heartbeat": time.time(),
                    "error": "",
                },
            )
            TARGET_MANAGER.append_log(target_id, f"[mobile-ai] Workflow started in {workspace_root}")
            TARGET_MANAGER.flush_logs()
            TARGET_MANAGER.append_mobile_ai_event(
                target_id,
                {
                    "id": f"mobile-ai-workflow-{int(time.time() * 1000)}",
                    "timestamp": time.time(),
                    "title": "Workflow started",
                    "summary": f"Mobile AI workflow running in {workspace_root}",
                    "tooltip": f"Mode: {config.get('workflow_mode', 'standard')}",
                    "severity": "info",
                    "tool": "orchestrator",
                    "current_action": "start-workflow",
                    "artifact_path": "ai/prompt.md",
                },
            )

            ok, reply, provider = await self._execute_mode(
                config.get("workflow_mode", "standard"),
                prompt,
                target_id=target_id,
                target_name=target_name,
                session_id=session_id,
                allowed_agent_ids=allowed_agents,
                allowed_bridge_ids=allowed_bridges,
                cwd=workspace_root,
            )

            transcript = (
                f"# Mobile AI Workflow Turn\n\n"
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

            TARGET_MANAGER.update_mobile_ai_runtime(
                target_id,
                {
                    "current_action": "workflow finished" if ok else "workflow failed",
                    "current_tool": provider or "orchestrator",
                    "last_heartbeat": time.time(),
                    "error": "" if ok else str(reply or "workflow failed")[:280],
                },
            )

            TARGET_MANAGER.append_mobile_ai_event(
                target_id,
                {
                    "id": f"mobile-ai-result-{int(time.time() * 1000)}",
                    "timestamp": time.time(),
                    "title": "Workflow finished" if ok else "Workflow failed",
                    "summary": (reply or "").strip()[:220] or ("Provider completed successfully." if ok else "Workflow failed."),
                    "tooltip": (reply or "")[:1200],
                    "severity": "info" if ok else "error",
                    "tool": provider or "orchestrator",
                    "current_action": "complete-workflow" if ok else "error-workflow",
                    "artifact_path": "reports/ai_summary.md",
                },
            )

            if not ok:
                self._append_text(os.path.join(dirs["ai"], "error.log"), f"{time.strftime('%Y-%m-%d %H:%M:%S')} {reply}\n")
                TARGET_MANAGER.append_log(target_id, f"[mobile-ai] Workflow failed: {reply}")
                TARGET_MANAGER.update_target_phase(target_id, "Error", "Mobile AI workflow failed", progress=100)
                TARGET_MANAGER.update_target_status(target_id, "Error")
                TARGET_MANAGER.flush_logs()
                return

            TARGET_MANAGER.append_log(target_id, f"[mobile-ai] Workflow finished via {provider or 'unknown'}")
            TARGET_MANAGER.update_target_phase(target_id, "Completed", "Mobile AI workflow finished", progress=100)
            TARGET_MANAGER.update_target_status(target_id, "Completed")
            TARGET_MANAGER.flush_logs()
        except asyncio.CancelledError:
            TARGET_MANAGER.append_log(target_id, "[mobile-ai] Workflow cancelled.")
            TARGET_MANAGER.update_ai_session(
                target_id,
                {
                    "status": "idle",
                    "last_completed_at": time.time(),
                    "queued_messages": len(self._pending.get(target_id, [])),
                },
            )
            TARGET_MANAGER.update_mobile_ai_runtime(
                target_id,
                {
                    "current_action": "workflow cancelled",
                    "last_heartbeat": time.time(),
                },
            )
            TARGET_MANAGER.flush_logs()
            raise
        except Exception as exc:
            logger.exception("Mobile AI workflow failed for %s", target_id)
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
                TARGET_MANAGER.append_log(target_id, f"[mobile-ai] Fatal workflow error: {exc}")
                TARGET_MANAGER.update_target_phase(target_id, "Error", "Mobile AI workflow error", progress=100)
                TARGET_MANAGER.update_target_status(target_id, "Error")
                TARGET_MANAGER.update_mobile_ai_runtime(
                    target_id,
                    {
                        "status": "error",
                        "current_action": "fatal workflow error",
                        "error": str(exc)[:280],
                        "last_heartbeat": time.time(),
                    },
                )
                TARGET_MANAGER.append_mobile_ai_event(
                    target_id,
                    {
                        "id": f"mobile-ai-exc-{int(time.time() * 1000)}",
                        "timestamp": time.time(),
                        "title": "Workflow exception",
                        "summary": str(exc)[:220],
                        "tooltip": str(exc),
                        "severity": "error",
                        "tool": "orchestrator",
                        "current_action": "workflow-exception",
                    },
                )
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


MOBILE_AI_WORKFLOW_MANAGER = MobileAIWorkflowManager()
