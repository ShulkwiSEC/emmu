from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import uuid
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.emmuOEC.manager import ANALYSIS_MANAGER
from core.core.config import Config
from core.core.orchestrator import run_prompt_with_fallback
from core.emmuOEC.memory import build_phase_snapshot
from core.emmuOEC.tools import run_semgrep_on_path

logger = logging.getLogger("emmu-analysis-pipeline")


class SpecialistAnalysisFailure(RuntimeError):
    """Raised when the configured specialist stage fails and execution should stop."""


def _safe_rel(path: str, root: str) -> str:
    try:
        return os.path.relpath(path, root).replace("\\", "/")
    except Exception:
        return path.replace("\\", "/")


def _ascii_preview(data: bytes, minimum: int = 4) -> List[str]:
    chunks = re.findall(rb"[ -~]{%d,}" % minimum, data or b"")
    return [chunk.decode("utf-8", errors="ignore")[:140] for chunk in chunks[:12]]


@dataclass
class _LocalMobileScanContext:
    target_id: str
    package_name: str
    workspace: str
    apk_path: Optional[str] = None
    decompiled_path: Optional[str] = None
    enabled_steps: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def is_enabled(self, step_name: str) -> bool:
        if not self.enabled_steps:
            return True
        return step_name in self.enabled_steps

    def wsl_path(self, filepath: str) -> str:
        return filepath


@dataclass
class _LocalMobilePipelineItem:
    data_type: str
    value: str
    source: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class _AnalysisMobileShim:
    def __init__(self, campaign_id: str, findings: List[Dict[str, Any]]):
        self.campaign_id = campaign_id
        self.findings = findings

    def append_log(self, _target_id: str, message: str):
        ANALYSIS_MANAGER.append_log(self.campaign_id, f"[mobile] {message}")

    def add_mobile_finding(self, _target_id: str, category: str, item: Any):
        record = dict(item or {}) if isinstance(item, dict) else {"value": str(item or "")}
        record["category"] = category
        ANALYSIS_MANAGER.add_plugin_data(self.campaign_id, "mobile_findings", record)
        severity = int(record.get("severity") or 0)
        if severity >= 8:
            self.findings.append(
                {
                    "severity": "high",
                    "category": f"mobile:{category}",
                    "title": record.get("value") or category,
                    "description": record.get("description") or "",
                    "evidence": record.get("exploit_hint") or "",
                    "file_ref": record.get("file") or "",
                }
            )


class AnalysisPipeline:
    PHASES = [
        "Intake",
        "Classification",
        "Static Triage",
        "Specialist Analysis",
        "Runtime Analysis",
        "Consolidation",
    ]

    MANIFEST_FILES = {
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "go.mod",
        "cargo.toml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "androidmanifest.xml",
    }

    SECRET_PATTERNS = [
        ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
        ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
        ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
        ("private_key", re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----")),
        ("password_literal", re.compile(r"(?i)\b(?:password|passwd)\b\s*[:=]\s*[\"'][^\"'\n]{4,}[\"']")),
        ("api_key_literal", re.compile(r"(?i)\b(?:api[_-]?key|secret|token)\b\s*[:=]\s*[\"'][^\"'\n]{8,}[\"']")),
    ]
    TRIAGE_SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__"}
    SECRET_PLACEHOLDER_PATTERNS = [
        re.compile(r"\$\{\{\s*secrets\.[^}]+\}\}", re.IGNORECASE),
        re.compile(r"\$\{\{\s*github\.token\s*\}\}", re.IGNORECASE),
        re.compile(r"\bsecrets\.g(?:ithub_)?token\b", re.IGNORECASE),
    ]
    NO_ISSUE_SUMMARY_PATTERNS = [
        re.compile(r"\bno substantiated security issues?\b", re.IGNORECASE),
        re.compile(r"\bfalse positives?\b", re.IGNORECASE),
        re.compile(r"\bno actionable vulnerabilit(?:y|ies)\b", re.IGNORECASE),
        re.compile(r"\bacceptable test credential\b", re.IGNORECASE),
        re.compile(r"\btest(?:suite)? fixtures?\b", re.IGNORECASE),
        re.compile(r"\bnot a hardcoded secret\b", re.IGNORECASE),
    ]

    @staticmethod
    def _compact_error_text(text: str, *, limit: int = 1200) -> str:
        clean = re.sub(r"\s+", " ", str(text or "")).strip()
        if len(clean) <= limit:
            return clean
        return clean[: limit - 3].rstrip() + "..."

    def _append_log_block(self, campaign_id: str, header: str, body: str, *, limit: int = 24000):
        text = str(body or "").strip()
        if not text:
            return
        if len(text) > limit:
            text = text[: limit - 3].rstrip() + "..."
        ANALYSIS_MANAGER.append_log(campaign_id, f"{header}\n{text}")

    @staticmethod
    def _normalize_rel_path(rel_path: str) -> str:
        return str(rel_path or "").replace("\\", "/").lower()

    def _is_ci_workflow_path(self, rel_path: str) -> bool:
        normalized = self._normalize_rel_path(rel_path)
        return normalized.startswith(".github/workflows/") or "/.github/workflows/" in normalized

    def _is_fixture_or_test_path(self, rel_path: str) -> bool:
        normalized = self._normalize_rel_path(rel_path)
        markers = ("/tests/", "/test/", "/testdata/", "/fixtures/", "/examples/", "/samples/")
        return normalized.startswith(("tests/", "test/", "testdata/", "fixtures/", "examples/", "samples/")) or any(
            marker in normalized for marker in markers
        )

    def _should_skip_triage_dir(self, dirname: str) -> bool:
        return str(dirname or "").lower() in self.TRIAGE_SKIP_DIRS

    def _contains_secret_placeholder(self, value: str) -> bool:
        sample = str(value or "")
        return any(pattern.search(sample) for pattern in self.SECRET_PLACEHOLDER_PATTERNS)

    def _is_placeholder_secret_value(self, value: str) -> bool:
        normalized = str(value or "").strip().strip("\"'").lower()
        if self._contains_secret_placeholder(normalized):
            return True
        return normalized in {
            "secret",
            "password",
            "passwd",
            "changeme",
            "example",
            "placeholder",
            "test1234",
        }

    def _should_skip_secret_indicator(self, rel_path: str, kind: str, value: str) -> bool:
        normalized_path = self._normalize_rel_path(rel_path)
        sample = str(value or "")
        if not sample:
            return True
        if normalized_path.startswith(".git/") or "/.git/" in normalized_path:
            return True
        if self._contains_secret_placeholder(sample):
            return True
        if self._is_ci_workflow_path(rel_path) and kind in {"api_key_literal", "password_literal"}:
            return True
        if self._is_fixture_or_test_path(rel_path) and kind == "password_literal" and self._is_placeholder_secret_value(sample):
            return True
        return False

    def _should_flag_sensitive_config(self, rel_path: str, text: str) -> bool:
        if not text:
            return False
        if self._is_ci_workflow_path(rel_path) or self._is_fixture_or_test_path(rel_path):
            return False
        if self._contains_secret_placeholder(text):
            return False
        return bool(
            re.search(
                r"(?im)\b(?:password|passwd|token|secret|api[_-]?key)\b\s*[:=]\s*[\"'](?!\s*\$\{\{)[^\"'\n]{4,}[\"']",
                text,
            )
        )

    def _summary_indicates_no_issue(self, summary: str) -> bool:
        sample = str(summary or "").strip()
        if not sample:
            return False
        return any(pattern.search(sample) for pattern in self.NO_ISSUE_SUMMARY_PATTERNS)

    def _specialist_is_required(self, campaign: Dict[str, Any]) -> bool:
        allowed_agents = campaign.get("allowed_agent_ids")
        allowed_bridges = ((campaign.get("config") or {}).get("allowed_bridge_ids")) or []
        return bool((allowed_agents is not None and len(allowed_agents) > 0) or allowed_bridges)

    def __init__(self):
        self._loop = asyncio.new_event_loop()
        self._active: Dict[str, asyncio.Future] = {}
        self._lock = threading.Lock()
        self._stopped = False

        def run_loop():
            asyncio.set_event_loop(self._loop)
            try:
                self._loop.run_forever()
            finally:
                pending = asyncio.all_tasks(self._loop)
                for task in pending:
                    task.cancel()
                if pending:
                    self._loop.run_until_complete(
                        asyncio.gather(*pending, return_exceptions=True)
                    )
                self._loop.run_until_complete(self._loop.shutdown_asyncgens())
                self._loop.close()

        self._thread = threading.Thread(target=run_loop, daemon=True, name="analysis-pipeline-loop")
        self._thread.start()

    def start_campaign(self, campaign_id: str):
        if self._stopped:
            raise RuntimeError("AnalysisPipeline has been stopped and cannot be reused.")
        with self._lock:
            existing = self._active.get(campaign_id)
            if existing and not existing.done():
                return
            future = asyncio.run_coroutine_threadsafe(self._run(campaign_id), self._loop)
            self._active[campaign_id] = future

    def pause_campaign(self, campaign_id: str):
        with self._lock:
            future = self._active.pop(campaign_id, None)
        if future:
            future.cancel()
        ANALYSIS_MANAGER.update_campaign_status(campaign_id, "Paused")
        ANALYSIS_MANAGER.append_log(campaign_id, "Campaign paused by operator.")
        ANALYSIS_MANAGER.flush_logs()

    def resume_campaign(self, campaign_id: str):
        ANALYSIS_MANAGER.append_log(campaign_id, "Campaign resume requested.")
        self.start_campaign(campaign_id)

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        with self._lock:
            futures = list(self._active.values())
            self._active.clear()
        for future in futures:
            future.cancel()
        try:
            self._loop.call_soon_threadsafe(self._loop.stop)
        except RuntimeError:
            return
        if getattr(self, "_thread", None):
            self._thread.join(timeout=5.0)

    async def _run_prompt(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        allowed_agent_ids: Optional[List[str]] = None,
        allowed_bridge_ids: Optional[List[str]] = None,
    ):
        try:
            return await run_prompt_with_fallback(
                system_prompt,
                user_prompt,
                allowed_agent_ids=allowed_agent_ids,
                allowed_bridge_ids=allowed_bridge_ids,
            )
        except TypeError as exc:
            if "allowed_bridge_ids" not in str(exc):
                raise
            return await run_prompt_with_fallback(
                system_prompt,
                user_prompt,
                allowed_agent_ids=allowed_agent_ids,
            )

    def _phase_task_key(self, phase: str) -> str:
        return f"phase:{phase.lower().replace(' ', '_')}"

    def _sync_phase_tasks(self, campaign_id: str, active_phase: str, details: str = ""):
        active_phase = str(active_phase or "")
        for index, phase in enumerate(self.PHASES, start=1):
            if phase == active_phase:
                status = "in_progress"
            elif self.PHASES.index(phase) < self.PHASES.index(active_phase) if active_phase in self.PHASES else False:
                status = "completed"
            else:
                status = "pending"
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key=self._phase_task_key(phase),
                title=phase,
                status=status,
                owner="emmuOEC",
                task_type="workflow",
                details=details if phase == active_phase else f"{phase} workflow stage",
                priority=index * 10,
                metadata={"phase": phase},
            )

    def _seed_campaign_context(self, campaign_id: str, campaign: Dict[str, Any]):
        config = dict(campaign.get("config") or {})
        repo_url = str(config.get("repo_url") or "").strip()
        if repo_url:
            ANALYSIS_MANAGER.remember_fact(
                campaign_id,
                "Repository target",
                repo_url,
                importance=0.95,
                tags=["repo", "intake"],
                metadata={"repo_url": repo_url},
            )
        notes = str(config.get("operator_notes") or "").strip()
        if notes:
            ANALYSIS_MANAGER.remember_fact(
                campaign_id,
                "Operator notes",
                notes,
                importance=0.9,
                tags=["operator", "notes"],
            )
        instructions = str(config.get("operator_instructions") or "").strip()
        if instructions:
            ANALYSIS_MANAGER.remember_fact(
                campaign_id,
                "Operator instructions",
                instructions,
                importance=0.98,
                tags=["operator", "instructions"],
            )
        for artifact in campaign.get("artifacts") or []:
            ref = artifact.get("source_ref") or artifact.get("local_path") or artifact.get("id")
            ANALYSIS_MANAGER.remember_fact(
                campaign_id,
                f"Artifact intake: {artifact.get('artifact_kind') or 'artifact'}",
                str(ref),
                artifact_id=artifact.get("id"),
                importance=0.88,
                tags=["artifact", str(artifact.get("artifact_kind") or "file")],
                metadata={
                    "source_type": artifact.get("source_type"),
                    "detected_type": artifact.get("detected_type"),
                },
            )

    @staticmethod
    def _parse_loop_limit(raw_value: Any, *, default: int = 10) -> int:
        if raw_value in (None, ""):
            return default
        try:
            value = int(raw_value)
        except (TypeError, ValueError):
            return default
        if value < 0:
            return default
        return min(value, 1000)

    def _get_loop_limit(self, campaign: Dict[str, Any]) -> int:
        return self._parse_loop_limit((campaign.get("config") or {}).get("workflow_loop_max"), default=10)

    @staticmethod
    def _loop_label(loop_index: int, loop_limit: int) -> str:
        suffix = "infinite" if loop_limit == 0 else str(loop_limit)
        return f"Loop {loop_index}/{suffix}"

    @staticmethod
    def _normalize_todo_status(value: str) -> str:
        allowed = {"pending", "in_progress", "completed", "blocked", "closed", "error"}
        clean = str(value or "pending").strip().lower()
        return clean if clean in allowed else "pending"

    def _parse_todo_lines(self, text: str) -> List[Dict[str, Any]]:
        todos: List[Dict[str, Any]] = []
        for raw_line in (text or "").splitlines():
            line = raw_line.strip()
            if not line.startswith("[TODO]"):
                continue
            body = line.replace("[TODO]", "", 1).strip()
            parts = [part.strip() for part in body.split("|", 3)]
            if len(parts) < 4:
                continue
            try:
                priority = int(parts[1])
            except (TypeError, ValueError):
                priority = 50
            todos.append(
                {
                    "status": self._normalize_todo_status(parts[0]),
                    "priority": max(1, min(priority, 100)),
                    "title": parts[2] or f"Todo {len(todos) + 1}",
                    "details": parts[3],
                }
            )
        return todos[:12]

    def _default_todos(
        self,
        campaign: Dict[str, Any],
        triage: Dict[str, Any],
        *,
        loop_index: int,
    ) -> List[Dict[str, Any]]:
        artifact_count = len(campaign.get("artifacts") or [])
        manifest_count = len(triage.get("manifests") or [])
        dependency_count = len(triage.get("dependencies") or [])
        secret_count = len(triage.get("secrets") or [])
        todos: List[Dict[str, Any]] = [
            {
                "status": "in_progress" if loop_index == 1 else "pending",
                "priority": 15,
                "title": "Review intake and execution surfaces",
                "details": f"Map {artifact_count} artifact(s), entrypoints, services, and runtime-relevant files before deeper review.",
            },
            {
                "status": "pending",
                "priority": 25,
                "title": "Inspect manifests and dependencies",
                "details": f"Review {manifest_count} manifest(s) and {dependency_count} dependency record(s) for risky packages and attack surfaces.",
            },
            {
                "status": "pending",
                "priority": 35,
                "title": "Perform focused source review",
                "details": "Trace user-controlled flows, auth boundaries, privileged operations, and risky sinks in the most relevant files.",
            },
            {
                "status": "pending" if secret_count else "completed",
                "priority": 45,
                "title": "Evaluate secrets and exposed material",
                "details": (
                    f"Validate {secret_count} secret indicator(s) and decide whether they are actionable findings."
                    if secret_count
                    else "No secret indicators found during initial triage; keep watching for embedded credentials or tokens."
                ),
            },
            {
                "status": "pending",
                "priority": 55,
                "title": "Validate and deduplicate findings",
                "details": "Keep only evidence-backed findings, update memory, and prepare the next investigation loop.",
            },
        ]
        return todos[:8]

    async def _generate_todos(
        self,
        campaign_id: str,
        campaign: Dict[str, Any],
        triage: Dict[str, Any],
        *,
        loop_index: int,
        loop_limit: int,
        current_findings: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        loop_label = self._loop_label(loop_index, loop_limit)
        context = ANALYSIS_MANAGER.get_workspace_context(campaign_id)
        memory_context = ANALYSIS_MANAGER.get_memory_context(campaign_id, phase="Specialist Analysis", limit=10)
        triage_summary = json.dumps(
            {
                "manifests": len(triage.get("manifests") or []),
                "dependencies": len(triage.get("dependencies") or []),
                "secrets": len(triage.get("secrets") or []),
                "services": len(triage.get("services") or []),
                "imports": len(triage.get("imports") or []),
                "binary_iocs": len(triage.get("binary_iocs") or []),
                "findings": len(current_findings or []),
            },
            indent=2,
        )
        prompt = (
            "You are planning the next actionable work items for an internal white-box analysis campaign.\n"
            "Return between 3 and 8 concise todo lines in this exact format:\n"
            "[TODO] status|priority|title|details\n"
            "Allowed statuses: pending, in_progress, completed, blocked.\n"
            "Use low priority numbers for the most urgent work.\n"
            "Do not keep re-issuing todos for indicators already dismissed as false positives, placeholders, or test fixtures unless new evidence changes reachability.\n"
            "Do not return prose outside the [TODO] lines.\n\n"
            f"[LOOP]\n{loop_label}\n\n"
            f"{context}\n"
            f"{memory_context}\n"
            f"[TRIAGE_COUNTS]\n{triage_summary}\n"
        )
        allowed_agents = (
            list(campaign.get("allowed_agent_ids"))
            if campaign.get("allowed_agent_ids") is not None
            else ANALYSIS_MANAGER.get_allowed_agent_ids(campaign_id)
        )
        allowed_bridges = list(((campaign.get("config") or {}).get("allowed_bridge_ids")) or [])
        ok, todo_text, provider = await self._run_prompt(
            prompt,
            prompt,
            allowed_agent_ids=allowed_agents,
            allowed_bridge_ids=allowed_bridges,
        )
        if ok and todo_text:
            self._append_log_block(
                campaign_id,
                f"[todo/{provider or 'planner'}] Response:",
                todo_text,
                limit=12000,
            )
        elif todo_text:
            self._append_log_block(
                campaign_id,
                f"[todo/{provider or 'planner'}] Error:",
                todo_text,
                limit=6000,
            )
        parsed = self._parse_todo_lines(todo_text)
        if parsed:
            ANALYSIS_MANAGER.remember_fact(
                campaign_id,
                f"Workflow todos {loop_label}",
                "\n".join(
                    f"- [{item['status']}] {item['title']}: {item['details']}"
                    for item in parsed[:8]
                ),
                importance=0.72,
                tags=["todo", "plan", f"loop-{loop_index}"],
                dedupe=False,
            )
            return parsed
        fallback = self._default_todos(campaign, triage, loop_index=loop_index)
        ANALYSIS_MANAGER.append_log(
            campaign_id,
            f"[todo] using deterministic fallback plan for {loop_label}",
        )
        return fallback

    def _sync_todo_tasks(self, campaign_id: str, todos: List[Dict[str, Any]], *, loop_index: int) -> None:
        keep_keys: List[str] = []
        for index, todo in enumerate(todos[:12], start=1):
            task_key = f"todo:{index:02d}"
            keep_keys.append(task_key)
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key=task_key,
                title=str(todo.get("title") or f"Todo {index}"),
                status=self._normalize_todo_status(str(todo.get("status") or "pending")),
                owner="planner",
                task_type="todo",
                details=str(todo.get("details") or ""),
                priority=int(todo.get("priority") or (index * 10)),
                metadata={"loop_index": loop_index, "slot": index},
            )
        ANALYSIS_MANAGER.close_agent_tasks(
            campaign_id,
            task_type="todo",
            key_prefix="todo:",
            keep_keys=keep_keys,
            status="closed",
            owner="planner",
        )

    async def _run_investigation_loops(
        self,
        campaign_id: str,
        campaign: Dict[str, Any],
        triage: Dict[str, Any],
        findings: List[Dict[str, Any]],
    ) -> str:
        latest_summary = ""
        loop_limit = self._get_loop_limit(campaign)
        loop_index = 0
        no_issue_streak = 0
        while loop_limit == 0 or loop_index < loop_limit:
            loop_index += 1
            current_campaign = ANALYSIS_MANAGER.get_campaign(campaign_id) or campaign
            loop_label = self._loop_label(loop_index, loop_limit)
            progress = 70 if loop_limit == 0 else min(84, 56 + int((loop_index / max(loop_limit, 1)) * 14))
            ANALYSIS_MANAGER.update_campaign_phase(
                campaign_id,
                "Specialist Analysis",
                f"{loop_label} - receive",
                progress,
            )
            ANALYSIS_MANAGER.append_log(campaign_id, f"[loop] starting {loop_label}")
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key=f"loop:{loop_index:03d}",
                title=loop_label,
                status="in_progress",
                owner="emmuOEC",
                task_type="loop",
                details="Receiving context, generating todos, and preparing targeted review.",
                priority=60 + loop_index,
                metadata={"loop_index": loop_index, "loop_limit": loop_limit},
            )

            ANALYSIS_MANAGER.update_campaign_phase(
                campaign_id,
                "Specialist Analysis",
                f"{loop_label} - investigate",
                progress,
            )
            todos = await self._generate_todos(
                campaign_id,
                current_campaign,
                triage,
                loop_index=loop_index,
                loop_limit=loop_limit,
                current_findings=findings,
            )
            self._sync_todo_tasks(campaign_id, todos, loop_index=loop_index)
            ANALYSIS_MANAGER.update_campaign_phase(
                campaign_id,
                "Specialist Analysis",
                f"{loop_label} - source code review",
                progress,
            )

            specialist_ok, ai_summary, ai_findings, specialist_detail = await self._run_specialist_review(
                campaign_id,
                current_campaign,
                triage,
                loop_index=loop_index,
                loop_limit=loop_limit,
                loop_todos=todos,
            )
            if not specialist_ok and self._specialist_is_required(current_campaign):
                raise SpecialistAnalysisFailure(
                    specialist_detail or f"{loop_label} failed before producing a usable specialist response."
                )
            if not specialist_ok:
                ANALYSIS_MANAGER.upsert_agent_task(
                    campaign_id,
                    task_key=f"loop:{loop_index:03d}",
                    title=loop_label,
                    status="blocked",
                    owner="emmuOEC",
                    task_type="loop",
                    details=specialist_detail or "No usable specialist response returned; stopping loop sequence.",
                    priority=60 + loop_index,
                    metadata={"loop_index": loop_index, "loop_limit": loop_limit},
                )
                ANALYSIS_MANAGER.append_log(
                    campaign_id,
                    f"[loop] stopping after {loop_label} because no usable specialist response was produced.",
                )
                break

            ANALYSIS_MANAGER.update_campaign_phase(
                campaign_id,
                "Specialist Analysis",
                f"{loop_label} - memorize / evaluations",
                progress,
            )
            before_count = len(self._dedupe_findings(findings))
            findings.extend(ai_findings)
            deduped = self._dedupe_findings(findings)
            findings[:] = deduped
            after_count = len(deduped)
            new_findings = max(0, after_count - before_count)
            ANALYSIS_MANAGER.update_campaign_phase(
                campaign_id,
                "Specialist Analysis",
                f"{loop_label} - save new findings",
                progress,
            )
            ANALYSIS_MANAGER.replace_campaign_findings(campaign_id, deduped)
            if ai_summary:
                latest_summary = ai_summary
                ANALYSIS_MANAGER.set_summary(campaign_id, ai_summary)
            self._remember_review(campaign_id, ai_summary, ai_findings)
            ANALYSIS_MANAGER.remember_fact(
                campaign_id,
                f"{loop_label} evaluation",
                f"new_findings={new_findings}, total_findings={after_count}, todos={len(todos)}",
                importance=0.78,
                tags=["loop", "evaluation", f"loop-{loop_index}"],
                dedupe=False,
            )
            ANALYSIS_MANAGER.update_campaign_phase(
                campaign_id,
                "Specialist Analysis",
                f"{loop_label} - memorize",
                progress,
            )
            ANALYSIS_MANAGER.create_memory_snapshot(
                campaign_id,
                phase=f"Loop {loop_index}",
                summary=build_phase_snapshot(
                    phase=f"Loop {loop_index}",
                    memory_items=ANALYSIS_MANAGER.list_memory_items(campaign_id, limit=18),
                    findings=deduped,
                    messages=(ANALYSIS_MANAGER.get_campaign(campaign_id) or {}).get("messages") or [],
                ),
                metadata={
                    "loop_index": loop_index,
                    "loop_limit": loop_limit,
                    "new_findings": new_findings,
                    "todo_count": len(todos),
                },
            )
            ANALYSIS_MANAGER.update_campaign_phase(
                campaign_id,
                "Specialist Analysis",
                f"{loop_label} - next loop",
                progress,
            )
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key=f"loop:{loop_index:03d}",
                title=loop_label,
                status="completed",
                owner="emmuOEC",
                task_type="loop",
                details=f"Loop completed with {new_findings} new finding(s); total findings={after_count}.",
                priority=60 + loop_index,
                metadata={
                    "loop_index": loop_index,
                    "loop_limit": loop_limit,
                    "new_findings": new_findings,
                    "todo_count": len(todos),
                },
            )
            ANALYSIS_MANAGER.append_log(
                campaign_id,
                f"[loop] completed {loop_label} new_findings={new_findings} total_findings={after_count} todos={len(todos)}",
            )
            if new_findings == 0 and not ai_findings and self._summary_indicates_no_issue(ai_summary):
                no_issue_streak += 1
            else:
                no_issue_streak = 0
            if no_issue_streak >= 2:
                ANALYSIS_MANAGER.append_log(
                    campaign_id,
                    f"[loop] early stop after {no_issue_streak} consecutive no-issue review passes; stopping repetitive specialist analysis.",
                )
                break
            if loop_limit == 0:
                await asyncio.sleep(0)
        return latest_summary

    async def _run(self, campaign_id: str):
        findings: List[Dict[str, Any]] = []
        try:
            campaign = ANALYSIS_MANAGER.get_campaign(campaign_id)
            if not campaign:
                return
            ANALYSIS_MANAGER.update_campaign_status(campaign_id, "Running")
            ANALYSIS_MANAGER.append_log(campaign_id, f"Starting emmuOEC campaign: {campaign['name']}")
            ANALYSIS_MANAGER.append_log(
                campaign_id,
                "[config] workflow_mode={mode} loop_max={loop_max} allowed_agents={agents} allowed_bridges={bridges}".format(
                    mode=str((campaign.get("config") or {}).get("workflow_mode") or "standard"),
                    loop_max=self._get_loop_limit(campaign),
                    agents=",".join(campaign.get("allowed_agent_ids") or []) or "[none]",
                    bridges=",".join(((campaign.get("config") or {}).get("allowed_bridge_ids")) or []) or "[none]",
                ),
            )
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key="campaign:lifecycle",
                title="Campaign lifecycle",
                status="in_progress",
                owner="emmuOEC",
                task_type="workflow",
                details="Campaign execution started.",
                priority=5,
            )
            self._seed_campaign_context(campaign_id, campaign)
            self._sync_phase_tasks(campaign_id, "Intake", "Localizing artifacts and bootstrapping campaign memory")
            ANALYSIS_MANAGER.create_memory_snapshot(
                campaign_id,
                phase="Intake",
                summary=build_phase_snapshot(
                    phase="Intake",
                    memory_items=ANALYSIS_MANAGER.list_memory_items(campaign_id, limit=10),
                    messages=campaign.get("messages") or [],
                ),
                metadata={"artifacts": len(campaign.get("artifacts") or [])},
            )
            await ANALYSIS_MANAGER.send_discord_campaign_message(
                campaign_id,
                f"emmuOEC campaign started: {campaign['name']}\nPhase: Intake",
            )
            workspace = ANALYSIS_MANAGER.ensure_campaign_workspace(campaign_id)
            ANALYSIS_MANAGER.append_log(campaign_id, f"[workspace] root={workspace['root']}")

            ANALYSIS_MANAGER.update_campaign_phase(campaign_id, "Intake", "Localizing artifacts", 5)
            artifacts = campaign.get("artifacts") or []
            if not artifacts:
                ANALYSIS_MANAGER.append_log(campaign_id, "No artifacts attached. Campaign will remain idle.")
                ANALYSIS_MANAGER.update_campaign_status(campaign_id, "Idle")
                return

            ANALYSIS_MANAGER.update_campaign_phase(campaign_id, "Classification", "Classifying and preparing artifacts", 20)
            self._sync_phase_tasks(campaign_id, "Classification", "Classifying inputs and preparing extraction/runtime roots")
            roots = await self._prepare_artifacts(campaign_id, artifacts, findings, workspace)
            ANALYSIS_MANAGER.append_log(campaign_id, f"[classification] prepared_roots={len(roots)}")
            ANALYSIS_MANAGER.create_memory_snapshot(
                campaign_id,
                phase="Classification",
                summary=build_phase_snapshot(
                    phase="Classification",
                    memory_items=ANALYSIS_MANAGER.list_memory_items(campaign_id, limit=12),
                    findings=findings,
                ),
                metadata={"prepared_roots": len(roots)},
            )

            ANALYSIS_MANAGER.update_campaign_phase(campaign_id, "Static Triage", "Collecting manifests, imports, secrets, and file intel", 45)
            self._sync_phase_tasks(campaign_id, "Static Triage", "Collecting source, dependency, secret, and binary evidence")
            triage = await self._run_static_triage(campaign_id, roots, artifacts, findings, workspace)
            self._remember_triage(campaign_id, triage, findings)

            apk_artifacts = [artifact for artifact in artifacts if artifact.get("artifact_kind") == "apk"]
            for artifact in apk_artifacts:
                await self._delegate_apk_analysis(campaign_id, artifact, workspace, findings)

            ANALYSIS_MANAGER.update_campaign_phase(campaign_id, "Specialist Analysis", "Running reviewer-gated analysis", 70)
            self._sync_phase_tasks(campaign_id, "Specialist Analysis", "Running analyst and reviewer passes over persistent evidence")
            ai_summary = await self._run_investigation_loops(campaign_id, campaign, triage, findings)

            ANALYSIS_MANAGER.update_campaign_phase(campaign_id, "Runtime Analysis", "Executing docker-backed runtime checks", 85)
            self._sync_phase_tasks(campaign_id, "Runtime Analysis", "Validating repository-style inputs inside docker sandbox")
            runtime_events = await self._run_runtime_analysis(campaign_id, campaign, triage, artifacts, workspace)
            ANALYSIS_MANAGER.replace_data_bucket(campaign_id, "runtime_events", runtime_events)
            for item in runtime_events:
                ANALYSIS_MANAGER.append_log(campaign_id, f"[runtime] {item['status'].upper()}: {item['reason']}")
            self._remember_runtime(campaign_id, runtime_events)

            ANALYSIS_MANAGER.update_campaign_phase(campaign_id, "Consolidation", "Writing summary and findings workspace", 95)
            self._sync_phase_tasks(campaign_id, "Consolidation", "Deduplicating findings, writing reports, and finalizing memory")
            deduped = self._dedupe_findings(findings)
            ANALYSIS_MANAGER.replace_campaign_findings(campaign_id, deduped)
            summary = self._build_summary(campaign, triage, deduped, ai_summary)
            ANALYSIS_MANAGER.set_summary(campaign_id, summary)
            await self._write_reports(campaign_id, workspace, summary, triage, deduped, runtime_events)
            self._remember_consolidation(campaign_id, summary, triage, deduped, runtime_events)
            ANALYSIS_MANAGER.update_campaign_phase(campaign_id, "Completed", "Done", 100)
            for phase in self.PHASES:
                ANALYSIS_MANAGER.upsert_agent_task(
                    campaign_id,
                    task_key=self._phase_task_key(phase),
                    title=phase,
                    status="completed",
                    owner="emmuOEC",
                    task_type="workflow",
                    details=f"{phase} completed",
                    priority=(self.PHASES.index(phase) + 1) * 10,
                    metadata={"phase": phase},
                )
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key="campaign:lifecycle",
                title="Campaign lifecycle",
                status="completed",
                owner="emmuOEC",
                task_type="workflow",
                details=(
                    f"Campaign completed with {len(deduped)} consolidated finding(s) "
                    f"after {self._get_loop_limit(campaign) or 'infinite'} specialist loop pass(es)."
                ),
                priority=5,
            )
            ANALYSIS_MANAGER.update_campaign_status(campaign_id, "Completed")
            ANALYSIS_MANAGER.append_log(campaign_id, f"emmuOEC campaign completed with {len(deduped)} consolidated finding(s).")
            await ANALYSIS_MANAGER.send_discord_campaign_message(
                campaign_id,
                f"emmuOEC campaign completed: {campaign['name']}\nFindings: {len(deduped)}\nSummary: {summary[:1200]}",
            )
            ANALYSIS_MANAGER.flush_logs()
        except asyncio.CancelledError:
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key="campaign:lifecycle",
                title="Campaign lifecycle",
                status="cancelled",
                owner="emmuOEC",
                task_type="workflow",
                details="Campaign cancelled by operator.",
                priority=5,
            )
            ANALYSIS_MANAGER.append_log(campaign_id, "emmuOEC campaign cancelled.")
            ANALYSIS_MANAGER.flush_logs()
            raise
        except Exception as exc:
            logger.exception("emmuOEC campaign failed: %s", exc)
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key="campaign:lifecycle",
                title="Campaign lifecycle",
                status="error",
                owner="emmuOEC",
                task_type="workflow",
                details=f"{type(exc).__name__}: {exc}",
                priority=5,
                metadata={"exception_type": type(exc).__name__},
            )
            ANALYSIS_MANAGER.append_log(campaign_id, f"Pipeline error: {type(exc).__name__}: {exc}")
            ANALYSIS_MANAGER.update_campaign_status(campaign_id, "Error")
            try:
                await ANALYSIS_MANAGER.send_discord_campaign_message(
                    campaign_id,
                    f"emmuOEC campaign error: {campaign_id}\n{type(exc).__name__}: {exc}",
                )
            except Exception:
                pass
            ANALYSIS_MANAGER.flush_logs()
        finally:
            with self._lock:
                self._active.pop(campaign_id, None)

    def _remember_triage(self, campaign_id: str, triage: Dict[str, Any], findings: List[Dict[str, Any]]):
        artifact_memories: Dict[str, Dict[str, Any]] = {}
        summary_item = ANALYSIS_MANAGER.remember_fact(
            campaign_id,
            "Static triage summary",
            (
                f"manifests={len(triage.get('manifests') or [])}, "
                f"dependencies={len(triage.get('dependencies') or [])}, "
                f"secrets={len(triage.get('secrets') or [])}, "
                f"services={len(triage.get('services') or [])}, "
                f"imports={len(triage.get('imports') or [])}, "
                f"binary_iocs={len(triage.get('binary_iocs') or [])}"
            ),
            importance=0.96,
            tags=["triage", "summary"],
            metadata={"extensions": triage.get("extensions") or {}},
        )

        for secret in (triage.get("secrets") or [])[:20]:
            item = ANALYSIS_MANAGER.add_memory_item(
                campaign_id,
                memory_type="secret",
                title=f"Secret indicator in {secret.get('file_ref') or 'file'}",
                content=str(secret.get("preview") or secret.get("value") or ""),
                importance=0.98,
                tags=["triage", "secret", str(secret.get("kind") or "indicator")],
                metadata=secret,
            )
            if summary_item and item:
                ANALYSIS_MANAGER.add_memory_edge(
                    campaign_id,
                    source_item_id=summary_item["id"],
                    target_item_id=item["id"],
                    relation="supports",
                    metadata={"bucket": "secret"},
                )

        for manifest in (triage.get("manifests") or [])[:16]:
            item = ANALYSIS_MANAGER.add_memory_item(
                campaign_id,
                memory_type="manifest",
                title=f"Manifest: {manifest.get('path') or manifest.get('kind') or 'manifest'}",
                content=str(manifest.get("preview") or manifest.get("kind") or ""),
                importance=0.84,
                tags=["triage", "manifest", str(manifest.get("kind") or "manifest")],
                metadata=manifest,
            )
            if item:
                artifact_memories[str(manifest.get("path") or item["id"])] = item

        for service in (triage.get("services") or [])[:20]:
            item = ANALYSIS_MANAGER.add_memory_item(
                campaign_id,
                memory_type="service",
                title=f"Service indicator: {service.get('name') or service.get('path') or 'service'}",
                content=str(service.get("description") or service.get("value") or service.get("path") or ""),
                importance=0.8,
                tags=["triage", "service"],
                metadata=service,
            )
            source = artifact_memories.get(str(service.get("path") or ""))
            if source and item:
                ANALYSIS_MANAGER.add_memory_edge(
                    campaign_id,
                    source_item_id=source["id"],
                    target_item_id=item["id"],
                    relation="defines",
                    metadata={"path": service.get("path") or ""},
                )

        for dep in (triage.get("dependencies") or [])[:24]:
            ANALYSIS_MANAGER.add_memory_item(
                campaign_id,
                memory_type="dependency",
                title=f"Dependency: {dep.get('name') or dep.get('path') or 'dependency'}",
                content=str(dep.get("version") or dep.get("specifier") or dep.get("path") or ""),
                importance=0.64,
                tags=["triage", "dependency"],
                metadata=dep,
            )

        for binary in (triage.get("binary_iocs") or [])[:12]:
            ANALYSIS_MANAGER.add_memory_item(
                campaign_id,
                memory_type="binary_ioc",
                title=f"Binary IOC: {binary.get('path') or 'binary'}",
                content=str(binary.get("description") or ""),
                importance=0.76,
                tags=["triage", "binary"],
                metadata=binary,
            )

        snapshot = build_phase_snapshot(
            phase="Static Triage",
            triage=triage,
            memory_items=ANALYSIS_MANAGER.list_memory_items(campaign_id, limit=20),
            findings=findings,
        )
        ANALYSIS_MANAGER.create_memory_snapshot(
            campaign_id,
            phase="Static Triage",
            summary=snapshot,
            metadata={"findings": len(findings), "secrets": len(triage.get("secrets") or [])},
        )

    def _remember_review(
        self,
        campaign_id: str,
        ai_summary: str,
        ai_findings: List[Dict[str, Any]],
    ):
        if ai_summary:
            ANALYSIS_MANAGER.remember_fact(
                campaign_id,
                "Reviewer summary",
                ai_summary,
                importance=0.92,
                tags=["review", "summary"],
            )
        for finding in ai_findings[:20]:
            ANALYSIS_MANAGER.add_memory_item(
                campaign_id,
                memory_type="review_finding",
                title=str(finding.get("title") or "Reviewed finding"),
                content=str(finding.get("description") or finding.get("evidence") or ""),
                importance=0.95 if str(finding.get("severity") or "").lower() in {"high", "critical"} else 0.8,
                tags=["review", str(finding.get("severity") or "info"), str(finding.get("category") or "issue")],
                metadata=finding,
            )
        if ai_summary or ai_findings:
            ANALYSIS_MANAGER.create_memory_snapshot(
                campaign_id,
                phase="Specialist Analysis",
                summary=build_phase_snapshot(
                    phase="Specialist Analysis",
                    memory_items=ANALYSIS_MANAGER.list_memory_items(campaign_id, limit=18),
                    findings=ai_findings,
                ),
                metadata={"review_findings": len(ai_findings)},
            )

    def _remember_runtime(self, campaign_id: str, runtime_events: List[Dict[str, Any]]):
        for event in runtime_events[:20]:
            ANALYSIS_MANAGER.add_memory_item(
                campaign_id,
                memory_type="runtime_decision",
                title=f"Runtime {event.get('status')}: {event.get('artifact_kind') or 'artifact'}",
                content=str(event.get("reason") or ""),
                artifact_id=event.get("artifact_id"),
                importance=0.72,
                tags=["runtime", str(event.get("status") or "unknown")],
                metadata=event,
            )
        if runtime_events:
            ANALYSIS_MANAGER.create_memory_snapshot(
                campaign_id,
                phase="Runtime Analysis",
                summary=build_phase_snapshot(
                    phase="Runtime Analysis",
                    memory_items=ANALYSIS_MANAGER.list_memory_items(campaign_id, limit=18),
                ),
                metadata={"runtime_events": len(runtime_events)},
            )

    def _remember_consolidation(
        self,
        campaign_id: str,
        summary: str,
        triage: Dict[str, Any],
        findings: List[Dict[str, Any]],
        runtime_events: List[Dict[str, Any]],
    ):
        ANALYSIS_MANAGER.remember_fact(
            campaign_id,
            "Campaign conclusion",
            summary,
            importance=1.0,
            tags=["final", "summary"],
        )
        ANALYSIS_MANAGER.create_memory_snapshot(
            campaign_id,
            phase="Consolidation",
            summary=build_phase_snapshot(
                phase="Consolidation",
                triage=triage,
                memory_items=ANALYSIS_MANAGER.list_memory_items(campaign_id, limit=20),
                findings=findings,
            ),
            metadata={
                "consolidated_findings": len(findings),
                "runtime_events": len(runtime_events),
            },
        )

    async def _prepare_artifacts(
        self,
        campaign_id: str,
        artifacts: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
        workspace: Dict[str, str],
    ) -> List[Dict[str, Any]]:
        roots: List[Dict[str, Any]] = []
        for artifact in artifacts:
            artifact_id = artifact["id"]
            kind = artifact.get("artifact_kind") or "file"
            local_path = artifact.get("local_path") or ""
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key=f"artifact:{artifact_id}",
                title=f"Artifact {artifact.get('source_ref') or os.path.basename(local_path) or artifact_id}",
                status="in_progress",
                owner="classifier",
                task_type="artifact",
                artifact_id=artifact_id,
                details=f"Preparing {kind} artifact for triage.",
                priority=30,
                metadata={"artifact_kind": kind, "source_type": artifact.get("source_type")},
            )
            ANALYSIS_MANAGER.append_log(
                campaign_id,
                f"[artifact] id={artifact_id} kind={kind} source={artifact.get('source_ref') or local_path}",
            )
            if kind == "repo":
                repo_url = artifact.get("source_ref") or ""
                if not repo_url:
                    continue
                if not os.path.isdir(local_path) or not os.listdir(local_path):
                    ANALYSIS_MANAGER.append_log(campaign_id, f"[repo] cloning {repo_url} -> {local_path}")
                    ok, message = await self._clone_repo(repo_url, local_path)
                    if not ok:
                        ANALYSIS_MANAGER.update_artifact(artifact_id, status="Error", detected_type="repo-clone-error")
                        findings.append(
                            {
                                "severity": "medium",
                                "category": "repo",
                                "title": "Repository import failed",
                                "description": message,
                                "evidence": repo_url,
                                "file_ref": "",
                            }
                        )
                        ANALYSIS_MANAGER.append_log(campaign_id, f"[repo] clone failed: {message}")
                        ANALYSIS_MANAGER.upsert_agent_task(
                            campaign_id,
                            task_key=f"artifact:{artifact_id}",
                            title=f"Artifact {artifact.get('source_ref') or artifact_id}",
                            status="error",
                            owner="classifier",
                            task_type="artifact",
                            artifact_id=artifact_id,
                            details=message,
                            priority=30,
                        )
                        continue
                    ANALYSIS_MANAGER.append_log(campaign_id, f"[repo] clone output: {message[:500]}")
                ANALYSIS_MANAGER.update_artifact(artifact_id, status="Ready", detected_type="git-repository")
                ANALYSIS_MANAGER.upsert_agent_task(
                    campaign_id,
                    task_key=f"artifact:{artifact_id}",
                    title=f"Artifact {artifact.get('source_ref') or artifact_id}",
                    status="completed",
                    owner="classifier",
                    task_type="artifact",
                    artifact_id=artifact_id,
                    details=f"Repository prepared at {local_path}",
                    priority=30,
                )
                roots.append({"artifact_id": artifact_id, "path": local_path, "type": "repo"})
                ANALYSIS_MANAGER.append_log(campaign_id, f"[repo] ready: {local_path}")
                continue

            if kind == "archive":
                extract_dir = os.path.join(workspace["expanded"], artifact_id)
                if not os.path.isdir(extract_dir) or not os.listdir(extract_dir):
                    ANALYSIS_MANAGER.append_log(campaign_id, f"[archive] expanding {local_path} -> {extract_dir}")
                    unpacked, message = await self._unpack_archive(local_path, extract_dir)
                    if not unpacked:
                        ANALYSIS_MANAGER.update_artifact(artifact_id, status="Error", detected_type="archive-unpack-error")
                        findings.append(
                            {
                                "severity": "low",
                                "category": "archive",
                                "title": "Archive expansion failed",
                                "description": message,
                                "evidence": local_path,
                                "file_ref": os.path.basename(local_path),
                            }
                        )
                        ANALYSIS_MANAGER.upsert_agent_task(
                            campaign_id,
                            task_key=f"artifact:{artifact_id}",
                            title=f"Artifact {artifact.get('source_ref') or artifact_id}",
                            status="error",
                            owner="classifier",
                            task_type="artifact",
                            artifact_id=artifact_id,
                            details=message,
                            priority=30,
                        )
                        continue
                    ANALYSIS_MANAGER.append_log(campaign_id, f"[archive] unpack output: {message[:500]}")
                ANALYSIS_MANAGER.update_artifact(artifact_id, status="Expanded", detected_type="archive")
                ANALYSIS_MANAGER.upsert_agent_task(
                    campaign_id,
                    task_key=f"artifact:{artifact_id}",
                    title=f"Artifact {artifact.get('source_ref') or artifact_id}",
                    status="completed",
                    owner="classifier",
                    task_type="artifact",
                    artifact_id=artifact_id,
                    details=f"Archive expanded to {extract_dir}",
                    priority=30,
                )
                roots.append({"artifact_id": artifact_id, "path": extract_dir, "type": "expanded"})
                ANALYSIS_MANAGER.append_log(campaign_id, f"[archive] expanded to {extract_dir}")
                continue

            if kind == "apk":
                ANALYSIS_MANAGER.update_artifact(artifact_id, status="Ready", detected_type="android-apk")
                ANALYSIS_MANAGER.upsert_agent_task(
                    campaign_id,
                    task_key=f"artifact:{artifact_id}",
                    title=f"Artifact {artifact.get('source_ref') or artifact_id}",
                    status="completed",
                    owner="classifier",
                    task_type="artifact",
                    artifact_id=artifact_id,
                    details="APK queued for decompilation-oriented mobile analysis.",
                    priority=30,
                )
                roots.append({"artifact_id": artifact_id, "path": local_path, "type": "apk"})
                continue

            detected = self._detect_binary_type(local_path) if os.path.isfile(local_path) else ""
            ANALYSIS_MANAGER.update_artifact(
                artifact_id,
                status="Ready",
                detected_type=detected or kind,
            )
            if os.path.isfile(local_path):
                ANALYSIS_MANAGER.upsert_agent_task(
                    campaign_id,
                    task_key=f"artifact:{artifact_id}",
                    title=f"Artifact {artifact.get('source_ref') or artifact_id}",
                    status="completed",
                    owner="classifier",
                    task_type="artifact",
                    artifact_id=artifact_id,
                    details=f"Prepared as {detected or kind}.",
                    priority=30,
                )
                roots.append({"artifact_id": artifact_id, "path": local_path, "type": "file"})
                ANALYSIS_MANAGER.append_log(campaign_id, f"[file] ready: {local_path} detected={detected or kind}")
        return roots

    async def _clone_repo(self, repo_url: str, local_path: str) -> tuple[bool, str]:
        if os.path.isdir(local_path) and os.listdir(local_path):
            return True, "already present"
        os.makedirs(os.path.dirname(local_path), exist_ok=True)
        result = await asyncio.to_thread(
            subprocess.run,
            ["git", "clone", "--depth", "1", repo_url, local_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        text = (result.stdout or b"").decode(errors="ignore").strip()
        if result.returncode == 0:
            return True, text or "cloned"
        return False, text or f"git clone failed with {result.returncode}"

    async def _unpack_archive(self, src: str, dest: str) -> tuple[bool, str]:
        os.makedirs(dest, exist_ok=True)
        try:
            await asyncio.to_thread(shutil.unpack_archive, src, dest)
            return True, "unpacked"
        except Exception as exc:
            return False, str(exc)

    async def _run_static_triage(
        self,
        campaign_id: str,
        roots: List[Dict[str, Any]],
        artifacts: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
        workspace: Dict[str, str],
    ) -> Dict[str, Any]:
        dependencies: List[Dict[str, Any]] = []
        manifests: List[Dict[str, Any]] = []
        secrets: List[Dict[str, Any]] = []
        services: List[Dict[str, Any]] = []
        imports: List[Dict[str, Any]] = []
        sbom: List[Dict[str, Any]] = []
        binary_iocs: List[Dict[str, Any]] = []
        inventory: List[Dict[str, Any]] = []
        ext_counts: Counter[str] = Counter()

        repo_root = workspace["root"]
        for root in roots:
            path = root["path"]
            artifact_id = root["artifact_id"]
            if root["type"] == "file" and os.path.isfile(path):
                self._scan_file(
                    path,
                    repo_root,
                    artifact_id,
                    findings,
                    dependencies,
                    manifests,
                    secrets,
                    services,
                    imports,
                    sbom,
                    binary_iocs,
                    inventory,
                    ext_counts,
                )
                continue

            if root["type"] == "apk":
                inventory.append({"path": _safe_rel(path, repo_root), "artifact_id": artifact_id, "kind": "apk"})
                continue

            # If this root looks like source (repo/expanded), run a source-mapping pass via semgrep (if available)
            if root["type"] in {"repo", "expanded"} and os.path.isdir(path):
                try:
                    ANALYSIS_MANAGER.append_log(campaign_id, f"[source-map] running semgrep on {path}")
                    sem = await asyncio.to_thread(run_semgrep_on_path, path)
                    if sem and sem.get("results"):
                        # store per-campaign plugin data for source map
                        ANALYSIS_MANAGER.add_plugin_data(campaign_id, "source_map", {"artifact_id": artifact_id, "items": sem.get("results")})
                        ANALYSIS_MANAGER.append_log(campaign_id, f"[source-map] mapped {len(sem.get('results', []))} items for {artifact_id}")
                except Exception as exc:
                    ANALYSIS_MANAGER.append_log(campaign_id, f"[source-map] semgrep error: {exc}")

            for dirpath, dirnames, filenames in os.walk(path):
                dirnames[:] = [name for name in dirnames if not self._should_skip_triage_dir(name)]
                for filename in filenames[:400]:
                    file_path = os.path.join(dirpath, filename)
                    self._scan_file(
                        file_path,
                        repo_root,
                        artifact_id,
                        findings,
                        dependencies,
                        manifests,
                        secrets,
                        services,
                        imports,
                        sbom,
                        binary_iocs,
                        inventory,
                        ext_counts,
                    )

        ANALYSIS_MANAGER.replace_data_bucket(campaign_id, "dependencies", dependencies[:250])
        ANALYSIS_MANAGER.replace_data_bucket(campaign_id, "manifests", manifests[:120])
        ANALYSIS_MANAGER.replace_data_bucket(campaign_id, "secrets", secrets[:120])
        ANALYSIS_MANAGER.replace_data_bucket(campaign_id, "services", services[:120])
        ANALYSIS_MANAGER.replace_data_bucket(campaign_id, "imports", imports[:200])
        ANALYSIS_MANAGER.replace_data_bucket(campaign_id, "sbom", sbom[:250])
        ANALYSIS_MANAGER.replace_plugin_data(campaign_id, "manifest_hits", manifests[:120])
        ANALYSIS_MANAGER.replace_plugin_data(campaign_id, "secret_hits", secrets[:120])
        ANALYSIS_MANAGER.replace_plugin_data(campaign_id, "binary_iocs", binary_iocs[:120])

        for secret in secrets[:25]:
            findings.append(
                {
                    "severity": "high" if secret.get("kind") != "password_literal" else "medium",
                    "category": "secret",
                    "title": f"Potential secret exposure: {secret.get('kind')}",
                    "description": secret.get("preview") or secret.get("value") or "",
                    "evidence": secret.get("value") or "",
                    "file_ref": secret.get("file_ref") or "",
                }
            )

        for manifest in manifests[:25]:
            if manifest.get("kind") in {"dockerfile", "docker-compose"}:
                findings.append(
                    {
                        "severity": "info",
                        "category": "service",
                        "title": "Service manifest detected",
                        "description": manifest.get("kind") or "",
                        "evidence": manifest.get("preview") or "",
                        "file_ref": manifest.get("path") or "",
                    }
                )

        ANALYSIS_MANAGER.append_log(
            campaign_id,
            "Static triage summary: "
            f"{len(inventory)} files sampled, {len(manifests)} manifests, {len(dependencies)} dependencies, "
            f"{len(secrets)} secret indicators, {len(imports)} imports, {len(binary_iocs)} binary notes.",
        )
        for secret in secrets[:10]:
            ANALYSIS_MANAGER.append_log(
                campaign_id,
                f"[triage.secret] {secret.get('kind')} -> {secret.get('file_ref')}",
            )
        return {
            "inventory": inventory[:300],
            "dependencies": dependencies[:120],
            "manifests": manifests[:80],
            "secrets": secrets[:80],
            "services": services[:80],
            "imports": imports[:80],
            "sbom": sbom[:120],
            "binary_iocs": binary_iocs[:80],
            "extensions": dict(ext_counts.most_common(20)),
            "artifact_kinds": [artifact.get("artifact_kind") for artifact in artifacts],
        }

    def _scan_file(
        self,
        file_path: str,
        repo_root: str,
        artifact_id: str,
        findings: List[Dict[str, Any]],
        dependencies: List[Dict[str, Any]],
        manifests: List[Dict[str, Any]],
        secrets: List[Dict[str, Any]],
        services: List[Dict[str, Any]],
        imports: List[Dict[str, Any]],
        sbom: List[Dict[str, Any]],
        binary_iocs: List[Dict[str, Any]],
        inventory: List[Dict[str, Any]],
        ext_counts: Counter[str],
    ):
        rel_path = _safe_rel(file_path, repo_root)
        ext = os.path.splitext(file_path)[1].lower()
        ext_counts[ext or "[no-ext]"] += 1
        inventory.append({"path": rel_path, "artifact_id": artifact_id, "kind": ext or "file"})
        basename = os.path.basename(file_path).lower()

        try:
            with open(file_path, "rb") as handle:
                blob = handle.read(256 * 1024)
        except OSError:
            return

        binary_type = self._detect_binary_type(file_path, blob)
        if binary_type:
            strings = _ascii_preview(blob)
            entry = {
                "path": rel_path,
                "description": binary_type,
                "strings": strings[:6],
            }
            binary_iocs.append(entry)
            if strings:
                sbom.append({"path": rel_path, "type": binary_type, "preview": strings[0]})
            return

        text = blob.decode("utf-8", errors="ignore")
        preview = text[:400]
        manifest_kind = self._manifest_kind(basename)
        if manifest_kind:
            manifests.append({"path": rel_path, "kind": manifest_kind, "preview": preview[:220]})
            services.extend(self._extract_services(rel_path, text))
            dependencies.extend(self._extract_dependencies(rel_path, basename, text))

        imports.extend(self._extract_imports(rel_path, text))
        secrets.extend(self._extract_secrets(rel_path, text))
        sbom.append({"path": rel_path, "type": self._guess_language(rel_path), "size": len(blob)})

        if basename.endswith((".env", ".ini", ".yaml", ".yml")) and self._should_flag_sensitive_config(rel_path, text):
            findings.append(
                {
                    "severity": "medium",
                    "category": "config",
                    "title": "Sensitive configuration file detected",
                    "description": "Configuration content contains password-like keys.",
                    "evidence": preview[:160],
                    "file_ref": rel_path,
                }
            )

    def _manifest_kind(self, basename: str) -> str:
        normalized = basename.lower()
        matches = any(
            normalized == item or normalized.endswith(f"_{item}")
            for item in self.MANIFEST_FILES
        )
        if not matches:
            return ""
        if normalized.endswith("dockerfile"):
            return "dockerfile"
        if "docker-compose" in normalized:
            return "docker-compose"
        if normalized.endswith("package.json"):
            return "node-package"
        if normalized.endswith("requirements.txt"):
            return "python-requirements"
        if normalized.endswith("pyproject.toml"):
            return "python-project"
        if normalized.endswith("go.mod"):
            return "go-module"
        if normalized.endswith("cargo.toml"):
            return "rust-cargo"
        if normalized.endswith("pom.xml"):
            return "maven"
        if "build.gradle" in normalized:
            return "gradle"
        if normalized.endswith("androidmanifest.xml"):
            return "android-manifest"
        return "manifest"

    def _extract_dependencies(self, rel_path: str, basename: str, text: str) -> List[Dict[str, Any]]:
        deps: List[Dict[str, Any]] = []
        normalized = basename.lower()
        if normalized.endswith("requirements.txt"):
            for line in text.splitlines():
                value = line.strip()
                if value and not value.startswith("#"):
                    deps.append({"source": rel_path, "name": value})
            return deps
        if normalized.endswith("package.json"):
            try:
                payload = json.loads(text)
                for bucket in ("dependencies", "devDependencies"):
                    for name, version in (payload.get(bucket) or {}).items():
                        deps.append({"source": rel_path, "name": name, "version": version, "bucket": bucket})
            except Exception:
                return deps
            return deps
        if normalized.endswith("go.mod"):
            for line in text.splitlines():
                line = line.strip()
                if line.startswith("require "):
                    deps.append({"source": rel_path, "name": line.replace("require ", "", 1)})
            return deps
        if normalized.endswith("cargo.toml"):
            in_block = False
            for line in text.splitlines():
                stripped = line.strip()
                if stripped == "[dependencies]":
                    in_block = True
                    continue
                if in_block and stripped.startswith("["):
                    break
                if in_block and "=" in stripped:
                    deps.append({"source": rel_path, "name": stripped.split("=", 1)[0].strip()})
            return deps
        if normalized.endswith("pyproject.toml"):
            for match in re.findall(r'["\']([A-Za-z0-9_.-]+(?:[<>=!~].*?)?)["\']', text):
                deps.append({"source": rel_path, "name": match})
            return deps[:40]
        return deps

    def _extract_services(self, rel_path: str, text: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        lowered = rel_path.lower()
        if lowered.endswith("dockerfile"):
            exposes = re.findall(r"(?im)^EXPOSE\s+([0-9 /]+)", text)
            for expose in exposes:
                results.append({"source": rel_path, "kind": "docker-expose", "value": expose.strip()})
        if "docker-compose" in lowered:
            for match in re.findall(r"(?im)^\s*([A-Za-z0-9_-]+):\s*$", text):
                results.append({"source": rel_path, "kind": "compose-service", "value": match})
        return results

    def _extract_imports(self, rel_path: str, text: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for match in re.findall(r"(?m)^\s*import\s+([A-Za-z0-9_., ]+)", text):
            head = match.split(",")[0].strip()
            if head:
                results.append({"source": rel_path, "name": head})
        for match in re.findall(r"(?m)^\s*from\s+([A-Za-z0-9_.]+)\s+import\s+", text):
            results.append({"source": rel_path, "name": match})
        for match in re.findall(r"""require\(['"]([^'"]+)['"]\)""", text):
            results.append({"source": rel_path, "name": match})
        return results[:30]

    def _extract_secrets(self, rel_path: str, text: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for kind, pattern in self.SECRET_PATTERNS:
            for match in pattern.findall(text):
                value = match if isinstance(match, str) else "".join(match)
                if not value:
                    continue
                if self._should_skip_secret_indicator(rel_path, kind, value):
                    continue
                results.append(
                    {
                        "file_ref": rel_path,
                        "kind": kind,
                        "value": value[:160],
                        "preview": value[:160],
                    }
                )
                if len(results) >= 12:
                    return results
        return results

    def _guess_language(self, rel_path: str) -> str:
        lower = rel_path.lower()
        if lower.endswith(".py"):
            return "python"
        if lower.endswith((".js", ".jsx")):
            return "javascript"
        if lower.endswith((".ts", ".tsx")):
            return "typescript"
        if lower.endswith(".go"):
            return "go"
        if lower.endswith(".rs"):
            return "rust"
        if lower.endswith(".java"):
            return "java"
        if lower.endswith(".smali"):
            return "smali"
        if lower.endswith(".xml"):
            return "xml"
        if lower.endswith(".json"):
            return "json"
        return "text"

    def _detect_binary_type(self, path: str, blob: Optional[bytes] = None) -> str:
        lower = path.lower()
        if blob is None:
            try:
                with open(path, "rb") as handle:
                    blob = handle.read(16)
            except OSError:
                return ""
        blob = blob or b""
        if blob.startswith(b"MZ") or lower.endswith((".exe", ".dll")):
            return "pe-binary"
        if blob.startswith(b"\x7fELF") or lower.endswith((".elf", ".so")):
            return "elf-binary"
        if lower.endswith(".apk"):
            return "android-apk"
        if lower.endswith(".dylib"):
            return "mach-o"
        sample = blob[:128]
        non_text = sum(1 for item in sample if item < 9 or (13 < item < 32))
        if sample and non_text > len(sample) // 3:
            return "binary"
        return ""

    async def _delegate_apk_analysis(
        self,
        campaign_id: str,
        artifact: Dict[str, Any],
        workspace: Dict[str, str],
        findings: List[Dict[str, Any]],
    ):
        try:
            from core.bugbounty.mobile.steps import analyzer as mobile_analyzer
        except Exception as exc:
            ANALYSIS_MANAGER.append_log(campaign_id, f"[mobile] delegated analysis unavailable: {exc}")
            return

        shim = _AnalysisMobileShim(campaign_id, findings)
        artifact_id = artifact["id"]
        mobile_workspace = os.path.join(workspace["expanded"], f"apk_{artifact_id}")
        os.makedirs(mobile_workspace, exist_ok=True)
        ctx = _LocalMobileScanContext(
            target_id=campaign_id,
            package_name=os.path.basename(artifact.get("source_ref") or artifact.get("local_path") or "apk"),
            workspace=mobile_workspace,
            apk_path=artifact.get("local_path"),
        )

        async def add_item(item: _LocalMobilePipelineItem):
            payload = {
                "category": item.data_type,
                "value": item.value,
                "file": item.file_path,
                "line": item.line_number,
                "description": item.metadata.get("description", ""),
                "severity": item.metadata.get("severity", 0),
                "status": item.metadata.get("status", "Info"),
                "exploit_hint": item.metadata.get("exploit_hint", ""),
            }
            ANALYSIS_MANAGER.add_plugin_data(campaign_id, "mobile_findings", payload)
            if int(payload.get("severity") or 0) >= 8:
                findings.append(
                    {
                        "severity": "high",
                        "category": f"mobile:{item.data_type}",
                        "title": item.value[:180],
                        "description": payload["description"],
                        "evidence": payload["exploit_hint"],
                        "file_ref": payload["file"] or "",
                    }
                )

        try:
            await mobile_analyzer.decompile_apk(ctx, shim)
            if not ctx.decompiled_path or not os.path.isdir(ctx.decompiled_path):
                ANALYSIS_MANAGER.append_log(campaign_id, "[mobile] APK decompilation unavailable; static scan skipped.")
                return
            await mobile_analyzer.run_static_scan(ctx, add_item, shim)
            await mobile_analyzer.logic_emulation(ctx, shim)
            ANALYSIS_MANAGER.update_artifact(artifact_id, entrypoint=_safe_rel(ctx.decompiled_path, workspace["root"]))
        except Exception as exc:
            ANALYSIS_MANAGER.append_log(campaign_id, f"[mobile] delegated analysis error: {exc}")

    @staticmethod
    def _review_file_score(path: str) -> int:
        lowered = str(path or "").lower()
        score = 0
        for token, weight in (
            ("vulnerable", 12),
            ("patched", 8),
            ("exploit", 12),
            ("poc", 10),
            ("cve", 10),
            ("vulnerability", 10),
            ("server", 8),
            ("route", 6),
            ("controller", 6),
            ("api", 5),
            ("auth", 5),
            ("admin", 5),
            ("readme", 7),
            ("note", 6),
        ):
            if token in lowered:
                score += weight
        if lowered.endswith((".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rs", ".php", ".rb")):
            score += 6
        elif lowered.endswith((".md", ".txt", ".yml", ".yaml", ".json")):
            score += 3
        return score

    @staticmethod
    def _should_skip_review_dir(dirname: str) -> bool:
        return dirname in {
            ".git",
            ".hg",
            ".svn",
            "node_modules",
            "dist",
            "build",
            ".next",
            "coverage",
            "__pycache__",
            ".venv",
            "venv",
            "target",
        }

    def _review_roots(self, campaign_id: str, campaign: Dict[str, Any]) -> List[str]:
        workspace = ANALYSIS_MANAGER.ensure_campaign_workspace(campaign_id)
        roots: List[str] = []
        seen = set()
        for artifact in campaign.get("artifacts") or []:
            local_path = str(artifact.get("local_path") or "").strip()
            artifact_kind = str(artifact.get("artifact_kind") or "").strip()
            candidate = ""
            if artifact_kind == "archive":
                expanded = os.path.join(workspace["expanded"], str(artifact.get("id") or ""))
                if os.path.isdir(expanded):
                    candidate = expanded
            elif artifact_kind in {"repo", "expanded"} and os.path.isdir(local_path):
                candidate = local_path
            elif os.path.isfile(local_path):
                candidate = os.path.dirname(local_path)
            if candidate and candidate not in seen and os.path.isdir(candidate):
                seen.add(candidate)
                roots.append(candidate)
        return roots

    def _build_source_map_context(self, campaign: Dict[str, Any], limit: int = 20) -> str:
        plugin_data = dict(campaign.get("plugin_data") or {})
        entries: List[Dict[str, Any]] = []
        for group in plugin_data.get("source_map") or []:
            for item in (group.get("items") or [])[:limit]:
                entries.append(
                    {
                        "path": item.get("path") or "",
                        "check_id": item.get("check_id") or item.get("note") or "",
                        "message": item.get("message") or "",
                        "severity": item.get("severity") or "",
                    }
                )
                if len(entries) >= limit:
                    break
            if len(entries) >= limit:
                break
        if not entries:
            return ""
        return "[SOURCE_MAP]\n" + json.dumps(entries, indent=2) + "\n"

    def _collect_review_snippets(
        self,
        campaign_id: str,
        campaign: Dict[str, Any],
        triage: Dict[str, Any],
        limit: int = 6,
    ) -> str:
        roots = self._review_roots(campaign_id, campaign)
        if not roots:
            return ""

        candidates: List[tuple[int, str, str]] = []
        seen_paths = set()
        relative_hints = []

        for item in triage.get("manifests") or []:
            relative_hints.append((item.get("path") or "", "manifest"))
        for item in triage.get("secrets") or []:
            relative_hints.append((item.get("file_ref") or "", "secret"))
        for item in triage.get("binary_iocs") or []:
            relative_hints.append((item.get("path") or "", "binary_ioc"))
        for group in (campaign.get("plugin_data") or {}).get("source_map") or []:
            for item in group.get("items") or []:
                relative_hints.append((item.get("path") or "", "source_map"))

        def add_candidate(abs_path: str, reason: str):
            normalized = os.path.normpath(abs_path)
            if normalized in seen_paths or not os.path.isfile(normalized):
                return
            score = self._review_file_score(normalized)
            if score <= 0:
                return
            seen_paths.add(normalized)
            candidates.append((score, normalized, reason))

        for root in roots:
            for rel_path, reason in relative_hints:
                if not rel_path:
                    continue
                add_candidate(os.path.join(root, rel_path), reason)

        for root in roots:
            walked = 0
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [name for name in dirnames if not self._should_skip_review_dir(name)]
                for filename in filenames:
                    walked += 1
                    if walked > 240:
                        break
                    add_candidate(os.path.join(dirpath, filename), "discovery")
                if walked > 240:
                    break

        snippets: List[str] = []
        workspace_root = ANALYSIS_MANAGER.ensure_campaign_workspace(campaign_id)["root"]
        for _, abs_path, reason in sorted(candidates, key=lambda row: (-row[0], row[1]))[:limit]:
            try:
                with open(abs_path, "r", encoding="utf-8", errors="ignore") as handle:
                    content = handle.read(2200).strip()
            except Exception:
                continue
            if not content:
                continue
            rel_path = _safe_rel(abs_path, workspace_root)
            snippets.append(
                f"[FILE_SNIPPET reason={reason} path={rel_path}]\n{content[:1800]}\n"
            )
        return "\n".join(snippets) + ("\n" if snippets else "")

    async def _run_specialist_review(
        self,
        campaign_id: str,
        campaign: Dict[str, Any],
        triage: Dict[str, Any],
        *,
        loop_index: int = 1,
        loop_limit: int = 1,
        loop_todos: Optional[List[Dict[str, Any]]] = None,
    ) -> tuple[bool, str, List[Dict[str, Any]], str]:
        current_campaign = ANALYSIS_MANAGER.get_campaign(campaign_id) or campaign
        context = ANALYSIS_MANAGER.get_workspace_context(campaign_id)
        memory_context = ANALYSIS_MANAGER.get_memory_context(campaign_id, phase="Specialist Analysis", limit=16)
        source_map_context = self._build_source_map_context(current_campaign)
        review_snippets = self._collect_review_snippets(campaign_id, current_campaign, triage)
        loop_label = self._loop_label(loop_index, loop_limit)
        todo_lines = "\n".join(
            f"- [{self._normalize_todo_status(item.get('status') or 'pending')}] {item.get('title')}: {item.get('details')}"
            for item in (loop_todos or [])[:10]
        ) or "- No explicit todos recorded."
        triage_json = json.dumps(
            {
                "manifests": triage.get("manifests", [])[:20],
                "dependencies": triage.get("dependencies", [])[:20],
                "secrets": triage.get("secrets", [])[:20],
                "services": triage.get("services", [])[:20],
                "imports": triage.get("imports", [])[:20],
                "binary_iocs": triage.get("binary_iocs", [])[:10],
                "extensions": triage.get("extensions", {}),
                "artifact_kinds": triage.get("artifact_kinds", []),
            },
            indent=2,
        )
        prompt = (
            "You are reviewing a private internal white-box analysis campaign.\n"
            "Use only the supplied context and static triage. Do not invent missing evidence.\n"
            "Treat indicators already dismissed as false positives, placeholders, test fixtures, or CI-only tokens as closed unless new evidence materially changes reachability.\n"
            "Return lines in this exact format:\n"
            "[SUMMARY] <short summary>\n"
            "[FINDING] severity|category|title|file_ref|description|evidence\n"
            "If there are no substantiated issues, return only one [SUMMARY] line.\n\n"
            f"[LOOP]\n- Iteration: {loop_label}\n- Active Todo Plan:\n{todo_lines}\n\n"
            f"{context}\n"
            f"{memory_context}\n"
            f"{source_map_context}"
            f"{review_snippets}"
            f"[TRIAGE]\n{triage_json}\n"
        )
        allowed = (
            list(current_campaign.get("allowed_agent_ids"))
            if current_campaign.get("allowed_agent_ids") is not None
            else ANALYSIS_MANAGER.get_allowed_agent_ids(campaign_id)
        )
        allowed_bridges = list(((current_campaign.get("config") or {}).get("allowed_bridge_ids")) or [])
        ANALYSIS_MANAGER.append_log(
            campaign_id,
            "[review] workflow_mode={mode} allowed_agents={agents} allowed_bridges={bridges} prompt_chars={prompt_len} snippets_chars={snippet_len}".format(
                mode=str((current_campaign.get("config") or {}).get("workflow_mode") or "standard"),
                agents=",".join(allowed) or "[none]",
                bridges=",".join(allowed_bridges) or "[none]",
                prompt_len=len(prompt),
                snippet_len=len(review_snippets),
            ),
        )

        analysis_candidates: List[tuple[str, str]] = []
        failure_details: List[str] = []
        for bridge_id in allowed_bridges:
            ok, bridge_analysis, provider = await self._run_prompt(
                prompt,
                prompt,
                allowed_agent_ids=[],
                allowed_bridge_ids=[bridge_id],
            )
            ANALYSIS_MANAGER.append_log(
                campaign_id,
                f"[review] bridge={bridge_id} ok={ok} length={len(bridge_analysis or '')}",
            )
            if ok and bridge_analysis:
                self._append_log_block(
                    campaign_id,
                    f"[review/{provider or bridge_id}] Response:",
                    bridge_analysis,
                )
                analysis_candidates.append((provider or bridge_id, bridge_analysis))
            else:
                detail = self._compact_error_text(bridge_analysis)
                if detail:
                    failure_details.append(f"{bridge_id}: {detail}")
                    ANALYSIS_MANAGER.append_log(
                        campaign_id,
                        f"[review] bridge={bridge_id} failure={detail}",
                    )
                    self._append_log_block(
                        campaign_id,
                        f"[review/{bridge_id}] Error:",
                        bridge_analysis,
                    )

        if not analysis_candidates:
            ok, analysis, provider = await self._run_prompt(
                prompt,
                prompt,
                allowed_agent_ids=allowed,
                allowed_bridge_ids=allowed_bridges,
            )
            if ok and analysis:
                self._append_log_block(
                    campaign_id,
                    f"[review/{provider or 'analysis'}] Response:",
                    analysis,
                )
                analysis_candidates.append((provider or "analysis", analysis))
            else:
                detail = self._compact_error_text(analysis)
                if detail:
                    provider_name = provider or "fallback"
                    failure_details.append(f"{provider_name}: {detail}")
                    ANALYSIS_MANAGER.append_log(
                        campaign_id,
                        f"[review] fallback failure={detail}",
                    )
                    self._append_log_block(
                        campaign_id,
                        f"[review/{provider_name}] Error:",
                        analysis,
                    )

        if not analysis_candidates:
            reason = (
                "Specialist analysis did not return a usable response."
                if not failure_details
                else "Specialist analysis failed: " + " | ".join(failure_details[:3])
            )
            ANALYSIS_MANAGER.append_log(campaign_id, reason)
            ANALYSIS_MANAGER.upsert_agent_task(
                campaign_id,
                task_key="specialist:review",
                title="Specialist review",
                status="error",
                owner="specialist",
                task_type="analysis",
                details=reason,
                priority=65,
                metadata={
                    "allowed_agents": allowed,
                    "allowed_bridges": allowed_bridges,
                    "failure_count": len(failure_details),
                },
            )
            return False, "", [], reason
        analysis = "\n\n".join(
            f"[ANALYST:{provider}]\n{candidate}"
            for provider, candidate in analysis_candidates
        )
        ANALYSIS_MANAGER.append_log(
            campaign_id,
            f"[review] collected {len(analysis_candidates)} analyst response(s); combined length={len(analysis or '')}",
        )
        self._append_log_block(campaign_id, "[review] Combined analyst output:", analysis)

        review_prompt = (
            "You are the anti-hallucination reviewer for an internal white-box analysis campaign.\n"
            "Validate the proposed summary and findings. Keep only items directly supported by the triage/context.\n"
            "Return the same exact line format:\n"
            "[SUMMARY] <short summary>\n"
            "[FINDING] severity|category|title|file_ref|description|evidence\n\n"
            f"[LOOP]\n- Iteration: {loop_label}\n- Active Todo Plan:\n{todo_lines}\n\n"
            f"{context}\n"
            f"{memory_context}\n"
            f"{source_map_context}"
            f"{review_snippets}"
            f"[TRIAGE]\n{triage_json}\n\n"
            f"[PROPOSED_ANALYSIS]\n{analysis}\n"
        )
        ok2, reviewed, _ = await self._run_prompt(
            review_prompt,
            review_prompt,
            allowed_agent_ids=allowed,
            allowed_bridge_ids=allowed_bridges,
        )
        if not ok2:
            detail = self._compact_error_text(reviewed)
            if detail:
                ANALYSIS_MANAGER.append_log(campaign_id, f"[review] reviewer fallback={detail}")
                self._append_log_block(campaign_id, "[review/reviewer] Error:", reviewed)
            reviewed = analysis
        else:
            self._append_log_block(campaign_id, "[review/reviewer] Response:", reviewed)

        ANALYSIS_MANAGER.remember_fact(
            campaign_id,
            "Initial analyst response",
            analysis[:2400],
            importance=0.7,
            tags=["analysis", "draft"],
            dedupe=False,
        )
        parsed = self._parse_ai_findings(reviewed)
        ANALYSIS_MANAGER.remember_fact(
            campaign_id,
            "Reviewer response",
            reviewed[:2400],
            importance=0.85,
            tags=["analysis", "reviewer"],
            dedupe=False,
        )
        ANALYSIS_MANAGER.append_log(
            campaign_id,
            f"Reviewer loop completed for specialist analysis. summary={bool(parsed['summary'])} findings={len(parsed['findings'])}",
        )
        ANALYSIS_MANAGER.upsert_agent_task(
            campaign_id,
            task_key="specialist:review",
            title="Specialist review",
            status="completed",
            owner="specialist",
            task_type="analysis",
            details=f"Analyst responses={len(analysis_candidates)} reviewer_findings={len(parsed['findings'])}",
            priority=65,
            metadata={
                "allowed_agents": allowed,
                "allowed_bridges": allowed_bridges,
                "analyst_responses": len(analysis_candidates),
                "reviewer_findings": len(parsed["findings"]),
            },
        )
        return True, parsed["summary"], parsed["findings"], ""

    def _parse_ai_findings(self, text: str) -> Dict[str, Any]:
        findings: List[Dict[str, Any]] = []
        summary = ""
        for raw_line in (text or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("[SUMMARY]"):
                summary = line.replace("[SUMMARY]", "", 1).strip()
                continue
            if not line.startswith("[FINDING]"):
                continue
            body = line.replace("[FINDING]", "", 1).strip()
            parts = [part.strip() for part in body.split("|", 5)]
            if len(parts) < 6:
                continue
            findings.append(
                {
                    "severity": parts[0] or "info",
                    "category": parts[1],
                    "title": parts[2],
                    "file_ref": parts[3],
                    "description": parts[4],
                    "evidence": parts[5],
                }
            )
        return {"summary": summary, "findings": findings}

    @staticmethod
    def _docker_image_exists(image_name: str) -> bool:
        try:
            result = subprocess.run(
                ["docker", "image", "inspect", image_name],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
        except FileNotFoundError:
            return False
        return result.returncode == 0

    def _ensure_runtime_image(self) -> str:
        preferred = Config.CTF_SANDBOX_IMAGE
        fallback = Config.CTF_SANDBOX_FALLBACK_IMAGE
        if self._docker_image_exists(preferred):
            return preferred
        dockerfile_path = os.path.join(Config.BASE_DIR, "sandbox", "Dockerfile.sandbox")
        if not Config.CTF_SANDBOX_AUTOBUILD or not os.path.isfile(dockerfile_path):
            return fallback
        try:
            result = subprocess.run(
                ["docker", "build", "-f", dockerfile_path, "-t", preferred, Config.BASE_DIR],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
        except FileNotFoundError:
            raise RuntimeError("docker executable not found")
        if result.returncode == 0:
            return preferred
        return fallback

    @staticmethod
    def _start_runtime_container(sandbox_id: str, asset_dir: str, runtime_dir: str, image: str) -> None:
        result = subprocess.run(
            [
                "docker", "run", "-d", "--rm", "--name", sandbox_id,
                "--add-host", "host.docker.internal:host-gateway",
                "-v", f"{asset_dir}:/oec/asset:ro",
                "-v", f"{runtime_dir}:/oec/runtime",
                image,
                "sleep", "infinity",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        if result.returncode == 0:
            return
        retry = subprocess.run(
            [
                "docker", "run", "-d", "--rm", "--name", sandbox_id,
                "-v", f"{asset_dir}:/oec/asset:ro",
                "-v", f"{runtime_dir}:/oec/runtime",
                image,
                "sleep", "infinity",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        if retry.returncode != 0:
            raise RuntimeError((retry.stderr or retry.stdout or result.stderr or result.stdout or "").strip())

    @staticmethod
    def _docker_exec_capture(sandbox_id: str, command: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["docker", "exec", sandbox_id, "sh", "-lc", command],
            capture_output=True,
            text=True,
            check=False,
            timeout=90,
        )

    def _default_runtime_command(self, triage: Dict[str, Any], artifact: Dict[str, Any]) -> str:
        lines = [
            "echo '[oec] sandbox inventory start'",
            "pwd",
            "ls -la /oec/asset | head -n 40",
            "find /oec/asset -maxdepth 2 -type f | sort | head -n 60",
        ]
        has_python = any(str(item.get("path") or "").endswith((".py", "requirements.txt", "pyproject.toml")) for item in triage.get("inventory", []))
        if has_python:
            lines.extend(
                [
                    "echo '[oec] python syntax probe'",
                    """python3 - <<'PY'
import ast, pathlib, json
root = pathlib.Path('/oec/asset')
issues = []
files = []
for path in list(root.rglob('*.py'))[:80]:
    files.append(str(path.relative_to(root)))
    try:
        ast.parse(path.read_text(encoding='utf-8', errors='ignore'))
    except Exception as exc:
        issues.append(f"{path.relative_to(root)}::{exc}")
print(json.dumps({"python_files": len(files), "syntax_issues": issues[:12]}))
PY""",
                ]
            )
        if artifact.get("artifact_kind") == "repo":
            lines.append("git -C /oec/asset rev-parse --short HEAD 2>/dev/null || true")
        lines.append("echo '[oec] sandbox inventory end'")
        return "\n".join(lines)

    async def _run_runtime_analysis(
        self,
        campaign_id: str,
        campaign: Dict[str, Any],
        triage: Dict[str, Any],
        artifacts: List[Dict[str, Any]],
        workspace: Dict[str, str],
    ) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        config = dict(campaign.get("config") or {})
        runnable = []
        for artifact in artifacts:
            kind = artifact.get("artifact_kind") or "file"
            asset_path = artifact.get("local_path") or ""
            if kind == "archive":
                expanded = os.path.join(workspace["expanded"], artifact["id"])
                if os.path.isdir(expanded):
                    asset_path = expanded
            if kind in {"repo", "archive"}:
                runnable.append((artifact, asset_path))
        if not config.get("enable_docker_runtime", True):
            ANALYSIS_MANAGER.append_log(campaign_id, "[runtime] docker runtime disabled in campaign settings")
            for artifact in artifacts:
                events.append(
                    {
                        "artifact_id": artifact.get("id"),
                        "artifact_kind": artifact.get("artifact_kind") or "file",
                        "status": "skipped",
                        "reason": "Docker runtime disabled in campaign settings.",
                    }
                )
            return events

        if not runnable:
            for artifact in artifacts:
                kind = artifact.get("artifact_kind") or "file"
                if kind == "apk":
                    events.append(
                        {
                            "artifact_id": artifact.get("id"),
                            "artifact_kind": kind,
                            "status": "skipped",
                            "reason": "APK runtime hooks are not configured; static/decompiled analysis only.",
                        }
                    )
                elif kind == "binary":
                    events.append(
                        {
                            "artifact_id": artifact.get("id"),
                            "artifact_kind": kind,
                            "status": "skipped",
                            "reason": "Native binary execution disabled without an explicit sandbox profile.",
                        }
                    )
                else:
                    events.append(
                        {
                            "artifact_id": artifact.get("id"),
                            "artifact_kind": kind,
                            "status": "skipped",
                            "reason": "Docker runtime is enabled for repository and source-bundle inputs; this artifact remained in static triage only.",
                        }
                    )
            return events

        try:
            image = await asyncio.to_thread(self._ensure_runtime_image)
        except Exception as exc:
            ANALYSIS_MANAGER.append_log(campaign_id, f"[runtime] docker unavailable: {exc}")
            for artifact in artifacts:
                kind = artifact.get("artifact_kind") or "file"
                reason = "Docker runtime is unavailable."
                if kind == "apk":
                    reason = "APK runtime hooks are not configured; static/decompiled analysis only."
                elif kind == "binary":
                    reason = "Native binary execution disabled without an explicit sandbox profile."
                events.append(
                    {
                        "artifact_id": artifact.get("id"),
                        "artifact_kind": kind,
                        "status": "skipped",
                        "reason": reason if kind != "repo" else f"Docker runtime unavailable: {exc}",
                    }
                )
            return events
        ANALYSIS_MANAGER.append_log(campaign_id, f"[runtime] using docker image {image}")
        runtime_command = str(config.get("runtime_command") or "").strip()

        for artifact in artifacts:
            kind = artifact.get("artifact_kind") or "file"
            asset_path = artifact.get("local_path") or ""
            if kind == "archive":
                expanded = os.path.join(workspace["expanded"], artifact["id"])
                if os.path.isdir(expanded):
                    asset_path = expanded
            if kind in {"repo", "archive"}:
                event = await self._run_docker_runtime_for_artifact(
                    campaign_id,
                    artifact,
                    asset_path if os.path.isdir(asset_path) else os.path.dirname(asset_path),
                    workspace,
                    runtime_command or self._default_runtime_command(triage, artifact),
                    image,
                )
                events.append(event)
                continue
            if kind == "apk":
                events.append(
                    {
                        "artifact_id": artifact.get("id"),
                        "artifact_kind": kind,
                        "status": "skipped",
                        "reason": "APK runtime hooks are not configured; static/decompiled analysis only.",
                    }
                )
            elif kind == "binary":
                events.append(
                    {
                        "artifact_id": artifact.get("id"),
                        "artifact_kind": kind,
                        "status": "skipped",
                        "reason": "Native binary execution disabled without an explicit sandbox profile.",
                    }
                )
            else:
                events.append(
                    {
                        "artifact_id": artifact.get("id"),
                        "artifact_kind": kind,
                        "status": "skipped",
                        "reason": "Docker runtime is enabled for repository and source-bundle inputs; this artifact remained in static triage only.",
                    }
                )
        return events

    async def _run_docker_runtime_for_artifact(
        self,
        campaign_id: str,
        artifact: Dict[str, Any],
        asset_root: str,
        workspace: Dict[str, str],
        command: str,
        image: str,
    ) -> Dict[str, Any]:
        if not asset_root or not os.path.exists(asset_root):
            return {
                "artifact_id": artifact.get("id"),
                "artifact_kind": artifact.get("artifact_kind") or "file",
                "status": "skipped",
                "reason": "Artifact root was not available for docker runtime.",
            }
        sandbox_id = f"oec-{artifact['id'][:8]}-{uuid.uuid4().hex[:4]}"
        runtime_dir = workspace["runtime"]
        log_path = os.path.join(runtime_dir, f"{artifact['id']}_docker_runtime.log")
        ANALYSIS_MANAGER.append_log(campaign_id, f"[runtime] starting container {sandbox_id} asset={asset_root}")
        try:
            await asyncio.to_thread(self._start_runtime_container, sandbox_id, asset_root.replace("\\", "/"), runtime_dir.replace("\\", "/"), image)
            ANALYSIS_MANAGER.append_log(campaign_id, f"[runtime] container ready {sandbox_id}")
            ANALYSIS_MANAGER.append_log(campaign_id, f"[runtime] command:\n{command}")
            result = await asyncio.to_thread(self._docker_exec_capture, sandbox_id, command)
            output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
            with open(log_path, "w", encoding="utf-8", errors="ignore") as handle:
                handle.write(output)
            rel_log = _safe_rel(log_path, workspace["root"])
            if result.returncode == 0:
                ANALYSIS_MANAGER.append_log(campaign_id, f"[runtime] success rc=0 log={rel_log}")
                return {
                    "artifact_id": artifact.get("id"),
                    "artifact_kind": artifact.get("artifact_kind") or "file",
                    "status": "completed",
                    "reason": f"Docker runtime completed; log saved to {rel_log}.",
                    "log_path": rel_log,
                }
            ANALYSIS_MANAGER.append_log(campaign_id, f"[runtime] command failed rc={result.returncode} log={rel_log}")
            return {
                "artifact_id": artifact.get("id"),
                "artifact_kind": artifact.get("artifact_kind") or "file",
                "status": "error",
                "reason": f"Docker runtime command failed with code {result.returncode}; log saved to {rel_log}.",
                "log_path": rel_log,
            }
        except Exception as exc:
            ANALYSIS_MANAGER.append_log(campaign_id, f"[runtime] docker error for {artifact.get('id')}: {exc}")
            return {
                "artifact_id": artifact.get("id"),
                "artifact_kind": artifact.get("artifact_kind") or "file",
                "status": "error",
                "reason": f"Docker runtime failed: {exc}",
            }
        finally:
            await asyncio.to_thread(
                subprocess.run,
                ["docker", "rm", "-f", sandbox_id],
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )

    async def _write_reports(
        self,
        campaign_id: str,
        workspace: Dict[str, str],
        summary: str,
        triage: Dict[str, Any],
        findings: List[Dict[str, Any]],
        runtime_events: List[Dict[str, Any]],
    ) -> None:
        summary_path = os.path.join(workspace["reports"], "SUMMARY.md")
        findings_path = os.path.join(workspace["reports"], "findings.json")
        workflow_path = os.path.join(workspace["reports"], "workflow.json")
        memory_path = os.path.join(workspace["reports"], "memory.json")
        tasks_path = os.path.join(workspace["reports"], "task_flow.json")
        summary_lines = [
            "# emmuOEC Summary",
            "",
            summary,
            "",
            f"- Findings: {len(findings)}",
            f"- Manifests: {len(triage.get('manifests') or [])}",
            f"- Dependencies: {len(triage.get('dependencies') or [])}",
            f"- Secrets: {len(triage.get('secrets') or [])}",
            f"- Runtime Events: {len(runtime_events)}",
        ]
        await asyncio.to_thread(
            self._write_text_file,
            summary_path,
            "\n".join(summary_lines) + "\n",
        )
        await asyncio.to_thread(
            self._write_text_file,
            findings_path,
            json.dumps(findings, indent=2),
        )
        await asyncio.to_thread(
            self._write_text_file,
            workflow_path,
            json.dumps(
                {
                    "phases": self.PHASES,
                    "workflow_loop_max": self._get_loop_limit(ANALYSIS_MANAGER.get_campaign(campaign_id) or {}),
                    "triage": {
                        "manifests": len(triage.get("manifests") or []),
                        "dependencies": len(triage.get("dependencies") or []),
                        "secrets": len(triage.get("secrets") or []),
                    },
                    "runtime_events": runtime_events,
                },
                indent=2,
            ),
        )
        await asyncio.to_thread(
            self._write_text_file,
            memory_path,
            json.dumps(
                {
                    "items": ANALYSIS_MANAGER.list_memory_items(campaign_id, limit=200),
                    "edges": ANALYSIS_MANAGER.list_memory_edges(campaign_id, limit=200),
                    "snapshots": ANALYSIS_MANAGER.list_memory_snapshots(campaign_id, limit=40),
                },
                indent=2,
            ),
        )
        await asyncio.to_thread(
            self._write_text_file,
            tasks_path,
            json.dumps(ANALYSIS_MANAGER.list_agent_tasks(campaign_id, limit=200), indent=2),
        )
        ANALYSIS_MANAGER.append_log(
            campaign_id,
            "[reports] wrote "
            f"{_safe_rel(summary_path, workspace['root'])}, "
            f"{_safe_rel(findings_path, workspace['root'])}, "
            f"{_safe_rel(workflow_path, workspace['root'])}, "
            f"{_safe_rel(memory_path, workspace['root'])}, "
            f"{_safe_rel(tasks_path, workspace['root'])}",
        )

    @staticmethod
    def _write_text_file(path: str, content: str) -> None:
        with open(path, "w", encoding="utf-8", errors="ignore") as handle:
            handle.write(content)

    @staticmethod
    def _enrich_finding_record(finding: Dict[str, Any]) -> Dict[str, Any]:
        record = dict(finding or {})
        severity = str(record.get("severity") or "info").strip().lower()
        category = str(record.get("category") or "issue").strip()
        title = str(record.get("title") or "Finding").strip()
        description = str(record.get("description") or "").strip()
        evidence = str(record.get("evidence") or "").strip()
        file_ref = str(record.get("file_ref") or "").strip()
        affected_components = str(
            record.get("affected_components")
            or file_ref
            or category
            or "Source components implicated by the collected evidence."
        ).strip()
        poc = str(record.get("poc") or evidence or description or f"Reproduce the conditions behind '{title}'.").strip()
        impact_defaults = {
            "critical": "This appears to enable immediate compromise, strong code execution potential, or high-confidence exposure of privileged assets.",
            "high": "This appears capable of causing meaningful compromise, unauthorized access, or material exposure if exercised successfully.",
            "medium": "This indicates a credible weakness that can affect security boundaries or sensitive behavior when combined with the right preconditions.",
            "low": "This is a lower-severity weakness or hardening issue that still should be corrected before release.",
            "info": "This is currently informational or preparatory evidence and should be retained for correlation with future analysis.",
        }
        impact = str(record.get("impact") or impact_defaults.get(severity, impact_defaults["info"])).strip()
        recommendation = str(
            record.get("recommendation")
            or (
                f"Review the code and configuration associated with {category or 'this issue'}, "
                "tighten validation and authorization logic, add targeted regression coverage, and rerun the proof to verify closure."
            )
        ).strip()
        writeup = str(record.get("writeup") or "").strip()
        if not writeup:
            writeup = (
                f"## Finding Summary\n"
                f"{description or title}\n\n"
                f"## Affected Components\n"
                f"{affected_components}\n\n"
                f"## Technical Evidence\n"
                f"{evidence or 'Evidence should be expanded from the supporting files, logs, and exploit traces.'}\n\n"
                f"## Proof of Concept\n"
                f"{poc}\n\n"
                f"## Impact\n"
                f"{impact}\n\n"
                f"## Recommendation\n"
                f"{recommendation}\n"
            )
        record["severity"] = severity or "info"
        record["category"] = category
        record["title"] = title
        record["description"] = description
        record["evidence"] = evidence
        record["file_ref"] = file_ref
        record["status"] = str(record.get("status") or "active")
        record["affected_components"] = affected_components
        record["poc"] = poc
        record["impact"] = impact
        record["recommendation"] = recommendation
        record["writeup"] = writeup
        record["exploit_status"] = str(record.get("exploit_status") or "not_started")
        record["exploit_command"] = str(record.get("exploit_command") or "")
        record["exploit_path"] = str(record.get("exploit_path") or "")
        record["exploit_output"] = str(record.get("exploit_output") or "")
        record["exploit_output_path"] = str(record.get("exploit_output_path") or "")
        record["exploit_log"] = str(record.get("exploit_log") or "")
        record["metadata"] = dict(record.get("metadata") or {})
        return record

    def _dedupe_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        deduped: List[Dict[str, Any]] = []
        seen = set()
        for finding in findings:
            enriched = self._enrich_finding_record(finding)
            key = (
                str(enriched.get("severity") or ""),
                str(enriched.get("category") or ""),
                str(enriched.get("title") or ""),
                str(enriched.get("file_ref") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(enriched)
        return deduped

    def _build_summary(
        self,
        campaign: Dict[str, Any],
        triage: Dict[str, Any],
        findings: List[Dict[str, Any]],
        ai_summary: str,
    ) -> str:
        if ai_summary:
            return ai_summary
        artifact_count = len(campaign.get("artifacts") or [])
        secret_count = len(triage.get("secrets") or [])
        manifest_count = len(triage.get("manifests") or [])
        finding_count = len(findings)
        return (
            f"Analyzed {artifact_count} artifact(s); triage found {manifest_count} manifest/config hits, "
            f"{secret_count} secret indicator(s), and produced {finding_count} consolidated finding(s)."
        )


ANALYSIS_PIPELINE = AnalysisPipeline()
