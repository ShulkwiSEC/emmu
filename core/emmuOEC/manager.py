import copy
import json
import os
import shutil
import re
import subprocess
import asyncio
import threading
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from contextlib import contextmanager

from sqlalchemy.orm.attributes import flag_modified

from core.emmuOEC.plugin_registry import ANALYSIS_PLUGIN_REGISTRY
from core.core.config import Config
from core.core.notifications import NOTIFICATION_MANAGER
from core.core.database import (
    AnalysisArtifact,
    AnalysisAgentTask,
    AnalysisCampaign,
    AnalysisData,
    AnalysisFinding,
    AnalysisMemoryEdge,
    AnalysisMemoryItem,
    AnalysisMemorySnapshot,
    AnalysisMessage,
    SessionLocal,
    init_db,
)

@contextmanager
def get_session():
    """Provides a transactional scope around a series of operations."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


class AnalysisCampaignManager:
    PRODUCT_NAME = "emmuOEC"
    PRODUCT_EXPANSION = "emmu Open-source and Executable Campaigns"

    WORKSPACE_FOLDERS = ("artifacts", "repo", "expanded", "runtime", "scratch", "reports", "findings")

    def __init__(self):
        init_db()
        self.workspace_root = os.path.join(Config.WORKSPACE_DIR, "analysis")
        os.makedirs(self.workspace_root, exist_ok=True)
        self._log_buffer: Dict[str, List[str]] = {}
        self._log_lock = threading.Lock()
        self._discord_thread_locks: Dict[str, asyncio.Lock] = {}
        self._stop_flusher = False
        self._flusher_thread: Optional[threading.Thread] = None
        self._ensure_flusher()

    def _ensure_flusher(self):
        if self._flusher_thread is None or not self._flusher_thread.is_alive():
            self._flusher_thread = threading.Thread(
                target=self._flusher_loop,
                daemon=True,
                name="analysis-log-flusher",
            )
            self._flusher_thread.start()

    @classmethod
    def _sanitize_folder_name(cls, value: str) -> str:
        raw = (value or "").strip()
        if not raw:
            return f"finding-{uuid.uuid4().hex[:8]}"
        clean = re.sub(r"[^A-Za-z0-9_-]+", "_", raw)
        clean = clean.strip("_-")
        return clean or f"finding-{uuid.uuid4().hex[:8]}"

    def _flusher_loop(self):
        while not self._stop_flusher:
            time.sleep(3.0)
            try:
                self.flush_logs()
            except Exception:
                pass

    @classmethod
    def sanitize_filename(cls, value: str) -> str:
        base = os.path.basename(value or "").strip()
        if not base:
            return f"artifact-{uuid.uuid4().hex[:8]}"
        clean = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip(".-")
        return clean or f"artifact-{uuid.uuid4().hex[:8]}"

    @classmethod
    def detect_artifact_kind(cls, filename: str, source_type: str = "upload") -> str:
        name = (filename or "").lower()
        if source_type == "github":
            return "repo"
        if name.endswith(".apk"):
            return "apk"
        if name.endswith((".exe", ".dll", ".so", ".bin", ".elf", ".dylib")):
            return "binary"
        if name.endswith((".zip", ".tar", ".gz", ".tgz", ".tar.gz", ".7z")):
            return "archive"
        if name.endswith((".py", ".js", ".ts", ".sh", ".ps1", ".rb", ".go", ".rs")):
            return "script"
        return "file"

    @classmethod
    def derive_repo_name(cls, repo_url: str) -> str:
        parsed = urlparse(repo_url or "")
        last = (parsed.path or "").rstrip("/").split("/")[-1]
        if last.endswith(".git"):
            last = last[:-4]
        return cls.sanitize_filename(last or "repository")

    def get_default_allowed_agent_ids(self) -> List[str]:
        seen = set()
        allowed: List[str] = []
        try:
            from core.emmu.agents.factory import AgentFactory

            for agent in AgentFactory.get_available_agents_metadata():
                agent_id = str(agent.get("id") or "").strip()
                if not agent_id or agent_id in seen:
                    continue
                seen.add(agent_id)
                allowed.append(agent_id)
        except Exception:
            pass
        return allowed

    def get_allowed_bridge_ids(self, campaign_id: str) -> List[str]:
        campaign = self.get_campaign(campaign_id)
        if not campaign:
            return []
        config = campaign.get("config") or {}
        return [str(item).strip() for item in (config.get("allowed_bridge_ids") or []) if str(item).strip()]

    def ensure_campaign_workspace(self, campaign_id: str) -> Dict[str, str]:
        root = os.path.join(self.workspace_root, campaign_id)
        os.makedirs(root, exist_ok=True)
        mapping = {"root": root}
        for folder in self.WORKSPACE_FOLDERS:
            path = os.path.join(root, folder)
            os.makedirs(path, exist_ok=True)
            mapping[folder] = path
        return mapping

    def _touch_campaign(self, campaign: AnalysisCampaign, key: str):
        campaign.updated_at = time.time()
        campaign.v = dict(campaign.v or {})
        campaign.v[key] = campaign.v.get(key, 0) + 1

    def create_campaign(
        self,
        name: str,
        *,
        repo_url: str = "",
        allowed_agent_ids: Optional[List[str]] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        campaign_id = str(uuid.uuid4())
        self.ensure_campaign_workspace(campaign_id)
        normalized_config = dict(config or {})
        if repo_url:
            normalized_config["repo_url"] = repo_url.strip()
        normalized_config.setdefault("authorization_confirmed", False)
        normalized_config.setdefault("source_policy", "internal")
        normalized_config.setdefault("discord_channel_id", "")
        normalized_config.setdefault("discord_verbose_threads", True)
        normalized_config.setdefault("discord_thread_id", "")
        campaign = AnalysisCampaign(
            id=campaign_id,
            name=(name or self.PRODUCT_NAME).strip(),
            intake_mode="mixed",
            status="Idle",
            allowed_agent_ids=(
                list(allowed_agent_ids)
                if allowed_agent_ids is not None
                else self.get_default_allowed_agent_ids()
            ),
            config=normalized_config,
        )
        data = AnalysisData(campaign_id=campaign_id)
        with get_session() as session:
            session.add(campaign)
            session.add(data)
        return self.get_campaign(campaign_id) or {}

    def add_upload_artifact(self, campaign_id: str, file_storage) -> Optional[Dict[str, Any]]:
        filename = self.sanitize_filename(getattr(file_storage, "filename", ""))
        if not filename:
            return None
        workspace = self.ensure_campaign_workspace(campaign_id)
        dest = os.path.join(workspace["artifacts"], f"{uuid.uuid4().hex[:8]}_{filename}")
        file_storage.save(dest)
        return self.add_artifact_record(
            campaign_id,
            artifact_kind=self.detect_artifact_kind(filename),
            source_type="upload",
            source_ref=filename,
            local_path=dest,
            status="Queued",
            artifact_meta={"filename": filename, "size": os.path.getsize(dest)},
        )

    def add_repo_artifact(self, campaign_id: str, repo_url: str) -> Optional[Dict[str, Any]]:
        repo_url = (repo_url or "").strip()
        if not repo_url:
            return None
        workspace = self.ensure_campaign_workspace(campaign_id)
        repo_name = self.derive_repo_name(repo_url)
        local_path = os.path.join(workspace["repo"], repo_name)
        return self.add_artifact_record(
            campaign_id,
            artifact_kind="repo",
            source_type="github",
            source_ref=repo_url,
            local_path=local_path,
            status="Queued",
            artifact_meta={"repo_name": repo_name},
        )

    def add_artifact_record(
        self,
        campaign_id: str,
        *,
        artifact_kind: str,
        source_type: str,
        source_ref: str,
        local_path: str,
        status: str = "Queued",
        detected_type: str = "",
        entrypoint: str = "",
        artifact_meta: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        artifact = AnalysisArtifact(
            id=str(uuid.uuid4()),
            campaign_id=campaign_id,
            artifact_kind=artifact_kind,
            source_type=source_type,
            source_ref=source_ref,
            local_path=local_path,
            detected_type=detected_type,
            entrypoint=entrypoint,
            status=status,
            artifact_meta=dict(artifact_meta or {}),
        )
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign:
                return None
            session.add(artifact)
            self._touch_campaign(campaign, "artifacts")
            session.flush()
            return self._artifact_to_dict(artifact)

    def update_artifact(self, artifact_id: str, **fields):
        with get_session() as session:
            artifact = session.query(AnalysisArtifact).filter_by(id=artifact_id).first()
            if not artifact:
                return
            for key, value in fields.items():
                if key == "artifact_meta":
                    artifact.artifact_meta = dict(value or {})
                elif hasattr(artifact, key):
                    setattr(artifact, key, value)
            campaign = session.query(AnalysisCampaign).filter_by(id=artifact.campaign_id).first()
            if campaign:
                self._touch_campaign(campaign, "artifacts")

    @staticmethod
    def _finding_identity_key_from_dict(finding: Dict[str, Any]) -> tuple:
        return (
            str(finding.get("severity") or "info").strip().lower(),
            str(finding.get("category") or "").strip().lower(),
            str(finding.get("title") or "").strip().lower(),
            str(finding.get("file_ref") or "").strip().lower(),
        )

    @staticmethod
    def _finding_identity_key_from_model(finding: AnalysisFinding) -> tuple:
        return (
            str(finding.severity or "info").strip().lower(),
            str(finding.category or "").strip().lower(),
            str(finding.title or "").strip().lower(),
            str(finding.file_ref or "").strip().lower(),
        )

    @staticmethod
    def _default_finding_sections(finding: Dict[str, Any]) -> Dict[str, str]:
        severity = str(finding.get("severity") or "info").strip().lower()
        title = str(finding.get("title") or "Finding").strip()
        category = str(finding.get("category") or "issue").strip()
        file_ref = str(finding.get("file_ref") or "").strip()
        description = str(finding.get("description") or "").strip()
        evidence = str(finding.get("evidence") or "").strip()
        affected = file_ref or category or "Target application components implicated by the reviewed evidence."
        impact_map = {
            "critical": "The finding appears capable of producing immediate compromise or a direct, high-confidence security breach.",
            "high": "The finding indicates a strong path to meaningful compromise, unauthorized access, or sensitive impact if validated.",
            "medium": "The finding suggests a credible security weakness with operational or data exposure impact, but the exploit path likely requires additional conditions.",
            "low": "The finding reflects a lower-risk weakness or hardening gap that still deserves correction before deployment.",
            "info": "The finding is informational or preparatory and should be triaged alongside other evidence before prioritization.",
        }
        impact = impact_map.get(severity, impact_map["info"])
        recommendation = (
            f"Review the code and configuration associated with {category or 'this issue'}, "
            "tighten validation and authorization boundaries, add regression tests, and verify the fix with a repeatable proof."
        )
        poc = evidence or description or f"Reproduce '{title}' against the affected component and capture concrete input/output proof."
        writeup = (
            f"## Finding Summary\n"
            f"{description or title}\n\n"
            f"## Affected Components\n"
            f"{affected}\n\n"
            f"## Technical Evidence\n"
            f"{evidence or 'Evidence still needs to be expanded from the latest review artifacts.'}\n\n"
            f"## Proof of Concept\n"
            f"{poc}\n\n"
            f"## Impact\n"
            f"{impact}\n\n"
            f"## Recommendation\n"
            f"{recommendation}\n"
        )
        return {
            "affected_components": affected,
            "poc": poc,
            "impact": impact,
            "recommendation": recommendation,
            "writeup": writeup,
        }

    def replace_campaign_findings(self, campaign_id: str, findings: List[Dict[str, Any]]):
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            existing_items = session.query(AnalysisFinding).filter_by(campaign_id=campaign_id).all()
            existing_map = {
                self._finding_identity_key_from_model(item): item
                for item in existing_items
            }
            new_keys = set()
            for raw_finding in findings:
                finding = dict(raw_finding or {})
                key = self._finding_identity_key_from_dict(finding)
                new_keys.add(key)
                item = existing_map.get(key)
                defaults = self._default_finding_sections(finding)
                if item:
                    item.artifact_id = finding.get("artifact_id")
                    item.status = str(finding.get("status") or item.status or "active")
                    item.severity = str(finding.get("severity") or item.severity or "info")
                    item.category = str(finding.get("category") or item.category or "")
                    item.title = str(finding.get("title") or item.title or "")
                    item.description = str(finding.get("description") or item.description or "")
                    item.evidence = str(finding.get("evidence") or item.evidence or "")
                    item.file_ref = str(finding.get("file_ref") or item.file_ref or "")
                    item.writeup = str(finding.get("writeup") or item.writeup or defaults["writeup"])
                    item.affected_components = str(
                        finding.get("affected_components") or item.affected_components or defaults["affected_components"]
                    )
                    item.poc = str(finding.get("poc") or item.poc or defaults["poc"])
                    item.impact = str(finding.get("impact") or item.impact or defaults["impact"])
                    item.recommendation = str(
                        finding.get("recommendation") or item.recommendation or defaults["recommendation"]
                    )
                    item.exploit_status = str(finding.get("exploit_status") or item.exploit_status or "not_started")
                    item.exploit_command = str(finding.get("exploit_command") or item.exploit_command or "")
                    item.exploit_path = str(finding.get("exploit_path") or item.exploit_path or "")
                    item.exploit_output = str(finding.get("exploit_output") or item.exploit_output or "")
                    item.exploit_output_path = str(
                        finding.get("exploit_output_path") or item.exploit_output_path or ""
                    )
                    item.exploit_log = str(finding.get("exploit_log") or item.exploit_log or "")
                    item.finding_meta = dict(item.finding_meta or {})
                    item.finding_meta.update(dict(finding.get("metadata") or {}))
                    item.updated_at = time.time()
                    continue
                session.add(
                    AnalysisFinding(
                        campaign_id=campaign_id,
                        artifact_id=finding.get("artifact_id"),
                        status=str(finding.get("status") or "active"),
                        severity=str(finding.get("severity") or "info"),
                        category=str(finding.get("category") or ""),
                        title=str(finding.get("title") or ""),
                        description=str(finding.get("description") or ""),
                        evidence=str(finding.get("evidence") or ""),
                        file_ref=str(finding.get("file_ref") or ""),
                        writeup=str(finding.get("writeup") or defaults["writeup"]),
                        affected_components=str(
                            finding.get("affected_components") or defaults["affected_components"]
                        ),
                        poc=str(finding.get("poc") or defaults["poc"]),
                        impact=str(finding.get("impact") or defaults["impact"]),
                        recommendation=str(
                            finding.get("recommendation") or defaults["recommendation"]
                        ),
                        exploit_status=str(finding.get("exploit_status") or "not_started"),
                        exploit_command=str(finding.get("exploit_command") or ""),
                        exploit_path=str(finding.get("exploit_path") or ""),
                        exploit_output=str(finding.get("exploit_output") or ""),
                        exploit_output_path=str(finding.get("exploit_output_path") or ""),
                        exploit_log=str(finding.get("exploit_log") or ""),
                        finding_meta=dict(finding.get("metadata") or {}),
                        updated_at=time.time(),
                    )
                )
            for item in existing_items:
                if self._finding_identity_key_from_model(item) not in new_keys:
                    session.delete(item)
            if campaign:
                self._touch_campaign(campaign, "findings")

    def add_finding(
        self,
        campaign_id: str,
        severity: str,
        title: str,
        *,
        category: str = "",
        description: str = "",
        evidence: str = "",
        file_ref: str = "",
        artifact_id: Optional[str] = None,
    ):
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign:
                return
            defaults = self._default_finding_sections(
                {
                    "severity": severity,
                    "category": category,
                    "title": title,
                    "description": description,
                    "evidence": evidence,
                    "file_ref": file_ref,
                }
            )
            session.add(
                AnalysisFinding(
                    campaign_id=campaign_id,
                    artifact_id=artifact_id,
                    status="active",
                    severity=severity,
                    category=category,
                    title=title,
                    description=description,
                    evidence=evidence,
                    file_ref=file_ref,
                    writeup=defaults["writeup"],
                    affected_components=defaults["affected_components"],
                    poc=defaults["poc"],
                    impact=defaults["impact"],
                    recommendation=defaults["recommendation"],
                    updated_at=time.time(),
                )
            )
            self._touch_campaign(campaign, "findings")

    def get_finding(self, campaign_id: str, finding_id: int) -> Optional[Dict[str, Any]]:
        with get_session() as session:
            finding = (
                session.query(AnalysisFinding)
                .filter_by(campaign_id=campaign_id, id=int(finding_id))
                .first()
            )
            return self._finding_to_dict(finding) if finding else None

    def update_finding(self, campaign_id: str, finding_id: int, **fields) -> Optional[Dict[str, Any]]:
        with get_session() as session:
            finding = (
                session.query(AnalysisFinding)
                .filter_by(campaign_id=campaign_id, id=int(finding_id))
                .first()
            )
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not finding or not campaign:
                return None
            for key, value in fields.items():
                if key == "metadata":
                    finding.finding_meta = dict(value or {})
                elif hasattr(finding, key):
                    setattr(finding, key, value)
            finding.updated_at = time.time()
            self._touch_campaign(campaign, "findings")
            session.flush()
            session.refresh(finding)
            return self._finding_to_dict(finding)

    def delete_finding(self, campaign_id: str, finding_id: int) -> bool:
        with get_session() as session:
            finding = (
                session.query(AnalysisFinding)
                .filter_by(campaign_id=campaign_id, id=int(finding_id))
                .first()
            )
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not finding or not campaign:
                return False
            session.delete(finding)
            self._touch_campaign(campaign, "findings")
            return True

    def _resolve_workspace_path(
        self,
        campaign_id: str,
        rel_path: str = "",
        *,
        create_parent: bool = False,
    ) -> str:
        workspace = self.ensure_campaign_workspace(campaign_id)["root"]
        abs_path = os.path.abspath(os.path.join(workspace, rel_path or ""))
        if not abs_path.startswith(os.path.abspath(workspace)):
            raise ValueError("Invalid workspace path")
        if create_parent:
            os.makedirs(os.path.dirname(abs_path), exist_ok=True)
        return abs_path

    def write_workspace_file(self, campaign_id: str, rel_path: str, content: str) -> Dict[str, Any]:
        abs_path = self._resolve_workspace_path(campaign_id, rel_path, create_parent=True)
        with open(abs_path, "w", encoding="utf-8", errors="ignore") as handle:
            handle.write(str(content or ""))
        return {
            "path": os.path.relpath(abs_path, self.ensure_campaign_workspace(campaign_id)["root"]).replace("\\", "/"),
            "size": os.path.getsize(abs_path),
        }

    def save_finding_report(
        self,
        campaign_id: str,
        finding_id: int,
        *,
        title: str = "",
        content: str = "",
        filename: str = "report.md",
    ) -> Optional[Dict[str, Any]]:
        finding = self.get_finding(campaign_id, finding_id)
        if not finding:
            return None
        safe = self._sanitize_folder_name(title or finding.get("title") or f"finding_{finding_id}")
        base_rel = f"findings/{safe}"
        paths = [
            f"{base_rel}/scripts",
            f"{base_rel}/report",
            f"{base_rel}/evidence/images",
            f"{base_rel}/evidence/Infected_components",
        ]
        for p in paths:
            self._resolve_workspace_path(campaign_id, p, create_parent=True)
        rel_report = f"{base_rel}/report/{self.sanitize_filename(filename)}"
        info = self.write_workspace_file(campaign_id, rel_report, content)
        meta = dict(finding.get("metadata") or {})
        meta.setdefault("reports", [])
        meta["reports"].append(info["path"])
        self.update_finding(campaign_id, finding_id, metadata=meta)
        return info

    def run_workspace_command(
        self,
        campaign_id: str,
        command: str,
        *,
        rel_cwd: str = "",
        timeout_s: int = 120,
    ) -> Dict[str, Any]:
        cwd = self._resolve_workspace_path(campaign_id, rel_cwd or "")
        if not os.path.isdir(cwd):
            raise FileNotFoundError(cwd)
        timeout_s = max(1, min(600, int(timeout_s or 120)))
        completed = subprocess.run(
            str(command or ""),
            cwd=cwd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        output = "\n".join(
            part for part in ((completed.stdout or "").strip(), (completed.stderr or "").strip()) if part
        ).strip()
        return {
            "ok": completed.returncode == 0,
            "returncode": completed.returncode,
            "cwd": os.path.relpath(cwd, self.ensure_campaign_workspace(campaign_id)["root"]).replace("\\", "/"),
            "output": output,
        }

    def save_finding_exploit(
        self,
        campaign_id: str,
        finding_id: int,
        *,
        filename: str,
        content: str,
        command: str = "",
    ) -> Optional[Dict[str, Any]]:
        finding = self.get_finding(campaign_id, finding_id) or {}
        title = finding.get("title") or f"finding_{finding_id}"
        safe_folder = self._sanitize_folder_name(title)
        safe_name = self.sanitize_filename(filename or f"finding_{finding_id}_exploit.py")
        rel_path = f"findings/{safe_folder}/scripts/{safe_name}"
        self._resolve_workspace_path(campaign_id, os.path.dirname(rel_path), create_parent=True)
        file_info = self.write_workspace_file(campaign_id, rel_path, content)
        try:
            report_rel = f"findings/{safe_folder}/report/POC_saved.md"
            if not os.path.exists(self._resolve_workspace_path(campaign_id, report_rel)):
                summary = (
                    f"# Proof of Concept saved for finding {finding_id}\n\n"
                    f"- exploit: {file_info['path']}\n"
                    f"- command: {command}\n"
                )
                self.write_workspace_file(campaign_id, report_rel, summary)
        except Exception:
            pass

        ANALYSIS_MANAGER.append_log(campaign_id, f"[save_poc] saved exploit file {file_info['path']} for finding {finding_id}")
        return self.update_finding(
            campaign_id,
            finding_id,
            exploit_path=file_info["path"],
            exploit_command=str(command or ""),
            exploit_status="saved",
        )

    def execute_finding_exploit(
        self,
        campaign_id: str,
        finding_id: int,
        *,
        command: str = "",
        rel_cwd: str = "",
        timeout_s: int = 120,
    ) -> Optional[Dict[str, Any]]:
        finding = self.get_finding(campaign_id, finding_id)
        if not finding:
            return None
        effective_command = str(command or finding.get("exploit_command") or "").strip()
        exploit_path = str(finding.get("exploit_path") or "").replace("\\", "/")
        
        if not effective_command and exploit_path:
            ext = os.path.splitext(exploit_path)[1].lower()
            # Docker absolute path
            container_path = f"/oec/asset_{campaign_id}/{exploit_path.lstrip('/')}"
            if ext == ".py":
                effective_command = f'python3 "{container_path}"'
            elif ext in {".sh", ".bash"}:
                effective_command = f'bash "{container_path}"'
            else:
                effective_command = f'chmod +x "{container_path}" && "{container_path}"'
        
        if not effective_command:
            return None
            
        effective_cwd = str(rel_cwd or "").strip()
        if not effective_cwd:
            if finding.get("file_ref"):
                file_ref = str(finding.get("file_ref") or "").replace("\\", "/")
                parent = os.path.dirname(file_ref)
                effective_cwd = parent or "repo"
            else:
                effective_cwd = "repo"

        campaign = self.get_campaign(campaign_id) or {}
        cfg = dict(campaign.get("config") or {})
        use_docker = bool(cfg.get("enable_docker_runtime", True))
        workspace_root = self.ensure_campaign_workspace(campaign_id)["root"]
        if use_docker:
            image = getattr(Config, "CTF_SANDBOX_IMAGE", None) or getattr(Config, "CTF_SANDBOX_FALLBACK_IMAGE", "python:3.11-slim")
            docker_cmd = [
                "docker", "run", "--rm", "--network", "none",
                "--pids-limit", "64", "--memory", "512m", "--cpus", "0.5",
                "-v", f"{os.path.abspath(workspace_root)}:/oec/asset_{campaign_id}:rw",
                "-w", f"/oec/asset_{campaign_id}/{effective_cwd.strip('/')}",
                image, "sh", "-lc", effective_command
            ]
            try:
                completed = subprocess.run(docker_cmd, capture_output=True, text=True, timeout=max(1, min(600, int(timeout_s or 120))))
                output = (completed.stdout or "") + (completed.stderr or "")
                result = {"ok": completed.returncode == 0, "returncode": completed.returncode, "cwd": effective_cwd, "output": output.strip()}
            except subprocess.TimeoutExpired as exc:
                result = {"ok": False, "returncode": -1, "cwd": effective_cwd, "output": f"Timed out after {timeout_s}s. {exc}"}
            except Exception as exc:
                result = {"ok": False, "returncode": -1, "cwd": effective_cwd, "output": str(exc)}
        else:
            try:
                result = self.run_workspace_command(campaign_id, effective_command, rel_cwd=effective_cwd, timeout_s=timeout_s)
            except Exception as exc:
                result = {"ok": False, "returncode": -1, "cwd": effective_cwd, "output": str(exc)}
        
        log_rel_path = f"reports/findings/{finding_id}/exploit_last.log"
        self.write_workspace_file(campaign_id, log_rel_path, str(result.get("output") or ""))
        try:
            safe = self._sanitize_folder_name(finding.get("title") or f"finding_{finding_id}")
            findings_log_rel = f"findings/{safe}/report/exploit_last.log"
            self.write_workspace_file(campaign_id, findings_log_rel, str(result.get("output") or ""))
            meta = dict(finding.get("metadata") or {})
            meta.setdefault("exploit_logs", [])
            meta["exploit_logs"].append(findings_log_rel)
            runs = list(meta.get("exploit_runs") or [])
            runs.append({"timestamp": time.time(), "command": effective_command, "cwd": result.get("cwd"), "returncode": result.get("returncode"), "ok": result.get("ok", False), "output_path": log_rel_path})
            meta["exploit_runs"] = runs[-8:]
            if result.get("ok"): meta["poc_confirmed"] = True
            updated = self.update_finding(campaign_id, finding_id, exploit_status="succeeded" if result.get("ok") else "failed", exploit_command=effective_command, exploit_output=str(result.get("output") or ""), exploit_output_path=log_rel_path, exploit_log=str(result.get("output") or ""), metadata=meta)
            self.append_log(campaign_id, f"[finding:{finding_id}] exploit run status={updated.get('exploit_status') if updated else 'unknown'} rc={result.get('returncode')} cwd={result.get('cwd')} command={effective_command}")
            return updated
        except Exception:
            return None

    def append_log(self, campaign_id: str, log_line: str):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._log_lock:
            self._log_buffer.setdefault(campaign_id, []).append(f"[{stamp}] {log_line}")
        if len(self._log_buffer.get(campaign_id, [])) > 200:
            self.flush_logs()

    def flush_logs(self):
        with self._log_lock:
            if not self._log_buffer: return
            buffer_copy = dict(self._log_buffer)
            self._log_buffer = {}
        with get_session() as session:
            for campaign_id, lines in buffer_copy.items():
                campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
                if not campaign: continue
                new_logs = "\n".join(lines) + "\n"
                campaign.logs = (campaign.logs or "") + new_logs
                self._touch_campaign(campaign, "logs")

    def update_campaign_status(self, campaign_id: str, status: str):
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if campaign:
                campaign.status = status
                self._touch_campaign(campaign, "status")

    def update_campaign_phase(self, campaign_id: str, phase: str, step: str, progress: int = 0):
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if campaign:
                campaign.current_phase = phase
                campaign.current_step = step
                campaign.progress = progress
                self._touch_campaign(campaign, "status")

    def set_summary(self, campaign_id: str, summary: str):
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if campaign:
                campaign.summary = summary or ""
                self._touch_campaign(campaign, "status")

    def add_message(self, campaign_id: str, role: str, text: str, files: Optional[List[Dict[str, Any]]] = None):
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign: return None
            msg = AnalysisMessage(campaign_id=campaign_id, role=role, text=text, files=list(files or []), timestamp=time.time())
            session.add(msg)
            self._touch_campaign(campaign, "messages")
            session.flush()
            return self._message_to_dict(msg)

    def update_campaign_settings(self, campaign_id: str, *, name: Optional[str] = None, allowed_agent_ids: Optional[List[str]] = None, config_patch: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign: return None
            if name is not None:
                clean = (name or "").strip()
                if clean: campaign.name = clean
            if allowed_agent_ids is not None: campaign.allowed_agent_ids = list(allowed_agent_ids)
            if config_patch:
                merged = dict(campaign.config or {})
                merged.update(config_patch)
                merged["discord_channel_id"] = str(merged.get("discord_channel_id") or "").strip()
                merged["discord_verbose_threads"] = bool(merged.get("discord_verbose_threads", True))
                merged["discord_thread_id"] = str(merged.get("discord_thread_id") or "").strip()
                campaign.config = merged
            self._touch_campaign(campaign, "settings")
            session.flush()
            session.refresh(campaign)
            return self._campaign_to_dict(campaign)

    @staticmethod
    def _normalize_tags(tags: Optional[List[Any]]) -> List[str]:
        seen = set()
        values: List[str] = []
        for raw in tags or []:
            clean = str(raw or "").strip()
            if not clean or clean.lower() in seen: continue
            seen.add(clean.lower())
            values.append(clean)
        return values

    def _sync_memory_plugin_views(self, session, campaign_id: str):
        data = session.query(AnalysisData).filter_by(campaign_id=campaign_id).first()
        campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
        if not data or not campaign: return
        items = session.query(AnalysisMemoryItem).filter_by(campaign_id=campaign_id).order_by(AnalysisMemoryItem.importance.desc(), AnalysisMemoryItem.updated_at.desc()).limit(80).all()
        edges = session.query(AnalysisMemoryEdge).filter_by(campaign_id=campaign_id).order_by(AnalysisMemoryEdge.created_at.desc()).limit(120).all()
        snapshots = session.query(AnalysisMemorySnapshot).filter_by(campaign_id=campaign_id).order_by(AnalysisMemorySnapshot.created_at.desc()).limit(20).all()
        tasks = session.query(AnalysisAgentTask).filter_by(campaign_id=campaign_id).order_by(AnalysisAgentTask.priority.asc(), AnalysisAgentTask.updated_at.desc()).limit(120).all()
        plugin_data = dict(data.plugin_data or {})
        memory_by_id = {item.id: item for item in items}
        plugin_data["memory_stream"] = [self._memory_item_to_dict(item) for item in items[:40]]
        plugin_data["memory_snapshots"] = [self._memory_snapshot_to_dict(item) for item in snapshots]
        plugin_data["task_flow"] = [self._agent_task_to_dict(item) for item in tasks]
        plugin_data["knowledge_graph"] = [{"id": edge.id, "relation": edge.relation, "source": (memory_by_id.get(edge.source_item_id).title if memory_by_id.get(edge.source_item_id) else f"memory:{edge.source_item_id}"), "target": (memory_by_id.get(edge.target_item_id).title if memory_by_id.get(edge.target_item_id) else f"memory:{edge.target_item_id}"), "metadata": dict(edge.edge_meta or {}), "created_at": edge.created_at} for edge in edges]
        data.plugin_data = plugin_data
        flag_modified(data, "plugin_data")
        self._touch_campaign(campaign, "plugin_data")

    def add_memory_item(self, campaign_id: str, *, memory_type: str, title: str, content: str, artifact_id: Optional[str] = None, scope: str = "campaign", status: str = "active", importance: float = 0.5, tags: Optional[List[Any]] = None, metadata: Optional[Dict[str, Any]] = None, dedupe: bool = True) -> Optional[Dict[str, Any]]:
        clean_title = (title or "").strip()
        clean_content = (content or "").strip()
        if not clean_title and not clean_content: return None
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign: return None
            if dedupe:
                existing = session.query(AnalysisMemoryItem).filter_by(campaign_id=campaign_id, artifact_id=artifact_id, memory_type=str(memory_type or "fact"), title=clean_title).first()
                if existing and (existing.content or "").strip() == clean_content:
                    existing.updated_at = time.time()
                    existing.importance = max(float(existing.importance or 0.0), float(importance or 0.0))
                    merged_meta = dict(existing.memory_meta or {})
                    merged_meta.update(dict(metadata or {}))
                    existing.memory_meta = merged_meta
                    existing.tags = self._normalize_tags(list(existing.tags or []) + list(tags or []))
                    existing.status = status or existing.status
                    self._sync_memory_plugin_views(session, campaign_id)
                    self._touch_campaign(campaign, "memory")
                    session.flush()
                    return self._memory_item_to_dict(existing)
            item = AnalysisMemoryItem(campaign_id=campaign_id, artifact_id=artifact_id, memory_type=str(memory_type or "fact"), scope=str(scope or "campaign"), title=clean_title or clean_content[:120], content=clean_content, status=str(status or "active"), importance=float(importance or 0.0), tags=self._normalize_tags(tags), memory_meta=dict(metadata or {}))
            session.add(item)
            session.flush()
            self._sync_memory_plugin_views(session, campaign_id)
            self._touch_campaign(campaign, "memory")
            session.flush()
            return self._memory_item_to_dict(item)

    def remember_fact(self, campaign_id: str, title: str, content: str, **kwargs) -> Optional[Dict[str, Any]]:
        return self.add_memory_item(campaign_id, memory_type="fact", title=title, content=content, **kwargs)

    def remember_hypothesis(self, campaign_id: str, title: str, content: str, **kwargs) -> Optional[Dict[str, Any]]:
        return self.add_memory_item(campaign_id, memory_type="hypothesis", title=title, content=content, **kwargs)

    def remember_dead_end(self, campaign_id: str, title: str, content: str, **kwargs) -> Optional[Dict[str, Any]]:
        return self.add_memory_item(campaign_id, memory_type="dead_end", title=title, content=content, **kwargs)

    def add_memory_edge(self, campaign_id: str, *, source_item_id: int, target_item_id: int, relation: str, metadata: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        if not source_item_id or not target_item_id or source_item_id == target_item_id: return None
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign: return None
            existing = session.query(AnalysisMemoryEdge).filter_by(campaign_id=campaign_id, source_item_id=source_item_id, target_item_id=target_item_id, relation=str(relation or "references")).first()
            if existing:
                existing.edge_meta = dict(existing.edge_meta or {})
                existing.edge_meta.update(dict(metadata or {}))
                self._sync_memory_plugin_views(session, campaign_id)
                self._touch_campaign(campaign, "memory")
                session.flush()
                return self._memory_edge_to_dict(existing)
            edge = AnalysisMemoryEdge(campaign_id=campaign_id, source_item_id=source_item_id, target_item_id=target_item_id, relation=str(relation or "references"), edge_meta=dict(metadata or {}))
            session.add(edge)
            session.flush()
            self._sync_memory_plugin_views(session, campaign_id)
            self._touch_campaign(campaign, "memory")
            session.flush()
            return self._memory_edge_to_dict(edge)

    def create_memory_snapshot(self, campaign_id: str, *, phase: str, summary: str, metadata: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        clean_summary = (summary or "").strip()
        if not clean_summary: return None
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign: return None
            snapshot = AnalysisMemorySnapshot(campaign_id=campaign_id, phase=str(phase or ""), summary=clean_summary, snapshot_meta=dict(metadata or {}))
            session.add(snapshot)
            session.flush()
            self._sync_memory_plugin_views(session, campaign_id)
            self._touch_campaign(campaign, "memory")
            session.flush()
            return self._memory_snapshot_to_dict(snapshot)

    def list_memory_items(self, campaign_id: str, *, limit: int = 120, memory_types: Optional[List[str]] = None, query: str = "") -> List[Dict[str, Any]]:
        with get_session() as session:
            q = session.query(AnalysisMemoryItem).filter_by(campaign_id=campaign_id)
            if memory_types:
                normalized = [str(item).strip() for item in memory_types if str(item).strip()]
                if normalized: q = q.filter(AnalysisMemoryItem.memory_type.in_(normalized))
            q = q.order_by(AnalysisMemoryItem.importance.desc(), AnalysisMemoryItem.updated_at.desc())
            items = q.limit(max(1, min(limit, 250))).all()
            if query:
                needle = query.lower()
                items = [item for item in items if needle in (item.title or "").lower() or needle in (item.content or "").lower() or any(needle in tag.lower() for tag in list(item.tags or []))]
            return [self._memory_item_to_dict(item) for item in items]

    def search_memory(self, campaign_id: str, query: str, *, limit: int = 12, memory_types: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        needle = (query or "").strip().lower()
        items = self.list_memory_items(campaign_id, limit=250, memory_types=memory_types)
        if not needle: return items[:limit]
        scored: List[tuple[int, Dict[str, Any]]] = []
        for item in items:
            score = 0
            haystacks = [str(item.get("title") or "").lower(), str(item.get("content") or "").lower(), " ".join(str(tag).lower() for tag in item.get("tags") or [])]
            for hay in haystacks:
                if needle in hay: score += 5
                for token in needle.split():
                    if token and token in hay: score += 1
            if score:
                score += int(float(item.get("importance") or 0.0) * 10)
                scored.append((score, item))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [item for _, item in scored[:limit]]

    def list_memory_edges(self, campaign_id: str, *, limit: int = 120) -> List[Dict[str, Any]]:
        with get_session() as session:
            edges = session.query(AnalysisMemoryEdge).filter_by(campaign_id=campaign_id).order_by(AnalysisMemoryEdge.created_at.desc()).limit(max(1, min(limit, 250))).all()
            return [self._memory_edge_to_dict(item) for item in edges]

    def upsert_agent_task(self, campaign_id: str, *, task_key: str, title: str, status: str, owner: str = "system", task_type: str = "workflow", details: str = "", artifact_id: Optional[str] = None, parent_task_id: Optional[str] = None, priority: int = 50, metadata: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        task_key = str(task_key or "").strip()
        if not task_key: return None
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign: return None
            task = session.query(AnalysisAgentTask).filter_by(task_key=task_key, campaign_id=campaign_id).first()
            if not task:
                task = AnalysisAgentTask(campaign_id=campaign_id, task_key=task_key, parent_task_id=parent_task_id, artifact_id=artifact_id, task_type=str(task_type or "workflow"), title=str(title or task_key), status=str(status or "pending"), owner=str(owner or "system"), priority=int(priority), details=str(details or ""), task_meta=dict(metadata or {}))
                session.add(task)
            else:
                task.parent_task_id = parent_task_id or task.parent_task_id
                task.artifact_id = artifact_id or task.artifact_id
                task.task_type = str(task_type or task.task_type)
                task.title = str(title or task.title)
                task.status = str(status or task.status)
                task.owner = str(owner or task.owner)
                task.priority = int(priority)
                task.details = str(details or task.details)
                merged_meta = dict(task.task_meta or {})
                merged_meta.update(dict(metadata or {}))
                task.task_meta = merged_meta
                task.updated_at = time.time()
            session.flush()
            self._sync_memory_plugin_views(session, campaign_id)
            self._touch_campaign(campaign, "tasks")
            session.flush()
            return self._agent_task_to_dict(task)

    def list_agent_tasks(self, campaign_id: str, *, limit: int = 160) -> List[Dict[str, Any]]:
        with get_session() as session:
            tasks = session.query(AnalysisAgentTask).filter_by(campaign_id=campaign_id).order_by(AnalysisAgentTask.priority.asc(), AnalysisAgentTask.updated_at.desc()).limit(max(1, min(limit, 250))).all()
            return [self._agent_task_to_dict(task) for task in tasks]

    def close_agent_tasks(self, campaign_id: str, *, task_type: Optional[str] = None, key_prefix: str = "", keep_keys: Optional[List[str]] = None, status: str = "closed", owner: Optional[str] = None) -> int:
        keep = {str(item).strip() for item in (keep_keys or []) if str(item).strip()}
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign: return 0
            query = session.query(AnalysisAgentTask).filter_by(campaign_id=campaign_id)
            if task_type: query = query.filter_by(task_type=str(task_type))
            if key_prefix: query = query.filter(AnalysisAgentTask.task_key.like(f"{key_prefix}%"))
            updated = 0
            for task in query.all():
                if task.task_key in keep: continue
                if task.status == status: continue
                task.status = status
                if owner: task.owner = owner
                task.updated_at = time.time()
                updated += 1
            if updated:
                self._sync_memory_plugin_views(session, campaign_id)
                self._touch_campaign(campaign, "tasks")
            return updated

    def list_memory_snapshots(self, campaign_id: str, *, limit: int = 24) -> List[Dict[str, Any]]:
        with get_session() as session:
            snapshots = session.query(AnalysisMemorySnapshot).filter_by(campaign_id=campaign_id).order_by(AnalysisMemorySnapshot.created_at.desc()).limit(max(1, min(limit, 100))).all()
            return [self._memory_snapshot_to_dict(item) for item in snapshots]

    def get_memory_context(self, campaign_id: str, *, phase: str = "", limit: int = 16) -> str:
        campaign = self.get_campaign(campaign_id)
        if not campaign:
            return ""
        query_terms: List[str] = []
        for value in (
            phase,
            (campaign.get("current_phase") or ""),
            (campaign.get("current_step") or ""),
            str((campaign.get("config") or {}).get("operator_notes") or ""),
            str((campaign.get("config") or {}).get("operator_instructions") or ""),
        ):
            query_terms.extend([token for token in re.findall(r"[A-Za-z0-9_.:/-]+", value.lower()) if len(token) > 2])

        memory_matches = self.search_memory(campaign_id, " ".join(query_terms[:12]), limit=limit)
        snapshots = self.list_memory_snapshots(campaign_id, limit=4)
        tasks = self.list_agent_tasks(campaign_id, limit=12)
        lines = ["### emmuOEC Memory Context:"]
        if snapshots:
            lines.append("- Recent Snapshots:")
            for snapshot in snapshots:
                lines.append(
                    f"  - [{snapshot.get('phase') or 'phase'}] {snapshot.get('summary') or ''}"
                )
        if memory_matches:
            lines.append("- Persistent Memory:")
            for item in memory_matches:
                title = item.get("title") or item.get("memory_type") or "memory"
                tags = ",".join(item.get("tags") or [])
                tag_suffix = f" tag_suffix={tags}" if tags else ""
                lines.append(
                    f"  - ({item.get('memory_type')}) {title}: {str(item.get('content') or '')[:280]}{tag_suffix}"
                )
        live_tasks = [task for task in tasks if task.get("status") not in {"completed", "closed"}]
        if live_tasks:
            lines.append("- Open Task Flow:")
            for task in live_tasks[:8]:
                lines.append(
                    f"  - [{task.get('status')}] {task.get('title')} :: {str(task.get('details') or '')[:220]}"
                )
        return "\n".join(lines) + "\n"

    def get_allowed_agent_ids(self, campaign_id: str) -> List[str]:
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            return list(campaign.allowed_agent_ids or []) if campaign else []

    def get_discord_channel_id(self, campaign_id: str) -> str:
        campaign = self.get_campaign(campaign_id)
        if not campaign:
            return ""
        return str((campaign.get("config") or {}).get("discord_channel_id") or "").strip()

    def is_discord_verbose_threads(self, campaign_id: str) -> bool:
        campaign = self.get_campaign(campaign_id)
        if not campaign:
            return True
        return bool((campaign.get("config") or {}).get("discord_verbose_threads", True))

    async def _ensure_discord_campaign_thread(self, campaign_id: str) -> str:
        if not NOTIFICATION_MANAGER.discord_enabled:
            return ""
        lock = self._discord_thread_locks.setdefault(campaign_id, asyncio.Lock())
        async with lock:
            campaign = self.get_campaign(campaign_id)
            if not campaign:
                return ""
            config = dict(campaign.get("config") or {})
            channel_id = str(config.get("discord_channel_id") or "").strip()
            if not channel_id:
                return ""
            existing_thread_id = str(config.get("discord_thread_id") or "").strip()
            if existing_thread_id:
                return existing_thread_id
            thread_name = f"emmuOEC-{campaign.get('name') or campaign_id}"
            thread_name = re.sub(r"\s+", " ", thread_name).strip()[:100]
            existing = await NOTIFICATION_MANAGER.get_discord_thread_by_name(channel_id, thread_name)
            if existing:
                self.update_campaign_settings(campaign_id, config_patch={"discord_thread_id": existing})
                return existing
            root_message = await NOTIFICATION_MANAGER.send_discord_channel_message(
                channel_id,
                f"emmuOEC campaign opened: {campaign.get('name') or campaign_id}\nCampaign ID: {campaign_id}",
            )
            if not root_message:
                return ""
            thread = await NOTIFICATION_MANAGER.create_discord_thread(
                channel_id,
                root_message.get("id"),
                thread_name,
            )
            if not thread:
                return ""
            thread_id = str(thread.get("id") or "").strip()
            if thread_id:
                self.update_campaign_settings(campaign_id, config_patch={"discord_thread_id": thread_id})
            return thread_id

    async def send_discord_campaign_message(self, campaign_id: str, message: str) -> bool:
        campaign = self.get_campaign(campaign_id)
        if not campaign:
            return False
        config = dict(campaign.get("config") or {})
        channel_id = str(config.get("discord_channel_id") or "").strip()
        if not channel_id or not str(message or "").strip():
            return False
        if bool(config.get("discord_verbose_threads", True)):
            thread_id = await self._ensure_discord_campaign_thread(campaign_id)
            if thread_id:
                return await NOTIFICATION_MANAGER.send_discord_thread_message(thread_id, message)
        payload = await NOTIFICATION_MANAGER.send_discord_channel_message(channel_id, message)
        return bool(payload)

    def send_discord_campaign_message_sync(self, campaign_id: str, message: str) -> bool:
        try:
            return asyncio.run(self.send_discord_campaign_message(campaign_id, message))
        except RuntimeError:
            return False

    def replace_data_bucket(self, campaign_id: str, bucket: str, data: Any):
        with get_session() as session:
            campaign_data = session.query(AnalysisData).filter_by(campaign_id=campaign_id).first()
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign_data or not campaign or not hasattr(campaign_data, bucket): return
            setattr(campaign_data, bucket, copy.deepcopy(data))
            flag_modified(campaign_data, bucket)
            key = "runtime" if bucket == "runtime_events" else "plugin_data" if bucket == "plugin_data" else "status"
            self._touch_campaign(campaign, key)

    def append_data_item(self, campaign_id: str, bucket: str, item: Any, *, dedupe_key: Optional[str] = None):
        with get_session() as session:
            campaign_data = session.query(AnalysisData).filter_by(campaign_id=campaign_id).first()
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign_data or not campaign or not hasattr(campaign_data, bucket): return
            current = list(getattr(campaign_data, bucket) or [])
            candidate_key = str(item.get(dedupe_key) or "") if dedupe_key and isinstance(item, dict) else str(item) if dedupe_key else None
            duplicate = False
            if candidate_key:
                for existing in current:
                    if isinstance(existing, dict):
                        if str(existing.get(dedupe_key) or "") == candidate_key: duplicate = True; break
                    elif str(existing) == candidate_key: duplicate = True; break
            elif item in current: duplicate = True
            if duplicate: return
            current.append(copy.deepcopy(item))
            setattr(campaign_data, bucket, current)
            flag_modified(campaign_data, bucket)
            key = "runtime" if bucket == "runtime_events" else "status"
            self._touch_campaign(campaign, key)

    def add_plugin_data(self, campaign_id: str, plugin_id: str, data: Any):
        with get_session() as session:
            campaign_data = session.query(AnalysisData).filter_by(campaign_id=campaign_id).first()
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign_data or not campaign: return
            plugin_data = dict(campaign_data.plugin_data or {})
            items = list(plugin_data.get(plugin_id) or [])
            if isinstance(data, list): items.extend(copy.deepcopy(data))
            else: items.append(copy.deepcopy(data))
            plugin_data[plugin_id] = items
            campaign_data.plugin_data = plugin_data
            flag_modified(campaign_data, "plugin_data")
            self._touch_campaign(campaign, "plugin_data")

    def replace_plugin_data(self, campaign_id: str, plugin_id: str, data: Any):
        with get_session() as session:
            campaign_data = session.query(AnalysisData).filter_by(campaign_id=campaign_id).first()
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign_data or not campaign: return
            plugin_data = dict(campaign_data.plugin_data or {})
            plugin_data[plugin_id] = copy.deepcopy(data)
            campaign_data.plugin_data = plugin_data
            flag_modified(campaign_data, "plugin_data")
            self._touch_campaign(campaign, "plugin_data")

    def list_campaigns(self) -> List[Dict[str, Any]]:
        with get_session() as session:
            campaigns = session.query(AnalysisCampaign).order_by(AnalysisCampaign.created_at.desc()).all()
            return [self._campaign_to_dict(campaign) for campaign in campaigns]

    def get_campaign(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            return self._campaign_to_dict(campaign) if campaign else None

    def delete_campaign(self, campaign_id: str) -> bool:
        """Permanently delete a campaign and its workspace."""
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign: return False
            session.query(AnalysisArtifact).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisFinding).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisMessage).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisMemoryEdge).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisMemoryItem).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisMemorySnapshot).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisAgentTask).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisData).filter_by(campaign_id=campaign_id).delete()
            session.delete(campaign)
        try:
            ws_path = os.path.join(self.workspace_root, campaign_id)
            if os.path.exists(ws_path): shutil.rmtree(ws_path, ignore_errors=True)
        except Exception: pass
        return True

    def relaunch_campaign(self, campaign_id: str, full_relaunch: bool = False) -> bool:
        with get_session() as session:
            campaign = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not campaign: return False
            campaign.status, campaign.current_phase, campaign.current_step, campaign.progress, campaign.logs = "Idle", None, None, 0, ""
            session.query(AnalysisFinding).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisMessage).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisMemoryEdge).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisMemoryItem).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisMemorySnapshot).filter_by(campaign_id=campaign_id).delete()
            session.query(AnalysisAgentTask).filter_by(campaign_id=campaign_id).delete()
            for art in session.query(AnalysisArtifact).filter_by(campaign_id=campaign_id).all(): art.status = "Queued"
            data = session.query(AnalysisData).filter_by(campaign_id=campaign_id).first()
            if data:
                data.manifests, data.dependencies, data.secrets, data.services, data.imports, data.sbom, data.runtime_events, data.plugin_data = [], [], [], [], [], [], [], {}
                flag_modified(data, "plugin_data")
        if full_relaunch:
            try:
                base = os.path.join(self.workspace_root, campaign_id)
                for folder in ("expanded", "runtime", "reports", "scratch"):
                    path = os.path.join(base, folder)
                    if os.path.exists(path): shutil.rmtree(path, ignore_errors=True)
            except Exception: pass
        try:
            with get_session() as session:
                dbc = session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
                if dbc: self._touch_campaign(dbc, "status")
        except Exception: pass
        return True

    def get_workspace_context(self, campaign_id: str) -> str:
        campaign = self.get_campaign(campaign_id)
        if not campaign: return ""
        lines = ["### Analysis Campaign Context:", f"- Campaign: `{campaign['name']}`", f"- Status: `{campaign['status']}`", f"- Phase: `{campaign['current_phase'] or 'n/a'}` / `{campaign['current_step'] or 'n/a'}`"]
        artifacts = campaign.get("artifacts") or []
        if artifacts:
            lines.append("- Artifacts:")
            for artifact in artifacts[:8]:
                rel_path = artifact.get("local_path") or artifact.get("source_ref") or artifact.get("id")
                lines.append(f"  - `{artifact.get('artifact_kind')}` | `{artifact.get('status')}` | `{rel_path}`")
        findings = campaign.get("findings") or []
        if findings:
            lines.append("- Existing Findings:")
            for finding in findings[:8]:
                lines.append(f"  - [{finding.get('severity')}] {finding.get('title')} ({finding.get('file_ref') or 'no file'})")
        for key in ("summary", "operator_notes", "operator_instructions"):
            val = str((campaign.get("config") or {}).get(key) or campaign.get(key) or "").strip()
            if val: lines.extend([f"- {key.replace('_',' ').title()}:", val[:1200]])
        memory_context = self.get_memory_context(campaign_id, phase=campaign.get("current_phase") or "", limit=12)
        if memory_context.strip(): lines.append(memory_context.strip())
        return "\n".join(lines) + "\n"

    def list_workspace_entries(self, campaign_id: str, rel_path: str = "") -> List[Dict[str, Any]]:
        workspace = self.ensure_campaign_workspace(campaign_id)["root"]
        requested = os.path.abspath(os.path.join(workspace, rel_path or ""))
        if not requested.startswith(os.path.abspath(workspace)): raise ValueError("Invalid workspace path")
        if not os.path.isdir(requested): return []
        entries = []
        for name in os.listdir(requested):
            abs_path = os.path.join(requested, name)
            rel_item = os.path.relpath(abs_path, workspace).replace("\\", "/")
            item_type = "folder" if os.path.isdir(abs_path) else "file"
            item = {"name": name, "path": rel_item, "type": item_type}
            if item_type == "file":
                try: item["size"] = os.path.getsize(abs_path)
                except OSError: item["size"] = 0
            entries.append(item)
        entries.sort(key=lambda item: (item["type"] != "folder", item["name"].lower()))
        return entries

    def get_workspace_file_content(self, campaign_id: str, rel_path: str) -> Dict[str, Any]:
        workspace = self.ensure_campaign_workspace(campaign_id)["root"]
        abs_path = os.path.abspath(os.path.join(workspace, rel_path or ""))
        if not abs_path.startswith(os.path.abspath(workspace)): raise ValueError("Invalid workspace path")
        if not os.path.isfile(abs_path): raise FileNotFoundError(abs_path)
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as handle: content = handle.read()
        return {"path": os.path.relpath(abs_path, workspace).replace("\\", "/"), "content": content, "size": os.path.getsize(abs_path)}

    def _artifact_to_dict(self, artifact: AnalysisArtifact) -> Dict[str, Any]:
        return {"id": artifact.id, "campaign_id": artifact.campaign_id, "artifact_kind": artifact.artifact_kind, "source_type": artifact.source_type, "source_ref": artifact.source_ref, "local_path": artifact.local_path, "detected_type": artifact.detected_type, "entrypoint": artifact.entrypoint, "status": artifact.status, "metadata": dict(artifact.artifact_meta or {}), "created_at": artifact.created_at}

    def _finding_to_dict(self, finding: AnalysisFinding) -> Dict[str, Any]:
        return {"id": finding.id, "campaign_id": finding.campaign_id, "artifact_id": finding.artifact_id, "status": finding.status, "severity": finding.severity, "category": finding.category, "title": finding.title, "description": finding.description, "evidence": finding.evidence, "file_ref": finding.file_ref, "writeup": finding.writeup, "affected_components": finding.affected_components, "poc": finding.poc, "impact": finding.impact, "recommendation": finding.recommendation, "exploit_status": finding.exploit_status, "exploit_command": finding.exploit_command, "exploit_path": finding.exploit_path, "exploit_output": finding.exploit_output, "exploit_output_path": finding.exploit_output_path, "exploit_log": finding.exploit_log, "metadata": dict(finding.finding_meta or {}), "created_at": finding.created_at, "updated_at": finding.updated_at}

    def _message_to_dict(self, message: AnalysisMessage) -> Dict[str, Any]:
        return {"id": message.id, "campaign_id": message.campaign_id, "role": message.role, "text": message.text, "files": list(message.files or []), "timestamp": message.timestamp}

    def _memory_item_to_dict(self, item: AnalysisMemoryItem) -> Dict[str, Any]:
        return {"id": item.id, "campaign_id": item.campaign_id, "artifact_id": item.artifact_id, "memory_type": item.memory_type, "scope": item.scope, "title": item.title, "content": item.content, "status": item.status, "importance": item.importance, "tags": list(item.tags or []), "metadata": dict(item.memory_meta or {}), "created_at": item.created_at, "updated_at": item.updated_at}

    def _memory_edge_to_dict(self, edge: AnalysisMemoryEdge) -> Dict[str, Any]:
        return {"id": edge.id, "campaign_id": edge.campaign_id, "source_item_id": edge.source_item_id, "target_item_id": edge.target_item_id, "relation": edge.relation, "metadata": dict(edge.edge_meta or {}), "created_at": edge.created_at}

    def _memory_snapshot_to_dict(self, snapshot: AnalysisMemorySnapshot) -> Dict[str, Any]:
        return {"id": snapshot.id, "campaign_id": snapshot.campaign_id, "phase": snapshot.phase, "summary": snapshot.summary, "metadata": dict(snapshot.snapshot_meta or {}), "created_at": snapshot.created_at}

    def _agent_task_to_dict(self, task: AnalysisAgentTask) -> Dict[str, Any]:
        return {"row_id": task.id, "id": task.task_key, "task_key": task.task_key, "campaign_id": task.campaign_id, "parent_task_id": task.parent_task_id, "artifact_id": task.artifact_id, "task_type": task.task_type, "title": task.title, "status": task.status, "owner": task.owner, "priority": task.priority, "details": task.details, "metadata": dict(task.task_meta or {}), "created_at": task.created_at, "updated_at": task.updated_at}

    def _safe_plugin_data(self, raw: Any) -> Dict[str, Any]:
        if isinstance(raw, str):
            try: raw = json.loads(raw)
            except Exception: return {}
        if not isinstance(raw, dict): return {}
        clean = {}
        for key, value in raw.items():
            if isinstance(value, list):
                flattened = []
                for item in value:
                    if isinstance(item, list): flattened.extend(item)
                    else: flattened.append(item)
                clean[key] = flattened
            else: clean[key] = value
        return clean

    def _workspace_files(self, campaign_id: str, limit: int = 160) -> List[Dict[str, Any]]:
        root = self.ensure_campaign_workspace(campaign_id)["root"]
        entries = []
        for dirpath, _, filenames in os.walk(root):
            for filename in filenames:
                abs_path = os.path.join(dirpath, filename)
                try:
                    rel_path = os.path.relpath(abs_path, root).replace("\\", "/")
                    entries.append({"path": rel_path, "size": os.path.getsize(abs_path)})
                except OSError: continue
                if len(entries) >= limit: return entries
        return entries

    def get_wiki_note(self, campaign_id: str) -> str:
        with get_session() as session:
            data = session.query(AnalysisData).filter_by(campaign_id=campaign_id).first()
            return ((data.plugin_data or {}).get("wiki_note") if data and isinstance(data.plugin_data, dict) else "") or ""

    def append_wiki_note(self, campaign_id: str, text: str):
        with get_session() as session:
            data, campaign = session.query(AnalysisData).filter_by(campaign_id=campaign_id).first(), session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not data or not campaign: return
            plugin_data = dict(data.plugin_data or {})
            plugin_data["wiki_note"] = (plugin_data.get("wiki_note", "") + "\n" + text).strip()
            data.plugin_data = plugin_data
            flag_modified(data, "plugin_data")
            self._touch_campaign(campaign, "plugin_data")

    def set_wiki_note(self, campaign_id: str, text: str):
        with get_session() as session:
            data, campaign = session.query(AnalysisData).filter_by(campaign_id=campaign_id).first(), session.query(AnalysisCampaign).filter_by(id=campaign_id).first()
            if not data or not campaign: return
            plugin_data = dict(data.plugin_data or {})
            plugin_data["wiki_note"] = (text or "").strip()
            data.plugin_data = plugin_data
            flag_modified(data, "plugin_data")
            self._touch_campaign(campaign, "plugin_data")

    def _campaign_to_dict(self, campaign: AnalysisCampaign, *, include_messages: bool = True) -> Dict[str, Any]:
        artifacts = [self._artifact_to_dict(item) for item in campaign.artifacts]
        findings = [self._finding_to_dict(item) for item in campaign.findings]
        data = campaign.data
        messages = [self._message_to_dict(item) for item in campaign.messages] if include_messages else []
        memory_items = [self._memory_item_to_dict(item) for item in sorted(campaign.memory_items, key=lambda item: (float(item.importance or 0.0), float(item.updated_at or 0.0)), reverse=True)]
        memory_edges = [self._memory_edge_to_dict(item) for item in sorted(campaign.memory_edges, key=lambda item: float(item.created_at or 0.0), reverse=True)]
        memory_snapshots = [self._memory_snapshot_to_dict(item) for item in sorted(campaign.memory_snapshots, key=lambda item: float(item.created_at or 0.0), reverse=True)]
        agent_tasks = [self._agent_task_to_dict(item) for item in sorted(campaign.agent_tasks, key=lambda item: (int(item.priority or 0), -float(item.updated_at or 0.0)))]
        return {"id": campaign.id, "name": campaign.name, "status": campaign.status, "summary": campaign.summary or "", "intake_mode": campaign.intake_mode, "current_phase": campaign.current_phase, "current_step": campaign.current_step, "progress": campaign.progress, "logs": campaign.logs or "", "allowed_agent_ids": list(campaign.allowed_agent_ids or []), "config": dict(campaign.config or {}), "v": dict(campaign.v or {}), "created_at": campaign.created_at, "updated_at": campaign.updated_at, "artifacts": artifacts, "findings": findings, "messages": messages, "memory_items": memory_items[:160], "memory_edges": memory_edges[:200], "memory_snapshots": memory_snapshots[:40], "agent_tasks": agent_tasks[:160], "dependencies": list((data.dependencies if data else []) or []), "secrets": list((data.secrets if data else []) or []), "services": list((data.services if data else []) or []), "imports": list((data.imports if data else []) or []), "manifests": list((data.manifests if data else []) or []), "runtime_events": list((data.runtime_events if data else []) or []), "sbom": list((data.sbom if data else []) or []), "plugin_data": self._safe_plugin_data(data.plugin_data if data else {}), "workspace_files": self._workspace_files(campaign.id)}

    def stop(self):
        self._stop_flusher = True
        if self._flusher_thread: self._flusher_thread.join(timeout=5.0)


ANALYSIS_MANAGER = AnalysisCampaignManager()
