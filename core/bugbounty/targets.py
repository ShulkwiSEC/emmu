import copy
import os
import re
import time
import uuid
import copy
from typing import Dict, List, Optional,Any
from sqlalchemy.orm.attributes import flag_modified

from core.bugbounty.ai_session import default_target_ai_session, normalize_target_ai_session
from core.core.database import (Finding, SecurityData, SessionLocal, Subdomain,
                                Target, init_db)
from core.bugbounty.target_config import DEFAULT_TARGET_CONFIG, normalize_target_config
from core.bugbounty.web.scanner.normalization import (
    extract_parameter_names,
    normalize_endpoint_url,
    unique_preserve_order,
)
import threading

DEFAULT_WEB_TARGET_CONFIG = dict(DEFAULT_TARGET_CONFIG)

TARGET_SOURCE_ALIASES = {
    "": "other",
    "manual": "other",
    "unknown": "other",
    "other": "other",
    "h1": "hackerone",
    "hacker1": "hackerone",
    "hackerone": "hackerone",
    "intigriti": "intigriti",
    "intgrite": "intigriti",
    "intig": "intigriti",
}


def normalize_target_source(raw: Optional[str]) -> str:
    value = str(raw or "").strip().lower()
    if not value:
        return "other"
    normalized = TARGET_SOURCE_ALIASES.get(value, value)
    normalized = re.sub(r"[^a-z0-9]+", "-", normalized).strip("-")
    return normalized or "other"


def normalize_target_program_name(raw: Optional[str]) -> str:
    return " ".join(str(raw or "").strip().split())[:255]


def normalize_target_program_handle(raw: Optional[str]) -> str:
    value = str(raw or "").strip().lstrip("@").lower()
    value = re.sub(r"\s+", "-", value)
    return value[:255]


def normalize_web_target_config(raw: Optional[Dict]) -> Dict:
    return normalize_target_config(raw)


def _default_mobile_ai_runtime() -> Dict[str, Any]:
    return {
        "enabled": False,
        "status": "idle",
        "lab_profile": "redroid",
        "runtime_base": "wsl2_linux",
        "overlay_mode": "side_timeline",
        "device_source": "",
        "device_label": "",
        "workspace_rel": "lab",
        "lab_id": "",
        "sandbox_id": "",
        "emulator_container": "",
        "agent_container": "",
        "adb_serial": "",
        "adb_host": "",
        "adb_port": 0,
        "novnc_port": 0,
        "vnc_path": "",
        "novnc_url": "",
        "live_view_mode": "",
        "current_action": "",
        "current_tool": "",
        "last_artifact": "",
        "last_heartbeat": 0.0,
        "started_at": 0.0,
        "stopped_at": 0.0,
        "error": "",
        "bridge_logs": "",
        "bridge_logs_raw": "",
    }


def _default_target_ai_session_for(target_id: str = "", target_type: str = "web") -> Dict[str, Any]:
    return default_target_ai_session(target_id=target_id, target_type=target_type)

class TargetManager:
    def __init__(self):
        init_db()
        # Performance caches
        self._pause_cache: Dict[str, tuple] = {}
        self._skip_cache: Dict[str, tuple] = {}
        self._cache_ttl = 5.0 # 5 seconds
        # Log buffering
        self._log_buffer: Dict[str, List[str]] = {}
        self._log_lock = threading.Lock()
        self._last_flush = time.time()
        
        # Flusher state (Lazy started)
        self._stop_flusher = False
        self._flusher_thread = None

    def _ensure_flusher(self):
        if self._flusher_thread is None or not self._flusher_thread.is_alive():
            with self._log_lock:
                if self._flusher_thread is None or not self._flusher_thread.is_alive():
                    self._flusher_thread = threading.Thread(target=self._flusher_loop, daemon=True, name="tm-log-flusher")
                    self._flusher_thread.start()

    def _flusher_loop(self):
        while not self._stop_flusher:
            time.sleep(5.0)
            try:
                self.flush_logs()
            except Exception as e:
                print(f"[TM Flusher] Error: {e}")

    def is_paused(self, target_id: str) -> bool:
        now = time.time()
        if target_id in self._pause_cache:
            val, ts = self._pause_cache[target_id]
            if now - ts < self._cache_ttl:
                return val

        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            res = bool(t.paused) if t else False
            self._pause_cache[target_id] = (res, now)
            return res
        finally:
            session.close()

    def pause_target(self, target_id: str):
        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.paused = 1
                session.commit()
                self._pause_cache.pop(target_id, None)
        finally:
            session.close()

    def resume_target(self, target_id: str):
        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.paused = 0
                session.commit()
                self._pause_cache.pop(target_id, None)
        finally:
            session.close()

    def get_global_stats(self) -> Dict:
        session = SessionLocal()
        try:
            total_targets = session.query(Target).count()
            mobile_targets = session.query(Target).filter(Target.target_type == "mobile").count()
            active_scans = (
                session.query(Target).filter(Target.status == "Scanning").count()
            )
            total_findings = session.query(Finding).count()

            # Count secrets and assets from all SecurityData
            all_sd = session.query(SecurityData).all()
            total_secrets = 0
            total_assets = 0
            for sd in all_sd:
                total_secrets += len(sd.secrets or [])
                total_assets += len(sd.assets or [])

            return {
                "targets": total_targets,
                "mobile_targets": mobile_targets,
                "active_scans": active_scans,
                "findings": total_findings,
                "secrets": total_secrets,
                "assets": total_assets,
            }
        finally:
            session.close()

    @staticmethod
    def _flatten_mobile_findings_data(data: Any) -> List[Dict]:
        flat: List[Dict] = []
        if not isinstance(data, dict):
            return flat

        for category, items in data.items():
            if not isinstance(items, list):
                continue
            for idx, item in enumerate(items):
                if isinstance(item, dict):
                    record = copy.deepcopy(item)
                else:
                    record = {"value": str(item or "")}
                record["category"] = str(record.get("category") or category or "manual")
                if not record.get("id"):
                    seed = (
                        str(record.get("value") or "").strip()
                        or str(record.get("title") or "").strip()
                        or f"{record['category']}-{idx + 1}"
                    )
                    slug = re.sub(r"[^a-z0-9]+", "-", seed.lower()).strip("-") or f"finding-{idx + 1}"
                    record["id"] = f"{record['category']}:{slug[:80]}"
                flat.append(record)
        flat.sort(key=lambda item: float(item.get("updated_at") or item.get("timestamp") or 0), reverse=True)
        return flat

    @classmethod
    def _count_mobile_findings_data(cls, data: Any) -> int:
        return len(cls._flatten_mobile_findings_data(data))

    @staticmethod
    def get_workspace_root(target_id: str) -> str:
        return os.path.abspath(
            os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "workspace", "targets", target_id)
        )

    def _target_to_dict(self, t: Target) -> Dict:
        """Serialize a Target ORM object to a dictionary for UI compatibility."""
        config = normalize_target_config(t.config or {})
        res = {
            "id": t.id,
            "domain": t.domain,
            "source": normalize_target_source(getattr(t, "source", None)),
            "program_name": normalize_target_program_name(getattr(t, "program_name", None)),
            "program_handle": normalize_target_program_handle(getattr(t, "program_handle", None)),
            "target_type": t.target_type,
            "package_name": t.package_name,
            "status": t.status,
            "paused": bool(t.paused),
            "schedule": t.schedule,
            "last_scanned": t.last_scanned,
            "added_at": t.added_at,
            "current_phase": t.current_phase,
            "current_step": t.current_step,
            "scan_progress": t.scan_progress,
            "version": t.version,
            "v": t.v or {},
            "phase_history": t.phase_history or [],
            "intelligence": t.intelligence or {},
            "drift": t.drift or {},
            "logs": t.logs or "",
            "completed_steps": t.completed_steps or [],
            "enabled_steps": t.enabled_steps or [],
            "skipped_steps": t.skipped_steps or [],
            "config": config,
            "workspace_root": self.get_workspace_root(t.id),
            "findings": [],
            "subdomains": [],
            "ips": [],
            "endpoints": [],
            "parameters": [],
            "technologies": [],
            "cloud_resources": [],
            "api_routes": {},
            "screenshots": [],
            "secrets": [],
            "assets": [],
            "js_assets": [],
            "js_findings": [],
            "hunter_logs": [],
            "ports": [],
            "mobile_findings": {},
            "mobile_findings_flat": [],
            "mobile_findings_total": 0,
            "mobile_vulnerabilities": {},
            "mobile_vulnerabilities_flat": [],
            "mobile_vulnerability_count": 0,
            "mobile_ai_runtime": _default_mobile_ai_runtime(),
            "mobile_ai_events": [],
            "mobile_ai_informations": [],
            "ai_session": _default_target_ai_session_for(t.id, t.target_type),
        }

        # Load findings
        for f in t.findings:
            res["findings"].append(
                {
                    "id": f.id,
                    "severity": f.severity,
                    "name": f.name,
                    "description": f.description,
                    "evidence": f.evidence,
                    "timestamp": f.timestamp,
                }
            )

        # Load subdomains
        for s in t.subdomains:
            res["subdomains"].append({
                "domain": s.domain,
                "title": s.title,
                "is_live": bool(s.is_live),
                "is_lfi": bool(s.is_lfi),
                "source": s.source
            })

        # Load SecurityData
        if t.security_data:
            res["ips"] = t.security_data.ips or []
            res["endpoints"] = unique_preserve_order(
                normalize_endpoint_url(ep) for ep in (t.security_data.endpoints or [])
            )
            normalized_params = []
            for param in t.security_data.parameters or []:
                normalized_params.extend(extract_parameter_names(param))
            res["parameters"] = unique_preserve_order(normalized_params)
            res["technologies"] = unique_preserve_order(t.security_data.technologies or [])
            res["cloud_resources"] = t.security_data.cloud_resources or []
            res["api_routes"] = t.security_data.api_routes or {}
            res["screenshots"] = t.security_data.screenshots or []
            res["secrets"] = t.security_data.secrets or []
            res["assets"] = t.security_data.assets or []
            res["js_assets"] = t.security_data.assets or []  # Alias for UI
            res["js_findings"] = t.security_data.js_findings or []
            res["hunter_logs"] = t.security_data.hunter_logs or []
            res["shodan_intel"] = t.security_data.shodan_intel or []
            res["mobile_findings"] = t.security_data.mobile_findings or {}
            res["mobile_findings_flat"] = self._flatten_mobile_findings_data(res["mobile_findings"])
            res["mobile_findings_total"] = len(res["mobile_findings_flat"])
            res["ports"] = t.security_data.ports or []
            
            # Extract plugin_data safely and FLATTEN any weird nested lists from previous bug
            import json
            pd = t.security_data.plugin_data or {}
            if isinstance(pd, str):
                try: pd = json.loads(pd)
                except: pd = {}
            
            clean_pd = {}
            for pk, pv in pd.items():
                if isinstance(pv, list):
                    flat = []
                    for item in pv:
                        if isinstance(item, list): flat.extend(item)
                        else: flat.append(item)
                    clean_pd[pk] = flat
                else: clean_pd[pk] = pv
            res["plugin_data"] = clean_pd
            ai_mobile_findings = clean_pd.get("ai_mobile_findings") or {}
            if not isinstance(ai_mobile_findings, dict):
                ai_mobile_findings = {}
            res["mobile_vulnerabilities"] = ai_mobile_findings
            res["mobile_vulnerabilities_flat"] = self._flatten_mobile_findings_data(ai_mobile_findings)
            res["mobile_vulnerability_count"] = len(res["mobile_vulnerabilities_flat"])
            mobile_ai_runtime = clean_pd.get("mobile_ai_runtime") or {}
            if not isinstance(mobile_ai_runtime, dict):
                mobile_ai_runtime = {}
            res["mobile_ai_runtime"] = {
                **_default_mobile_ai_runtime(),
                **copy.deepcopy(mobile_ai_runtime),
            }
            events = clean_pd.get("mobile_ai_events") or []
            if not isinstance(events, list):
                events = []
            res["mobile_ai_events"] = [
                item for item in copy.deepcopy(events) if isinstance(item, dict)
            ]
            info_items = clean_pd.get("mobile_ai_informations") or []
            if not isinstance(info_items, list):
                info_items = []
            res["mobile_ai_informations"] = [
                item for item in copy.deepcopy(info_items) if isinstance(item, dict)
            ]
            ai_session = clean_pd.get("ai_session") or {}
            if not isinstance(ai_session, dict):
                ai_session = {}
            res["ai_session"] = normalize_target_ai_session(
                ai_session,
                target_id=t.id,
                target_type=t.target_type,
            )

        return res

    def get_all_targets(self, target_type: Optional[str] = None) -> List[Dict]:
        session = SessionLocal()
        try:
            query = session.query(Target)
            if target_type:
                query = query.filter(Target.target_type == target_type)
            targets = query.order_by(Target.added_at.desc()).all()
            return [self._target_to_dict(t) for t in targets]
        finally:
            session.close()

    def list_target_programs(self, target_type: str = "web") -> List[Dict]:
        groups: Dict[str, Dict[str, Any]] = {}
        for target in self.get_all_targets(target_type=target_type):
            program_name = normalize_target_program_name(target.get("program_name"))
            program_handle = normalize_target_program_handle(target.get("program_handle"))
            source = normalize_target_source(target.get("source"))
            key_label = program_name or (f"@{program_handle}" if program_handle else "")
            key = key_label.lower()
            if not key:
                continue
            bucket = groups.setdefault(
                key,
                {
                    "program_name": program_name,
                    "program_handle": program_handle,
                    "source": source,
                    "target_ids": [],
                    "target_count": 0,
                    "findings": 0,
                    "domains": [],
                },
            )
            if program_name and not bucket["program_name"]:
                bucket["program_name"] = program_name
            if program_handle and not bucket["program_handle"]:
                bucket["program_handle"] = program_handle
            bucket["source"] = bucket.get("source") or source
            bucket["target_ids"].append(target["id"])
            bucket["domains"].append(target["domain"])
            bucket["target_count"] += 1
            bucket["findings"] += len(target.get("findings") or [])
        return sorted(
            groups.values(),
            key=lambda item: (
                (item.get("program_name") or f"@{item.get('program_handle') or ''}").lower(),
                item.get("source") or "other",
            ),
        )

    def get_targets_by_program(self, program_name: str, target_type: str = "web") -> List[Dict]:
        clean_name = normalize_target_program_name(program_name).lower()
        clean_handle = normalize_target_program_handle(program_name).lower()
        if not clean_name and not clean_handle:
            return []
        matches: List[Dict] = []
        for target in self.get_all_targets(target_type=target_type):
            target_name = normalize_target_program_name(target.get("program_name")).lower()
            target_handle = normalize_target_program_handle(target.get("program_handle")).lower()
            if (clean_name and target_name == clean_name) or (clean_handle and target_handle == clean_handle):
                matches.append(target)
        return matches

    def get_target(self, target_id: str) -> Optional[Dict]:
        session = SessionLocal()
        try:
            target = session.query(Target).filter(Target.id == target_id).first()
            if target:
                return self._target_to_dict(target)
            return None
        finally:
            session.close()

    def get_target_by_domain(self, domain: str, target_type: str = "web") -> Optional[Dict]:
        session = SessionLocal()
        try:
            target = session.query(Target).filter(Target.domain == domain, Target.target_type == target_type).first()
            if target:
                return self._target_to_dict(target)
            return None
        finally:
            session.close()

    def get_target_by_package(self, package_name: str) -> Optional[Dict]:
        session = SessionLocal()
        try:
            target = session.query(Target).filter(Target.package_name == package_name, Target.target_type == "mobile").first()
            if target:
                return self._target_to_dict(target)
            return None
        finally:
            session.close()

    def get_subdomains(self, target_id: str) -> List[str]:
        session = SessionLocal()
        try:
            subs = (
                session.query(Subdomain).filter(Subdomain.target_id == target_id).all()
            )
            return [s.domain for s in subs]
        finally:
            session.close()

    def get_endpoints(self, target_id: str) -> List[str]:
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            return unique_preserve_order(
                normalize_endpoint_url(ep) for ep in (sd.endpoints or [])
            ) if sd else []
        finally:
            session.close()

    def get_findings(self, target_id: str) -> List[Dict]:
        session = SessionLocal()
        try:
            findings = (
                session.query(Finding).filter(Finding.target_id == target_id).all()
            )
            return [
                {
                    "id": f.id,
                    "name": f.name,
                    "severity": f.severity,
                    "description": f.description,
                }
                for f in findings
            ]
        finally:
            session.close()

    def add_target(
        self,
        domain: str,
        schedule: Optional[str] = None,
        enabled_steps: List[str] = None,
        target_type: str = "web",
        package_name: Optional[str] = None,
        config: Optional[Dict] = None,
        source: Optional[str] = None,
        program_name: Optional[str] = None,
        program_handle: Optional[str] = None,
    ) -> Dict:
        session = SessionLocal()
        try:
            t_id = str(uuid.uuid4())
            new_target = Target(
                id=t_id,
                domain=domain,
                source=normalize_target_source(source),
                program_name=normalize_target_program_name(program_name) or None,
                program_handle=normalize_target_program_handle(program_handle) or None,
                target_type=target_type,
                package_name=package_name,
                schedule=schedule,
                enabled_steps=enabled_steps or [],
                config=normalize_target_config(config or {}),
                added_at=time.time(),
                v={
                    "status": 1,
                    "logs": 1,
                    "findings": 1,
                    "subdomains": 1,
                    "endpoints": 1,
                    "params": 1,
                    "ips": 1,
                    "api": 1,
                    "cloud": 1,
                    "ss": 1,
                    "secrets": 1,
                    "assets": 1,
                    "techs": 1,
                    "source_code": 1,
                    "ai_session": 1,
                },
            )
            session.add(new_target)

            # Init empty security data
            sec_data = SecurityData(target_id=t_id)
            session.add(sec_data)

            session.commit()
            return self._target_to_dict(new_target)
        finally:
            session.close()

    def update_target_status(self, target_id: str, status: str):
        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.status = status
                t.version += 1
                v = dict(t.v or {})
                v["status"] = v.get("status", 0) + 1
                t.v = v
                session.commit()
        finally:
            session.close()

    def reset_target(
        self,
        target_id: str,
        *,
        clear_findings: bool = True,
        clear_subdomains: bool = True,
        clear_security_data: bool = True,
    ):
        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                if clear_findings:
                    session.query(Finding).filter(Finding.target_id == target_id).delete()
                if clear_subdomains:
                    session.query(Subdomain).filter(
                        Subdomain.target_id == target_id
                    ).delete()

                # Reset metadata
                t.logs = ""
                t.current_phase = ""
                t.current_step = ""
                t.scan_progress = 0
                t.status = "Idle"
                t.paused = 0
                t.completed_steps = []
                t.skipped_steps = []
                t.version = 1
                t.config = normalize_target_config(t.config or {})
                t.v = {
                    "status": 1,
                    "logs": 1,
                    "findings": 1,
                    "subdomains": 1,
                    "endpoints": 1,
                    "params": 1,
                    "ips": 1,
                    "api": 1,
                    "cloud": 1,
                    "ss": 1,
                    "ai_mobile_findings": 1,
                    "mobile_ai_runtime": 1,
                    "mobile_ai_events": 1,
                    "mobile_ai_informations": 1,
                    "ai_session": 1,
                }

                # Reset security data
                sd = (
                    session.query(SecurityData)
                    .filter(SecurityData.target_id == target_id)
                    .first()
                )
                if sd and clear_security_data:
                    sd.ips = []
                    sd.parameters = []
                    sd.technologies = []
                    sd.cloud_resources = []
                    sd.api_routes = {}
                    sd.screenshots = []
                    sd.secrets = []
                    sd.assets = []
                    sd.ports = []
                    sd.js_findings = []
                    sd.hunter_logs = []
                    sd.mobile_findings = {}
                    sd.endpoints = []
                    sd.shodan_intel = []
                    sd.plugin_data = {}

                session.commit()
        finally:
            session.close()

    def update_target_phase(
        self, target_id: str, phase: str, step: str, progress: int = 0
    ):
        # Phase priority to prevent UI regression (e.g. Phase 3 -> Phase 1 jumpback)
        PRIORITY = {
            "": 0,
            "Starting": 1,
            "Passive Recon": 2,
            "Active Discovery": 3,
            "Deep Analysis": 4,
            "Security Audit": 4,
            "AI Processing": 5,
            "Completed": 6,
            "Error": 6,
            "Stopped": 6,
        }
        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                new_p = PRIORITY.get(phase, 1)
                old_p = PRIORITY.get(t.current_phase, 0)

                if new_p >= old_p:
                    t.current_phase = phase
                    t.current_step = step

                # Progress is always updated as it is global (0-100%)
                t.scan_progress = progress
                t.version += 1
                v = dict(t.v or {})
                v["status"] = v.get("status", 0) + 1
                t.v = v
                session.commit()
        finally:
            session.close()

    def mark_step_complete(self, target_id: str, step_name: str):
        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                steps = list(t.completed_steps or [])
                if step_name not in steps:
                    steps.append(step_name)
                    t.completed_steps = steps
                    session.commit()
        finally:
            session.close()

    def append_log(self, target_id: str, log_line: str):
        with self._log_lock:
            if target_id not in self._log_buffer:
                self._log_buffer[target_id] = []
            self._log_buffer[target_id].append(log_line)
        
        # Immediate flush if buffer for this target gets very large (prevent memory blowup)
        if len(self._log_buffer.get(target_id, [])) > 500:
            self.flush_logs()

    def flush_logs(self):
        with self._log_lock:
            if not self._log_buffer:
                return
            buffer_copy = dict(self._log_buffer)
            self._log_buffer = {}
            self._last_flush = time.time()

        session = SessionLocal()
        try:
            for tid, lines in buffer_copy.items():
                t = session.query(Target).filter(Target.id == tid).first()
                if t:
                    # OPTIMIZATION: Append all lines in one update
                    new_logs = "\n".join(lines) + "\n"
                    t.logs = (t.logs or "") + new_logs
                    t.version += 1
                    v = dict(t.v or {})
                    v["logs"] = v.get("logs", 0) + 1
                    t.v = v
            session.commit()
        except Exception as e:
            print(f"[DB ERROR] Flush logs failed: {e}")
            session.rollback()
        finally:
            session.close()

    def add_finding(
        self, target_id: str, severity: str, name: str, description: str = ""
    ):
        session = SessionLocal()
        try:
            f = Finding(
                target_id=target_id,
                severity=severity,
                name=name,
                description=description,
                timestamp=time.time(),
            )
            session.add(f)

            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.version += 1
                v = dict(t.v or {})
                v["findings"] = v.get("findings", 0) + 1
                t.v = v

            session.commit()
            return {
                "id": f.id,
                "name": f.name,
                "severity": f.severity,
                "description": f.description,
                "evidence": f.evidence,
                "timestamp": f.timestamp,
            }
        finally:
            session.close()

    def update_finding(
        self,
        target_id: str,
        finding_id: int,
        *,
        severity: Optional[str] = None,
        name: Optional[str] = None,
        description: Optional[str] = None,
        evidence: Optional[str] = None,
    ) -> Optional[Dict]:
        session = SessionLocal()
        try:
            finding = (
                session.query(Finding)
                .filter(Finding.target_id == target_id, Finding.id == finding_id)
                .first()
            )
            if not finding:
                return None

            if severity is not None:
                finding.severity = severity
            if name is not None:
                finding.name = name
            if description is not None:
                finding.description = description
            if evidence is not None:
                finding.evidence = evidence
            finding.timestamp = time.time()

            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.version += 1
                v = dict(t.v or {})
                v["findings"] = v.get("findings", 0) + 1
                t.v = v

            session.commit()
            return {
                "id": finding.id,
                "name": finding.name,
                "severity": finding.severity,
                "description": finding.description,
                "evidence": finding.evidence,
                "timestamp": finding.timestamp,
            }
        finally:
            session.close()

    def delete_finding(self, target_id: str, finding_id: int) -> bool:
        session = SessionLocal()
        try:
            finding = (
                session.query(Finding)
                .filter(Finding.target_id == target_id, Finding.id == finding_id)
                .first()
            )
            if not finding:
                return False

            session.delete(finding)
            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.version += 1
                v = dict(t.v or {})
                v["findings"] = v.get("findings", 0) + 1
                t.v = v
            session.commit()
            return True
        finally:
            session.close()

    def add_subdomain(self, target_id: str, subdomain: str, title: str = None, is_live: bool = False, is_lfi: bool = False, source: str = None):
        session = SessionLocal()
        try:
            subdomain = subdomain.strip().lower()
            exists = (
                session.query(Subdomain)
                .filter(Subdomain.target_id == target_id, Subdomain.domain == subdomain)
                .first()
            )

            if not exists:
                s = Subdomain(
                    target_id=target_id, 
                    domain=subdomain, 
                    title=title, 
                    is_live=1 if is_live else 0,
                    is_lfi=1 if is_lfi else 0,
                    source=source
                )
                session.add(s)

                t = session.query(Target).filter(Target.id == target_id).first()
                if t:
                    t.version += 1
                    v = dict(t.v or {})
                    v["subdomains"] = v.get("subdomains", 0) + 1
                    t.v = v

                session.commit()
            else:
                # Update existing if new info is provided
                if title: exists.title = title
                if is_live: exists.is_live = 1
                if is_lfi: exists.is_lfi = 1
                session.commit()
        finally:
            session.close()

    def update_subdomain(self, target_id: str, subdomain: str, **kwargs):
        session = SessionLocal()
        try:
            subdomain = subdomain.strip().lower()
            # Try exact match first
            s = session.query(Subdomain).filter(Subdomain.target_id == target_id, Subdomain.domain == subdomain).first()
            
            if not s:
                # Fuzzy match: try stripping 'www.' or matching by suffix
                clean_sub = subdomain.replace("www.", "")
                s = session.query(Subdomain).filter(
                    Subdomain.target_id == target_id, 
                    (Subdomain.domain == clean_sub) | (Subdomain.domain == f"www.{clean_sub}")
                ).first()

            if s:
                if 'title' in kwargs: s.title = kwargs['title']
                if 'is_live' in kwargs: s.is_live = 1 if kwargs['is_live'] else 0
                if 'is_lfi' in kwargs: s.is_lfi = 1 if kwargs['is_lfi'] else 0
                session.commit()
        finally:
            session.close()

    def add_ip(self, target_id: str, ip: str):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                ips = list(sd.ips or [])
                if ip not in ips:
                    ips.append(ip)
                    sd.ips = ips

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["ips"] = v.get("ips", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_endpoint(self, target_id: str, endpoint: str):
        endpoint = normalize_endpoint_url(endpoint)
        if not endpoint:
            return
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                urls = unique_preserve_order(
                    normalize_endpoint_url(ep) for ep in (sd.endpoints or [])
                )
                if endpoint not in urls:
                    urls.append(endpoint)
                    sd.endpoints = urls
                    flag_modified(sd, "endpoints")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["endpoints"] = v.get("endpoints", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_parameter(self, target_id: str, param: str, source: str = None):
        # `param` may be a raw parameter name (e.g. "id"), a query fragment,
        # or a full URL. `source` when provided should be the originating URL
        # or snippet to preserve context for UI/forensics.
        names = extract_parameter_names(param)
        if not names and source:
            names = extract_parameter_names(source)
        if not names:
            return
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                # Preserve original parameter strings (full URL fragments or names)
                # but deduplicate by extracted parameter name so we don't lose context
                existing_entries = list(sd.parameters or [])
                existing_names = []
                for existing in existing_entries:
                    existing_names.extend(extract_parameter_names(existing))
                existing_names = unique_preserve_order(existing_names)

                added = 0
                # If any of the extracted names are new, append a contextual
                # entry (prefer `source` if provided, otherwise the `param`).
                for name in names:
                    if name in existing_names:
                        continue
                    entry_to_store = source if source else param
                    existing_entries.append(entry_to_store)
                    existing_names.append(name)
                    added += 1
                    # only append once per call even if multiple new names
                    break

                if added:
                    sd.parameters = existing_entries
                    flag_modified(sd, "parameters")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["params"] = v.get("params", 0) + added
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_api_route(self, target_id: str, prefix: str, endpoint: str):
        def _listify(value):
            if value is None:
                return []
            if isinstance(value, list):
                return value
            return [value]

        def _unique(seq):
            out = []
            seen = set()
            for item in seq:
                key = str(item)
                if key in seen:
                    continue
                seen.add(key)
                out.append(item)
            return out

        def _coerce_routes(raw):
            routes = raw if isinstance(raw, dict) else {}
            normalized = {}
            for node_key, node_value in routes.items():
                if isinstance(node_value, list):
                    endpoint_map = {}
                    for legacy_url in node_value:
                        key = f"GET {legacy_url}"
                        endpoint_map[key] = {
                            "id": key,
                            "node": node_key,
                            "path": legacy_url,
                            "url": legacy_url,
                            "methods": ["GET"],
                            "parameters": [],
                            "body_fields": [],
                            "body_preview": "",
                            "auth_headers": [],
                            "auth_parameters": [],
                            "auth_mode": "none",
                            "source_url": "",
                            "source_fragment_url": "",
                            "source_snippet": "",
                            "source_kind": "legacy",
                            "timestamp": time.time(),
                        }
                    normalized[node_key] = {
                        "node": node_key,
                        "host": node_key,
                        "endpoints": endpoint_map,
                        "sources": [],
                        "updated_at": time.time(),
                    }
                    continue

                if not isinstance(node_value, dict):
                    continue

                endpoint_map = node_value.get("endpoints", {})
                if isinstance(endpoint_map, list):
                    rebuilt = {}
                    for item in endpoint_map:
                        if not isinstance(item, dict):
                            continue
                        item_id = item.get("id") or f"{','.join(item.get('methods') or ['GET'])} {item.get('url') or item.get('path') or ''}"
                        rebuilt[item_id] = item
                    endpoint_map = rebuilt

                normalized[node_key] = {
                    "node": node_value.get("node") or node_key,
                    "host": node_value.get("host") or node_key,
                    "endpoints": endpoint_map if isinstance(endpoint_map, dict) else {},
                    "sources": _listify(node_value.get("sources")),
                    "updated_at": node_value.get("updated_at") or time.time(),
                }
            return normalized

        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                routes = _coerce_routes(sd.api_routes or {})

                if isinstance(endpoint, dict):
                    route_data = dict(endpoint)
                else:
                    route_data = {
                        "node": prefix,
                        "path": endpoint,
                        "url": endpoint,
                        "methods": ["GET"],
                        "parameters": [],
                        "body_fields": [],
                        "body_preview": "",
                        "auth_headers": [],
                        "auth_parameters": [],
                        "auth_mode": "none",
                        "source_url": "",
                        "source_fragment_url": "",
                        "source_snippet": "",
                        "source_kind": "legacy",
                        "timestamp": time.time(),
                    }

                node_key = route_data.get("node") or prefix
                methods = _unique([str(m).upper() for m in _listify(route_data.get("methods")) if str(m).strip()]) or ["GET"]
                endpoint_url = route_data.get("url") or route_data.get("path") or ""
                endpoint_id = route_data.get("id") or f"{','.join(methods)} {endpoint_url}"

                node_entry = routes.get(node_key) or {
                    "node": node_key,
                    "host": node_key,
                    "endpoints": {},
                    "sources": [],
                    "updated_at": time.time(),
                }

                existing = node_entry["endpoints"].get(endpoint_id, {})
                merged = {
                    "id": endpoint_id,
                    "node": node_key,
                    "path": route_data.get("path") or existing.get("path") or endpoint_url,
                    "url": endpoint_url or existing.get("url") or "",
                    "methods": methods if methods else existing.get("methods", ["GET"]),
                    "parameters": _unique(_listify(existing.get("parameters")) + _listify(route_data.get("parameters"))),
                    "body_fields": _unique(_listify(existing.get("body_fields")) + _listify(route_data.get("body_fields"))),
                    "body_preview": route_data.get("body_preview") or existing.get("body_preview") or "",
                    "auth_headers": _unique(_listify(existing.get("auth_headers")) + _listify(route_data.get("auth_headers"))),
                    "auth_parameters": _unique(_listify(existing.get("auth_parameters")) + _listify(route_data.get("auth_parameters"))),
                    "auth_mode": route_data.get("auth_mode") or existing.get("auth_mode") or "none",
                    "source_url": route_data.get("source_url") or existing.get("source_url") or "",
                    "source_fragment_url": route_data.get("source_fragment_url") or existing.get("source_fragment_url") or "",
                    "source_snippet": route_data.get("source_snippet") or existing.get("source_snippet") or "",
                    "source_kind": route_data.get("source_kind") or existing.get("source_kind") or "unknown",
                    "timestamp": route_data.get("timestamp") or existing.get("timestamp") or time.time(),
                }

                node_entry["endpoints"][endpoint_id] = merged
                source_url = merged.get("source_url")
                if source_url:
                    node_entry["sources"] = _unique(_listify(node_entry.get("sources")) + [source_url])
                node_entry["host"] = route_data.get("host") or node_entry.get("host") or node_key
                node_entry["updated_at"] = time.time()
                routes[node_key] = node_entry

                sd.api_routes = routes
                flag_modified(sd, "api_routes")

                t = session.query(Target).filter(Target.id == target_id).first()
                if t:
                    t.version += 1
                    v = dict(t.v or {})
                    v["api"] = v.get("api", 0) + 1
                    t.v = v
                session.commit()
        finally:
            session.close()

    def add_cloud_resource(self, target_id: str, resource: str):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                res = list(sd.cloud_resources or [])
                if resource not in res:
                    res.append(resource)
                    sd.cloud_resources = res
                    flag_modified(sd, "cloud_resources")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["cloud"] = v.get("cloud", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def skip_step(self, target_id: str, step_name: str):
        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                skips = list(t.skipped_steps or [])
                if step_name not in skips:
                    skips.append(step_name)
                    t.skipped_steps = skips
                    flag_modified(t, "skipped_steps")
                    session.commit()
                    self._skip_cache.pop(target_id, None)
                    self.append_log(target_id, f"⏩ Step '{step_name}' marked for skipping.")
        finally:
            session.close()

    def is_step_skipped(self, target_id: str, step_name: str) -> bool:
        now = time.time()
        if target_id in self._skip_cache:
            skips, ts = self._skip_cache[target_id]
            if now - ts < self._cache_ttl:
                return step_name in skips

        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            skips = t.skipped_steps or [] if t else []
            self._skip_cache[target_id] = (skips, now)
            return step_name in skips
        finally:
            session.close()

    def add_hunter_log(self, target_id: str, hunter_name: str, message: str):
        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            if t and t.security_data:
                logs = list(t.security_data.hunter_logs or [])
                logs.append({
                    "timestamp": time.time(),
                    "hunter": hunter_name,
                    "message": message
                })
                # Keep last 50
                t.security_data.hunter_logs = logs[-50:]
                flag_modified(t.security_data, "hunter_logs")
                session.commit()
        finally:
            session.close()

    def add_screenshot(self, target_id: str, ss_path: str):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                ss = list(sd.screenshots or [])
                if ss_path not in ss:
                    ss.append(ss_path)
                    sd.screenshots = ss
                    flag_modified(sd, "screenshots")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["ss"] = v.get("ss", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_technology(self, target_id: str, tech: str):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                techs = list(sd.technologies or [])
                if tech not in techs:
                    techs.append(tech)
                    sd.technologies = techs
                    flag_modified(sd, "technologies")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["techs"] = v.get("techs", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_secret(self, target_id: str, secret: str):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                secrets = list(sd.secrets or [])
                if secret not in secrets:
                    secrets.append(secret)
                    sd.secrets = secrets
                    flag_modified(sd, "secrets")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["secrets"] = v.get("secrets", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_port(self, target_id: str, port: str):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                ports = list(sd.ports or [])
                if port not in ports:
                    ports.append(port)
                    sd.ports = ports
                    flag_modified(sd, "ports")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["ports"] = v.get("ports", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_js_asset(self, target_id: str, asset: str):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                assets = list(sd.assets or [])
                if asset not in assets:
                    assets.append(asset)
                    sd.assets = assets
                    flag_modified(sd, "assets")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["assets"] = v.get("assets", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_js_finding(self, target_id: str, finding_line: str):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                findings = list(sd.js_findings or [])
                if finding_line not in findings:
                    findings.append(finding_line)
                    sd.js_findings = findings
                    flag_modified(sd, "js_findings")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["js_findings"] = v.get("js_findings", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_shodan_intel(self, target_id: str, intel_item: Dict):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                intel = list(sd.shodan_intel or [])
                # Avoid duplicates by dork and ip
                is_duplicate = any(
                    i.get("dork") == intel_item.get("dork") and i.get("ip") == intel_item.get("ip") 
                    for i in intel
                )
                if not is_duplicate:
                    intel.append(intel_item)
                    sd.shodan_intel = intel
                    flag_modified(sd, "shodan_intel")

                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["shodan"] = v.get("shodan", 0) + 1
                        t.v = v
                    session.commit()
        finally:
            session.close()

    def add_mobile_finding(self, target_id: str, category: str, item: Any):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if sd:
                import copy
                data = copy.deepcopy(sd.mobile_findings or {})
                if category not in data:
                    data[category] = []
                item_val = item.get('value') if isinstance(item, dict) else item

                exists = any(
                    (i.get('value') if isinstance(i, dict) else i) == item_val
                    for i in data[category]
                )
                if not exists:
                    data[category].append(item)
                    # CRITICAL: Create completely new object tree for SQLAlchemy
                    sd.mobile_findings = copy.deepcopy(data)
                    # Force SQLAlchemy to mark as dirty (sometimes needed for JSON)
                    from sqlalchemy.orm.attributes import flag_modified
                    flag_modified(sd, "mobile_findings")
                    t = session.query(Target).filter(Target.id == target_id).first()
                    if t:
                        t.version += 1
                        v = dict(t.v or {})
                        v["mobile_findings"] = v.get("mobile_findings", 0) + 1
                        t.v = v

                    session.commit()
                    return True
                else:
                    return False
        except Exception as e:
            session.rollback()
            print(f"[DB ERROR] {e}")
            raise
        finally:
            session.close()
        return False

    def update_target_config(self, target_id: str, config_patch: Dict[str, Any]) -> Optional[Dict]:
        session = SessionLocal()
        try:
            target = session.query(Target).filter(Target.id == target_id).first()
            if not target:
                return None
            merged = normalize_target_config({**normalize_target_config(target.config or {}), **dict(config_patch or {})})
            target.config = merged
            flag_modified(target, "config")
            target.version += 1
            session.commit()
            return self._target_to_dict(target)
        finally:
            session.close()

    def update_ai_session(self, target_id: str, session_patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        session = SessionLocal()
        try:
            target = session.query(Target).filter(Target.id == target_id).first()
            if not target:
                return None
            sd = session.query(SecurityData).filter(SecurityData.target_id == target_id).first()
            if not sd:
                return None

            pd = sd.plugin_data
            if isinstance(pd, str):
                import json
                try:
                    pd = json.loads(pd)
                except Exception:
                    pd = {}
            else:
                pd = dict(pd or {})

            current = normalize_target_ai_session(
                pd.get("ai_session") or {},
                target_id=target_id,
                target_type=target.target_type,
            )
            merged = normalize_target_ai_session(
                {**current, **dict(session_patch or {})},
                target_id=target_id,
                target_type=target.target_type,
            )
            pd["ai_session"] = merged
            sd.plugin_data = pd
            flag_modified(sd, "plugin_data")

            target.version += 1
            cv = dict(target.v or {})
            cv["ai_session"] = cv.get("ai_session", 0) + 1
            target.v = cv
            session.commit()
            return merged
        finally:
            session.close()

    def append_ai_session_message(
        self,
        target_id: str,
        role: str,
        text: str,
        *,
        provider: str = "",
        kind: str = "chat",
        max_messages: int = 200,
    ) -> Optional[Dict[str, Any]]:
        clean_text = str(text or "").strip()
        if not clean_text:
            return None

        session = SessionLocal()
        try:
            target = session.query(Target).filter(Target.id == target_id).first()
            if not target:
                return None
            sd = session.query(SecurityData).filter(SecurityData.target_id == target_id).first()
            if not sd:
                return None

            pd = sd.plugin_data
            if isinstance(pd, str):
                import json
                try:
                    pd = json.loads(pd)
                except Exception:
                    pd = {}
            else:
                pd = dict(pd or {})

            current = normalize_target_ai_session(
                pd.get("ai_session") or {},
                target_id=target_id,
                target_type=target.target_type,
                max_messages=max_messages,
            )
            record = {
                "id": f"msg-{int(time.time() * 1000)}",
                "role": str(role or "assistant").strip().lower() or "assistant",
                "text": clean_text,
                "provider": str(provider or "").strip(),
                "kind": str(kind or "chat").strip().lower() or "chat",
                "timestamp": time.time(),
            }
            messages = list(current.get("messages") or [])
            messages.append(record)
            if max_messages > 0:
                messages = messages[-max_messages:]
            current["messages"] = messages
            if record["role"] == "assistant":
                current["last_reply"] = clean_text
                current["last_provider"] = record["provider"]
            elif record["role"] == "user":
                current["last_operator_message"] = clean_text

            pd["ai_session"] = normalize_target_ai_session(
                current,
                target_id=target_id,
                target_type=target.target_type,
                max_messages=max_messages,
            )
            sd.plugin_data = pd
            flag_modified(sd, "plugin_data")

            target.version += 1
            cv = dict(target.v or {})
            cv["ai_session"] = cv.get("ai_session", 0) + 1
            target.v = cv
            session.commit()
            return pd["ai_session"]
        finally:
            session.close()

    def update_target_settings(
        self,
        target_id: str,
        *,
        domain: Optional[str] = None,
        package_name: Optional[str] = None,
        source: Optional[str] = None,
        program_name: Optional[str] = None,
        program_handle: Optional[str] = None,
        schedule: Optional[str] = None,
        enabled_steps: Optional[List[str]] = None,
        config_patch: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict]:
        session = SessionLocal()
        try:
            target = session.query(Target).filter(Target.id == target_id).first()
            if not target:
                return None

            if domain is not None:
                clean_domain = str(domain or "").strip().lower()
                if not clean_domain:
                    raise ValueError("Domain is required")
                duplicate = (
                    session.query(Target)
                    .filter(
                        Target.id != target_id,
                        Target.domain == clean_domain,
                        Target.target_type == target.target_type,
                    )
                    .first()
                )
                if duplicate:
                    raise ValueError("Another target already uses this domain")
                target.domain = clean_domain

            if package_name is not None:
                clean_package = str(package_name or "").strip()
                if not clean_package:
                    raise ValueError("Package name is required")
                duplicate = (
                    session.query(Target)
                    .filter(
                        Target.id != target_id,
                        Target.package_name == clean_package,
                        Target.target_type == target.target_type,
                    )
                    .first()
                )
                if duplicate:
                    raise ValueError("Another target already uses this package name")
                target.package_name = clean_package
                if target.target_type == "mobile":
                    target.domain = clean_package

            if source is not None:
                target.source = normalize_target_source(source)

            if program_name is not None:
                target.program_name = normalize_target_program_name(program_name) or None

            if program_handle is not None:
                target.program_handle = normalize_target_program_handle(program_handle) or None

            if schedule == "none":
                schedule = None
            if schedule not in (None, "daily", "weekly"):
                raise ValueError("Invalid schedule")
            target.schedule = schedule

            if enabled_steps is not None:
                target.enabled_steps = [str(step).strip() for step in enabled_steps if str(step).strip()]
                flag_modified(target, "enabled_steps")

            if config_patch is not None:
                merged = normalize_target_config(
                    {**normalize_target_config(target.config or {}), **dict(config_patch or {})}
                )
                target.config = merged
                flag_modified(target, "config")

            target.version += 1
            session.commit()
            return self._target_to_dict(target)
        finally:
            session.close()

    def save_mobile_finding(self, target_id: str, category: str, item: Any):
        session = SessionLocal()
        try:
            sd = (
                session.query(SecurityData)
                .filter(SecurityData.target_id == target_id)
                .first()
            )
            if not sd:
                return False

            pd = sd.plugin_data
            if isinstance(pd, str):
                import json
                try:
                    pd = json.loads(pd)
                except Exception:
                    pd = {}
            else:
                pd = dict(pd or {})

            data = copy.deepcopy(pd.get("ai_mobile_findings") or {})
            if not isinstance(data, dict):
                data = {}

            normalized = copy.deepcopy(item) if isinstance(item, dict) else {"value": str(item or "")}
            category = str(category or normalized.get("category") or "manual").strip() or "manual"
            normalized["category"] = category

            finding_id = str(normalized.get("id") or "").strip()
            match_value = str(
                normalized.get("value")
                or normalized.get("title")
                or normalized.get("description")
                or ""
            ).strip()

            bucket = list(data.get(category) or [])
            updated = False
            for idx, existing in enumerate(bucket):
                if not isinstance(existing, dict):
                    existing = {"value": str(existing or "")}
                existing_id = str(existing.get("id") or "").strip()
                existing_value = str(
                    existing.get("value")
                    or existing.get("title")
                    or existing.get("description")
                    or ""
                ).strip()
                if (finding_id and finding_id == existing_id) or (match_value and match_value == existing_value):
                    merged = copy.deepcopy(existing)
                    for key, value in normalized.items():
                        if value is None:
                            continue
                        if isinstance(value, str) and not value.strip() and key not in {"markdown", "description"}:
                            continue
                        merged[key] = value
                    bucket[idx] = merged
                    updated = True
                    break

            if not updated:
                bucket.append(normalized)

            data[category] = bucket
            pd["ai_mobile_findings"] = copy.deepcopy(data)
            sd.plugin_data = pd
            flag_modified(sd, "plugin_data")

            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.version += 1
                v = dict(t.v or {})
                v["ai_mobile_findings"] = v.get("ai_mobile_findings", 0) + 1
                t.v = v

            session.commit()
            return True
        except Exception as e:
            session.rollback()
            print(f"[DB ERROR] {e}")
            raise
        finally:
            session.close()

    def update_mobile_ai_runtime(self, target_id: str, runtime_patch: Dict[str, Any]) -> bool:
        session = SessionLocal()
        try:
            sd = session.query(SecurityData).filter(SecurityData.target_id == target_id).first()
            if not sd:
                return False

            pd = sd.plugin_data
            if isinstance(pd, str):
                import json
                try:
                    pd = json.loads(pd)
                except Exception:
                    pd = {}
            else:
                pd = dict(pd or {})
            current = pd.get("mobile_ai_runtime") or {}
            if not isinstance(current, dict):
                current = {}
            merged = {
                **_default_mobile_ai_runtime(),
                **copy.deepcopy(current),
                **dict(runtime_patch or {}),
            }
            pd["mobile_ai_runtime"] = merged
            sd.plugin_data = pd
            flag_modified(sd, "plugin_data")

            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.version += 1
                cv = dict(t.v or {})
                cv["mobile_ai_runtime"] = cv.get("mobile_ai_runtime", 0) + 1
                t.v = cv
            session.commit()
            return True
        finally:
            session.close()

    def append_mobile_ai_event(self, target_id: str, event: Dict[str, Any], max_events: int = 400) -> bool:
        session = SessionLocal()
        try:
            sd = session.query(SecurityData).filter(SecurityData.target_id == target_id).first()
            if not sd:
                return False

            pd = sd.plugin_data
            if isinstance(pd, str):
                import json
                try:
                    pd = json.loads(pd)
                except Exception:
                    pd = {}
            else:
                pd = dict(pd or {})
            events = pd.get("mobile_ai_events") or []
            if not isinstance(events, list):
                events = []
            events = [item for item in copy.deepcopy(events) if isinstance(item, dict)]
            record = dict(event or {})
            events.append(record)
            if max_events > 0:
                events = events[-max_events:]
            pd["mobile_ai_events"] = events
            sd.plugin_data = pd
            flag_modified(sd, "plugin_data")

            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.version += 1
                cv = dict(t.v or {})
                cv["mobile_ai_events"] = cv.get("mobile_ai_events", 0) + 1
                t.v = cv
            session.commit()
            return True
        finally:
            session.close()

    def save_mobile_ai_information(self, target_id: str, item: Dict[str, Any]) -> bool:
        session = SessionLocal()
        try:
            sd = session.query(SecurityData).filter(SecurityData.target_id == target_id).first()
            if not sd:
                return False

            pd = sd.plugin_data
            if isinstance(pd, str):
                import json
                try:
                    pd = json.loads(pd)
                except Exception:
                    pd = {}
            else:
                pd = dict(pd or {})

            items = pd.get("mobile_ai_informations") or []
            if not isinstance(items, list):
                items = []
            items = [record for record in copy.deepcopy(items) if isinstance(record, dict)]
            normalized = copy.deepcopy(item) if isinstance(item, dict) else {"title": str(item or "")}
            record_id = str(normalized.get("id") or "").strip()
            updated = False
            for idx, existing in enumerate(items):
                existing_id = str(existing.get("id") or "").strip()
                if record_id and record_id == existing_id:
                    merged = copy.deepcopy(existing)
                    for key, value in normalized.items():
                        if value is None:
                            continue
                        merged[key] = value
                    items[idx] = merged
                    updated = True
                    break
            if not updated:
                items.insert(0, normalized)

            pd["mobile_ai_informations"] = items
            sd.plugin_data = pd
            flag_modified(sd, "plugin_data")

            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.version += 1
                cv = dict(t.v or {})
                cv["mobile_ai_informations"] = cv.get("mobile_ai_informations", 0) + 1
                t.v = cv
            session.commit()
            return True
        finally:
            session.close()

    def delete_target(self, target_id: str):
        session = SessionLocal()
        try:
            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                session.delete(t)
                session.commit()
        finally:
            session.close()


    def add_plugin_data(self, target_id: str, plugin_id: str, data: Dict):
        session = SessionLocal()
        try:
            import json
            from sqlalchemy.orm.attributes import flag_modified
            sd = session.query(SecurityData).filter(SecurityData.target_id == target_id).first()
            if sd:
                pd = sd.plugin_data
                if isinstance(pd, str):
                    try: pd = json.loads(pd)
                    except: pd = {}
                else:
                    pd = dict(pd or {})
                    
                items = list(pd.get(plugin_id, []))
                # Store newer items at the start
                added_count = 1
                if isinstance(data, list):
                    items = data + items
                    added_count = len(data)
                else:
                    items.insert(0, data)
                
                pd[plugin_id] = items
                sd.plugin_data = pd
                flag_modified(sd, "plugin_data")
                
                t = session.query(Target).filter(Target.id == target_id).first()
                if t:
                    t.version += 1
                    cv = dict(t.v or {})
                    cv[plugin_id] = cv.get(plugin_id, 0) + added_count
                    t.v = cv
                session.commit()
        finally:
            session.close()

    def replace_plugin_data(self, target_id: str, plugin_id: str, data: Any):
        session = SessionLocal()
        try:
            import json

            sd = session.query(SecurityData).filter(SecurityData.target_id == target_id).first()
            if not sd:
                return

            pd = sd.plugin_data
            if isinstance(pd, str):
                try:
                    pd = json.loads(pd)
                except Exception:
                    pd = {}
            else:
                pd = dict(pd or {})

            pd[plugin_id] = data
            sd.plugin_data = pd
            flag_modified(sd, "plugin_data")

            t = session.query(Target).filter(Target.id == target_id).first()
            if t:
                t.version += 1
                cv = dict(t.v or {})
                cv[plugin_id] = len(data) if isinstance(data, list) else 1
                t.v = cv
            session.commit()
        finally:
            session.close()

    def stop(self):
        """Clean shutdown of background threads."""
        self._stop_flusher = True
        if hasattr(self, '_flusher_thread'):
            self._flusher_thread.join(timeout=2.0)
        self.flush_logs()

TARGET_MANAGER = TargetManager()
