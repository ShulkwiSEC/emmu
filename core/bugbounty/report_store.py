# core/bugbounty/report_store.py
"""
File-backed Bug Bounty Report Store for EMMU.

Manages the lifecycle of vulnerability reports from draft → staged → submitted.
Reports are stored as individual JSON files in workspace/reports/.
"""

import copy
import json
import logging
import os
import re
import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger("emmu.report_store")

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
REPORTS_DIR = os.path.join(BASE_DIR, "workspace", "reports")

VALID_PLATFORMS = ("hackerone", "intigriti")
VALID_STATUSES = ("draft", "staged", "submitted", "failed")
VALID_SEVERITIES = ("none", "low", "medium", "high", "critical")
VALID_SOURCE_TYPES = ("web", "mobile", "oec")


def _ensure_reports_dir():
    os.makedirs(REPORTS_DIR, exist_ok=True)


def _report_path(report_id: str) -> str:
    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", str(report_id or ""))
    return os.path.join(REPORTS_DIR, f"{safe_id}.json")


def _new_report_id() -> str:
    return f"RPT-{uuid.uuid4().hex[:12].upper()}"


def _now_iso() -> str:
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


class ReportStore:
    """Thread-safe, file-backed bug bounty report manager."""

    def __init__(self):
        _ensure_reports_dir()

    # --- CRUD ---

    def create_report(
        self,
        *,
        title: str,
        platform: str,
        program_handle: str,
        severity_rating: str = "medium",
        vulnerability_information: str = "",
        impact: str = "",
        weakness_id: Optional[int] = None,
        structured_scope_id: Optional[int] = None,
        source_type: str = "web",
        source_target_id: str = "",
        finding_id: str = "",
    ) -> Dict[str, Any]:
        """Create a new draft report and persist it."""
        _ensure_reports_dir()
        report_id = _new_report_id()
        now = _now_iso()

        platform_clean = str(platform or "").strip().lower()
        if platform_clean not in VALID_PLATFORMS:
            platform_clean = "hackerone"

        severity_clean = str(severity_rating or "medium").strip().lower()
        if severity_clean not in VALID_SEVERITIES:
            severity_clean = "medium"

        source_clean = str(source_type or "web").strip().lower()
        if source_clean not in VALID_SOURCE_TYPES:
            source_clean = "web"

        report = {
            "id": report_id,
            "title": str(title or "Untitled Report").strip(),
            "platform": platform_clean,
            "program_handle": str(program_handle or "").strip(),
            "severity_rating": severity_clean,
            "vulnerability_information": str(vulnerability_information or "").strip(),
            "impact": str(impact or "").strip(),
            "weakness_id": weakness_id,
            "structured_scope_id": structured_scope_id,
            "status": "draft",
            "source_type": source_clean,
            "source_target_id": str(source_target_id or "").strip(),
            "finding_id": str(finding_id or "").strip(),
            "created_at": now,
            "updated_at": now,
            "submitted_at": None,
            "platform_report_id": None,
            "platform_url": None,
            "submission_error": None,
        }

        self._save(report)
        logger.info("Created report %s (%s) for %s", report_id, platform_clean, program_handle)
        return copy.deepcopy(report)

    def get_report(self, report_id: str) -> Optional[Dict[str, Any]]:
        """Load a report by ID."""
        path = _report_path(report_id)
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception as exc:
            logger.error("Failed to load report %s: %s", report_id, exc)
            return None

    def list_reports(
        self,
        *,
        status: Optional[str] = None,
        platform: Optional[str] = None,
        source_type: Optional[str] = None,
        source_target_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List reports with optional filters, newest first."""
        _ensure_reports_dir()
        results: List[Dict[str, Any]] = []
        for fname in os.listdir(REPORTS_DIR):
            if not fname.endswith(".json"):
                continue
            path = os.path.join(REPORTS_DIR, fname)
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    report = json.load(fh)
            except Exception:
                continue

            if status and report.get("status") != status:
                continue
            if platform and report.get("platform") != platform:
                continue
            if source_type and report.get("source_type") != source_type:
                continue
            if source_target_id and report.get("source_target_id") != source_target_id:
                continue

            results.append(report)

        results.sort(key=lambda r: r.get("created_at", ""), reverse=True)
        return results[:limit]

    def update_report(self, report_id: str, **fields) -> Optional[Dict[str, Any]]:
        """Update a draft or staged report. Returns updated report or None."""
        report = self.get_report(report_id)
        if not report:
            return None
        if report["status"] == "submitted":
            logger.warning("Cannot edit submitted report %s", report_id)
            return None

        allowed_fields = {
            "title", "program_handle", "severity_rating", "vulnerability_information",
            "impact", "weakness_id", "structured_scope_id", "source_type",
            "source_target_id", "finding_id", "platform",
        }

        for key, value in fields.items():
            if key in allowed_fields:
                if key == "severity_rating":
                    value = str(value or "medium").strip().lower()
                    if value not in VALID_SEVERITIES:
                        continue
                if key == "platform":
                    value = str(value or "").strip().lower()
                    if value not in VALID_PLATFORMS:
                        continue
                report[key] = value

        report["updated_at"] = _now_iso()
        self._save(report)
        return copy.deepcopy(report)

    def delete_report(self, report_id: str) -> bool:
        """Delete a draft or staged report. Cannot delete submitted reports."""
        report = self.get_report(report_id)
        if not report:
            return False
        if report["status"] == "submitted":
            logger.warning("Cannot delete submitted report %s", report_id)
            return False

        path = _report_path(report_id)
        try:
            os.remove(path)
            logger.info("Deleted report %s", report_id)
            return True
        except Exception as exc:
            logger.error("Failed to delete report %s: %s", report_id, exc)
            return False

    # --- Lifecycle ---

    def stage_report(self, report_id: str) -> Optional[Dict[str, Any]]:
        """Promote a draft report to 'staged' status after validation."""
        report = self.get_report(report_id)
        if not report:
            return None
        if report["status"] not in ("draft", "staged"):
            return None

        # Validate required fields
        errors = []
        if not report.get("title"):
            errors.append("title is required")
        if not report.get("program_handle"):
            errors.append("program_handle is required")
        if not report.get("vulnerability_information"):
            errors.append("vulnerability_information is required")
        if errors:
            logger.warning("Report %s failed staging validation: %s", report_id, errors)
            return None

        report["status"] = "staged"
        report["updated_at"] = _now_iso()
        self._save(report)
        logger.info("Report %s staged for review", report_id)
        return copy.deepcopy(report)

    def mark_submitted(
        self,
        report_id: str,
        platform_report_id: Optional[str] = None,
        platform_url: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Mark a staged report as submitted (called after successful API call)."""
        report = self.get_report(report_id)
        if not report:
            return None

        report["status"] = "submitted"
        report["submitted_at"] = _now_iso()
        report["platform_report_id"] = platform_report_id
        report["platform_url"] = platform_url
        report["submission_error"] = None
        report["updated_at"] = _now_iso()
        self._save(report)
        logger.info("Report %s marked as submitted (platform ID: %s)", report_id, platform_report_id)
        return copy.deepcopy(report)

    def mark_failed(self, report_id: str, error: str) -> Optional[Dict[str, Any]]:
        """Mark a report submission as failed."""
        report = self.get_report(report_id)
        if not report:
            return None

        report["status"] = "failed"
        report["submission_error"] = str(error or "Unknown error")
        report["updated_at"] = _now_iso()
        self._save(report)
        logger.warning("Report %s submission failed: %s", report_id, error)
        return copy.deepcopy(report)

    # --- Stats ---

    def get_report_stats(self) -> Dict[str, Any]:
        """Get aggregate report statistics for the dashboard."""
        all_reports = self.list_reports(limit=10000)

        by_status = {"draft": 0, "staged": 0, "submitted": 0, "failed": 0}
        by_platform = {"hackerone": 0, "intigriti": 0}
        by_severity = {"none": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}

        for report in all_reports:
            status = report.get("status", "draft")
            by_status[status] = by_status.get(status, 0) + 1

            platform = report.get("platform", "hackerone")
            by_platform[platform] = by_platform.get(platform, 0) + 1

            severity = report.get("severity_rating", "medium")
            by_severity[severity] = by_severity.get(severity, 0) + 1

        return {
            "total": len(all_reports),
            "by_status": by_status,
            "by_platform": by_platform,
            "by_severity": by_severity,
            "latest_reports": all_reports[:5],
        }

    # --- Internal ---

    def _save(self, report: Dict[str, Any]):
        """Persist report to disk."""
        _ensure_reports_dir()
        path = _report_path(report["id"])
        try:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, ensure_ascii=False)
        except Exception as exc:
            logger.error("Failed to save report %s: %s", report["id"], exc)


# Singleton
REPORT_STORE = ReportStore()
