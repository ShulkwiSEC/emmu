import json
import logging
import os
import shutil
import subprocess
import threading
import time
import uuid
import asyncio
from datetime import datetime, timedelta
import base64
from typing import Any, Dict
from urllib.parse import quote
import yaml


import psutil
import requests
from core.emmu.agents.specialists import SpecialistRegistry
from core.core.orchestrator import run_prompt_with_fallback
from flask import (Flask, flash, jsonify, redirect, render_template, request,
                   send_from_directory, session, url_for)

from core.bugbounty.target_config import normalize_target_config
from core.bugbounty.targets import (TARGET_MANAGER, normalize_target_program_handle,
                                    normalize_target_program_name,
                                    normalize_target_source)
from core.bugbounty.report_store import REPORT_STORE
from core.bugbounty.workspace_terminal import TERMINAL_MANAGER
from core.core.config import Config
from core.emmu.achievements import ACHIEVEMENT_MANAGER
from core.emmu.writeups import WRITEUP_MANAGER
from core.bugbounty.web.scanner import PIPELINE
from core.bugbounty.web.ai_workflow import AI_WORKFLOW_MANAGER
from core.bugbounty.mobile import MOBILE_PIPELINE, MOBILE_AI_WORKFLOW_MANAGER, MOBILE_LAB_MANAGER
from core.bugbounty.web.scanner.plugin_registry import PLUGIN_REGISTRY
from core.bugbounty.mobile.patterns import CATEGORIES
from core.emmuOEC import ANALYSIS_MANAGER, ANALYSIS_PIPELINE, ANALYSIS_PLUGIN_REGISTRY
from core.core.missions import MISSION_MANAGER
from core.core.manager import EMMU_MANAGER
from integrations import INTEGRATIONS
from core.emmu.agents.factory import AgentFactory
from utils.issues_template import load_issue_templates
from core.bugbounty.utils.integration.bugbounty_programs_suggestions import fetch_bugbounty_suggestions


from core.emmu.chat import CHAT_MANAGER
from core.ctf.manager import CTF_MANAGER
from core.core.database import CTFEvent, CTFChallenge, SessionLocal


# Define paths relative to project root
BASE_DIR = os.path.dirname(os.path.dirname(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")
DOCS_SITE_DIR = os.path.join(BASE_DIR, "site")

app = Flask(__name__, template_folder=TEMPLATE_DIR, static_folder=STATIC_DIR)
app.secret_key = os.urandom(24)

# --- Jinja Filters ---

@app.template_filter('format_datetime')
def format_datetime_filter(ts):
    if not ts:
        return ""
    return datetime.fromtimestamp(ts).strftime('%Y-%m-%dT%H:%M')

# --- Helpers ---


def _target_workspace_root(target_id: str) -> str:
    root = os.path.abspath(os.path.join(BASE_DIR, "workspace", "targets", target_id))
    os.makedirs(root, exist_ok=True)
    return root


def _ensure_target_workspace_layout(target_id: str) -> Dict[str, str]:
    root = _target_workspace_root(target_id)
    mapping = {"root": root}
    for folder in ("ai", "reports", "notes", "terminal", "lab"):
        path = os.path.join(root, folder)
        os.makedirs(path, exist_ok=True)
        mapping[folder] = path
    return mapping


def _resolve_target_workspace_path(target_id: str, rel_path: str = "") -> str:
    root = _target_workspace_root(target_id)
    resolved = os.path.abspath(os.path.join(root, str(rel_path or "")))
    if not resolved.startswith(root):
        raise ValueError("Invalid path")
    return resolved


def _list_target_workspace_entries(target_id: str, rel_path: str = "") -> list[Dict[str, str]]:
    target_dir = _resolve_target_workspace_path(target_id, rel_path)
    if not os.path.exists(target_dir) or not os.path.isdir(target_dir):
        return []
    entries = []
    for item in os.listdir(target_dir):
        item_path = os.path.join(target_dir, item)
        entries.append(
            {
                "name": item,
                "type": "folder" if os.path.isdir(item_path) else "file",
                "path": os.path.relpath(item_path, _target_workspace_root(target_id)).replace("\\", "/"),
            }
        )
    entries.sort(key=lambda row: (row["type"] != "folder", row["name"].lower()))
    return entries


def _target_scratchpad_path(target_id: str) -> str:
    """Return canonical scratchpad path for a Bug Bounty target (web or mobile)."""
    target_dir = os.path.join(BASE_DIR, "workspace", "targets", str(target_id or "").strip())
    os.makedirs(target_dir, exist_ok=True)
    return os.path.join(target_dir, "scratchpad.md")


def _oec_scratchpad_path(campaign_id: str) -> str:
    """Return canonical scratchpad path for an OEC campaign."""
    campaign = ANALYSIS_MANAGER.get_campaign(campaign_id)
    if campaign and campaign.get("workspace"):
        target_dir = os.path.join(campaign["workspace"], "ai")
    else:
        target_dir = os.path.join(BASE_DIR, "workspace", "targets", str(campaign_id or "").strip())
    os.makedirs(target_dir, exist_ok=True)
    return os.path.join(target_dir, "scratchpad.md")



def _preferred_python_cmd() -> str:
    return "python" if os.name == "nt" else "python3"

def queue_target_cleanup(tid, delete_apk=False, preserve_source=False, preserve_entries=None):
    """Background cleanup of target filesystem data"""
    preserve_entries = set(preserve_entries or [])

    def background_task(target_id, clean_apk, keep_source):
        try:
            # Workspace cleanup
            ws_base = os.path.join(BASE_DIR, "workspace", "targets")
            ws_path = os.path.join(ws_base, target_id)
            
            if os.path.exists(ws_path):
                if keep_source:
                    # Granular cleanup: delete everything EXCEPT preserved folders.
                    for item in os.listdir(ws_path):
                        if item == "source" or item in preserve_entries:
                            continue
                        item_path = os.path.join(ws_path, item)
                        try:
                            if os.path.isdir(item_path): shutil.rmtree(item_path, ignore_errors=True)
                            else: os.remove(item_path)
                        except: pass
                elif preserve_entries:
                    for item in os.listdir(ws_path):
                        if item in preserve_entries:
                            continue
                        item_path = os.path.join(ws_path, item)
                        try:
                            if os.path.isdir(item_path):
                                shutil.rmtree(item_path, ignore_errors=True)
                            else:
                                os.remove(item_path)
                        except Exception:
                            pass
                else:
                    # Move to a temporary name first to free up the path immediately
                    temp_tid = f"{target_id}_del_{uuid.uuid4().hex}"
                    temp_path = os.path.join(ws_base, temp_tid)
                    try:
                        os.rename(ws_path, temp_path)
                        shutil.rmtree(temp_path, ignore_errors=True)
                    except:
                        # If rename fails (e.g. across filesystems), just delete directly
                        shutil.rmtree(ws_path, ignore_errors=True)
            
            if clean_apk:
                # Delete uploaded APK if exists
                apk_path = os.path.join(BASE_DIR, "workspace", "uploads", f"{target_id}.apk")
                if os.path.exists(apk_path):
                    os.remove(apk_path)
        except Exception as e:
            logging.error(f"Background cleanup error for {target_id}: {e}")

    threading.Thread(target=background_task, args=(tid, delete_apk, preserve_source), daemon=True).start()


def get_mcp_count():
    mcp_path = os.path.join(BASE_DIR, "mcp.json")
    if os.path.exists(mcp_path):
        try:
            with open(mcp_path, "r") as f:
                data = json.load(f)
                return len(data.get("mcpServers", {}))
        except:
            pass
    return 0


def _get_target_pipeline(target):
    return MOBILE_PIPELINE if target and target.get("target_type") == "mobile" else PIPELINE


def _get_target_ai_manager(target):
    if target and target.get("target_type") == "mobile":
        return MOBILE_AI_WORKFLOW_MANAGER
    return AI_WORKFLOW_MANAGER


def _get_uploaded_apk_path(target_id):
    apk_path = os.path.abspath(os.path.join(BASE_DIR, "workspace", "uploads", f"{target_id}.apk"))
    return apk_path if os.path.exists(apk_path) else None


def _stop_target_scan(target):
    pipeline = _get_target_pipeline(target)
    pipeline.stop_scan(target["id"])
    AI_WORKFLOW_MANAGER.stop_workflow(target["id"])
    MOBILE_AI_WORKFLOW_MANAGER.stop_workflow(target["id"])
    if target and target.get("target_type") == "mobile":
        try:
            MOBILE_LAB_MANAGER.stop_lab(target["id"])
        except Exception:
            pass


def _start_target_scan(target):
    _ensure_target_workspace_layout(target["id"])
    AI_WORKFLOW_MANAGER.stop_workflow(target["id"])
    MOBILE_AI_WORKFLOW_MANAGER.stop_workflow(target["id"])
    TARGET_MANAGER.resume_target(target["id"])
    TARGET_MANAGER.update_target_status(target["id"], "Scanning")

    if target.get("target_type") == "mobile":
        MOBILE_PIPELINE.start_scan(
            target["id"],
            target["package_name"],
            apk_path=_get_uploaded_apk_path(target["id"]),
        )
    else:
        PIPELINE.start_scan(target["id"], target["domain"])


def _get_analysis_agent_choices():
    choices = []
    seen = set()
    for agent in AgentFactory.get_available_agents_metadata():
        item = {
            "id": agent.get("id"),
            "name": agent.get("name"),
            "type": "LLM",
            "description": agent.get("description") or "",
        }
        if item["id"] and item["id"] not in seen:
            choices.append(item)
            seen.add(item["id"])
    return choices


def _get_oec_bridge_choices():
    choices = []
    seen = set()
    for bridge in BridgeRegistry.get_all_bridges():
        bridge_id = str(bridge.get("id") or "").strip()
        if not bridge_id or bridge_id in seen:
            continue
        seen.add(bridge_id)
        choices.append(
            {
                "id": bridge_id,
                "name": bridge.get("name") or bridge_id,
                "description": bridge.get("description") or "",
                "enabled": bool(bridge.get("enabled")),
                "active": bool(bridge.get("active")),
                "backend_label": bridge.get("backend_label") or "",
            }
        )
    return choices


def _get_default_oec_bridge_ids():
    return [item["id"] for item in _get_oec_bridge_choices() if item.get("enabled")]


def _coerce_oec_loop_max(raw_value, default=10):
    if raw_value in (None, ""):
        return default
    try:
        value = int(raw_value)
    except (TypeError, ValueError):
        return default
    if value < 0:
        return default
    return min(value, 1000)


def _severity_rank(value: str) -> int:
    ordering = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    return ordering.get(str(value or "info").lower(), 1)


def _build_oec_dashboard_highlights():
    campaigns = ANALYSIS_MANAGER.list_campaigns()
    file_rows: Dict[tuple[str, str], Dict[str, Any]] = {}
    issue_rows: Dict[tuple[str, str], Dict[str, Any]] = {}

    for campaign in campaigns:
        for finding in campaign.get("findings") or []:
            severity = str(finding.get("severity") or "info").lower()
            severity_score = _severity_rank(severity)
            file_ref = str(finding.get("file_ref") or "").strip()
            if file_ref:
                key = (campaign["id"], file_ref)
                row = file_rows.setdefault(
                    key,
                    {
                        "campaign_id": campaign["id"],
                        "campaign_name": campaign["name"],
                        "file_ref": file_ref,
                        "severity": severity,
                        "severity_score": severity_score,
                        "count": 0,
                    },
                )
                row["count"] += 1
                if severity_score > row["severity_score"]:
                    row["severity"] = severity
                    row["severity_score"] = severity_score

            title = str(finding.get("title") or "Unnamed issue").strip()
            key = (campaign["id"], title)
            row = issue_rows.setdefault(
                key,
                {
                    "campaign_id": campaign["id"],
                    "campaign_name": campaign["name"],
                    "title": title,
                    "summary": str(finding.get("description") or title).strip(),
                    "severity": severity,
                    "severity_score": severity_score,
                    "count": 0,
                },
            )
            row["count"] += 1
            if severity_score > row["severity_score"]:
                row["severity"] = severity
                row["severity_score"] = severity_score
                row["summary"] = str(finding.get("description") or row["summary"]).strip()

    top_files = sorted(
        file_rows.values(),
        key=lambda item: (-item["severity_score"], -item["count"], item["campaign_name"], item["file_ref"]),
    )[:3]
    top_issues = sorted(
        issue_rows.values(),
        key=lambda item: (-item["severity_score"], -item["count"], item["campaign_name"], item["title"]),
    )[:3]
    return top_files, top_issues


def _serve_docs_site(asset_path: str = ""):
    docs_root = os.path.abspath(DOCS_SITE_DIR)
    if not os.path.isdir(docs_root):
        return "Documentation site is not built yet. Run `mkdocs build` first.", 503

    rel_path = str(asset_path or "").strip().lstrip("/")
    candidates = []
    if not rel_path:
        candidates.append("index.html")
    else:
        candidates.append(rel_path)
        if rel_path.endswith("/"):
            candidates.append(f"{rel_path}index.html")
        elif not os.path.splitext(rel_path)[1]:
            candidates.append(f"{rel_path}/index.html")
            candidates.append(f"{rel_path}.html")

    seen = set()
    for candidate in candidates:
        normalized = os.path.normpath(candidate).replace("\\", "/").lstrip("/")
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        absolute = os.path.abspath(os.path.join(docs_root, normalized))
        if not absolute.startswith(docs_root):
            continue
        if os.path.isfile(absolute):
            return send_from_directory(docs_root, normalized)

    return "Documentation page not found.", 404





# --- Public Route ---


@app.route("/")
def propaganda():
    video_dir = os.path.join(STATIC_DIR, "videos")
    videos = []
    if os.path.exists(video_dir):
        videos = [f for f in os.listdir(video_dir) if f.endswith(".mp4")]

    # Add some safe "branding" metrics
    metrics = {
        "uptime": "99.9%",
        "threats_blocked": "42,000+",
        "specialists_ready": len(SpecialistRegistry.get_all()),
        "mcp_nodes": get_mcp_count(),
    }
    return render_template(
        "ui/propaganda.html",
        active_page="propaganda",
        videos=videos,
        metrics=metrics,
        achievements=ACHIEVEMENT_MANAGER.get_achievements(),
    )

# PWA/TWA Support routes
@app.route('/sw.js')
def sw():
    return app.send_static_file('sw.js')

@app.route('/manifest.json')
def manifest():
    return app.send_static_file('manifest.json')


@app.route("/docs")
@app.route("/docs/")
def public_docs_index():
    return _serve_docs_site()


@app.route("/docs/<path:asset_path>")
def public_docs_asset(asset_path):
    return _serve_docs_site(asset_path)


@app.route("/integrations")
def integration_list():
    if not session.get("authed"):
        return redirect(url_for("login"))

    status_list = []
    for key, info in INTEGRATIONS.items():
        is_running = False
        if info["process"] and info["process"].poll() is None:
            is_running = True

        status_list.append(
            {
                "id": key,
                "name": info["name"],
                "description": info["description"],
                "path": info["path"],
                "running": is_running,
            }
        )
    return render_template(
        "ui/integrations.html", active_page="integrations", integrations=status_list
    )


@app.route("/writeups")
def public_writeups():
    return render_template(
        "ui/writeups.html",
        active_page="writeups",
        writeups=WRITEUP_MANAGER.get_writeups(),
    )


@app.route("/writeup/<writeup_id>")
def public_writeup_detail(writeup_id):
    writeup = WRITEUP_MANAGER.get_writeup(writeup_id)
    if not writeup:
        return "Writeup not found", 404
    return render_template(
        "ui/writeup_detail.html", active_page="writeups", writeup=writeup
    )


# --- Auth Routes ---


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form.get("password") == Config.UI_PASSWORD:
            session["authed"] = True
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid engine access key", "error")
    return render_template("ui/login.html")


@app.route("/logout")
def logout():
    session.pop("authed", None)
    return redirect(url_for("login"))


@app.before_request
def check_auth():
    # Public routes
    public_endpoints = [
        "login",
        "propaganda",
        "sw.js",
        "manifest.json",
        "feedback",
        "static",
        "api_logs",
        "api_stats",
        "public_writeups",
        "public_writeup_detail",
        "api_missions",
        "public_docs_index",
        "public_docs_asset",
    ]
    if request.endpoint in public_endpoints or request.path.startswith("/docs") or request.path.startswith("/static") or request.path.endswith("json") or request.path.endswith("js") or request.path.endswith("css") or request.path.endswith("png"):
        return

    if not session.get("authed"):
        return redirect(url_for("login"))


# --- Dashboard ---


@app.route("/dashboard")
def dashboard():
    ctf_stats = CTF_MANAGER.get_global_stats()
    top_oec_files, top_oec_issues = _build_oec_dashboard_highlights()
    report_stats = REPORT_STORE.get_report_stats()
    return render_template(
        "ui/dashboard.html",
        active_page="dashboard",
        agents_count=len(SpecialistRegistry.get_all()),
        mcp_count=get_mcp_count(),
        emmu_stats=TARGET_MANAGER.get_global_stats(),
        ctf_stats=ctf_stats,
        top_oec_files=top_oec_files,
        top_oec_issues=top_oec_issues,
        report_stats=report_stats,
    )


@app.route("/api/stats")
def api_stats():
    # Only allow stats for authed users or public limited stats
    cpu = psutil.cpu_percent()
    mem = psutil.virtual_memory().percent
    disk = psutil.disk_usage("/").percent
    return jsonify({"cpu": cpu, "memory": mem, "disk": disk, "timestamp": time.time()})


# --- Bug Bounty Reports API ---


@app.route("/api/reports", methods=["GET", "POST"])
def api_list_reports():
    """List reports (GET) or create a new report (POST)."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        try:
            report = REPORT_STORE.create_report(
                title=data.get("title", ""),
                platform=data.get("platform", "hackerone"),
                program_handle=data.get("program_handle", ""),
                severity_rating=data.get("severity_rating", "medium"),
                vulnerability_information=data.get("vulnerability_information", ""),
                impact=data.get("impact", ""),
                weakness_id=data.get("weakness_id"),
                structured_scope_id=data.get("structured_scope_id"),
                source_type=data.get("source_type", "web"),
                source_target_id=data.get("source_target_id", ""),
                finding_id=data.get("finding_id", ""),
            )
            return jsonify({"status": "created", "report": report}), 201
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    # GET — list reports
    status = request.args.get("status", "").strip() or None
    platform = request.args.get("platform", "").strip() or None
    source_type = request.args.get("source_type", "").strip() or None
    source_target_id = request.args.get("target_id", "").strip() or None
    limit = min(int(request.args.get("limit", 50)), 200)
    reports = REPORT_STORE.list_reports(
        status=status, platform=platform, source_type=source_type,
        source_target_id=source_target_id, limit=limit,
    )
    return jsonify({"count": len(reports), "reports": reports})


@app.route("/api/reports/<report_id>")
def api_get_report(report_id):
    """Get full report detail."""
    report = REPORT_STORE.get_report(report_id)
    if not report:
        return jsonify({"error": "Report not found"}), 404
    return jsonify(report)


@app.route("/api/reports/<report_id>", methods=["PUT"])
def api_update_report(report_id):
    """Update report fields."""
    data = request.get_json(silent=True) or {}
    report = REPORT_STORE.update_report(report_id, **data)
    if not report:
        existing = REPORT_STORE.get_report(report_id)
        if not existing:
            return jsonify({"error": "Report not found"}), 404
        return jsonify({"error": f"Cannot edit report with status '{existing['status']}'"}), 400
    return jsonify({"status": "updated", "report": report})


@app.route("/api/reports/<report_id>", methods=["DELETE"])
def api_delete_report(report_id):
    """Delete a draft/staged report."""
    success = REPORT_STORE.delete_report(report_id)
    if not success:
        existing = REPORT_STORE.get_report(report_id)
        if not existing:
            return jsonify({"error": "Report not found"}), 404
        return jsonify({"error": f"Cannot delete report with status '{existing['status']}'"}), 400
    return jsonify({"status": "deleted", "report_id": report_id})


@app.route("/api/reports/<report_id>/submit", methods=["POST"])
def api_submit_report(report_id):
    """Submit a staged report to the platform. Requires confirm=true in body."""
    data = request.get_json(silent=True) or {}
    confirm = data.get("confirm", False)

    if not confirm:
        return jsonify({
            "error": "Submission blocked",
            "message": "Operator confirmation required. Send {'confirm': true} to authorize.",
        }), 403

    report = REPORT_STORE.get_report(report_id)
    if not report:
        return jsonify({"error": "Report not found"}), 404

    if report["status"] not in ("staged", "failed"):
        return jsonify({"error": f"Report must be staged. Current status: {report['status']}"}), 400

    platform = report["platform"]

    if platform == "intigriti":
        REPORT_STORE.mark_submitted(report_id, platform_report_id="manual", platform_url="")
        return jsonify({
            "status": "submitted",
            "platform": "intigriti",
            "message": "Report marked as submitted. Submit manually via the Intigriti portal.",
            "report": REPORT_STORE.get_report(report_id),
        })

    if platform == "hackerone":
        try:
            from integrations.bugbounty.hackerone import HackerOneClient
            client = HackerOneClient()
            result = client.create_report(
                team_handle=report["program_handle"],
                title=report["title"],
                vulnerability_information=report["vulnerability_information"],
                impact=report.get("impact", ""),
                severity_rating=report["severity_rating"],
                weakness_id=report.get("weakness_id"),
                structured_scope_id=report.get("structured_scope_id"),
            )
            platform_id = result.get("data", {}).get("id", "")
            platform_url = f"https://hackerone.com/reports/{platform_id}" if platform_id else ""
            REPORT_STORE.mark_submitted(report_id, platform_report_id=str(platform_id), platform_url=platform_url)
            return jsonify({
                "status": "submitted",
                "platform": "hackerone",
                "platform_report_id": platform_id,
                "platform_url": platform_url,
                "report": REPORT_STORE.get_report(report_id),
            })
        except Exception as exc:
            REPORT_STORE.mark_failed(report_id, str(exc))
            return jsonify({"error": str(exc), "report": REPORT_STORE.get_report(report_id)}), 502

    return jsonify({"error": f"Unsupported platform: {platform}"}), 400


# --- Scratchpad API (Agent Memory) ---


@app.route("/api/targets/<target_id>/scratchpad", methods=["GET"])
def api_target_scratchpad_get(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    path = _target_scratchpad_path(target_id)
    if not os.path.exists(path):
        return jsonify({"ok": True, "content": "", "last_modified": None, "path": path})
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        last_modified = os.path.getmtime(path)
        return jsonify({"ok": True, "content": content, "last_modified": last_modified, "path": path})
    except Exception as e:
        logging.error(f"[SCRATCHPAD GET] {target_id}: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500


@app.route("/api/targets/<target_id>/scratchpad", methods=["POST"])
def api_target_scratchpad_save(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    data = request.json or {}
    content = data.get("content", "")
    path = _target_scratchpad_path(target_id)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        logging.info(f"[SCRATCHPAD SAVED VIA UI] target={target_id}, len={len(content)}")
        return jsonify({"ok": True, "message": "Scratchpad saved."})
    except Exception as e:
        logging.error(f"[SCRATCHPAD SAVE] {target_id}: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500


@app.route("/api/targets/<target_id>/scratchpad", methods=["DELETE"])
def api_target_scratchpad_clear(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    path = _target_scratchpad_path(target_id)
    try:
        if os.path.exists(path):
            os.remove(path)
            logging.info(f"[SCRATCHPAD CLEARED VIA UI] target={target_id}")
        return jsonify({"ok": True, "message": "Scratchpad cleared."})
    except Exception as e:
        logging.error(f"[SCRATCHPAD CLEAR] {target_id}: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500


@app.route("/api/oec/<campaign_id>/scratchpad", methods=["GET"])
@app.route("/api/emmuOEC/<campaign_id>/scratchpad", methods=["GET"])
def api_oec_scratchpad_get(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    path = _oec_scratchpad_path(campaign_id)
    if not os.path.exists(path):
        return jsonify({"ok": True, "content": "", "last_modified": None, "path": path})
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        last_modified = os.path.getmtime(path)
        return jsonify({"ok": True, "content": content, "last_modified": last_modified, "path": path})
    except Exception as e:
        logging.error(f"[SCRATCHPAD OEC GET] {campaign_id}: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500


@app.route("/api/oec/<campaign_id>/scratchpad", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/scratchpad", methods=["POST"])
def api_oec_scratchpad_save(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    data = request.json or {}
    content = data.get("content", "")
    path = _oec_scratchpad_path(campaign_id)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        logging.info(f"[SCRATCHPAD OEC SAVED VIA UI] campaign={campaign_id}, len={len(content)}")
        return jsonify({"ok": True, "message": "Scratchpad saved."})
    except Exception as e:
        logging.error(f"[SCRATCHPAD OEC SAVE] {campaign_id}: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500


@app.route("/api/oec/<campaign_id>/scratchpad", methods=["DELETE"])
@app.route("/api/emmuOEC/<campaign_id>/scratchpad", methods=["DELETE"])
def api_oec_scratchpad_clear(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    path = _oec_scratchpad_path(campaign_id)
    try:
        if os.path.exists(path):
            os.remove(path)
            logging.info(f"[SCRATCHPAD OEC CLEARED VIA UI] campaign={campaign_id}")
        return jsonify({"ok": True, "message": "Scratchpad cleared."})
    except Exception as e:
        logging.error(f"[SCRATCHPAD OEC CLEAR] {campaign_id}: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500



# --- MCP Configuration ---


@app.route("/mcp", methods=["GET", "POST"])
async def mcp_config():
    mcp_path = os.path.join(BASE_DIR, "mcp.json")
    if request.method == "POST":
        action = request.form.get("action")
        server_name = request.form.get("name")

        if action == "toggle":
            if os.path.exists(mcp_path):
                with open(mcp_path, "r") as f:
                    data = json.load(f)

                if server_name in data.get("mcpServers", {}):
                    server = data["mcpServers"][server_name]
                    server["enabled"] = not server.get("enabled", True)
                    with open(mcp_path, "w") as f:
                        json.dump(data, f, indent=4)
                    flash(
                        f"Server {server_name} {'enabled' if server['enabled'] else 'disabled'}",
                        "success",
                    )

        return redirect(url_for("mcp_config"))

    mcp_data = {"mcpServers": {}}
    if os.path.exists(mcp_path):
        with open(mcp_path, "r") as f:
            try:
                mcp_data = json.load(f)
            except:
                pass

    # Fetch tools from active MCP servers
    tools_by_server = {}
    for server_name, server_config in mcp_data.get("mcpServers", {}).items():
        if server_config.get("enabled", True): # Only list tools for enabled servers
            try:
                # Use EMMU_MANAGER to get the actual running server instance
                running_server = EMMU_MANAGER.get_mcp_server(server_name)
                if running_server:
                    tools_by_server[server_name] = await running_server.list_tools()
            except Exception as e:
                logging.error(f"Error fetching tools for {server_name}: {e}")
                tools_by_server[server_name] = [{"name": "Error fetching tools", "description": str(e)}]
    
    return render_template(
        "ui/mcp_list.html",
        active_page="mcp",
        mcp_servers=mcp_data.get("mcpServers", {}),
        tools_by_server=tools_by_server
    )


@app.route("/mcp/raw", methods=["GET", "POST"])
def mcp_raw():
    mcp_path = os.path.join(BASE_DIR, "mcp.json")
    if request.method == "POST":
        try:
            new_content = request.form.get("mcp_content")
            json.loads(new_content)
            with open(mcp_path, "w") as f:
                f.write(new_content)
            flash("Raw MCP Configuration updated!", "success")
        except Exception as e:
            flash(f"Invalid JSON: {str(e)}", "error")

    mcp_json = ""
    if os.path.exists(mcp_path):
        with open(mcp_path, "r") as f:
            mcp_json = f.read()
    return render_template("ui/mcp_edit.html", active_page="mcp", mcp_json=mcp_json)


# --- Agent Management ---


@app.route("/agents")
def agent_config():
    agents = SpecialistRegistry.get_all()
    return render_template("ui/agent_list.html", active_page="agents", agents=agents)


@app.route("/agents/edit/<key>", methods=["GET", "POST"])
def agent_edit(key):
    if request.method == "POST":
        new_key = request.form.get("new_key", key)
        description = request.form.get("description")
        SpecialistRegistry.update_specialist(new_key, description)
        flash(f"Specialist {new_key} updated!", "success")
        return redirect(url_for("agent_config"))

    description = SpecialistRegistry.get_specialist(key) if key != "new" else ""
    return render_template(
        "ui/agent_edit.html", active_page="agents", key=key, description=description
    )


@app.route("/agents/delete/<key>", methods=["POST"])
def agent_delete(key):
    SpecialistRegistry.delete_specialist(key)
    flash(f"Specialist {key} deleted.", "success")
    return redirect(url_for("agent_config"))


# --- Bug Bounty Targets ---


@app.route("/targets")
def targets_view():
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    targets = TARGET_MANAGER.get_all_targets(target_type="web")
    available_bridges = _get_oec_bridge_choices()
    return render_template(
        "ui/targets.html",
        active_page="targets",
        targets=targets,
        existing_programs=TARGET_MANAGER.list_target_programs(target_type="web"),
        phases=PIPELINE.PHASES,
        target_type="web",
        ui_plugins=PLUGIN_REGISTRY.get_ui_plugins(),
        suggestions=[],
        available_agents=_get_analysis_agent_choices(),
        default_allowed_ids=ANALYSIS_MANAGER.get_default_allowed_agent_ids(),
        available_bridges=available_bridges,
        default_allowed_bridge_ids=_get_default_oec_bridge_ids(),
    )




@app.route("/mobile")
def mobile_view():
    if not session.get("authed"):
        return redirect(url_for("login"))

    # Sanitize CATEGORIES (remove non-serializable lambdas)
    safe_categories = {}
    for cat_id, cat_data in CATEGORIES.items():
        safe_categories[cat_id] = {
            "label": cat_data.get("label"),
            "icon": cat_data.get("icon"),
            "color": cat_data.get("color"),
        }

    targets = TARGET_MANAGER.get_all_targets(target_type="mobile")
    available_bridges = _get_oec_bridge_choices()
    return render_template(
        "ui/mobile.html",
        active_page="mobile",
        targets=targets,
        phases=MOBILE_PIPELINE.PHASES,
        target_type="mobile",
        categories=safe_categories,
        available_agents=_get_analysis_agent_choices(),
        default_allowed_ids=ANALYSIS_MANAGER.get_default_allowed_agent_ids(),
        available_bridges=available_bridges,
        default_allowed_bridge_ids=_get_default_oec_bridge_ids(),
        available_mobile_devices=MOBILE_LAB_MANAGER.list_available_devices(),
    )


@app.route("/oec")
@app.route("/emmuOEC")
def analysis_view():
    if not session.get("authed"):
        return redirect(url_for("login"))
    campaigns = ANALYSIS_MANAGER.list_campaigns()
    available_bridges = _get_oec_bridge_choices()
    return render_template(
        "ui/emmuOEC.html",
        active_page="oec",
        campaigns=campaigns,
        ui_plugins=ANALYSIS_PLUGIN_REGISTRY.get_ui_plugins(),
        available_agents=_get_analysis_agent_choices(),
        default_allowed_ids=ANALYSIS_MANAGER.get_default_allowed_agent_ids(),
        available_bridges=available_bridges,
        default_allowed_bridge_ids=_get_default_oec_bridge_ids(),
    )


@app.route("/oec/create", methods=["POST"])
@app.route("/emmuOEC/create", methods=["POST"])
def analysis_create():
    if not session.get("authed"):
        return redirect(url_for("login"))

    if not request.form.get("authorization_confirmed"):
        flash("Authorization confirmation is required for internal/private asset analysis.", "error")
        return redirect(url_for("analysis_view"))

    uploads = [upload for upload in request.files.getlist("artifacts") if upload and upload.filename]
    repo_url = (request.form.get("repo_url") or "").strip()
    if not uploads and not repo_url:
        flash("Attach at least one repository URL or one uploaded artifact to start emmuOEC.", "error")
        return redirect(url_for("analysis_view"))

    name = (request.form.get("name") or "").strip() or "emmuOEC Campaign"
    repo_url = (request.form.get("repo_url") or "").strip()
    allowed_agent_ids = [item for item in request.form.getlist("allowed_agent_ids") if item.strip()]
    allowed_bridge_ids = [item for item in request.form.getlist("allowed_bridge_ids") if item.strip()]
    workflow_mode = (request.form.get("workflow_mode") or "standard").strip()
    workflow_loop_max = _coerce_oec_loop_max(request.form.get("workflow_loop_max"), default=10)
    campaign = ANALYSIS_MANAGER.create_campaign(
        name,
        repo_url=repo_url,
        allowed_agent_ids=allowed_agent_ids,
        config={
            "authorization_confirmed": True,
            "source_policy": "internal",
            "workflow_mode": workflow_mode,
            "workflow_loop_max": workflow_loop_max,
            "enable_docker_runtime": True,
            "runtime_command": "",
            "operator_notes": str(request.form.get("operator_notes") or ""),
            "operator_instructions": str(request.form.get("operator_instructions") or ""),
            "discord_channel_id": str(request.form.get("discord_channel_id") or "").strip(),
            "discord_verbose_threads": bool(request.form.get("discord_verbose_threads")),
        },
    )

    try:
        ANALYSIS_MANAGER.update_campaign_settings(
            campaign["id"],
            allowed_agent_ids=allowed_agent_ids,
            config_patch={"allowed_bridge_ids": list(allowed_bridge_ids)},
        )
    except Exception:
        pass

    added = 0
    for upload in uploads:
        if ANALYSIS_MANAGER.add_upload_artifact(campaign["id"], upload):
            added += 1
    if repo_url:
        if ANALYSIS_MANAGER.add_repo_artifact(campaign["id"], repo_url):
            added += 1

    ANALYSIS_PIPELINE.start_campaign(campaign["id"])
    if campaign.get("config", {}).get("discord_channel_id"):
        ANALYSIS_MANAGER.send_discord_campaign_message_sync(
            campaign["id"],
            f"emmuOEC campaign created: {campaign['name']}\nCampaign ID: {campaign['id']}\nArtifacts queued: {added}",
        )
    flash(f"emmuOEC campaign '{campaign['name']}' created with {added} intake item(s).", "success")
    return redirect(url_for("analysis_detail", campaign_id=campaign["id"]))


@app.route("/oec/<campaign_id>")
@app.route("/emmuOEC/<campaign_id>")
def analysis_detail(campaign_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    campaign = ANALYSIS_MANAGER.get_campaign(campaign_id)
    if not campaign:
        flash("emmuOEC campaign not found.", "error")
        return redirect(url_for("analysis_view"))
    return render_template(
        "ui/emmuOEC_dashboard.html",
        active_page="oec",
        campaign=campaign,
        ui_plugins=ANALYSIS_PLUGIN_REGISTRY.get_ui_plugins(),
        available_agents=_get_analysis_agent_choices(),
        available_bridges=_get_oec_bridge_choices(),
    )


@app.route("/api/oec/<campaign_id>/artifacts", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/artifacts", methods=["POST"])
def api_analysis_artifacts(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    campaign = ANALYSIS_MANAGER.get_campaign(campaign_id)
    if not campaign:
        return jsonify({"error": "Not found"}), 404

    added = 0
    for upload in request.files.getlist("artifacts"):
        if upload and upload.filename:
            if ANALYSIS_MANAGER.add_upload_artifact(campaign_id, upload):
                added += 1
    repo_url = (request.form.get("repo_url") or "").strip()
    if repo_url and ANALYSIS_MANAGER.add_repo_artifact(campaign_id, repo_url):
        added += 1
    if added:
        ANALYSIS_PIPELINE.start_campaign(campaign_id)
    return jsonify({"ok": True, "added": added})


@app.route("/api/oec/<campaign_id>/start", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/start", methods=["POST"])
def api_analysis_start(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    ANALYSIS_PIPELINE.start_campaign(campaign_id)
    return jsonify({"ok": True, "status": "started"})


@app.route("/api/oec/<campaign_id>/pause", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/pause", methods=["POST"])
def api_analysis_pause(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    ANALYSIS_PIPELINE.pause_campaign(campaign_id)
    return jsonify({"ok": True, "status": "paused"})


@app.route("/api/oec/<campaign_id>/resume", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/resume", methods=["POST"])
def api_analysis_resume(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    ANALYSIS_PIPELINE.resume_campaign(campaign_id)
    return jsonify({"ok": True, "status": "resumed"})


@app.route("/api/oec/<campaign_id>/delete", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/delete", methods=["POST"])
def api_analysis_delete(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    deleted = ANALYSIS_MANAGER.delete_campaign(campaign_id)
    if not deleted:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"ok": True, "status": "deleted"})


@app.route("/api/oec/<campaign_id>/relaunch", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/relaunch", methods=["POST"])
def api_analysis_relaunch(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    full = request.args.get("full") == "true"
    ok = ANALYSIS_MANAGER.relaunch_campaign(campaign_id, full_relaunch=full)
    if not ok:
        return jsonify({"error": "Not found"}), 404
    # Start pipeline after reset
    try:
        ANALYSIS_PIPELINE.start_campaign(campaign_id)
    except Exception:
        pass
    return jsonify({"ok": True, "status": "relaunched"})


@app.route("/api/oec/<campaign_id>/chat", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/chat", methods=["POST"])
def api_analysis_chat(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    campaign = ANALYSIS_MANAGER.get_campaign(campaign_id)
    if not campaign:
        return jsonify({"error": "Not found"}), 404

    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()
    if not text:
        return jsonify({"error": "Message text is required"}), 400

    ANALYSIS_MANAGER.add_message(campaign_id, "user", text, files=[])
    recent_messages = (campaign.get("messages") or [])[-8:]
    history_lines = []
    for item in recent_messages:
        role = str(item.get("role") or "agent").strip().lower()
        role_label = "Operator" if role == "user" else "emmuOEC"
        message_text = str(item.get("text") or "").strip()
        if message_text:
            history_lines.append(f"{role_label}: {message_text}")

    prompt = (
        "You are emmuOEC, the operator-facing AI for a live internal white-box analysis campaign.\n"
        "You must answer from campaign context, findings, task flow, logs, memory, and workspace evidence.\n"
        "Do not answer like a generic shell or generic agent bridge.\n"
        "If the operator greets you, respond naturally and briefly mention the current campaign state.\n"
        "When asked about findings or progress, reference the actual campaign evidence and be explicit about uncertainty.\n"
        "If specialist analysis failed or did not run, say that directly.\n\n"
        f"{ANALYSIS_MANAGER.get_workspace_context(campaign_id)}"
        f"### Recent Campaign Chat:\n{chr(10).join(history_lines) if history_lines else 'No prior chat.'}\n\n"
        f"### Operator Message:\n{text}\n"
    )
    ok, reply, provider = asyncio.run(
        run_prompt_with_fallback(
            prompt,
            text,
            allowed_agent_ids=campaign.get("allowed_agent_ids") or None,
            allowed_bridge_ids=(campaign.get("config") or {}).get("allowed_bridge_ids") or None,
        )
    )
    resp_json = {"ok": ok, "reply": reply, "provider": provider}
    response_code = 200 if ok else 502
    if resp_json.get("ok"):
        ANALYSIS_MANAGER.add_message(campaign_id, "agent", resp_json.get("reply", ""), files=[])
        ANALYSIS_MANAGER.send_discord_campaign_message_sync(
            campaign_id,
            f"Operator: {text}\n\nemmuOEC: {resp_json.get('reply', '')}",
        )
    else:
        ANALYSIS_MANAGER.add_message(
            campaign_id,
            "agent",
            f"Campaign assistant failed to produce a usable reply. {resp_json.get('reply', '')}",
            files=[],
        )
        ANALYSIS_MANAGER.append_log(
            campaign_id,
            f"[chat] failure provider={provider or 'none'} detail={str(reply or '')[:1200]}",
        )
    return jsonify(resp_json), response_code


@app.route("/api/oec/<campaign_id>/refresh")
@app.route("/api/emmuOEC/<campaign_id>/refresh")
def api_analysis_refresh(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    campaign = ANALYSIS_MANAGER.get_campaign(campaign_id)
    if not campaign:
        return jsonify({"error": "Not found"}), 404
    return jsonify(campaign)


@app.route("/api/oec/<campaign_id>/findings/<int:finding_id>", methods=["GET"])
@app.route("/api/emmuOEC/<campaign_id>/findings/<int:finding_id>", methods=["GET"])
def api_analysis_finding_get(campaign_id, finding_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    finding = ANALYSIS_MANAGER.get_finding(campaign_id, finding_id)
    if not finding:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"finding": finding})


@app.route("/api/oec/<campaign_id>/findings/<int:finding_id>", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/findings/<int:finding_id>", methods=["POST"])
def api_analysis_finding_update(campaign_id, finding_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    patch = {}
    for key in (
        "title",
        "severity",
        "category",
        "description",
        "evidence",
        "file_ref",
        "writeup",
        "affected_components",
        "poc",
        "impact",
        "recommendation",
        "status",
        "exploit_command",
    ):
        if key in payload:
            patch[key] = payload.get(key)
    if "metadata" in payload:
        patch["metadata"] = payload.get("metadata") or {}
    finding = ANALYSIS_MANAGER.update_finding(campaign_id, finding_id, **patch)
    if not finding:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"ok": True, "finding": finding})


@app.route("/api/oec/<campaign_id>/findings/<int:finding_id>/delete", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/findings/<int:finding_id>/delete", methods=["POST"])
def api_analysis_finding_delete(campaign_id, finding_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    deleted = ANALYSIS_MANAGER.delete_finding(campaign_id, finding_id)
    if not deleted:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"ok": True, "status": "deleted"})


@app.route("/api/oec/<campaign_id>/findings/<int:finding_id>/exploit", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/findings/<int:finding_id>/exploit", methods=["POST"])
def api_analysis_finding_exploit(campaign_id, finding_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    filename = str(payload.get("filename") or "").strip()
    content = payload.get("content")
    if filename and content is not None:
        saved = ANALYSIS_MANAGER.save_finding_exploit(
            campaign_id,
            finding_id,
            filename=filename,
            content=str(content),
            command=str(payload.get("command") or ""),
        )
        if not saved:
            return jsonify({"error": "Not found"}), 404
    finding = ANALYSIS_MANAGER.execute_finding_exploit(
        campaign_id,
        finding_id,
        command=str(payload.get("command") or ""),
        rel_cwd=str(payload.get("rel_cwd") or ""),
        timeout_s=int(payload.get("timeout_s") or 120),
    )
    if not finding:
        return jsonify({"error": "Exploit command or path is required"}), 400
    return jsonify({"ok": True, "finding": finding})


@app.route("/api/oec/<campaign_id>/wiki", methods=["GET"])
@app.route("/api/emmuOEC/<campaign_id>/wiki", methods=["GET"])
def api_analysis_wiki_get(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    campaign = ANALYSIS_MANAGER.get_campaign(campaign_id)
    if not campaign:
        return jsonify({"error": "Not found"}), 404
    wiki = ANALYSIS_MANAGER.get_wiki_note(campaign_id)
    return jsonify({"wiki": wiki})


@app.route("/api/oec/<campaign_id>/wiki", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/wiki", methods=["POST"])
def api_analysis_wiki_post(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    campaign = ANALYSIS_MANAGER.get_campaign(campaign_id)
    if not campaign:
        return jsonify({"error": "Not found"}), 404
    data = request.get_json(silent=True) or {}
    text = data.get("text")
    if text is None:
        return jsonify({"error": "Text required"}), 400
    append = data.get("append", True)
    if append:
        ANALYSIS_MANAGER.append_wiki_note(campaign_id, text)
    else:
        ANALYSIS_MANAGER.set_wiki_note(campaign_id, text)
    wiki = ANALYSIS_MANAGER.get_wiki_note(campaign_id)
    return jsonify({"ok": True, "wiki": wiki})


@app.route("/api/oec/<campaign_id>/settings", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/settings", methods=["POST"])
def api_analysis_settings(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    allowed_agent_ids = [item for item in payload.get("allowed_agent_ids", []) if str(item).strip()]
    allowed_bridge_ids = [item for item in payload.get("allowed_bridge_ids", []) if str(item).strip()]
    config_patch = {
        "workflow_mode": str(payload.get("workflow_mode") or "standard"),
        "workflow_loop_max": _coerce_oec_loop_max(payload.get("workflow_loop_max"), default=10),
        "enable_docker_runtime": bool(payload.get("enable_docker_runtime", True)),
        "runtime_command": str(payload.get("runtime_command") or ""),
        "operator_notes": str(payload.get("operator_notes") or ""),
        "operator_instructions": str(payload.get("operator_instructions") or ""),
        "discord_channel_id": str(payload.get("discord_channel_id") or "").strip(),
        "discord_verbose_threads": bool(payload.get("discord_verbose_threads", True)),
        "allowed_bridge_ids": list(allowed_bridge_ids),
    }
    updated = ANALYSIS_MANAGER.update_campaign_settings(
        campaign_id,
        name=payload.get("name"),
        allowed_agent_ids=allowed_agent_ids,
        config_patch=config_patch,
    )
    if not updated:
        return jsonify({"error": "Not found"}), 404
    return jsonify({"ok": True, "campaign": updated})


@app.route("/api/oec/<campaign_id>/files")
@app.route("/api/emmuOEC/<campaign_id>/files")
def api_analysis_files(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    try:
        entries = ANALYSIS_MANAGER.list_workspace_entries(campaign_id, request.args.get("path", ""))
    except ValueError:
        return jsonify({"error": "Invalid path"}), 403
    return jsonify({"files": entries})


@app.route("/api/oec/<campaign_id>/file-content")
@app.route("/api/emmuOEC/<campaign_id>/file-content")
def api_analysis_file_content(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    rel_path = request.args.get("path", "")
    if not rel_path:
        return jsonify({"error": "Path required"}), 400
    try:
        payload = ANALYSIS_MANAGER.get_workspace_file_content(campaign_id, rel_path)
    except ValueError:
        return jsonify({"error": "Invalid path"}), 403
    except FileNotFoundError:
        return jsonify({"error": "File not found"}), 404
    return jsonify(payload)

@app.route("/api/oec/<campaign_id>/save-file", methods=["POST"])
@app.route("/api/emmuOEC/<campaign_id>/save-file", methods=["POST"])
def api_analysis_save_file(campaign_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    data = request.json
    rel_path = data.get("path")
    content = data.get("content")
    if not rel_path or content is None:
        return jsonify({"error": "Path and content required"}), 400
    try:
        ANALYSIS_MANAGER.write_workspace_file(campaign_id, rel_path, content)
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/targets/add", methods=["POST"])
def target_add():
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    target_type = request.form.get("target_type", "web")
    schedule = request.form.get("schedule")
    if schedule == "none":
        schedule = None
    enabled_steps = request.form.getlist("steps")

    if target_type == "web":
        allowed_agent_ids = [item for item in request.form.getlist("allowed_agent_ids") if item.strip()]
        allowed_bridge_ids = [item for item in request.form.getlist("allowed_bridge_ids") if item.strip()]
        has_explicit_backend_selection = bool(allowed_agent_ids or allowed_bridge_ids)
        global_source = normalize_target_source(request.form.get("source"))
        global_program_name = normalize_target_program_name(request.form.get("program_name"))
        global_program_handle = normalize_target_program_handle(request.form.get("program_handle"))
        try:
            domain_metadata = json.loads(request.form.get("domain_metadata") or "{}")
            if not isinstance(domain_metadata, dict):
                domain_metadata = {}
        except Exception:
            domain_metadata = {}
        if not domain_metadata:
            try:
                legacy_sources = json.loads(request.form.get("domain_sources") or "{}")
                if isinstance(legacy_sources, dict):
                    domain_metadata = {
                        domain: {"source": normalize_target_source(source)}
                        for domain, source in legacy_sources.items()
                    }
            except Exception:
                domain_metadata = {}
        target_config = {
            "workflow_mode": (request.form.get("workflow_mode") or "standard").strip() or "standard",
            "allowed_agent_ids": allowed_agent_ids if has_explicit_backend_selection else [],
            "allowed_bridge_ids": allowed_bridge_ids if has_explicit_backend_selection else [],
            "allowed_agent_ids_explicit": has_explicit_backend_selection,
            "allowed_bridge_ids_explicit": has_explicit_backend_selection,
            "discord_main_reports_channel": str(request.form.get("discord_main_reports_channel") or "").strip(),
            "discord_logs_channel": str(request.form.get("discord_logs_channel") or "").strip(),
            "operator_notes": str(request.form.get("operator_notes") or ""),
        }
        raw = request.form.get("domains", "")
        domains = [d.strip() for d in raw.replace(",", "\n").splitlines() if d.strip()]
        if not domains:
            flash("At least one domain is required.", "error")
            return redirect(url_for("targets_view"))

        added = 0
        skipped = 0
        for domain in domains:
            if "." in domain and len(domain) > 2:
                if TARGET_MANAGER.get_target_by_domain(domain, target_type="web"):
                    skipped += 1
                    continue
                domain_meta = domain_metadata.get(domain)
                if not isinstance(domain_meta, dict):
                    domain_meta = {}

                target = TARGET_MANAGER.add_target(
                    domain,
                    schedule,
                    enabled_steps=enabled_steps,
                    target_type="web",
                    config=target_config,
                    source=normalize_target_source(domain_meta.get("source") or global_source),
                    program_name=normalize_target_program_name(domain_meta.get("program_name") or global_program_name),
                    program_handle=normalize_target_program_handle(domain_meta.get("program_handle") or global_program_handle),
                )
                PIPELINE.start_scan(target["id"], domain)
                added += 1
        
        if added > 0: flash(f"Added {added} web targets.", "success")
        return redirect(url_for("targets_view"))

    else: # mobile
        package_name = request.form.get("package_name", "").strip()
        if not package_name:
            # Check if it's an upload-based add
            package_name = request.form.get("upload_label", "").strip()
            
        if not package_name:
            flash("Target name or package name is required for mobile targets.", "error")
            return redirect(url_for("mobile_view"))

        if TARGET_MANAGER.get_target_by_package(package_name):
            flash(f"Target '{package_name}' already exists.", "warning")
            return redirect(url_for("mobile_view"))

        allowed_agent_ids = [item for item in request.form.getlist("allowed_agent_ids") if item.strip()]
        allowed_bridge_ids = [item for item in request.form.getlist("allowed_bridge_ids") if item.strip()]
        has_explicit_backend_selection = bool(allowed_agent_ids or allowed_bridge_ids)
        selected_device_serial = str(request.form.get("mobile_ai_device_serial") or "").strip()
        selected_lab_profile = str(request.form.get("mobile_ai_lab_profile") or "usb_device").strip() or "usb_device"
        if selected_device_serial and selected_lab_profile == "redroid":
            selected_lab_profile = "usb_device"
        target_config = {
            "workflow_mode": (request.form.get("workflow_mode") or "standard").strip() or "standard",
            "allowed_agent_ids": allowed_agent_ids if has_explicit_backend_selection else [],
            "allowed_bridge_ids": allowed_bridge_ids if has_explicit_backend_selection else [],
            "allowed_agent_ids_explicit": has_explicit_backend_selection,
            "allowed_bridge_ids_explicit": has_explicit_backend_selection,
            "discord_main_reports_channel": str(request.form.get("discord_main_reports_channel") or "").strip(),
            "discord_logs_channel": str(request.form.get("discord_logs_channel") or "").strip(),
            "operator_notes": str(request.form.get("operator_notes") or ""),
            "mobile_ai_enabled": bool(request.form.get("mobile_ai_enabled")),
            "mobile_ai_lab_profile": selected_lab_profile,
            "mobile_ai_overlay_mode": str(request.form.get("mobile_ai_overlay_mode") or "side_timeline").strip() or "side_timeline",
            "mobile_ai_runtime_base": str(request.form.get("mobile_ai_runtime_base") or "wsl2_linux").strip() or "wsl2_linux",
            "mobile_ai_device_serial": selected_device_serial,
        }

        target = TARGET_MANAGER.add_target(
            package_name,
            schedule,
            enabled_steps=enabled_steps,
            target_type="mobile",
            package_name=package_name,
            config=target_config,
        )
        
        # Handle APK upload if present
        apk_path = None
        if 'apk_file' in request.files:
            file = request.files['apk_file']
            if file and file.filename.endswith('.apk'):
                upload_dir = os.path.abspath(os.path.join(BASE_DIR, "workspace", "uploads"))
                os.makedirs(upload_dir, exist_ok=True)
                apk_path = os.path.join(upload_dir, f"{target['id']}.apk")
                file.save(apk_path)

        # Set status to Scanning immediately for better UI feedback
        TARGET_MANAGER.update_target_status(target["id"], "Scanning")
        MOBILE_PIPELINE.start_scan(target["id"], package_name, apk_path=apk_path)
        flash(f"Mobile target {package_name} added.", "success")
        return redirect(url_for("mobile_view"))



@app.route("/targets/relaunch/<target_id>", methods=["POST"])
def target_relaunch(target_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        flash("Target not found", "error")
        return redirect(url_for("targets_view"))

    # Support 'full' relaunch via query param
    full_relaunch = request.args.get("full") == "true"
    is_mobile = target.get("target_type") == "mobile"

    _stop_target_scan(target)

    # 1. Queue background cleanup. 
    # For mobile, default to PRESERVING source unless 'full' is specified.
    queue_target_cleanup(
        target_id,
        delete_apk=full_relaunch,
        preserve_source=(is_mobile and not full_relaunch),
        preserve_entries=([] if full_relaunch else ["ai", "reports", "notes", "terminal"]),
    )

    # 2. Reset target data in DB
    TARGET_MANAGER.reset_target(
        target_id,
        clear_findings=full_relaunch,
        clear_subdomains=full_relaunch,
        clear_security_data=full_relaunch,
    )
    
    if is_mobile:
        _start_target_scan(target)
        
        # FIX: Differentiate flash message based on relaunch mode
        if full_relaunch:
            msg = f'Full Reset & Relaunch initiated for {target["package_name"]}'
        else:
            msg = f'Fast Relaunch initiated for {target["package_name"]} (Keeping source)'
            
        flash(msg, "success")
        return redirect(url_for("mobile_view"))
    else:
        _start_target_scan(target)
        flash(f'Relaunched scan for {target["domain"]}', "success")
        return redirect(url_for("targets_view"))


@app.route("/targets/resume/<target_id>", methods=["POST"])
def target_resume(target_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        flash("Target not found", "error")
        return redirect(url_for("targets_view"))

    # If it was paused, just unpause it
    if target.get("paused"):
        TARGET_MANAGER.resume_target(target_id)
        flash(f'Resumed scan for {target["domain"]}', "success")
    else:
        _start_target_scan(target)
        flash(f'Started scan pipeline for {target["domain"]}', "success")

    return redirect(url_for("target_detail", target_id=target_id))


@app.route("/api/targets/<target_id>/pause", methods=["POST"])
def api_target_pause(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404

    pipeline = _get_target_pipeline(target)
    if hasattr(pipeline, "pause_scan"):
        pipeline.pause_scan(target_id)
    TARGET_MANAGER.pause_target(target_id)
    return jsonify({"status": "paused"})


@app.route("/api/targets/<target_id>/resume", methods=["POST"])
def api_target_resume(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404

    # If it was paused, just unpause it
    if target.get("paused"):
        TARGET_MANAGER.resume_target(target_id)
        return jsonify({"status": "resumed"})
    
    # If it was stopped/idle/error, actually restart the pipeline
    if target.get("status") in ["Idle", "Stopped", "Error", "Completed"]:
        _start_target_scan(target)
        return jsonify({"status": "initiated"})

    # Already scanning
    return jsonify({"status": "active"})


@app.route("/api/targets/<target_id>/stop", methods=["POST"])
def api_target_stop(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404

    _stop_target_scan(target)
    TARGET_MANAGER.resume_target(target_id)
    TARGET_MANAGER.update_target_phase(target_id, "Stopped", "Stopped by operator", progress=target.get("scan_progress", 0))
    TARGET_MANAGER.update_target_status(target_id, "Stopped")
    return jsonify({"status": "stopped"})


@app.route("/api/targets/<target_id>/delete", methods=["POST"])
def api_target_delete(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    target = TARGET_MANAGER.get_target(target_id)
    if target:
        _stop_target_scan(target)
    TARGET_MANAGER.delete_target(target_id)
    return jsonify({"status": "deleted"})


@app.route("/api/targets/<target_id>/run-step/<step>", methods=["POST"])
def api_target_run_step(target_id, step):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404
        
    # Run manual step in background
    if target.get("target_type") == "mobile":
        MOBILE_PIPELINE.run_step(target_id, step)
    else:
        PIPELINE.run_step(target_id, step)
        
    return jsonify({"status": "triggered", "step": step})


@app.route("/api/targets/<target_id>/skip-step/<step>", methods=["POST"])
def api_target_skip_step(target_id, step):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404

    pipeline = _get_target_pipeline(target)
    if hasattr(pipeline, "_cancel_step_tasks"):
        pipeline._cancel_step_tasks(target_id, step)
    TARGET_MANAGER.skip_step(target_id, step)
    return jsonify({"status": "skipped", "step": step})


@app.route("/targets/upload", methods=["POST"])
def target_upload():
    if not session.get("authed"):
        return redirect(url_for("login"))

    if "file" not in request.files:
        flash("No file part", "error")
        return redirect(url_for("targets_view"))

    file = request.files["file"]
    template_id = request.form.get("template_id", "deep-nuclei")

    if file.filename == "":
        flash("No selected file", "error")
        return redirect(url_for("targets_view"))

    if file:
        content = file.read().decode("utf-8")
        domains = [line.strip() for line in content.splitlines() if line.strip()]

        count = 0
        skipped = 0
        for domain in domains:
            if "." in domain and len(domain) > 3:
                # Check for duplicate
                if TARGET_MANAGER.get_target_by_domain(domain):
                    skipped += 1
                    continue

                target = TARGET_MANAGER.add_target(domain, None)
                PIPELINE.start_scan(target["id"], domain)
                count += 1

        if skipped > 0:
            flash(f"Successfully ingested {count} targets, skipped {skipped} duplicates.", "success")
        else:
            flash(f"Successfully ingested {count} targets from file.", "success")

    return redirect(url_for("targets_view"))


@app.route("/targets/<target_id>")
def target_detail(target_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        flash("Target not found", "error")
        return redirect(url_for("targets_view"))
    from core.core.config import Config

    enabled = target.get("enabled_steps", [])
    
    if target.get("target_type") == "mobile":
        current_phases = MOBILE_PIPELINE.PHASES
    else:
        current_phases = PIPELINE.PHASES
        
    all_step_ids = [s for _, steps in current_phases for s in steps]
    total_steps = len([s for s in all_step_ids if not enabled or s in enabled])

    # Compute param URLs and live subdomains in Python — Jinja is too limited for this
    endpoints = target.get("endpoints") or []
    subdomains = target.get("subdomains") or []
    param_urls = [ep for ep in endpoints if "?" in ep][:500]

    # A subdomain is "live" if it appears as the host in any endpoint URL
    # or just if the subdomain string is contained in any endpoint string
    live_subdomains = set()
    for sub in subdomains:
        sub_str = sub if isinstance(sub, str) else sub.get("domain", "")
        if any(sub_str in ep for ep in endpoints):
            live_subdomains.add(sub_str)

    # Compile subdomain metadata: tech, IPs, and ports
    subdomain_info = {}
    for sub in subdomains:
        sub_str = sub if isinstance(sub, str) else sub.get("domain", "")
        # Clean sub_str for matching
        match_sub = sub_str.split(":")[0] if ":" in sub_str else sub_str
        match_sub = match_sub.strip().lower()
        
        subdomain_info[sub_str] = {"techs": [], "ips": [], "ports": []}

        # 1. Map Tech
        for t_entry in target.get("technologies") or []:
            if "|" in t_entry:
                host, val = t_entry.split("|", 1)
                host_clean = host.split(":")[0] if ":" in host else host
                if host_clean.strip().lower() == match_sub:
                    subdomain_info[sub_str]["techs"].append(val)
            else:
                if match_sub in t_entry or (match_sub == target.get("domain")):
                    subdomain_info[sub_str]["techs"].append(t_entry)

        # 2. Map IPs
        for ip_entry in target.get("ips") or []:
            if "|" in ip_entry:
                host, val = ip_entry.split("|", 1)
                host_clean = host.split(":")[0] if ":" in host else host
                if host_clean.strip().lower() == match_sub:
                    subdomain_info[sub_str]["ips"].append(val)
            elif match_sub == target.get("domain"):
                subdomain_info[sub_str]["ips"].append(ip_entry)

        # 3. Map Ports
        for p_entry in target.get("ports") or []:
            if ":" in p_entry:
                try:
                    host, port = p_entry.rsplit(":", 1)
                    host_clean = host.split(":")[0] if ":" in host else host
                    if host_clean.strip().lower() == match_sub:
                        subdomain_info[sub_str]["ports"].append(port)
                except: pass

    # Sanitize CATEGORIES for template (remove non-serializable lambdas)
    safe_categories = {}
    for cat_id, cat_data in CATEGORIES.items():
        safe_categories[cat_id] = {
            "label": cat_data.get("label"),
            "icon": cat_data.get("icon"),
            "color": cat_data.get("color"),
            # We don't need the patterns (with lambdas) in JS for the UI we built
        }

    # CHOOSE TEMPLATE
    template = "ui/target_dashboard_web.html"
    if target.get("target_type") == "mobile":
        template = "ui/target_dashboard_mobile.html"

    return render_template(
        template,
        active_page=target.get("target_type"),
        target=target,
        config=Config,
        phases=current_phases,
        total_steps=total_steps,
        all_step_ids=all_step_ids,
        param_urls=param_urls,
        live_subdomains=live_subdomains,
        subdomain_info=subdomain_info,
        secrets=target.get("secrets", []),
        js_assets=target.get("js_assets", []),
        api_routes=target.get("api_routes", {}),
        mobile_categories=safe_categories,
        plugin_data=target.get("plugin_data", {}),
        ui_plugins=PLUGIN_REGISTRY.get_ui_plugins(),
        available_agents=_get_analysis_agent_choices(),
        available_bridges=_get_oec_bridge_choices(),
        default_allowed_ids=ANALYSIS_MANAGER.get_default_allowed_agent_ids(),
        default_allowed_bridge_ids=_get_default_oec_bridge_ids(),
    )


@app.route("/targets/delete/<target_id>", methods=["POST"])
def target_delete(target_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        flash("Target not found.", "error")
        return redirect(url_for("targets_view"))
        
    t_type = target.get("target_type", "web")
    _stop_target_scan(target)
    
    # 1. Queue background cleanup of everything
    queue_target_cleanup(target_id, delete_apk=True)

    # 2. Database Deletion
    TARGET_MANAGER.delete_target(target_id)
    flash("Target and associated data queued for deletion.", "success")
    if t_type == "mobile":
        return redirect(url_for("mobile_view"))
    return redirect(url_for("targets_view"))


@app.route("/api/targets/<target_id>/refresh")
def target_refresh(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Not Found"}), 404
    return jsonify(target)


@app.route("/api/targets/<target_id>/ai-session/chat", methods=["POST"])
def api_target_ai_session_chat(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404
    if target.get("target_type") == "mobile":
        config = normalize_target_config(target.get("config") or {})
        if not config.get("mobile_ai_enabled"):
            return jsonify({"error": "Mobile AI workflow is disabled for this target"}), 400

    data = request.get_json(silent=True) or {}
    text = str(data.get("text") or "").strip()
    if not text:
        return jsonify({"error": "Message text is required"}), 400

    manager = _get_target_ai_manager(target)
    try:
        result = manager.submit_operator_message(target_id, text)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        logging.exception("Target AI chat failed for %s", target_id)
        return jsonify({"error": str(exc)}), 500
    return jsonify({"ok": True, **result})


def _require_mobile_target(target_id: str):
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return None, (jsonify({"error": "Target not found"}), 404)
    if target.get("target_type") != "mobile":
        return None, (jsonify({"error": "Target is not a mobile target"}), 400)
    return target, None


@app.route("/api/targets/<target_id>/mobile-ai/state")
def api_target_mobile_ai_state(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    target, error = _require_mobile_target(target_id)
    if error:
        return error
    runtime = MOBILE_LAB_MANAGER.get_status(target_id)
    refreshed = TARGET_MANAGER.get_target(target_id) or target
    return jsonify(
        {
            "ok": True,
            "runtime": runtime,
            "events": refreshed.get("mobile_ai_events") or [],
            "config": normalize_target_config(refreshed.get("config") or {}),
        }
    )


@app.route("/api/mobile-ai/devices")
def api_mobile_ai_devices():
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify({"ok": True, "devices": MOBILE_LAB_MANAGER.list_available_devices()})


@app.route("/api/targets/<target_id>/mobile-ai/start", methods=["POST"])
def api_target_mobile_ai_start(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    _, error = _require_mobile_target(target_id)
    if error:
        return error
    try:
        runtime = MOBILE_LAB_MANAGER.start_lab(target_id)
        return jsonify({"ok": True, "runtime": runtime})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/targets/<target_id>/mobile-ai/stop", methods=["POST"])
def api_target_mobile_ai_stop(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    _, error = _require_mobile_target(target_id)
    if error:
        return error
    try:
        runtime = MOBILE_LAB_MANAGER.stop_lab(target_id)
        return jsonify({"ok": True, "runtime": runtime})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/targets/<target_id>/mobile-ai/restart-lab", methods=["POST"])
def api_target_mobile_ai_restart_lab(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    _, error = _require_mobile_target(target_id)
    if error:
        return error
    try:
        runtime = MOBILE_LAB_MANAGER.restart_lab(target_id)
        return jsonify({"ok": True, "runtime": runtime})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/targets/<target_id>/mobile-ai/clear-bridge-logs", methods=["POST"])
def target_mobile_ai_clear_bridge_logs(target_id):
    TARGET_MANAGER.update_mobile_ai_runtime(target_id, {
        "bridge_logs": "",
        "bridge_logs_raw": ""
    })
    return jsonify({"ok": True})


@app.route("/api/targets/<target_id>/mobile-ai/live-preview")
def api_target_mobile_ai_live_preview(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    _, error = _require_mobile_target(target_id)
    if error:
        return error
    try:
        from io import BytesIO
        from flask import send_file

        payload = BytesIO(MOBILE_LAB_MANAGER.capture_live_preview(target_id))
        payload.seek(0)
        return send_file(payload, mimetype="image/png", max_age=0)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/targets/<target_id>/findings", methods=["POST"])
def api_target_finding_create(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Not Found"}), 404

    payload = request.get_json(silent=True) or request.form or {}
    severity = str(payload.get("severity") or "info").strip().lower()
    if severity not in {"critical", "high", "medium", "low", "info"}:
        severity = "info"

    name = str(payload.get("name") or "").strip()
    description = str(payload.get("description") or "").strip()
    if not name:
        return jsonify({"error": "Finding name is required"}), 400

    finding = TARGET_MANAGER.add_finding(target_id, severity, name, description)
    return jsonify({"ok": True, "finding": finding})


@app.route("/api/targets/<target_id>/findings/<int:finding_id>", methods=["POST"])
def api_target_finding_update(target_id, finding_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Not Found"}), 404

    payload = request.get_json(silent=True) or request.form or {}
    patch = {}
    if "severity" in payload:
        severity = str(payload.get("severity") or "info").strip().lower()
        patch["severity"] = severity if severity in {"critical", "high", "medium", "low", "info"} else "info"
    if "name" in payload:
        name = str(payload.get("name") or "").strip()
        if not name:
            return jsonify({"error": "Finding name is required"}), 400
        patch["name"] = name
    if "description" in payload:
        patch["description"] = str(payload.get("description") or "").strip()

    finding = TARGET_MANAGER.update_finding(target_id, finding_id, **patch)
    if not finding:
        return jsonify({"error": "Finding not found"}), 404
    return jsonify({"ok": True, "finding": finding})


@app.route("/api/targets/<target_id>/findings/<int:finding_id>/delete", methods=["POST"])
def api_target_finding_delete(target_id, finding_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Not Found"}), 404

    deleted = TARGET_MANAGER.delete_finding(target_id, finding_id)
    if not deleted:
        return jsonify({"error": "Finding not found"}), 404
    return jsonify({"ok": True})


@app.route("/api/targets/<target_id>/settings", methods=["POST"])
def api_target_settings_update(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404

    payload = request.get_json(silent=True) or {}
    is_mobile = target.get("target_type") == "mobile"
    domain = str(payload.get("domain") or "").strip()
    package_name = str(payload.get("package_name") or target.get("package_name") or "").strip()

    if is_mobile:
        if not package_name:
            return jsonify({"error": "Package name is required"}), 400
        domain = domain or package_name
    else:
        if not domain:
            return jsonify({"error": "Domain is required"}), 400

    phases = MOBILE_PIPELINE.PHASES if is_mobile else PIPELINE.PHASES
    all_step_ids = {step for _, steps in phases for step in steps}
    enabled_steps = [
        str(step).strip()
        for step in (payload.get("enabled_steps") or [])
        if str(step).strip() in all_step_ids
    ]

    backend_mode = str(payload.get("backend_mode") or "custom").strip().lower()
    allowed_agent_ids = [str(item).strip() for item in (payload.get("allowed_agent_ids") or []) if str(item).strip()]
    allowed_bridge_ids = [str(item).strip() for item in (payload.get("allowed_bridge_ids") or []) if str(item).strip()]
    backend_is_explicit = backend_mode != "default"

    config_patch = {
        "workflow_mode": str(payload.get("workflow_mode") or "standard").strip() or "standard",
        "allowed_agent_ids": allowed_agent_ids if backend_is_explicit else [],
        "allowed_bridge_ids": allowed_bridge_ids if backend_is_explicit else [],
        "allowed_agent_ids_explicit": backend_is_explicit,
        "allowed_bridge_ids_explicit": backend_is_explicit,
        "discord_main_reports_channel": str(payload.get("discord_main_reports_channel") or "").strip(),
        "discord_logs_channel": str(payload.get("discord_logs_channel") or "").strip(),
        "operator_notes": str(payload.get("operator_notes") or ""),
    }
    if is_mobile:
        selected_device_serial = str(payload.get("mobile_ai_device_serial") or "").strip()
        selected_lab_profile = str(payload.get("mobile_ai_lab_profile") or "usb_device").strip() or "usb_device"
        if selected_device_serial and selected_lab_profile == "redroid":
            selected_lab_profile = "usb_device"
        config_patch.update(
            {
                "mobile_ai_enabled": bool(payload.get("mobile_ai_enabled")),
                "mobile_ai_lab_profile": selected_lab_profile,
                "mobile_ai_overlay_mode": str(payload.get("mobile_ai_overlay_mode") or "side_timeline").strip() or "side_timeline",
                "mobile_ai_runtime_base": str(payload.get("mobile_ai_runtime_base") or "wsl2_linux").strip() or "wsl2_linux",
                "mobile_ai_device_serial": selected_device_serial,
            }
        )

    try:
        updated = TARGET_MANAGER.update_target_settings(
            target_id,
            domain=domain,
            package_name=package_name if is_mobile else None,
            source=None if is_mobile else payload.get("source"),
            program_name=payload.get("program_name") if not is_mobile else None,
            program_handle=payload.get("program_handle") if not is_mobile else None,
            schedule=payload.get("schedule"),
            enabled_steps=enabled_steps,
            config_patch=config_patch,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

    if not updated:
        return jsonify({"error": "Target not found"}), 404
    TARGET_MANAGER.append_log(
        target_id,
        "[settings] Mobile target settings updated." if is_mobile else "[settings] Web target settings updated.",
    )
    TARGET_MANAGER.flush_logs()
    return jsonify({"ok": True, "target": updated})


@app.route("/api/targets/<target_id>/files")
def api_target_files(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    target = TARGET_MANAGER.get_target(target_id)
    try:
        if not target:
            return jsonify({"error": "Target not found"}), 404
        _ensure_target_workspace_layout(target_id)
        return jsonify({"files": _list_target_workspace_entries(target_id, request.args.get("path", ""))})
    except ValueError:
        return jsonify({"error": "Invalid path"}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/targets/<target_id>/file-content")
def api_target_file_content(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    file_path = request.args.get("path")
    if not file_path:
        return jsonify({"error": "Path required"}), 400
    
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404
    try:
        abs_path = _resolve_target_workspace_path(target_id, file_path)
    except ValueError:
        return jsonify({"error": "Invalid path"}), 403
    if not os.path.exists(abs_path):
        return jsonify({"error": "File not found"}), 404
        
    try:
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        return jsonify({"content": content})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/targets/<target_id>/raw-file")
def api_target_raw_file(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    file_path = request.args.get("path")
    if not file_path:
        return "Path required", 400
    
    try:
        abs_path = _resolve_target_workspace_path(target_id, file_path)
        if not os.path.isfile(abs_path):
            return "File not found", 404
            
        directory = os.path.dirname(abs_path)
        filename = os.path.basename(abs_path)
        return send_from_directory(directory, filename)
    except Exception as e:
        return str(e), 500


@app.route("/api/targets/<target_id>/workspace-entry", methods=["POST"])
def api_target_workspace_entry_create(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    if not TARGET_MANAGER.get_target(target_id):
        return jsonify({"error": "Target not found"}), 404
    data = request.get_json(silent=True) or {}
    rel_path = str(data.get("path") or "").strip()
    entry_type = str(data.get("type") or "file").strip().lower()
    if not rel_path:
        return jsonify({"error": "Path required"}), 400
    try:
        abs_path = _resolve_target_workspace_path(target_id, rel_path)
        if os.path.exists(abs_path):
            return jsonify({"error": "Path already exists"}), 409
        if entry_type == "folder":
            os.makedirs(abs_path, exist_ok=False)
        else:
            os.makedirs(os.path.dirname(abs_path), exist_ok=True)
            with open(abs_path, "w", encoding="utf-8") as handle:
                handle.write(str(data.get("content") or ""))
        return jsonify({"ok": True})
    except ValueError:
        return jsonify({"error": "Invalid path"}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/targets/<target_id>/workspace-entry/rename", methods=["POST"])
def api_target_workspace_entry_rename(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    if not TARGET_MANAGER.get_target(target_id):
        return jsonify({"error": "Target not found"}), 404
    data = request.get_json(silent=True) or {}
    src_rel = str(data.get("path") or "").strip()
    dst_rel = str(data.get("new_path") or "").strip()
    if not src_rel or not dst_rel:
        return jsonify({"error": "Both path and new_path are required"}), 400
    try:
        src = _resolve_target_workspace_path(target_id, src_rel)
        dst = _resolve_target_workspace_path(target_id, dst_rel)
        if not os.path.exists(src):
            return jsonify({"error": "Path not found"}), 404
        if os.path.exists(dst):
            return jsonify({"error": "Destination already exists"}), 409
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        os.rename(src, dst)
        return jsonify({"ok": True})
    except ValueError:
        return jsonify({"error": "Invalid path"}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/targets/<target_id>/workspace-entry/delete", methods=["POST"])
def api_target_workspace_entry_delete(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    if not TARGET_MANAGER.get_target(target_id):
        return jsonify({"error": "Target not found"}), 404
    data = request.get_json(silent=True) or {}
    rel_path = str(data.get("path") or "").strip()
    if not rel_path:
        return jsonify({"error": "Path required"}), 400
    try:
        abs_path = _resolve_target_workspace_path(target_id, rel_path)
        if not os.path.exists(abs_path):
            return jsonify({"error": "Path not found"}), 404
        if os.path.isdir(abs_path):
            shutil.rmtree(abs_path, ignore_errors=False)
        else:
            os.remove(abs_path)
        return jsonify({"ok": True})
    except ValueError:
        return jsonify({"error": "Invalid path"}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/targets/<target_id>/pocs")
def api_target_pocs(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404
        
    poc_dir = os.path.join(BASE_DIR, "workspace", "targets", target_id, "pocs")
    if not os.path.exists(poc_dir):
        return jsonify({"pocs": []})

    pocs = []
    try:
        for item in os.listdir(poc_dir):
            if item.endswith((".py", ".sh")):
                pocs.append({
                    "name": item,
                    "path": item,
                    "type": "file"
                })
        return jsonify({"pocs": sorted(pocs, key=lambda x: x["name"].lower())})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/targets/<target_id>/poc-content")
def api_target_poc_content(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    filename = request.args.get("filename")
    if not filename:
        return jsonify({"error": "Filename required"}), 400
        
    abs_path = os.path.abspath(os.path.join(BASE_DIR, "workspace", "targets", target_id, "pocs", filename))
    if not abs_path.startswith(os.path.abspath(os.path.join(BASE_DIR, "workspace", "targets", target_id, "pocs"))):
        return jsonify({"error": "Invalid path"}), 403
        
    if not os.path.exists(abs_path):
        return jsonify({"error": "File not found"}), 404
        
    try:
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        return jsonify({"content": content})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/targets/<target_id>/save-file", methods=["POST"])
def api_target_save_file(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.json
    file_path = data.get("path")
    content = data.get("content")
    
    if not file_path or content is None:
        return jsonify({"error": "Path and content required"}), 400
        
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404
    try:
        abs_path = _resolve_target_workspace_path(target_id, file_path)
    except ValueError:
        return jsonify({"error": "Invalid path"}), 403
        
    try:
        os.makedirs(os.path.dirname(abs_path), exist_ok=True)
        with open(abs_path, "w", encoding="utf-8") as f:
            f.write(content)
        return jsonify({"status": "saved"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/targets/<target_id>/run-script", methods=["POST"])
def api_target_run_script(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.json
    script_path = data.get("path")
    
    if not script_path:
        return jsonify({"error": "Script path required"}), 400
        
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Target not found"}), 404
    try:
        base_ws = _target_workspace_root(target_id)
        abs_path = _resolve_target_workspace_path(target_id, script_path)
    except ValueError:
        return jsonify({"error": "Invalid path"}), 403
        
    if not os.path.exists(abs_path):
        return jsonify({"error": "Script not found"}), 404
        
    # Determine execution command
    if abs_path.endswith(".py"):
        cmd = [_preferred_python_cmd(), "-u", abs_path]
    elif abs_path.endswith(".sh"):
        cmd = ["bash", abs_path]
    elif abs_path.endswith(".ps1"):
        cmd = ["powershell.exe", "-ExecutionPolicy", "Bypass", "-File", abs_path]
    else:
        return jsonify({"error": "Unsupported script type"}), 400
        
    def run_background():
        try:
            # Log start
            TARGET_MANAGER.append_log(target_id, f"🚀 Executing script: {script_path}")
            
            process = subprocess.Popen(
                cmd, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.STDOUT, 
                cwd=base_ws, # Run in workspace root
                text=True,
                bufsize=1
            )
            
            # Stream output to target logs
            for line in process.stdout:
                TARGET_MANAGER.append_log(target_id, f"[{script_path}] {line.strip()}")
                
            process.wait()
            ret = process.returncode
            if ret == 0:
                TARGET_MANAGER.append_log(target_id, f"✅ Script {script_path} finished successfully.")
            else:
                TARGET_MANAGER.append_log(target_id, f"❌ Script {script_path} failed with code {ret}.")
                
        except Exception as e:
            TARGET_MANAGER.append_log(target_id, f"❌ Script execution error: {e}")

    threading.Thread(target=run_background, daemon=True).start()
    return jsonify({"status": "running"})


@app.route("/api/targets/<target_id>/terminal/open", methods=["POST"])
def api_target_terminal_open(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    if not TARGET_MANAGER.get_target(target_id):
        return jsonify({"error": "Target not found"}), 404
    workspace = _ensure_target_workspace_layout(target_id)["root"]
    payload = TERMINAL_MANAGER.open_session(target_id, workspace)
    return jsonify({"ok": True, **payload})


@app.route("/api/targets/<target_id>/terminal/input", methods=["POST"])
def api_target_terminal_input(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    session_id = str(data.get("session_id") or "").strip()
    text = str(data.get("input") or "")
    if not session_id:
        return jsonify({"error": "session_id required"}), 400
    if not TERMINAL_MANAGER.send_input(session_id, text, target_id=target_id):
        return jsonify({"error": "Session not found"}), 404
    return jsonify({"ok": True})


@app.route("/api/targets/<target_id>/terminal/output")
def api_target_terminal_output(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    session_id = str(request.args.get("session_id") or "").strip()
    if not session_id:
        return jsonify({"error": "session_id required"}), 400
    payload = TERMINAL_MANAGER.poll_output(session_id, offset=request.args.get("offset", 0), target_id=target_id)
    if payload is None:
        return jsonify({"error": "Session not found"}), 404
    return jsonify({"ok": True, **payload})


@app.route("/api/targets/<target_id>/terminal/close", methods=["POST"])
def api_target_terminal_close(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    session_id = str(data.get("session_id") or "").strip()
    if not session_id:
        return jsonify({"error": "session_id required"}), 400
    if not TERMINAL_MANAGER.close_session(session_id, target_id=target_id):
        return jsonify({"error": "Session not found"}), 404
    return jsonify({"ok": True})


@app.route("/api/targets/<target_id>/export")
def target_export(target_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return jsonify({"error": "Not Found"}), 404

    # Generate markdown report
    md = f"#Emmu Bug Bounty Report: {target['domain']}\n\n"
    md += f"**Status**: {target['status']}\n"
    md += f"**Total Findings**: {len(target['findings'])}\n\n"

    md += "## Findings\n"
    for f in target["findings"]:
        md += f"- **[{f['severity']}]** {f['name']}\n"
        md += f"  - `Details`: {f['description']}\n"

    md += "\n## Infrastructure Profile\n"
    md += f"- **Ports**: {', '.join(target.get('ports', []))}\n"
    md += f"- **Technologies**: {', '.join(target.get('technologies', []))}\n"
    md += f"- **Subdomains**: {len(target.get('subdomains', []))}\n"
    md += f"- **Endpoints**: {len(target.get('endpoints', []))}\n"
    md += f"- **Parameters**: {', '.join(target.get('parameters', [])[:30])}\n"
    md += f"- **Raw IPs (Shodan)**: {', '.join(target.get('ips', [])[:20])}\n"
    md += f"- **Cloud Resources**: {', '.join(target.get('cloud_resources', []))}\n"

    # Return as downloadable file
    from flask import Response

    return Response(
        md,
        mimetype="text/markdown",
        headers={
            "Content-disposition": f"attachment; filename={target['domain']}_report.md"
        },
    )


@app.route("/api/screenshots/<target_id>/<filename>")
def api_screenshot(target_id, filename):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    target = TARGET_MANAGER.get_target(target_id)
    if not target or not target.get("workspace"):
        return jsonify({"error": "Not Found"}), 404

    ss_path = os.path.join(target["workspace"], "screenshots", filename)
    if not os.path.exists(ss_path):
        return jsonify({"error": "File not found"}), 404

    from flask import send_file

    return send_file(ss_path)

# --- Mission Template Management ---


@app.route("/templates")
def template_list():
    templates_dir = os.path.join(BASE_DIR, "templates/.skills/")
    files = []
    if os.path.exists(templates_dir):
        files = [f for f in os.listdir(templates_dir) if f.endswith(".md")]
    return render_template(
        "ui/template_list.html", active_page="templates", files=files
    )


@app.route("/templates/create", methods=["GET", "POST"])
def template_create():
    if request.method == "POST":
        filename = request.form.get("filename")
        if not filename.endswith(".md"):
            filename += ".md"
        content = request.form.get("content")
        path = os.path.join(BASE_DIR, "templates/.skills/", filename)
        with open(path, "w") as f:
            f.write(content)
        flash(f"Template {filename} created!", "success")
        return redirect(url_for("template_list"))
    return render_template(
        "ui/template_edit.html", active_page="templates", is_new=True, content=""
    )


@app.route("/templates/edit/<filename>", methods=["GET", "POST"])
def template_edit(filename):
    path = os.path.join(BASE_DIR, "templates/.skills/", filename)
    if request.method == "POST":
        content = request.form.get("content")
        with open(path, "w") as f:
            f.write(content)
        flash(f"Template {filename} saved!", "success")
        return redirect(url_for("template_list"))
    content = ""
    if os.path.exists(path):
        with open(path, "r") as f:
            content = f.read()
    return render_template(
        "ui/template_edit.html",
        active_page="templates",
        is_new=False,
        filename=filename,
        content=content,
    )


@app.route("/templates/delete/<filename>", methods=["POST"])
def template_delete(filename):
    path = os.path.join(BASE_DIR, "templates/.skills/", filename)
    if os.path.exists(path):
        os.remove(path)
        flash(f"Template {filename} removed.", "success")
    return redirect(url_for("template_list"))


@app.route("/templates/upload", methods=["POST"])
def template_bulk_upload():
    if not session.get("authed"):
        return redirect(url_for("login"))

    if "files" not in request.files:
        flash("No files provided", "error")
        return redirect(url_for("template_list"))

    files = request.files.getlist("files")
    count = 0
    for file in files:
        if file.filename == "":
            continue
        
        # Ensure it's a markdown file or something safe
        if file.filename.endswith((".md", ".txt")):
            path = os.path.join(BASE_DIR, "templates/.skills/", file.filename)
            file.save(path)
            count += 1
    
    if count > 0:
        flash(f"Successfully uploaded {count} templates!", "success")
    else:
        flash("No valid templates were uploaded.", "warning")
        
    return redirect(url_for("template_list"))


# --- Mission Management ---


@app.route("/missions")
def mission_list():
    if not session.get("authed"):
        return redirect(url_for("login"))
    missions = MISSION_MANAGER.get_all_missions()
    return render_template(
        "ui/missions.html", active_page="missions", missions=missions
    )


@app.route("/missions/add", methods=["POST"])
def mission_add():
    if not session.get("authed"):
        return redirect(url_for("login"))

    prompt = request.form.get("prompt")
    dt_str = request.form.get("scheduled_at")  # Format: YYYY-MM-DDTHH:MM
    interval_val = int(request.form.get("interval_value", 0))
    interval_unit = request.form.get("interval_unit", "days")

    if not prompt or not dt_str:
        flash("Prompt and Date/Time are required.", "error")
        return redirect(url_for("mission_list"))

    try:
        dt = datetime.strptime(dt_str, "%Y-%m-%dT%H:%M")
        
        # Calculate interval in seconds
        interval_seconds = 0
        if interval_val > 0:
            if interval_unit == "minutes":
                interval_seconds = interval_val * 60
            elif interval_unit == "hours":
                interval_seconds = interval_val * 3600
            else: # days
                interval_seconds = interval_val * 86400

        MISSION_MANAGER.add_mission(prompt, dt.timestamp(), interval_seconds, is_enabled=True)
        flash("Mission scheduled successfully!", "success")
    except Exception as e:
        flash(f"Error scheduling mission: {str(e)}", "error")

    return redirect(url_for("mission_list"))


@app.route("/missions/edit/<mission_id>", methods=["GET", "POST"])
def mission_edit(mission_id):
    if not session.get("authed"):
        return redirect(url_for("login"))

    if request.method == "POST":
        prompt = request.form.get("prompt")
        dt_str = request.form.get("scheduled_at")
        interval_val = int(request.form.get("interval_value", 0))
        interval_unit = request.form.get("interval_unit", "days")
        is_enabled = request.form.get("is_enabled") == "on"

        if not prompt or not dt_str:
            flash("All fields are required.", "error")
            return redirect(url_for("mission_edit", mission_id=mission_id))
        
        try:
            dt = datetime.strptime(dt_str, "%Y-%m-%dT%H:%M")
            
            interval_seconds = 0
            if interval_val > 0:
                if interval_unit == "minutes":
                    interval_seconds = interval_val * 60
                elif interval_unit == "hours":
                    interval_seconds = interval_val * 3600
                else: # days
                    interval_seconds = interval_val * 86400
            
            MISSION_MANAGER.update_mission(mission_id, prompt, dt.timestamp(), interval_seconds, is_enabled)
            flash("Mission updated successfully!", "success")
            return redirect(url_for("mission_list"))
        except Exception as e:
            flash(f"Error updating mission: {str(e)}", "error")

    mission = MISSION_MANAGER.get_mission(mission_id)
    if not mission:
        flash("Mission not found.", "error")
        return redirect(url_for("mission_list"))

    return render_template("ui/mission_edit.html", mission=mission, active_page="missions")


@app.route("/missions/toggle/<mission_id>", methods=["POST"])
def mission_toggle(mission_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    MISSION_MANAGER.toggle_mission_enabled(mission_id)
    flash("Mission enabled/disabled.", "success")
    return redirect(url_for("mission_list"))


@app.route("/missions/delete/<mission_id>", methods=["POST"])
def mission_delete(mission_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    MISSION_MANAGER.delete_mission(mission_id)
    flash("Mission deleted.", "success")
    return redirect(url_for("mission_list"))


@app.route("/api/missions")
def api_missions():
    # Public (or internal) check for pending missions
    missions = MISSION_MANAGER.get_all_missions()
    return jsonify(missions)


# --- Logs ---


@app.route("/logs")
def view_logs():
    return render_template("ui/logs.html", active_page="logs")


@app.route("/chat")
def chamber():
    if not session.get("authed"):
        return redirect(url_for("login"))

    chamber_models = [{"id": "", "name": "Auto Routing", "type": "Auto"}]

    for agent in AgentFactory.get_available_agents_metadata():
        has_key = agent.get("has_key", True)
        if agent.get("env_key", "").startswith("LOCAL PROFILE"):
            has_key = True
        if not has_key or Config.is_agent_disabled(agent["id"]):
            continue
        chamber_models.append(
            {"id": agent["id"], "name": agent["name"], "type": "Internal"}
        )

    for bridge in BridgeRegistry.get_all_bridges():
        if not bridge.get("enabled"):
            continue
        chamber_models.append(
            {"id": bridge["id"], "name": bridge["name"], "type": "Bridge"}
        )

    return render_template(
        "ui/chat.html",
        active_page="chat",
        chamber_models=chamber_models,
    )


@app.route("/api/chat/history")
def api_chat_history():
    if not session.get("authed"):
        return jsonify([]), 401
    return jsonify(CHAT_MANAGER.get_history())


@app.route("/api/chat/clear", methods=["POST"])
def api_chat_clear():
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    CHAT_MANAGER.clear_history()
    return jsonify({"status": "cleared"})


@app.route("/event", methods=["POST"])
def proxy_event():
    """Proxy requests to the FastAPI bridge and record history"""
    try:
        data = request.json
        text = data.get("text", "")
        files = data.get("files_metadata", [])
        campaign_id = data.get("campaign_id")

        # 1. Save User Message
        db_text = text
        if "[SYSTEM CONTEXT]" in db_text:
            db_text = db_text.split("[SYSTEM CONTEXT]")[0].strip()

        if campaign_id:
            ANALYSIS_MANAGER.add_message(campaign_id, "user", db_text, files=files)
            campaign = ANALYSIS_MANAGER.get_campaign(campaign_id)
            if campaign:
                data.setdefault("allowed_agent_ids", campaign.get("allowed_agent_ids") or [])
                data.setdefault("allowed_bridge_ids", (campaign.get("config") or {}).get("allowed_bridge_ids") or [])
        else:
            CHAT_MANAGER.add_message("user", db_text, files=files)

        bridge_url = f"http://127.0.0.1:{Config.get('LISTEN_PORT', 8765)}/event"
        response = requests.post(bridge_url, json=data, timeout=None)
        resp_json = response.json()

        # 2. Save Agent Message
        if resp_json.get("ok"):
            if campaign_id:
                ANALYSIS_MANAGER.add_message(campaign_id, "agent", resp_json.get("reply", ""))
            else:
                CHAT_MANAGER.add_message("agent", resp_json.get("reply", ""))

        return jsonify(resp_json), response.status_code
    except Exception as e:
        return jsonify({"ok": False, "reply": f"Internal Bridge Error: {str(e)}"}), 500

from core.core.bridges.manager import BRIDGE_MANAGER

class BridgeRegistry:
    @staticmethod
    def get_all_bridges():
        """Returns metadata about all external bridges with real-time status."""
        results = []
        for bridge in BRIDGE_MANAGER._bridges.values():
            is_enabled = bridge.is_enabled
            runtime = bridge.get_runtime_metadata() if hasattr(bridge, "get_runtime_metadata") else {}
            results.append({
                "id": bridge.bridge_id,
                "name": bridge.name,
                "env_key": bridge.env_key,
                "description": bridge.description,
                "enabled": is_enabled,
                "active": is_enabled,
                "has_key": True,
                "backend_mode": runtime.get("backend_mode", "default"),
                "backend_label": runtime.get("backend_label", ""),
                "backend_base_url": runtime.get("backend_base_url", ""),
                "backend_model": runtime.get("backend_model", ""),
            })
        return results

@app.route("/api/agents/<agent_id>/toggle", methods=["POST"])
async def api_agent_toggle(agent_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.json
    enable = data.get("enable", True)
    
    try:
        # Check if it's a bridge or a standard agent
        bridge = BRIDGE_MANAGER.get_bridge(agent_id)
        
        if bridge:
            env_key = bridge.env_key
            
            env_path = os.path.join(BASE_DIR, ".env")
            lines = []
            found = False
            if os.path.exists(env_path):
                with open(env_path, "r") as f:
                    for line in f:
                        if line.startswith(f"{env_key}="):
                            lines.append(f"{env_key}={'true' if enable else 'false'}\n")
                            found = True
                        else:
                            lines.append(line)
            if not found:
                lines.append(f"{env_key}={'true' if enable else 'false'}\n")
            
            with open(env_path, "w") as f:
                f.writelines(lines)
            os.environ[env_key] = "true" if enable else "false"
        else:
            Config.set_agent_status(agent_id, enable)
            
        # Refresh agents in memory
        await EMMU_MANAGER.refresh_agents()
        return jsonify({"ok": True, "enabled": enable, "agent_id": agent_id})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/agents/refresh", methods=["POST"])
async def api_agents_refresh():
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        await EMMU_MANAGER.refresh_agents()
        return jsonify({"ok": True, "message": "Agents refreshed successfully"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/settings", methods=["GET", "POST"])
async def settings():
    if not session.get("authed"):
        return redirect(url_for("login"))

    env_path = os.path.join(BASE_DIR, ".env")
    env_data = {}

    # Read .env
    if os.path.exists(env_path):
        with open(env_path, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    env_data[key.strip()] = value.strip()

    if request.method == "POST":
        new_env = request.form.to_dict()

        # Only keep keys that exist in the current .env
        filtered_env = {k: v for k, v in new_env.items() if k in env_data}

        # Write back to .env preserving comments and order
        lines = []
        updated_keys = set()

        if os.path.exists(env_path):
            with open(env_path, "r") as f:
                for line in f:
                    orig_line = line
                    line_strip = line.strip()
                    if line_strip and not line_strip.startswith("#") and "=" in line_strip:
                        key = line_strip.split("=", 1)[0].strip()
                        if key in filtered_env:
                            lines.append(f"{key}={filtered_env[key]}\n")
                            updated_keys.add(key)
                        else:
                            lines.append(orig_line)
                    else:
                        lines.append(orig_line)

        # Write final .env
        with open(env_path, "w") as f:
            f.writelines(lines)

        # Reload .env in backend
        from dotenv import load_dotenv
        load_dotenv(env_path, override=True)
        Config.reload_from_env()
        BRIDGE_MANAGER.reload_bridges()
        
        # Trigger real-time agent refresh
        try:
            await EMMU_MANAGER.refresh_agents()
            flash("Configuration updated and agents re-initialized!", "success")
        except Exception as e:
            flash(f"Config saved but agent refresh failed: {e}", "warning")

        return redirect(url_for("settings"))

    # Prepare integration status
    integration_status = []
    for key, info in INTEGRATIONS.items():
        is_running = False
        if info["process"] and info["process"].poll() is None:
            is_running = True
        integration_status.append(
            {"id": key, "name": info["name"], "description": info["description"], "running": is_running}
        )
        
    # Get active agent names
    active_agent_names = [a.name for a in EMMU_MANAGER.agents]
    
    # 1. Load Dynamic CAI Agents from Factory
    potential_agents = AgentFactory.get_available_agents_metadata()
    
    # Enrich with running status
    agents_status = []
    for pa in potential_agents:
        # An agent is 'active' if it's currently in EMMU_MANAGER.agents
        is_active = pa["id"] in active_agent_names
        
        # An agent is 'enabled' if its key is present AND it's not in the disabled list
        has_key = pa.get("has_key", bool(env_data.get(pa["env_key"])))
        is_disabled = Config.is_agent_disabled(pa["id"])
        
        agents_status.append({
            "id": pa["id"],
            "name": pa["name"],
            "enabled": not is_disabled,
            "has_key": has_key,
            "active": is_active,
            "env_key": pa["env_key"],
            "description": pa.get("description", "")
        })

    # 2. Load Dynamic Bridges
    bridges = BridgeRegistry.get_all_bridges()

    return render_template(
        "ui/settings.html",
        env=env_data,
        integrations=integration_status,
        agents=agents_status + bridges, # Merge both lists
        bridge_backends=Config.get_bridge_backend_overrides(),
        local_agent_profiles=Config.get_local_agent_profiles(),
        active_page="settings",
    )


@app.route("/settings/bridge-backends", methods=["POST"])
async def settings_bridge_backends():
    if not session.get("authed"):
        return redirect(url_for("login"))

    try:
        bridge_configs = {
            "codex-bridge": {
                "mode": request.form.get("codex_mode"),
                "label": request.form.get("codex_label"),
                "base_url": request.form.get("codex_base_url"),
                "model": request.form.get("codex_model"),
                "api_key": request.form.get("codex_api_key"),
            },
            "claude-code": {
                "mode": request.form.get("claude_mode"),
                "label": request.form.get("claude_label"),
                "base_url": request.form.get("claude_base_url"),
                "model": request.form.get("claude_model"),
                "auth_token": request.form.get("claude_auth_token"),
            },
        }
        Config.save_bridge_backend_overrides(bridge_configs)
        BRIDGE_MANAGER.reload_bridges()
        await EMMU_MANAGER.refresh_agents()
        flash("Bridge backends updated and reloaded.", "success")
    except Exception as e:
        flash(f"Failed to update bridge backends: {e}", "error")

    return redirect(url_for("settings"))


@app.route("/settings/local-agents", methods=["POST"])
async def settings_local_agents():
    if not session.get("authed"):
        return redirect(url_for("login"))

    profiles_raw = request.form.get("profiles_json", "[]")
    try:
        profiles = json.loads(profiles_raw)
        if not isinstance(profiles, list):
            raise ValueError("profiles_json must be a list.")
        Config.save_local_agent_profiles(profiles)
        await EMMU_MANAGER.refresh_agents()
        flash("Local agent profiles updated.", "success")
    except Exception as e:
        flash(f"Failed to update local agent profiles: {e}", "error")

    return redirect(url_for("settings"))



@app.route("/feedback")
def feedback():
    templates = load_issue_templates()

    return render_template(
        "ui/feedback.html",
        templates=templates,
        github_owner=Config.GITHUB_OWNER,
        github_repo=Config.GITHUB_REPO
    )

@app.route("/api/integrations/<id>/<action>", methods=["POST"])
def integration_action(id, action):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    if id not in INTEGRATIONS:
        return jsonify({"error": "Integration not found"}), 404

    info = INTEGRATIONS[id]

    if action == "start":
        if info["process"] and info["process"].poll() is None:
            return jsonify({"status": "already running"})

        try:
            # Using relative paths for kali run since it starts in project root
            script_path = info["path"]
            log_path = os.path.join(Config.LOGS_DIR, f"{id}.log")

            # Using python3 -u for unbuffered stream visibility
            # emmu is already in Kali, so we run natively
            cmd = f'python3 -u {script_path} > "{log_path}" 2>&1'
            proc = subprocess.Popen(cmd, shell=True)
            info["process"] = proc
            return jsonify({"status": "started"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    elif action == "stop":
        if info["process"] and info["process"].poll() is None:
            info["process"].terminate()
            info["process"] = None
            return jsonify({"status": "stopped"})
        return jsonify({"status": "already stopped"})

    return jsonify({"error": "Invalid action"}), 400


@app.route("/api/log-streams")
def api_log_streams():
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    streams = [
        {"id": "emmu", "name": "EMMU BRIDGE (Main)"},
        {"id": "gemini", "name": "GEMINI CLI (Orchestrator)"},
        {"id": "cai", "name": "CAI SDK (Internal)"},
        {"id": "thoughts", "name": "THOUGHT CHAIN (Agents)"},
        {"id": "notifications", "name": "NOTIFICATION HISTORY"},
    ]

    # Add active integration logs
    for key, info in INTEGRATIONS.items():
        log_path = os.path.join(Config.LOGS_DIR, f"{key}.log")
        if os.path.exists(log_path):
            streams.append({"id": key, "name": f"INTEGRATION: {info['name']}"})

    # Add target-specific logs
    targets = TARGET_MANAGER.get_all_targets()
    for t in targets:
        streams.append({"id": f"target_{t['id']}", "name": f"RECON: {t['domain']}"})

    return jsonify({"streams": streams})


@app.route("/api/logs")
def api_logs():
    lines_count = int(request.args.get("lines", 50))
    log_type = request.args.get("type", "emmu")

    logs_dir = Config.LOGS_DIR
    log_files = {
        "emmu": os.path.join(logs_dir, "emmu.log"),
        "gemini": os.path.join(logs_dir, "gemini.log"),
        "cai": os.path.join(logs_dir, "cai.log"),
        "thoughts": os.path.join(logs_dir, "thoughts.log"),
        "notifications": os.path.join(logs_dir, "notifications.log"),
    }

    # Dynamically add integration log files
    for key in INTEGRATIONS:
        log_files[key] = os.path.join(logs_dir, f"{key}.log")

    log_path = log_files.get(log_type)

    # Handle Target-specific logs from memory/db
    if log_type.startswith("target_"):
        target_id = log_type.replace("target_", "")
        target = TARGET_MANAGER.get_target(target_id)
        if target:
            log_content = target.get("logs")
            if not log_content:
                log_content = "[INFO] No logs yet for this target."
        else:
            log_content = "[ERROR] Target not found."
        return jsonify({"logs": log_content, "type": log_type})

    if not log_path:
        log_path = os.path.join(logs_dir, "emmu.log")

    log_content = f"[SYSTEM] Initializing {log_type} stream...\\n"

    if os.path.exists(log_path):
        try:
            with open(log_path, "r") as f:
                lines = f.readlines()
                log_content = "".join(lines[-lines_count:])
        except:
            pass
    else:
        log_content = (
            f"[INFO] {log_type.upper()} log file not found. Wait for activity...\\n"
        )

    return jsonify({"logs": log_content, "type": log_type})


@app.route("/api/health/recon")
def api_health_recon():
    """Diagnostic endpoint to verify the pipeline event loop is alive."""
    import asyncio

    async def diag():
        proc = await asyncio.create_subprocess_shell(
            "whoami",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await proc.communicate()
        return f"OK: {stdout.decode().strip()}"

    future = asyncio.run_coroutine_threadsafe(diag(), PIPELINE._loop)
    try:
        result = future.result(timeout=5)
        return jsonify(
            {"status": "health_check", "engine": "PIPELINE", "result": result}
        )
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})


@app.route("/api/ai/review", methods=["POST"])
async def api_ai_review():
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.json
    chunk = data.get("chunk")
    user_prompt = data.get("prompt")
    target_info = data.get("target", "Unknown Target")
    file_path = data.get("file_path", "Unknown File")
    history = data.get("history", []) # List of {"role": "user/assistant", "content": "..."}
    
    if not chunk:
        return jsonify({"error": "No code chunk provided"}), 400
        
    system_prompt = (
        f"You are a professional security researcher and code auditor. "
        f"You are currently analyzing the target: <{target_info}>. "
        f"The following code chunk is from the file: `{file_path}`. "
        "Analyze the provided code chunk for vulnerabilities, logic errors, or interesting patterns specific to this context. "
        "Provide a detailed, professional report in Markdown format."
    )
    
    # Construct conversation
    full_prompt = f"{system_prompt}\n\nCode Context from `{file_path}`:\n```\n{chunk}\n```\n\n"
    
    if history:
        full_prompt += "Previous Conversation:\n"
        for msg in history:
            role = "USER" if msg['role'] == 'user' else "AI_AUDITOR"
            full_prompt += f"[{role}]: {msg['content']}\n"
        full_prompt += f"\nNEW USER QUESTION: {user_prompt}"
    else:
        instruction = user_prompt if user_prompt else "Please review this code for security issues and vulnerabilities."
        full_prompt += f"User Question/Instruction: {instruction}"
    
    try:
        success, reply, agent_name = await run_prompt_with_fallback(full_prompt, chunk)
        if success:
            return jsonify({"review": reply, "agent": agent_name})
        else:
            return jsonify({"error": reply}), 500
    except Exception as e:
        logging.error(f"Internal AI Review Error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/health/mobile")
def api_health_mobile():
    """Diagnostic endpoint to verify the mobile pipeline event loop is alive."""
    import asyncio

    async def diag():
        return "MOBILE_LOOP_OK"

    if not MOBILE_PIPELINE._loop.is_running():
        return jsonify({"status": "error", "message": "Mobile event loop is NOT running"})

    future = asyncio.run_coroutine_threadsafe(diag(), MOBILE_PIPELINE._loop)
    try:
        result = future.result(timeout=5)
        return jsonify(
            {"status": "health_check", "engine": "MOBILE_PIPELINE", "result": result}
        )
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})


def _safe_filename(name) -> str:
    import re as _re
    if not name:
        return "file"
    base, ext = os.path.splitext(name)
    base = _re.sub(r"[^\w\-.]", "_", base).strip("._") or "file"
    ext  = _re.sub(r"[^\w.]", "", ext)[:16]
    return base + ext

@app.route("/api/upload", methods=["POST"])
def upload_file():
    if "file" not in request.files:
        return jsonify(ok=False, error="No file field in request."), 400

    f = request.files["file"]

    if not f or f.filename == "":
        return jsonify(ok=False, error="Empty filename."), 400

    # Save to WORKSPACE_DIR/attachments/
    attachments_dir = os.path.join('workspace', "attachments/web_chamber")
    os.makedirs(attachments_dir, exist_ok=True)

    safe_name  = _safe_filename(f.filename)
    final_name = f"{int(time.time() * 1000)}_{safe_name}"
    dest_path  = os.path.join(attachments_dir, final_name)

    try:
        f.save(dest_path)
    except OSError as exc:
        return jsonify(ok=False, error=f"Could not save file: {exc}"), 500

    return jsonify(
        ok=True,
        path=os.path.abspath(dest_path),
        filename=final_name,
        original_filename=f.filename,
    ), 200

@app.route("/api/bugbounty/suggestions")
def api_suggestions():
    if not session.get("authed"):
        return jsonify([]), 401

    suggestions = fetch_bugbounty_suggestions(
        Config,
        program_type = request.args.get("program_type", "web"),
        only_private = request.args.get("only_private", "false") == "true",  # ← default false
        max_reports  = int(request.args.get("max_reports", 500)) or 500,
        only_new     = request.args.get("only_new", "false") == "true",
        limit        = int(request.args.get("limit", 30)),
        platform     = request.args.get("platform", "all"),
    )
    return jsonify(suggestions)

def run_ui(port=5000):
    from waitress import serve
    # DEBUG: On
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    app.jinja_env.auto_reload = True
    logging.getLogger("waitress").setLevel(logging.INFO)
    
    # Start CTF background scheduler
    CTF_MANAGER.start_scheduler()
    
    serve(app, host="0.0.0.0", port=port)

# --- CTF Management Routes ---

@app.route("/ctf")
def ctf_dashboard():
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    events = CTF_MANAGER.get_all_events()
    stats = CTF_MANAGER.get_global_stats()

    # Merge internal agents and external bridges for the selection UI
    internal_agents = AgentFactory.get_available_agents_metadata()
    external_bridges = BridgeRegistry.get_all_bridges()
    
    all_available = []
    for a in internal_agents:
        all_available.append({"id": a["id"], "name": a["name"], "type": "Internal"})
    for b in external_bridges:
        all_available.append({"id": b["id"], "name": b["name"], "type": "Bridge"})

    return render_template(
        "ui/ctf_dashboard.html",
        active_page="ctf",
        events=events,
        stats=stats,
        available_agents=all_available
    )

@app.route("/ctf/templates")
def ctf_templates():
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    templates = CTF_MANAGER.get_all_templates()
    return render_template(
        "ui/ctf_templates.html",
        active_page="ctf",
        templates=templates
    )

@app.route("/ctf/template/save", methods=["POST"])
def ctf_template_save():
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    category = request.form.get("category")
    template = request.form.get("template")
    description = request.form.get("description")
    
    try:
        CTF_MANAGER.save_prompt_template(category, template, description)
        flash(f"Template for '{category}' saved.", "success")
    except Exception as e:
        flash(f"Error saving template: {e}", "error")
        
    return redirect(url_for("ctf_templates"))

@app.route("/ctf/template/delete/<int:temp_id>", methods=["POST"])
def ctf_template_delete(temp_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    with SessionLocal() as db_session:
        from core.core.database import CTFPromptTemplate
        temp = db_session.query(CTFPromptTemplate).filter_by(id=temp_id).first()
        if temp:
            db_session.delete(temp)
            db_session.commit()
            flash("Template deleted.", "success")
            
    return redirect(url_for("ctf_templates"))

@app.route("/ctf/event/<event_id>/delete", methods=["POST"])
def ctf_event_delete(event_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    try:
        CTF_MANAGER.delete_event(event_id)
        flash("CTF Event and all data deleted.", "success")
    except Exception as e:
        flash(f"Error deleting event: {str(e)}", "error")
        
    return redirect(url_for("ctf_dashboard"))

@app.route("/ctf/add", methods=["POST"])
def ctf_event_add():
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    name = request.form.get("name")
    platform = request.form.get("platform")
    endpoint = request.form.get("endpoint")
    token = request.form.get("token")
    flag_format = request.form.get("flag_format")
    enabled_agents = request.form.getlist("agents")
    autosolve_enabled = bool(request.form.get("autosolve_enabled"))
    max_concurrent_challenges = request.form.get("max_concurrent_challenges")
    refresh_interval_s = request.form.get("refresh_interval_s")
    retry_failed_after_s = request.form.get("retry_failed_after_s")
    solver_workflow = request.form.get("solver_workflow")
    discord_channel_id = request.form.get("discord_channel_id")
    discord_verbose_threads = bool(request.form.get("discord_verbose_threads"))
    team_name = request.form.get("team_name")
    scheduled_at_str = request.form.get("scheduled_at") # YYYY-MM-DDTHH:MM
    
    scheduled_at = None
    if scheduled_at_str:
        try:
            dt = datetime.strptime(scheduled_at_str, "%Y-%m-%dT%H:%M")
            scheduled_at = dt.timestamp()
        except: pass

    if not name or not endpoint:
        flash("Name and API Endpoint are required.", "error")
        return redirect(url_for("ctf_dashboard"))
        
    try:
        event_config = {
            "solver_workflow": solver_workflow,
            "discord_channel_id": discord_channel_id,
            "discord_verbose_threads": discord_verbose_threads,
            "team_name": team_name,
            "autosolve": {
                "enabled": autosolve_enabled,
                "max_concurrent_challenges": max_concurrent_challenges,
                "refresh_interval_s": refresh_interval_s,
                "retry_failed_after_s": retry_failed_after_s,
            }
        }
        event_id = CTF_MANAGER.add_event(
            name,
            platform,
            endpoint,
            token,
            flag_format,
            enabled_agents,
            scheduled_at,
            event_config=event_config,
        )
        flash(f"CTF Event '{name}' added successfully!", "success")
        
        # If not scheduled for later, trigger background refresh now
        if not scheduled_at or scheduled_at <= time.time():
            def run_initial_refresh(eid):
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                loop.run_until_complete(CTF_MANAGER.refresh_event_challenges(eid))
                if autosolve_enabled:
                    loop.run_until_complete(CTF_MANAGER.launch_event_campaign(eid))
                loop.close()
            threading.Thread(target=run_initial_refresh, args=(event_id,), daemon=True).start()
        
    except Exception as e:
        flash(f"Error adding event: {str(e)}", "error")
        
    return redirect(url_for("ctf_dashboard"))

@app.route("/ctf/event/<event_id>/refresh", methods=["POST"])
async def ctf_event_refresh(event_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        await CTF_MANAGER.refresh_event_challenges(event_id)
        return jsonify({"ok": True, "message": "Challenges refreshed"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/ctf/event/<event_id>/autosolve/start", methods=["POST"])
async def ctf_event_autosolve_start(event_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    data = request.json or {}
    try:
        started = await CTF_MANAGER.launch_event_campaign(
            event_id,
            max_concurrent_challenges=data.get("max_concurrent_challenges"),
            refresh_interval_s=data.get("refresh_interval_s"),
            retry_failed_after_s=data.get("retry_failed_after_s"),
            solver_workflow=data.get("solver_workflow"),
        )
        return jsonify({"ok": True, "started": started, "runtime": CTF_MANAGER.get_event_runtime_status(event_id)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/ctf/event/<event_id>/autosolve/stop", methods=["POST"])
async def ctf_event_autosolve_stop(event_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    try:
        stopped = await CTF_MANAGER.stop_event_campaign(event_id)
        return jsonify({"ok": True, "stopped": stopped, "runtime": CTF_MANAGER.get_event_runtime_status(event_id)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/ctf/challenge/<challenge_id>/solve", methods=["POST"])
async def ctf_challenge_solve(challenge_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        await CTF_MANAGER.launch_solver(challenge_id)
        return jsonify({"ok": True, "message": "Solver started"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/ctf/challenge/<challenge_id>/stop", methods=["POST"])
async def ctf_challenge_stop(challenge_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        stopped = await CTF_MANAGER.stop_solver(challenge_id)
        return jsonify({"ok": True, "stopped": stopped})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/ctf/challenges/solve-bulk", methods=["POST"])
async def ctf_challenges_solve_bulk():
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.json
    challenge_ids = data.get("challenge_ids", [])
    
    started = 0
    for cid in challenge_ids:
        try:
            await CTF_MANAGER.launch_solver(cid)
            started += 1
        except: pass
        
    return jsonify({"ok": True, "started": started})

@app.route("/ctf/challenges/stop-bulk", methods=["POST"])
async def ctf_challenges_stop_bulk():
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    data = request.json or {}
    challenge_ids = data.get("challenge_ids", [])

    stopped = 0
    for cid in challenge_ids:
        try:
            if await CTF_MANAGER.stop_solver(cid):
                stopped += 1
        except Exception:
            pass

    return jsonify({"ok": True, "stopped": stopped})

@app.route("/ctf/event/<event_id>")
def ctf_event_detail(event_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    with SessionLocal() as db_session:
        event = db_session.query(CTFEvent).filter_by(id=event_id).first()
        if not event:
            flash("Event not found", "error")
            return redirect(url_for("ctf_dashboard"))
        
        # Manually convert to dict for template safety
        event_data = {
            "id": event.id,
            "name": event.name,
            "platform": event.platform,
            "status": event.status,
            "flag_format": event.flag_format,
            "api_endpoint": event.api_endpoint,
            "api_token": event.api_token,
            "scheduled_at": event.scheduled_at,
            "enabled_agents": event.enabled_agents,
            "config": CTF_MANAGER.normalize_event_config(event.config),
        }
        leaderboard_snapshot = CTF_MANAGER.get_event_leaderboard_snapshot_sync(event_id)
        event_data["team_name"] = event_data["config"].get("team_name") or ""
        event_data["current_rank"] = leaderboard_snapshot.get("current_rank")
        event_data["current_score"] = leaderboard_snapshot.get("current_score")
        event_data["matched_name"] = leaderboard_snapshot.get("matched_name") or event_data["team_name"]
        
        challenges = [{
            "id": c.id,
            "name": c.name,
            "category": c.category,
            "points": c.points,
            "status": c.status,
            "found_flag": c.found_flag
        } for c in event.challenges]
        
    internal_agents = AgentFactory.get_available_agents_metadata()
    external_bridges = BridgeRegistry.get_all_bridges()
    
    all_available = []
    for a in internal_agents:
        all_available.append({"id": a["id"], "name": a["name"], "type": "Internal"})
    for b in external_bridges:
        all_available.append({"id": b["id"], "name": b["name"], "type": "Bridge"})

    return render_template(
        "ui/ctf_event_detail.html",
        active_page="ctf",
        event=event_data,
        challenges=challenges,
        available_agents=all_available,
        runtime=CTF_MANAGER.get_event_runtime_status(event_id),
    )

@app.route("/ctf/event/<event_id>/update", methods=["POST"])
def ctf_event_update(event_id):
    if not session.get("authed"):
        return redirect(url_for("login"))
    
    name = request.form.get("name")
    platform = request.form.get("platform")
    endpoint = request.form.get("endpoint")
    token = request.form.get("token")
    flag_format = request.form.get("flag_format")
    enabled_agents = request.form.getlist("agents")
    autosolve_enabled = bool(request.form.get("autosolve_enabled"))
    max_concurrent_challenges = request.form.get("max_concurrent_challenges")
    refresh_interval_s = request.form.get("refresh_interval_s")
    retry_failed_after_s = request.form.get("retry_failed_after_s")
    solver_workflow = request.form.get("solver_workflow")
    discord_channel_id = request.form.get("discord_channel_id")
    discord_verbose_threads = bool(request.form.get("discord_verbose_threads"))
    team_name = request.form.get("team_name")
    
    if not name or not endpoint:
        flash("Name and API Endpoint are required.", "error")
        return redirect(url_for("ctf_event_detail", event_id=event_id))
        
    try:
        updated = CTF_MANAGER.update_event(
            event_id,
            name,
            endpoint,
            token,
            flag_format,
            enabled_agents,
            platform=platform,
            event_config={
                "solver_workflow": solver_workflow,
                "discord_channel_id": discord_channel_id,
                "discord_verbose_threads": discord_verbose_threads,
                "team_name": team_name,
                "autosolve": {
                    "enabled": autosolve_enabled,
                    "max_concurrent_challenges": max_concurrent_challenges,
                    "refresh_interval_s": refresh_interval_s,
                    "retry_failed_after_s": retry_failed_after_s,
                }
            },
        )
        if updated:
            flash(f"CTF Event '{name}' updated successfully!", "success")
        else:
            flash("Event not found.", "error")
    except Exception as e:
        flash(f"Error updating event: {str(e)}", "error")
        
    return redirect(url_for("ctf_event_detail", event_id=event_id))

@app.route("/api/ctf/event/<event_id>/leaderboard")
async def api_ctf_leaderboard(event_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    board = await CTF_MANAGER.get_event_leaderboard(event_id)
    return jsonify(board)

@app.route("/api/ctf/event/<event_id>/notifications")
async def api_ctf_notifications(event_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    notifs = await CTF_MANAGER.get_event_notifications(event_id)
    return jsonify(notifs)

@app.route("/api/ctf/event/<event_id>/runtime")
def api_ctf_event_runtime(event_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify(CTF_MANAGER.get_event_runtime_status(event_id))

@app.route("/api/ctf/events/stats")
def api_ctf_events_stats():
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify(CTF_MANAGER.get_all_events())

@app.route("/api/ctf/challenge/<challenge_id>/logs")
def api_ctf_challenge_logs(challenge_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401
    
    with SessionLocal() as session_db:
        chall = session_db.query(CTFChallenge).filter_by(id=challenge_id).first()
        if not chall:
            return jsonify({"error": "Challenge not found"}), 404
        return jsonify({
            "status": chall.status,
            "logs": chall.solver_logs,
            "found_flag": chall.found_flag
        })

@app.route("/api/ctf/challenge/<challenge_id>/message", methods=["POST"])
async def api_ctf_challenge_message(challenge_id):
    if not session.get("authed"):
        return jsonify({"error": "Unauthorized"}), 401

    data = request.json or {}
    message = (data.get("message") or "").strip()
    if not message:
        return jsonify({"error": "Message is required"}), 400

    ok, status = await CTF_MANAGER.post_operator_message(
        challenge_id,
        message,
        author="operator",
    )
    if not ok:
        return jsonify({"error": status}), 400
    return jsonify({"ok": True, "message": status})
