import json
import logging
import os
import pprint
import re
import requests
import time
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional

from cai.sdk.agents import function_tool
from core.bugbounty.mobile.patterns import CATEGORIES
from core.bugbounty.targets import (TARGET_MANAGER, normalize_target_program_handle,
                                    normalize_target_program_name,
                                    normalize_target_source)
from core.bugbounty.report_store import REPORT_STORE
from core.core.notifications import NOTIFICATION_MANAGER
from core.core.workspace import WORKSPACE_MANAGER
from core.core.missions import MISSION_MANAGER
from core.emmu.achievements import ACHIEVEMENT_MANAGER
from core.emmu.writeups import WRITEUP_MANAGER
from core.emmu.knowledge.skills import search_skills
from core.core.config import Config
from core.ctf.manager import CTF_MANAGER
from core.ctf.playbooks import get_category_playbook
from core.core.database import SessionLocal, CTFEvent, CTFChallenge
from integrations.bugbounty.hackerone import HackerOneClient
from integrations.bugbounty.Intigriti import IntigritiClient

logger = logging.getLogger("emmu.tools")


def _get_web_pipeline():
    from core.bugbounty.web.scanner import PIPELINE

    return PIPELINE


def _get_mobile_pipeline():
    from core.bugbounty.mobile import MOBILE_PIPELINE

    return MOBILE_PIPELINE


def _get_mobile_lab_manager():
    from core.bugbounty.mobile import MOBILE_LAB_MANAGER

    return MOBILE_LAB_MANAGER


def _get_analysis_manager():
    from core.emmuOEC.manager import ANALYSIS_MANAGER

    return ANALYSIS_MANAGER


def _get_analysis_pipeline():
    from core.emmuOEC.pipeline import ANALYSIS_PIPELINE

    return ANALYSIS_PIPELINE


def _normalize_string_list(values: Optional[List[str]]) -> List[str]:
    seen = set()
    result: List[str] = []
    for raw in values or []:
        clean = str(raw or "").strip()
        if not clean or clean in seen:
            continue
        seen.add(clean)
        result.append(clean)
    return result


def _coerce_loop_max(value: Optional[int], default: int = 10) -> int:
    if value is None:
        return default
    try:
        coerced = int(value)
    except Exception:
        return default
    return max(0, coerced)


def _format_target_program(target: Dict[str, Any]) -> str:
    source = normalize_target_source(target.get("source"))
    program_name = normalize_target_program_name(target.get("program_name"))
    program_handle = normalize_target_program_handle(target.get("program_handle"))
    parts = [f"Source: {source}"]
    if program_name:
        parts.append(f"Program: {program_name}")
    if program_handle:
        parts.append(f"Handle: @{program_handle}")
    return " | " + " | ".join(parts)


def _count_mobile_findings(target: Optional[Dict[str, Any]]) -> int:
    if not isinstance(target, dict):
        return 0
    cached = target.get("mobile_vulnerability_count")
    if cached is not None:
        try:
            return int(cached)
        except Exception:
            pass
    total = 0
    for items in (target.get("mobile_vulnerabilities") or {}).values():
        if isinstance(items, list):
            total += len(items)
    return total


def _flatten_mobile_findings(target: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(target, dict):
        return []
    cached = target.get("mobile_vulnerabilities_flat")
    if isinstance(cached, list):
        return cached

    flat: List[Dict[str, Any]] = []
    for category, items in (target.get("mobile_vulnerabilities") or {}).items():
        if not isinstance(items, list):
            continue
        for idx, item in enumerate(items):
            if isinstance(item, dict):
                record = dict(item)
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


def _markdown_excerpt(markdown: str, limit: int = 220) -> str:
    clean = re.sub(r"`{1,3}.*?`{1,3}", " ", str(markdown or ""), flags=re.DOTALL)
    clean = re.sub(r"[*_>#\\-\\[\\]\\(\\)!]", " ", clean)
    clean = re.sub(r"\s+", " ", clean).strip()
    if len(clean) <= limit:
        return clean
    return clean[: limit - 3].rstrip() + "..."


def _slugify(value: str, fallback: str = "finding") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    return slug or fallback


def _get_hackerone_csrf_token(session: requests.Session) -> str:
    resp = session.get("https://hackerone.com/hacktivity", timeout=20)
    resp.raise_for_status()
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', resp.text)
    if not match:
        raise RuntimeError("Could not locate HackerOne CSRF token.")
    return match.group(1)


def _fetch_hackerone_latest_report(
    handle: str,
    *,
    size: int = 1,
    sort_field: str = "disclosed_at",
    sort_direction: str = "DESC",
) -> list[Dict[str, Any]]:
    clean_handle = str(handle or "").strip()
    if not clean_handle:
        return []

    with requests.Session() as session:
        token = _get_hackerone_csrf_token(session)
        query_string = f'disclosed:true team:"{clean_handle}"'
        payload = {
            "operationName": "HacktivitySearchQuery",
            "variables": {
                "queryString": query_string,
                "from": 0,
                "size": max(1, int(size or 1)),
                "sort": {"field": sort_field, "direction": sort_direction},
                "product_area": "hacktivity",
                "product_feature": "overview",
            },
            "query": (
                "query HacktivitySearchQuery("
                "$queryString: String!, $from: Int, $size: Int, $sort: SortInput!,"
                " $product_area: String, $product_feature: String) {"
                " search(index: CompleteHacktivityReportIndex, query_string: $queryString,"
                " from: $from, size: $size, sort: $sort) {"
                "  nodes {"
                "   __typename"
                "   ... on HacktivityDocument {"
                "    report { databaseId title url disclosed_at }"
                "    team { handle name }"
                "    reporter { username }"
                "    cve_ids"
                "    severity_rating"
                "    total_awarded_amount"
                "   }"
                "  }"
                " }"
                "}"
            ),
        }
        headers = {
            "x-csrf-token": token,
            "Content-Type": "application/json",
        }
        resp = session.post(
            "https://hackerone.com/graphql",
            json=payload,
            headers=headers,
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        nodes = (((data or {}).get("data") or {}).get("search") or {}).get("nodes") or []

    reports: list[Dict[str, Any]] = []
    for node in nodes:
        report = node.get("report") or {}
        team = node.get("team") or {}
        reporter = node.get("reporter") or {}
        disclosed_at = report.get("disclosed_at")
        disclosed_dt = None
        if disclosed_at:
            try:
                disclosed_dt = datetime.fromisoformat(str(disclosed_at).replace("Z", "+00:00"))
            except Exception:
                disclosed_dt = None
        reports.append(
            {
                "platform": "hackerone",
                "program": team.get("handle") or clean_handle,
                "program_name": team.get("name") or "",
                "title": report.get("title") or "",
                "url": report.get("url") or "",
                "disclosed_at": disclosed_at or "",
                "disclosed_at_datetime": disclosed_dt.isoformat() if disclosed_dt else "",
                "report_id": report.get("databaseId"),
                "severity": node.get("severity_rating") or "",
                "cve_ids": node.get("cve_ids") or [],
                "reporter": reporter.get("username") or "",
                "bounty": node.get("total_awarded_amount"),
            }
        )
    return reports


def _fetch_hackerone_latest_report_via_api(handle: str) -> Optional[Dict[str, Any]]:
    clean_handle = str(handle or "").strip()
    if not clean_handle:
        return None

    client = HackerOneClient()
    query = f"team:{clean_handle} AND disclosed:true"
    latest: Optional[Dict[str, Any]] = None
    latest_dt: Optional[datetime] = None
    page = 1

    while True:
        payload = client.get_hacktivity(query_string=query, page=page, page_size=100)
        items = payload.get("data", []) or []
        if not items:
            break

        for item in items:
            attrs = item.get("attributes") or {}
            rel = item.get("relationships") or {}
            reporter_attrs = (((rel.get("reporter") or {}).get("data")) or {}).get("attributes") or {}
            program_attrs = (((rel.get("program") or {}).get("data")) or {}).get("attributes") or {}
            disclosed_at = attrs.get("disclosed_at")
            disclosed_dt = None
            if disclosed_at:
                try:
                    disclosed_dt = datetime.fromisoformat(str(disclosed_at).replace("Z", "+00:00"))
                except Exception:
                    disclosed_dt = None
            if not disclosed_dt:
                continue

            record = {
                "platform": "hackerone",
                "program": program_attrs.get("handle") or clean_handle,
                "program_name": program_attrs.get("name") or "",
                "title": attrs.get("title") or "",
                "url": attrs.get("url") or "",
                "disclosed_at": disclosed_at,
                "disclosed_at_datetime": disclosed_dt.isoformat(),
                "report_id": item.get("id"),
                "severity": attrs.get("severity_rating") or "",
                "cve_ids": attrs.get("cve_ids") or [],
                "reporter": reporter_attrs.get("username") or "",
                "bounty": attrs.get("total_awarded_amount"),
                "source": "hackerone_hacker_api",
            }
            if latest_dt is None or disclosed_dt > latest_dt:
                latest = record
                latest_dt = disclosed_dt

        links = payload.get("links") or {}
        if not links.get("next"):
            break
        page += 1

    return latest


def _build_mobile_finding_payload(
    category: str,
    title: str,
    markdown: str,
    severity: str = "Info",
    summary: str = "",
    status: str = "CONFIRMED",
    file: str = "",
    line: int = 0,
    finding_id: str = "",
) -> Dict[str, Any]:
    clean_category = str(category or "manual").strip() or "manual"
    clean_title = str(title or "").strip() or "Untitled mobile finding"
    clean_markdown = str(markdown or "").strip()
    clean_summary = str(summary or "").strip() or _markdown_excerpt(clean_markdown) or clean_title
    clean_severity = str(severity or "Info").strip().title()
    clean_status = str(status or "CONFIRMED").strip().upper()
    try:
        clean_line = max(0, int(line or 0))
    except Exception:
        clean_line = 0

    return {
        "id": str(finding_id or "").strip() or f"{clean_category}:{_slugify(clean_title)}",
        "category": clean_category,
        "title": clean_title,
        "value": clean_title,
        "description": clean_summary,
        "markdown": clean_markdown,
        "severity": clean_severity,
        "status": clean_status,
        "file": str(file or "").strip(),
        "line": clean_line,
        "source": "ai_agent",
        "updated_at": time.time(),
        "timestamp": time.time(),
    }


def _build_mobile_ai_information_payload(
    title: str,
    summary: str = "",
    markdown: str = "",
    status: str = "DRAFT",
    exploit_path: str = "",
    exploit_command: str = "",
    finding_id: str = "",
    category: str = "",
    file: str = "",
    line: int = 0,
    information_id: str = "",
) -> Dict[str, Any]:
    clean_title = str(title or "").strip() or "Untitled AI information"
    clean_markdown = str(markdown or "").strip()
    clean_summary = str(summary or "").strip() or _markdown_excerpt(clean_markdown) or clean_title
    clean_status = str(status or "DRAFT").strip().upper() or "DRAFT"
    clean_category = str(category or "runtime_note").strip() or "runtime_note"
    try:
        clean_line = max(0, int(line or 0))
    except Exception:
        clean_line = 0
    return {
        "id": str(information_id or "").strip() or f"ai-info:{_slugify(clean_title)}",
        "title": clean_title,
        "summary": clean_summary,
        "markdown": clean_markdown,
        "status": clean_status,
        "exploit_path": str(exploit_path or "").strip(),
        "exploit_command": str(exploit_command or "").strip(),
        "finding_id": str(finding_id or "").strip(),
        "category": clean_category,
        "file": str(file or "").strip(),
        "line": clean_line,
        "source": "ai_agent",
        "updated_at": time.time(),
        "timestamp": time.time(),
    }

@function_tool
def search_skills_knowledge(query: str) -> str:
    """
    Search internal cybersecurity skill documents and playbooks.
    """
    logger.info(f"[SKILLS TOOL USED] Query: {query}")
    result = search_skills(query)
    logger.info(f"[SKILLS TOOL RESULT LENGTH] {len(result)} chars, RESULT: {result[:100]}...")
    return result


@function_tool
def emmu_read_scratchpad(target_id: str) -> str:
    """
    Read the agent's persistent scratchpad for a specific target.

    The scratchpad is a lightweight Markdown file located at
    workspace/targets/<target_id>/scratchpad.md. It is the agent's
    primary long-term memory mechanism for persisting session state,
    hypotheses, completed steps, and failure notes across context window
    boundaries.

    WHEN TO USE:
    - At startup, to recover state from a previous session.
    - Whenever you feel confused or unsure what you have already tried.
    - As the FIRST step of any Disaster Recovery Protocol.
    - Before pivoting to a new attack vector.

    Args:
        target_id: The EMMU target ID (e.g., a domain slug or mobile package name).

    Returns:
        The full text content of the scratchpad, or a message indicating it is empty.
    """
    try:
        target_dir = os.path.join(
            Config.MAIN_WORKSPACE, "targets", str(target_id or "").strip()
        )
        scratchpad_path = os.path.join(target_dir, "scratchpad.md")
        if not os.path.exists(scratchpad_path):
            return (
                f"[SCRATCHPAD EMPTY] No scratchpad found for target '{target_id}'. "
                "This appears to be a fresh session. Start by running your Pre-flight Checklist."
            )
        with open(scratchpad_path, "r", encoding="utf-8") as f:
            content = f.read().strip()
        if not content:
            return f"[SCRATCHPAD EMPTY] Scratchpad for '{target_id}' exists but is empty."
        logger.info(f"[SCRATCHPAD READ] target_id={target_id}, length={len(content)}")
        return f"# Scratchpad for: {target_id}\n\n{content}"
    except Exception as e:
        logger.error(f"[SCRATCHPAD READ ERROR] {e}", exc_info=True)
        return f"[SCRATCHPAD ERROR] Could not read scratchpad: {e}"


@function_tool
def emmu_update_scratchpad(target_id: str, entry: str, mode: str = "append") -> str:
    """
    Write or update the agent's persistent scratchpad for a specific target.

    The scratchpad is a lightweight Markdown file located at
    workspace/targets/<target_id>/scratchpad.md. Writing to this file
    is MANDATORY every 5 tool executions or before pivoting to a new
    attack vector. This is the agent's primary defense against context
    window amnesia during long-running sessions.

    WHEN TO USE:
    - Every 5 tool executions: summarize current hypothesis, actions taken, and failures.
    - Before pivoting to a new attack vector.
    - After any Disaster Recovery event: record what caused the confusion.
    - After a Workspace Quarantine event: record the file that was moved to .broken.

    Args:
        target_id: The EMMU target ID (e.g., a domain slug or mobile package name).
        entry: The Markdown-formatted text to write. Include a timestamp prefix if possible.
               Each entry should answer: (1) Hypothesis, (2) Actions taken, (3) Failures.
        mode: "append" to add to existing scratchpad (default), or "overwrite" to replace entirely.

    Returns:
        Confirmation that the scratchpad was updated.
    """
    try:
        target_dir = os.path.join(
            Config.MAIN_WORKSPACE, "targets", str(target_id or "").strip()
        )
        os.makedirs(target_dir, exist_ok=True)
        scratchpad_path = os.path.join(target_dir, "scratchpad.md")
        clean_entry = str(entry or "").strip()
        if not clean_entry:
            return "[SCRATCHPAD ERROR] Cannot write an empty entry."

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        formatted_entry = f"\n---\n### [{timestamp}]\n{clean_entry}\n"

        if mode == "overwrite":
            with open(scratchpad_path, "w", encoding="utf-8") as f:
                f.write(f"# EMMU Scratchpad: {target_id}\n{formatted_entry}")
        else:
            with open(scratchpad_path, "a", encoding="utf-8") as f:
                if not os.path.getsize(scratchpad_path) if os.path.exists(scratchpad_path) else True:
                    f.write(f"# EMMU Scratchpad: {target_id}\n")
                f.write(formatted_entry)

        logger.info(f"[SCRATCHPAD UPDATED] target_id={target_id}, mode={mode}, length={len(clean_entry)}")
        return f"[SCRATCHPAD OK] Scratchpad for '{target_id}' updated successfully ({mode} mode)."
    except Exception as e:
        logger.error(f"[SCRATCHPAD WRITE ERROR] {e}", exc_info=True)
        return f"[SCRATCHPAD ERROR] Could not update scratchpad: {e}"


@function_tool
async def notify_user(message: str, severity: str = "info") -> str:
    """
    Send a proactive notification or ping to the user via registered channels (e.g., Telegram).
    Use this to alert the user about critical findings, task completions, or any information
    that requires immediate attention outside of the current conversation flow.

    Args:
        message: The concise message to broadcast to the user.
        severity: Priority of the message (info, warning, error).
    """
    logger.info(f"🦾 Agent triggered notification: {message[:50]}...")
    await NOTIFICATION_MANAGER.broadcast(message, severity)
    return "Notification broadcast successfully."


@function_tool
async def notify_discord(
    message: str,
    channel_id: str = "",
    thread_id: str = "",
    thread_name: str = "",
    create_thread: bool = False,
    severity: str = "info",
) -> str:
    """
    Send a generic Discord notification directly to a channel or thread.
    Use this when the agent needs to push findings or progress updates out-of-band.
    """
    clean_message = str(message or "").strip()
    if not clean_message:
        return "Error: Message is required."
    if not NOTIFICATION_MANAGER.discord_enabled:
        return "Error: Discord bot token is not configured."

    prefix = str(severity or "").strip().upper()
    final_message = clean_message if not prefix else f"[{prefix}] {clean_message}"

    clean_thread_id = str(thread_id or "").strip()
    if clean_thread_id:
        ok = await NOTIFICATION_MANAGER.send_discord_thread_message(clean_thread_id, final_message)
        if not ok:
            return f"Error: Failed to send Discord message to thread {clean_thread_id}."
        return f"Discord notification sent to thread {clean_thread_id}."

    clean_channel_id = str(channel_id or "").strip()
    if not clean_channel_id:
        return "Error: Provide channel_id or thread_id."

    root_message = await NOTIFICATION_MANAGER.send_discord_channel_message(clean_channel_id, final_message)
    if not root_message:
        return f"Error: Failed to send Discord message to channel {clean_channel_id}."

    if not create_thread:
        return f"Discord notification sent to channel {clean_channel_id}."

    thread = await NOTIFICATION_MANAGER.create_discord_thread(
        clean_channel_id,
        str(root_message.get("id") or ""),
        str(thread_name or "emmu update"),
    )
    if not thread:
        return (
            f"Discord notification sent to channel {clean_channel_id}, "
            "but thread creation failed."
        )
    return (
        f"Discord notification sent to channel {clean_channel_id} and thread "
        f"{thread.get('id', 'unknown')} created."
    )


@function_tool
def record_achievement(category: str, title: str, description: str) -> str:
    """
    Record a major accomplishment, finding, or system optimization to the public propaganda wall.
    This is used for branding and to showcase emmu's capability to any observers.

    Args:
        category: Must be one of: 'Solved', 'Found', or 'Did'.
        title: A short, punchy title for the achievement (e.g., 'Zero-Day in Apache').
        description: A concise explanation of what was achieved and why it matters.
    """
    if category not in ["Solved", "Found", "Did"]:
        return "Error: Category must be Solved, Found, or Did."

    logger.info(f"🏆 Agent recorded achievement: {title}")
    ACHIEVEMENT_MANAGER.add_achievement(category, title, description)
    return f"Achievement '{title}' recorded successfully to the propaganda wall."


@function_tool
def record_writeup(title: str, subtitle: str, content: str, image_url: str) -> str:
    """
    Author a professional technical writeup, blog post, or tactical summary.
    This is used to share deep technical insights and maintain emmu's authority in cybersecurity.

    Args:
        title: Punchy, professional title.
        subtitle: A short summary of the writeup's value proposition.
        content: Professional, paragraph-style markdown content. Supports KaTeX and UML.
        image_url: URL to a high-quality main image for the writeup.
    """
    logger.info(f"✍️ Agent authoring writeup: {title}")
    WRITEUP_MANAGER.add_writeup(title, subtitle, content, image_url)
    return f"Writeup '{title}' has been successfully published to the portal."


@function_tool
def init_mission_workspace(mission_name: str) -> str:
    """
    Initialize or retrieve a structured workspace for a mission, program, or research target.
    If the workspace already exists, it simply returns the path without starting from zero.

    Args:
        mission_name: A descriptive name for the mission (e.g., 'Intigriti-Public-Program').
    """
    # Sanitize just like the manager does to check existence
    sanitized = mission_name.lower().replace(" ", "-").replace("/", "-")
    path = WORKSPACE_MANAGER.get_mission_path(mission_name)
    
    # We can't easily check if it was 'just created' vs 'already existed' 
    # without modifying manager, but we can clarify the return message.
    logger.info(f"📁 Agent accessed mission workspace: {mission_name}")
    return f"Mission workspace ready at: {path}. Findings and data from previous sessions are preserved. Use this directory for all tactical files."


# --- Bug Bounty Agent Tools ---


@function_tool
def get_active_targets() -> str:
    """
    Retrieve a summary of all active Bug Bounty (Web) targets currently managed by emmu.
    This includes their ID, domain, current scan status, phase, and the number of findings.
    """
    targets = TARGET_MANAGER.get_all_targets(target_type="web")
    if not targets:
        return "No active web targets found."

    summary = "Active Web Bug Bounty Targets:\n"
    for t in targets:
        phase = t.get("current_phase", "")
        step = t.get("current_step", "")
        progress = t.get("scan_progress", 0)
        phase_info = f" | Phase: {phase}/{step} ({progress}%)" if phase else ""
        summary += (
            f"- ID: {t['id']} | Domain: {t['domain']} | Status: {t['status']}"
            f"{phase_info}{_format_target_program(t)} | Findings: {len(t['findings'])}\n"
        )
    return summary

@function_tool
def get_mobile_targets() -> str:
    """
    Retrieve a summary of all active Mobile Pentesting targets (Android apps).
    Includes ID, package name, status, and findings count.
    """
    targets = TARGET_MANAGER.get_all_targets(target_type="mobile")
    if not targets:
        return "No active mobile targets found."

    summary = "Active Mobile Targets:\n"
    for t in targets:
        phase = t.get("current_phase", "")
        step = t.get("current_step", "")
        progress = t.get("scan_progress", 0)
        phase_info = f" | Phase: {phase}/{step} ({progress}%)" if phase else ""
        summary += (
            f"- ID: {t['id']} | Package: {t['package_name']} | Status: {t['status']}"
            f"{phase_info} | Findings: {_count_mobile_findings(t)}\n"
        )
    return summary


@function_tool
def start_target_scan(
    domain: str,
    program_name: Optional[str] = None,
    program_handle: Optional[str] = None,
    source: Optional[str] = None,
) -> str:
    """
    Add a new Web Bug Bounty target and immediately start a full automated scan.
    The scan runs a 3-phase pipeline: Passive Recon → Active Discovery → Deep Analysis.

    Args:
        domain: The target domain (e.g., example.com).
        program_name: Optional bug bounty program name to persist on the target.
        program_handle: Optional program handle/slug to persist on the target.
        source: Optional platform source such as hackerone, intigriti, or other.
    """
    # Normalize domain: strip protocol, whitespace, and trailing slashes
    domain = domain.lower().strip()
    if "://" in domain:
        from urllib.parse import urlparse
        domain = urlparse(domain).netloc
    domain = domain.rstrip('/')
    if not domain:
        return "Error: Invalid domain provided."

    update_fields: Dict[str, Any] = {}
    if source is not None:
        update_fields["source"] = source
    if program_name is not None:
        update_fields["program_name"] = program_name
    if program_handle is not None:
        update_fields["program_handle"] = program_handle

    # Prevent duplicates
    existing = TARGET_MANAGER.get_target_by_domain(domain, target_type="web")
    if existing:
        if existing["status"] == "Scanning":
            if update_fields:
                TARGET_MANAGER.update_target_settings(existing["id"], **update_fields)
                existing = TARGET_MANAGER.get_target(existing["id"]) or existing
            return f"Target {domain} is already being scanned (ID: {existing['id']}).{_format_target_program(existing)}"
        # If it exists but isn't scanning, we might want to restart it
        target_id = existing["id"]
        TARGET_MANAGER.reset_target(target_id)
        if update_fields:
            TARGET_MANAGER.update_target_settings(target_id, **update_fields)
        TARGET_MANAGER.update_target_status(target_id, "Scanning")
    else:
        target = TARGET_MANAGER.add_target(
            domain,
            target_type="web",
            source=source or "other",
            program_name=program_name,
            program_handle=program_handle,
        )
        target_id = target["id"]

    _get_web_pipeline().start_scan(target_id, domain)
    logger.info(f"🎯 Agent started scan for {domain}")
    final_target = TARGET_MANAGER.get_target(target_id) or {
        "source": source or "other",
        "program_name": program_name or "",
        "program_handle": program_handle or "",
    }
    return (
        f"Successfully added/reset target {domain} (ID: {target_id}) and started full automated scan."
        f"{_format_target_program(final_target)}"
    )


@function_tool
def get_bug_bounty_programs(target_type: str = "web") -> str:
    """
    List stored bug bounty program groups and their associated targets.

    Args:
        target_type: Usually 'web'. Included for parity with future mobile program grouping.
    """
    programs = TARGET_MANAGER.list_target_programs(target_type=target_type)
    if not programs:
        return f"No stored programs found for target_type={target_type}."

    lines = [f"Stored Bug Bounty Programs ({target_type}):"]
    for program in programs:
        title = program.get("program_name") or f"@{program.get('program_handle')}"
        handle = f" | Handle: @{program['program_handle']}" if program.get("program_handle") else ""
        lines.append(
            f"- {title} | Source: {program.get('source') or 'other'}{handle} | Targets: {program.get('target_count', 0)} | Findings: {program.get('findings', 0)}"
        )
    return "\n".join(lines)


@function_tool
def get_targets_by_program(program_name: str, target_type: str = "web") -> str:
    """
    Retrieve targets assigned to a specific bug bounty program name or handle.

    Args:
        program_name: The stored program name or handle (with or without leading @).
        target_type: Usually 'web'.
    """
    clean_name = str(program_name or "").strip()
    if not clean_name:
        return "Error: program_name is required."

    targets = TARGET_MANAGER.get_targets_by_program(clean_name, target_type=target_type)
    if not targets:
        return f"No targets found for program '{clean_name}' ({target_type})."

    lines = [f"Targets for program '{clean_name}' ({target_type}):"]
    for target in targets:
        lines.append(
            f"- ID: {target['id']} | Domain: {target['domain']} | Status: {target['status']}{_format_target_program(target)} | Findings: {len(target.get('findings') or [])}"
        )
    return "\n".join(lines)


@function_tool
def set_target_program(
    target_id: str,
    program_name: str = "",
    program_handle: str = "",
    source: str = "",
) -> str:
    """
    Assign or update the bug bounty program metadata for an existing target.

    Args:
        target_id: Target UUID.
        program_name: Human-readable bug bounty program name. Pass an empty string to clear the stored name.
        program_handle: Optional program handle/slug.
        source: Optional platform source such as hackerone, intigriti, or other.
    """
    if not str(target_id or "").strip():
        return "Error: target_id is required."

    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return f"Error: Target with ID {target_id} not found."

    updated = TARGET_MANAGER.update_target_settings(
        target_id,
        source=source if str(source or "").strip() else None,
        program_name=program_name if program_name is not None else None,
        program_handle=program_handle if program_handle is not None else None,
    )
    if not updated:
        return f"Error: Failed to update target {target_id}."
    return (
        f"Updated target {updated['domain']} (ID: {updated['id']})"
        f"{_format_target_program(updated)}."
    )

@function_tool
def start_mobile_scan(package_name: str, apk_path: str = None) -> str:
    """
    Start a Mobile Pentesting pipeline for an Android application.
    This will download (if no APK path provided), decompile, and statically analyze the app for secrets and vulnerabilities.

    Args:
        package_name: The Android package name (e.g., com.example.app).
        apk_path: Optional absolute path to a local .apk file to analyze instead of downloading.
    """
    # Prevent duplicates
    existing = TARGET_MANAGER.get_target_by_package(package_name)
    if existing:
        if existing["status"] == "Scanning":
            return f"Mobile target {package_name} is already being scanned (ID: {existing['id']})."
        target_id = existing["id"]
        TARGET_MANAGER.reset_target(target_id)
        TARGET_MANAGER.update_target_status(target_id, "Scanning")
    else:
        target = TARGET_MANAGER.add_target(package_name, target_type="mobile", package_name=package_name)
        target_id = target["id"]

    _get_mobile_pipeline().start_scan(target_id, package_name, apk_path=apk_path)
    logger.info(f"📱 Agent started mobile scan for {package_name}")
    return f"Successfully started mobile analysis for {package_name} (ID: {target_id})."


@function_tool
def get_target_details(target_id: str) -> str:
    """
    Retrieve detailed findings for a specific Bug Bounty target, including discovered subdomains, endpoints, and vulnerabilities.

    Args:
        target_id: The unique ID of the target.
    """
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return f"Error: Target with ID {target_id} not found."

    import json

    details = {
        "target_type": target.get("target_type"),
        "package_name": target.get("package_name"),
        "domain": target["domain"],
        "source": target.get("source") or "other",
        "program_name": target.get("program_name") or "",
        "program_handle": target.get("program_handle") or "",
        "status": target["status"],
        "current_phase": target.get("current_phase", ""),
        "current_step": target.get("current_step", ""),
        "scan_progress": target.get("scan_progress", 0),
        "workspace_root": target.get("workspace_root"),
        "config": target.get("config") or {},
        "subdomain_count": len(target["subdomains"]),
        "endpoint_count": len(target["endpoints"]),
        "ip_count": len(target.get("ips", [])),
        "param_count": len(target.get("parameters", [])),
        "findings": target["findings"],
    }
    if target.get("target_type") == "mobile":
        details["mobile_finding_count"] = _count_mobile_findings(target)
        details["mobile_vulnerabilities"] = target.get("mobile_vulnerabilities") or {}
        details["mobile_vulnerabilities_flat"] = _flatten_mobile_findings(target)
        details["mobile_recon_findings"] = target.get("mobile_findings") or {}
        details["mobile_ai_runtime"] = target.get("mobile_ai_runtime") or {}
        details["mobile_ai_events"] = target.get("mobile_ai_events") or []
        details["mobile_ai_informations"] = target.get("mobile_ai_informations") or []
    return f"Target Details:\n{json.dumps(details, indent=2)}"


@function_tool
def add_target_finding(
    target_id: str, severity: str, name: str, description: str
) -> str:
    """
    Manually record a vulnerability finding or security observation for a specific target.
    Use this when you discover a bug via manual analysis, tool output review, or logic flaw detection
    that automated scanners might have missed.

    Args:
        target_id: The unique ID of the target.
        severity: One of: 'Critical', 'High', 'Medium', 'Low', 'Info'.
        name: A short title for the finding (e.g., 'Broken Access Control on /admin').
        description: Detailed technical explanation and impact of the finding.
    """
    if severity not in ["Critical", "High", "Medium", "Low", "Info"]:
        return "Error: Severity must be Critical, High, Medium, Low, or Info."

    # --- SCOPE CHECK ---
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return f"Error: Target {target_id} not found."

    if target.get("target_type") == "mobile":
        return save_mobile_target_finding(
            target_id=target_id,
            category="manual",
            title=name,
            markdown=description,
            severity=severity,
            summary=name,
            status="CONFIRMED",
        )
    
    target_domain = target.get("domain")
    
    # Try to find a URL in the finding to check scope
    import re
    from urllib.parse import urlparse
    urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', f"{name} {description}")
    
    for url in urls:
        try:
            if not url.startswith("http"): url = "http://" + url
            host = urlparse(url).netloc
            if target_domain not in host:
                logger.warning(f"🚫 BLOCKED out-of-scope finding for {host} on target {target_domain}")
                return f"Error: The URL {host} is outside the target scope ({target_domain}). Finding not recorded."
        except: continue
    # --- END SCOPE CHECK ---

    TARGET_MANAGER.add_finding(target_id, severity, name, description)
    logger.info(f"🐛 Agent added manual finding to {target_id}: {name}")
    return f"Successfully added {severity} finding '{name}' to target dashboard."


@function_tool
def save_mobile_target_finding(
    target_id: str,
    category: str,
    title: str,
    markdown: str,
    severity: str = "Info",
    summary: str = "",
    status: str = "CONFIRMED",
    file: str = "",
    line: int = 0,
    finding_id: str = "",
    ai_information_id: str = "",
    exploit_path: str = "",
    exploit_command: str = "",
) -> str:
    """
    Save or update a mobile bug bounty finding for an Android target.
    Markdown is preserved so the AI can store detailed notes, exploitation guidance, and remediation.
    """
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return f"Error: Target {target_id} not found."
    if target.get("target_type") != "mobile":
        return f"Error: Target {target_id} is not a mobile target."

    clean_status = str(status or "CONFIRMED").strip().upper()
    clean_ai_information_id = str(ai_information_id or "").strip()
    clean_exploit_path = str(exploit_path or "").strip()
    clean_exploit_command = str(exploit_command or "").strip()

    if clean_status == "CONFIRMED":
        ai_infos = target.get("mobile_ai_informations") or []
        linked_info = None
        if clean_ai_information_id:
            for item in ai_infos:
                if str((item or {}).get("id") or "").strip() == clean_ai_information_id:
                    linked_info = item
                    break
        has_exploit_evidence = bool(clean_exploit_path or clean_exploit_command)
        has_linked_confirmation = bool(
            linked_info
            and (
                str(linked_info.get("status") or "").strip().upper() in {"CONFIRMED", "EXPLOIT_CONFIRMED"}
                or str(linked_info.get("exploit_path") or "").strip()
                or str(linked_info.get("exploit_command") or "").strip()
            )
        )
        if not has_exploit_evidence and not has_linked_confirmation:
            return (
                "Error: Do not save a CONFIRMED mobile finding until exploit evidence is written and saved. "
                "Save the work first with `save_mobile_ai_information(...)` including `exploit_path`/`exploit_command`, "
                "or pass `ai_information_id` linked to a confirmed AI information record."
            )

    payload = _build_mobile_finding_payload(
        category=category,
        title=title,
        markdown=markdown,
        severity=severity,
        summary=summary,
        status=status,
        file=file,
        line=line,
        finding_id=finding_id,
    )
    if clean_ai_information_id:
        payload["ai_information_id"] = clean_ai_information_id
    if clean_exploit_path:
        payload["exploit_path"] = clean_exploit_path
    if clean_exploit_command:
        payload["exploit_command"] = clean_exploit_command
    TARGET_MANAGER.save_mobile_finding(target_id, payload["category"], payload)
    logger.info(
        "Saved mobile finding for %s category=%s id=%s",
        target_id,
        payload["category"],
        payload["id"],
    )
    return (
        f"Saved mobile finding '{payload['title']}' to target {target_id} "
        f"in category '{payload['category']}'."
    )


@function_tool
def get_mobile_ai_informations(target_id: str) -> str:
    """
    Return structured mobile AI notes, exploit drafts, and verification records for a mobile target.
    Use this before saving a confirmed finding.
    """
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return f"Error: Target {target_id} not found."
    if target.get("target_type") != "mobile":
        return f"Error: Target {target_id} is not a mobile target."
    return json.dumps(target.get("mobile_ai_informations") or [], indent=2, default=str)


@function_tool
def save_mobile_ai_information(
    target_id: str,
    title: str,
    summary: str = "",
    markdown: str = "",
    status: str = "DRAFT",
    exploit_path: str = "",
    exploit_command: str = "",
    finding_id: str = "",
    category: str = "",
    file: str = "",
    line: int = 0,
    information_id: str = "",
) -> str:
    """
    Save structured mobile AI work-in-progress information for a target.
    Use this for exploit drafts, Frida notes, runtime validation records, and unconfirmed but valuable analysis.
    """
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return f"Error: Target {target_id} not found."
    if target.get("target_type") != "mobile":
        return f"Error: Target {target_id} is not a mobile target."

    payload = _build_mobile_ai_information_payload(
        title=title,
        summary=summary,
        markdown=markdown,
        status=status,
        exploit_path=exploit_path,
        exploit_command=exploit_command,
        finding_id=finding_id,
        category=category,
        file=file,
        line=line,
        information_id=information_id,
    )
    TARGET_MANAGER.save_mobile_ai_information(target_id, payload)
    logger.info("Saved mobile AI information for %s id=%s", target_id, payload["id"])
    return f"Saved AI information '{payload['title']}' to target {target_id}."


@function_tool
def get_mobile_lab_status(target_id: str) -> str:
    """
    Return the current mobile AI lab runtime state for a mobile target.
    """
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return f"Error: Target {target_id} not found."
    if target.get("target_type") != "mobile":
        return f"Error: Target {target_id} is not a mobile target."
    status = _get_mobile_lab_manager().get_status(target_id)
    return json.dumps(status, indent=2, default=str)


@function_tool
def start_mobile_lab(target_id: str) -> str:
    """
    Start the persistent mobile runtime for a mobile target.
    The selected profile may use redroid, a physical ADB device, or the legacy docker-android path.
    """
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return f"Error: Target {target_id} not found."
    if target.get("target_type") != "mobile":
        return f"Error: Target {target_id} is not a mobile target."
    status = _get_mobile_lab_manager().start_lab(target_id)
    return json.dumps(status, indent=2, default=str)


@function_tool
def stop_mobile_lab(target_id: str) -> str:
    """
    Stop the persistent mobile emulator lab for a mobile target.
    """
    target = TARGET_MANAGER.get_target(target_id)
    if not target:
        return f"Error: Target {target_id} not found."
    if target.get("target_type") != "mobile":
        return f"Error: Target {target_id} is not a mobile target."
    status = _get_mobile_lab_manager().stop_lab(target_id)
    return json.dumps(status, indent=2, default=str)


@function_tool
def mobile_adb_command(target_id: str, command: str, capture_output: bool = True) -> str:
    """
    Run an ADB command against the target's active mobile runtime.
    Provide the part after `adb`, for example: `shell pm list packages`.
    """
    del capture_output  # The current implementation always captures command output.
    result = _get_mobile_lab_manager().run_adb(target_id, command)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_app_action(target_id: str, action: str, value: str = "", extra: str = "") -> str:
    """
    Execute a higher-level app interaction inside the mobile lab.

    Supported actions:
    - install_apk
    - uninstall
    - launch
    - start_activity
    - force_stop
    - clear_data
    - tap
    - text
    - keyevent
    - swipe
    - screenshot
    - shell
    """
    result = _get_mobile_lab_manager().app_action(target_id, action, value=value, extra=extra)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_frida_command(target_id: str, action: str, script_path: str = "", package_name: str = "") -> str:
    """
    Run a Frida operation against the target's active mobile runtime.

    Supported actions:
    - ps
    - start-server
    - attach-script
    """
    result = _get_mobile_lab_manager().frida_action(
        target_id,
        action,
        script_path=script_path,
        package_name=package_name,
    )
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_get_screen_size(target_id: str) -> str:
    """
    Get the screen size of the mobile device in pixels.
    """
    result = _get_mobile_lab_manager().get_screen_size(target_id)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_get_orientation(target_id: str) -> str:
    """
    Get the current screen orientation of the device (portrait/landscape).
    """
    result = _get_mobile_lab_manager().get_orientation(target_id)
    return json.dumps({"orientation": result}, indent=2, default=str)


@function_tool
def mobile_set_orientation(target_id: str, orientation: str) -> str:
    """
    Change the screen orientation (portrait/landscape).
    """
    result = _get_mobile_lab_manager().set_orientation(target_id, orientation)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_list_apps(target_id: str) -> str:
    """
    List all installed apps on the device.
    """
    result = _get_mobile_lab_manager().list_apps(target_id)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_list_elements_on_screen(target_id: str) -> str:
    """
    List UI elements on screen with their coordinates and properties.
    Use this to find elements to interact with.
    """
    result = _get_mobile_lab_manager().list_elements(target_id)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_click_by_selector(
    target_id: str,
    text: str = None,
    resource_id: str = None,
    class_name: str = None,
    description: str = None,
    index: int = 0,
    timeout: float = 10.0,
) -> str:
    """
    Click on an element by selector (text, resourceId, className, description).
    More reliable than coordinate clicks — handles dynamic layouts and element reflow.
    At least one selector must be provided.
    """
    result = _get_mobile_lab_manager().click_by_selector(
        target_id, text=text, resource_id=resource_id, class_name=class_name, description=description, index=index, timeout=timeout
    )
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_drag(target_id: str, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 500) -> str:
    """
    Drag from location (x1, y1) and drop on another location (x2, y2).
    """
    result = _get_mobile_lab_manager().drag(target_id, x1, y1, x2, y2, duration_ms=duration_ms)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_wait_for_element(
    target_id: str,
    text: str = None,
    resource_id: str = None,
    class_name: str = None,
    description: str = None,
    timeout: float = 15.0,
) -> str:
    """
    Wait for an element to appear on screen.
    Returns element info when found or error on timeout.
    """
    result = _get_mobile_lab_manager().wait_for_element(
        target_id, text=text, resource_id=resource_id, class_name=class_name, description=description, timeout=timeout
    )
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_open_notification(target_id: str) -> str:
    """
    Access the notifications seen on the mobile device.
    """
    result = _get_mobile_lab_manager().open_notification(target_id)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_shell_command(target_id: str, command: str) -> str:
    """
    Execute a raw shell command on the android device.
    """
    result = _get_mobile_lab_manager().shell(target_id, command)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_wait(target_id: str, seconds: int) -> str:
    """
    Wait for a specific amount of time on the mobile device.
    """
    time.sleep(seconds)
    return json.dumps({"ok": True, "waited": seconds})


@function_tool
def mobile_get_device_state(target_id: str) -> str:
    """
    Get a combined snapshot of the device state: screen size, orientation, and elements.
    """
    manager = _get_mobile_lab_manager()
    size = manager.get_screen_size(target_id)
    orient = manager.get_orientation(target_id)
    elements = manager.list_elements(target_id)
    
    state = {
        "screen_size": size,
        "orientation": orient,
        "elements_count": len(elements),
        "elements": elements
    }
    return json.dumps(state, indent=2, default=str)


@function_tool
def mobile_click_on_screen_at_coordinates(target_id: str, x: int, y: int) -> str:
    """
    Click at specific x,y coordinates on the mobile screen.
    """
    result = _get_mobile_lab_manager().app_action(target_id, "tap", value=f"{x} {y}")
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_double_tap_on_screen(target_id: str, x: int, y: int) -> str:
    """
    Double-tap at specific coordinates on the mobile screen.
    """
    # Double tap is just two taps
    _get_mobile_lab_manager().app_action(target_id, "tap", value=f"{x} {y}")
    time.sleep(0.1)
    result = _get_mobile_lab_manager().app_action(target_id, "tap", value=f"{x} {y}")
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_long_press_on_screen_at_coordinates(target_id: str, x: int, y: int, duration_ms: int = 1000) -> str:
    """
    Long press at specific coordinates on the mobile screen.
    """
    # A long press on Android can be simulated by a swipe from and to the same point with a duration
    result = _get_mobile_lab_manager().app_action(target_id, "swipe", value=f"{x} {y} {x} {y} {duration_ms}")
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_swipe_on_screen(target_id: str, direction: str, x: int = None, y: int = None, distance: int = 400) -> str:
    """
    Swipe on the screen in a given direction (up, down, left, right).
    If x and y are provided, starts the swipe from those coordinates.
    """
    size = _get_mobile_lab_manager().get_screen_size(target_id)
    w, h = size["width"], size["height"]
    
    if x is None or y is None:
        x, y = w // 2, h // 2
    
    x1, y1 = x, y
    if direction.lower() == "up":
        y1 = max(0, y - distance)
    elif direction.lower() == "down":
        y1 = min(h, y + distance)
    elif direction.lower() == "left":
        x1 = max(0, x - distance)
    elif direction.lower() == "right":
        x1 = min(w, x + distance)
    
    result = _get_mobile_lab_manager().app_action(target_id, "swipe", value=f"{x} {y} {x1} {y1} 500")
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_type_keys(target_id: str, text: str, submit: bool = False) -> str:
    """
    Type text into the focused element.
    """
    res1 = _get_mobile_lab_manager().app_action(target_id, "text", value=text)
    if submit:
        _get_mobile_lab_manager().app_action(target_id, "keyevent", value="66") # KEYCODE_ENTER
    return json.dumps(res1, indent=2, default=str)


@function_tool
def mobile_start_screen_recording(target_id: str, output: str = "", time_limit: int = 180) -> str:
    """
    Start recording the screen of the mobile device.
    """
    result = _get_mobile_lab_manager().start_screen_recording(target_id, output_path=output, time_limit=time_limit)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_stop_screen_recording(target_id: str) -> str:
    """
    Stop the active screen recording.
    """
    result = _get_mobile_lab_manager().stop_screen_recording(target_id)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_open_url(target_id: str, url: str) -> str:
    """
    Open a URL in the device browser.
    """
    # shell am start -a android.intent.action.VIEW -d <url>
    cmd = f"shell am start -a android.intent.action.VIEW -d {shlex.quote(url)}"
    result = _get_mobile_lab_manager().run_adb(target_id, cmd)
    return json.dumps(result, indent=2, default=str)


@function_tool
def mobile_collect_artifact(target_id: str, artifact_type: str) -> str:
    """
    Capture an artifact from the mobile lab into the target workspace.

    Supported artifact types:
    - screenshot
    - logcat
    - uiautomator
    - package_info
    """
    result = _get_mobile_lab_manager().collect_artifact(target_id, artifact_type)
    return json.dumps(result, indent=2, default=str)


@function_tool
def get_mobile_patterns() -> str:
    """
    View all current mobile pentesting pattern categories and their detection regexes.
    Use this to understand what emmu can currently detect or to find a category ID.
    """
    return json.dumps(CATEGORIES, indent=2)


@function_tool
def add_mobile_pattern(
    category_id: str, pattern_id: str, regex: str, description: str
) -> str:
    """
    Dynamically add a new detection pattern to the mobile pentesting engine.
    The pattern will be immediately available for the next scan.

    Args:
        category_id: The category ID (e.g., 'secrets', 'vulnerabilities', 'encryption').
        pattern_id: Unique ID for this pattern (e.g., 'jwt_leak').
        regex: The regex to search for.
        description: Clear explanation of what this finding means.
    """
    if category_id not in CATEGORIES:
        return f"Error: Category '{category_id}' does not exist. Current categories: {list(CATEGORIES.keys())}"

    CATEGORIES[category_id]["patterns"][pattern_id] = {
        "regex": regex,
        "description": description,
    }

    # Persist back to the patterns.py file
    try:
        # Find absolute path to patterns.py
        import core.bugbounty.mobile.patterns as p_mod

        path = os.path.abspath(p_mod.__file__)

        with open(path, "w", encoding="utf-8") as f:
            f.write(
                '"""\nPatterns database for Mobile Pentesting (Android).\nConsolidated into a dynamic CATEGORIES structure for automatic UI and pipeline integration.\n"""\n\n'
            )
            f.write("CATEGORIES = " + pprint.pformat(CATEGORIES, indent=4, width=120))
            f.write("\n")

        logger.info(f"🆕 Agent added new mobile pattern: {category_id}/{pattern_id}")
        return f"Pattern '{pattern_id}' added to category '{category_id}' successfully. It will be loaded in the next scan."
    except Exception as e:
        logger.error(f"Failed to update patterns file: {e}")
        return f"Error: Failed to persist pattern to disk: {str(e)}"


# --- HackerOne Tools ---
@function_tool
def get_hackerone_programs() -> str:
    """
    Fetch all HackerOne programs with full details.
    Returns raw JSON with: program metadata, statistics, structured scopes, 
    submission states, bounty info, timestamps, and your participation data.
    Use this to find: private programs, new programs, android scope, 
    report counts, bounty availability, etc.
    """
    try:
        client = HackerOneClient()
        programs = client.get_all_programs()
        return json.dumps(programs, indent=2, default=str)
    except Exception as e:
        logger.error(f"[HACKERONE] Error: {e}")
        return f"Error fetching HackerOne programs: {str(e)}"


@function_tool
def get_hackerone_program_details(handle: str) -> str:
    """
    Fetch complete details for a specific HackerOne program including 
    full structured scopes, weaknesses, and detailed statistics.
    
    Args:
        handle: Program handle (e.g., 'yahoo', 'shopify')
    """
    try:
        client = HackerOneClient()
        details = client.get_program_details(handle)
        return json.dumps(details, indent=2, default=str)
    except Exception as e:
        logger.error(f"[HACKERONE] Error fetching {handle}: {e}")
        return f"Error: {str(e)}"


@function_tool
def get_latest_bug_bounty_report(program_name: str, platform: str = "hackerone") -> str:
    """
    Fetch the latest publicly disclosed bug bounty report for a program.

    Args:
        program_name: Program handle or slug. For HackerOne this is the program handle.
        platform: Bug bounty platform. Supported values: hackerone, auto.
    """
    clean_program = str(program_name or "").strip()
    clean_platform = str(platform or "hackerone").strip().lower()
    if not clean_program:
        return "Error: program_name is required."
    if clean_platform not in {"hackerone", "auto"}:
        return "Error: platform must be 'hackerone' or 'auto'."

    try:
        report = None
        if clean_platform in {"hackerone", "auto"}:
            try:
                report = _fetch_hackerone_latest_report_via_api(clean_program)
            except Exception as api_error:
                logger.warning(
                    "[BUG_BOUNTY_LATEST_REPORT] HackerOne API path failed for %s: %s",
                    clean_program,
                    api_error,
                )
                reports = _fetch_hackerone_latest_report(clean_program, size=1)
                report = reports[0] if reports else None
        if not report:
            return json.dumps(
                {
                    "program": clean_program,
                    "platform": clean_platform,
                    "found": False,
                    "report": None,
                },
                indent=2,
                default=str,
            )
        return json.dumps(
            {
                "program": clean_program,
                "platform": report.get("platform") or clean_platform,
                "found": True,
                "report": report,
            },
            indent=2,
            default=str,
        )
    except Exception as e:
        logger.error(f"[BUG_BOUNTY_LATEST_REPORT] Error fetching {clean_program}: {e}")
        return f"Error fetching latest bug bounty report: {str(e)}"



# --- Intigriti Tools ---
@function_tool
def get_intigriti_programs() -> str:
    """
    Fetch all Intigriti programs with full details.
    Returns raw JSON with: program info, bounty ranges, status, type (BBP/VDP),
    created dates, and your submission counts.
    Use program['id'] (GUID) for get_intigriti_program_details.
    """
    try:
        client = IntigritiClient()
        programs = client.get_all_programs()
        return json.dumps(programs, indent=2, default=str)
    except Exception as e:
        logger.error(f"[INTIGRITI] Error: {e}")
        return f"Error fetching Intigriti programs: {str(e)}"


@function_tool
def get_intigriti_program_details(program_id: str) -> str:
    """
    Fetch complete details for a specific Intigriti program.
    Includes domains, but you need version_id from this response to get full scope.
    
    Args:
        program_id: Program GUID (from get_intigriti_programs)
    """
    try:
        client = IntigritiClient()
        details = client.get_program_details(program_id)
        return json.dumps(details, indent=2, default=str)
    except Exception as e:
        logger.error(f"[INTIGRITI] Error fetching {program_id}: {e}")
        return f"Error: {str(e)}"


@function_tool
def get_intigriti_program_scope(program_id: str, version_id: str) -> str:
    """
    Fetch full program scope/domains. 
    Get version_id from get_intigriti_program_details response.
    
    Args:
        program_id: Program GUID
        version_id: Domains version GUID (from program details)
    """
    try:
        client = IntigritiClient()
        scope = client.get_program_domains(program_id, version_id)
        return json.dumps(scope, indent=2, default=str)
    except Exception as e:
        logger.error(f"[INTIGRITI] Error fetching scope: {e}")
        return f"Error: {str(e)}"

# --- EMMU Target Intelligence & Enrichment Tools ---

@function_tool
def add_target_subdomain(target_id: str, subdomain: str, is_live: bool = False, source: str = "ai_agent") -> str:
    """
    Push a newly discovered subdomain directly into EMMU's tracking database for a specific target.
    This enriches the knowledge base without needing to run a full scanner.
    
    Args:
        target_id: The unique ID of the target.
        subdomain: The discovered subdomain string (e.g. 'dev.example.com').
        is_live: True if you have confirmed the subdomain resolves and hosts a service.
        source: Where you found it (e.g., 'crtsh', 'manual_recon').
    """
    logger.info(f"Agent adding subdomain {subdomain} to target {target_id}")
    TARGET_MANAGER.add_subdomain(target_id, subdomain, is_live=is_live, source=source)
    return f"Subdomain {subdomain} successfully added to target {target_id}."

@function_tool
def add_target_endpoint(target_id: str, endpoint: str) -> str:
    """
    Log a newly discovered API endpoint, hidden path, or juicy route to the target's intelligence graph.
    
    Args:
        target_id: The unique ID of the target.
        endpoint: The full path or URL of the endpoint (e.g., '/api/v2/users/internal').
    """
    logger.info(f"Agent adding endpoint {endpoint} to target {target_id}")
    TARGET_MANAGER.add_endpoint(target_id, endpoint)
    return f"Endpoint {endpoint} successfully logged to target {target_id}."

@function_tool
def add_target_secret(target_id: str, secret: str) -> str:
    """
    Safely log a discovered secret, API key, hardcoded credential, or sensitive token to the target's database.
    
    Args:
        target_id: The unique ID of the target.
        secret: A redacted or full string describing the secret and where it was found.
    """
    logger.info(f"Agent logged a secret to target {target_id}")
    TARGET_MANAGER.add_secret(target_id, secret)
    return f"Secret successfully logged to target {target_id} intelligence."

@function_tool
def update_target_status(target_id: str, phase: str, step: str, progress: int = 0) -> str:
    """
    Update the global scanning phase and UI status for a target. 
    Use this when you are doing manual/agentic workflows to keep the EMMU dashboard synchronized.
    
    Args:
        target_id: The unique ID of the target.
        phase: Current phase (e.g., 'Passive Recon', 'Deep Analysis', 'Manual Exploit').
        step: Specific step description (e.g., 'Fuzzing APIs', 'Testing SQLi').
        progress: Integer 0-100 indicating percentage completion.
    """
    TARGET_MANAGER.update_target_phase(target_id, phase, step, progress)
    return f"Target {target_id} status updated: Phase={phase}, Step={step}, Progress={progress}%"


# --- Background Missions / Tasks Tools ---

@function_tool
def schedule_background_mission(prompt: str, delay_minutes: int, interval_hours: int = 0) -> str:
    """
    Schedule a new background mission for the AI agent to pick up asynchronously.
    This creates an autonomous "fire-and-forget" task queue inside EMMU's Mission Manager.
    
    Args:
        prompt: A highly detailed, actionable prompt describing exactly what the agent should do.
        delay_minutes: How many minutes from now the mission should execute (0 = immediate).
        interval_hours: If > 0, the mission will loop and run repeatedly every X hours. 0 = One-time mission.
    """
    import time
    execute_at = time.time() + (delay_minutes * 60)
    interval_seconds = interval_hours * 3600
    
    mission = MISSION_MANAGER.add_mission(
        prompt=prompt,
        scheduled_at=execute_at,
        interval_seconds=interval_seconds,
        is_enabled=True
    )
    logger.info(f"Agent scheduled new mission: {mission.get('id')}")
    return f"Mission successfully scheduled! ID: {mission.get('id')}. It will execute in {delay_minutes} minutes."

@function_tool
def get_active_missions() -> str:
    """
    Retrieve all pending, running, or failed background missions currently in the EMMU Task Queue.
    Helps the agent see what automations are already configured.
    """
    missions = MISSION_MANAGER.get_all_missions()
    if not missions:
        return "No active missions scheduled."
    
    summary = "EMMU Mission Queue:\n"
    for m in missions:
        if m.get('is_enabled'):
            summary += f"- [{m.get('status')}] ID: {m.get('id')} | Interval: {m.get('interval_str')} | Next Run: {m.get('scheduled_at_str')} | Prompt: {m.get('prompt')[:60]}...\n"
    return summary


# --- emmuOEC Campaign Tools ---

@function_tool
def list_emmuoec_campaigns(status: str = "", limit: int = 20) -> str:
    """
    List emmuOEC campaigns and their current status, progress, findings, and intake summary.

    Args:
        status: Optional status filter (e.g., 'Running', 'Completed', 'Paused', 'Error', 'Idle').
        limit: Maximum number of campaigns to return.
    """
    manager = _get_analysis_manager()
    campaigns = manager.list_campaigns()
    status_filter = str(status or "").strip().lower()
    if status_filter:
        campaigns = [item for item in campaigns if str(item.get("status") or "").lower() == status_filter]
    campaigns = campaigns[: max(1, int(limit or 20))]
    if not campaigns:
        return "No emmuOEC campaigns found."

    summary = "emmuOEC Campaigns:\n"
    for campaign in campaigns:
        summary += (
            f"- ID: {campaign.get('id')} | Name: {campaign.get('name')} | "
            f"Status: {campaign.get('status')} | "
            f"Phase: {campaign.get('current_phase') or 'n/a'}/{campaign.get('current_step') or 'n/a'} | "
            f"Progress: {campaign.get('progress') or 0}% | "
            f"Artifacts: {len(campaign.get('artifacts') or [])} | "
            f"Findings: {len(campaign.get('findings') or [])}\n"
        )
    return summary


@function_tool
def get_emmuoec_campaign_details(
    campaign_id: str,
    include_logs: bool = False,
    include_workspace_context: bool = True,
    log_tail_lines: int = 120,
) -> str:
    """
    Retrieve detailed emmuOEC campaign state for a specific campaign.

    Args:
        campaign_id: The campaign ID.
        include_logs: Include the recent campaign log tail.
        include_workspace_context: Include the campaign workspace context summary.
        log_tail_lines: Number of trailing log lines to include if include_logs is True.
    """
    manager = _get_analysis_manager()
    campaign = manager.get_campaign(campaign_id)
    if not campaign:
        return f"Error: emmuOEC campaign {campaign_id} not found."

    details: Dict[str, Any] = {
        "id": campaign.get("id"),
        "name": campaign.get("name"),
        "status": campaign.get("status"),
        "current_phase": campaign.get("current_phase"),
        "current_step": campaign.get("current_step"),
        "progress": campaign.get("progress"),
        "intake_mode": campaign.get("intake_mode"),
        "summary": campaign.get("summary"),
        "allowed_agent_ids": campaign.get("allowed_agent_ids") or [],
        "allowed_bridge_ids": ((campaign.get("config") or {}).get("allowed_bridge_ids") or []),
        "workflow_mode": (campaign.get("config") or {}).get("workflow_mode", "standard"),
        "workflow_loop_max": (campaign.get("config") or {}).get("workflow_loop_max", 10),
        "artifact_count": len(campaign.get("artifacts") or []),
        "finding_count": len(campaign.get("findings") or []),
        "message_count": len(campaign.get("messages") or []),
        "runtime_event_count": len(campaign.get("runtime_events") or []),
        "todo_count": len([item for item in (campaign.get("agent_tasks") or []) if item.get("task_type") == "todo"]),
    }
    if include_workspace_context:
        details["workspace_context"] = manager.get_workspace_context(campaign_id)
    if include_logs:
        logs = str(campaign.get("logs") or "").splitlines()
        details["logs_tail"] = "\n".join(logs[-max(1, int(log_tail_lines or 120)):])
    return json.dumps(details, indent=2, default=str)


@function_tool
def create_emmuoec_campaign(
    name: str,
    repo_url: str = "",
    workflow_mode: str = "standard",
    workflow_loop_max: int = 10,
    allowed_agent_ids: Optional[List[str]] = None,
    allowed_bridge_ids: Optional[List[str]] = None,
    operator_notes: str = "",
    operator_instructions: str = "",
    enable_docker_runtime: bool = True,
    runtime_command: str = "",
    discord_channel_id: str = "",
    discord_verbose_threads: bool = True,
    start: bool = True,
) -> str:
    """
    Create a new emmuOEC campaign, optionally attach a repository artifact, and optionally start it.

    Args:
        name: Campaign name.
        repo_url: Optional Git repository URL to attach immediately.
        workflow_mode: One of standard, collaborative_swarm, single_bridge, emmuaterasu.
        workflow_loop_max: Specialist loop cap. 0 means unbounded loop.
        allowed_agent_ids: Optional explicit internal agent allowlist.
        allowed_bridge_ids: Optional explicit bridge allowlist.
        operator_notes: Operator notes stored on the campaign.
        operator_instructions: Operator instructions stored on the campaign.
        enable_docker_runtime: Enable docker runtime stage.
        runtime_command: Optional runtime command override.
        discord_channel_id: Optional Discord channel ID for campaign threading.
        discord_verbose_threads: Whether to create/use verbose campaign threads.
        start: Start the campaign immediately after creation.
    """
    manager = _get_analysis_manager()
    pipeline = _get_analysis_pipeline()
    normalized_agents = _normalize_string_list(allowed_agent_ids)
    normalized_bridges = _normalize_string_list(allowed_bridge_ids)
    clean_repo_url = str(repo_url or "").strip()
    if not clean_repo_url and not name.strip():
        return "Error: Provide at least a campaign name."

    campaign = manager.create_campaign(
        name=(name or "emmuOEC Campaign").strip(),
        repo_url=clean_repo_url,
        allowed_agent_ids=normalized_agents,
        config={
            "authorization_confirmed": True,
            "source_policy": "internal",
            "workflow_mode": str(workflow_mode or "standard").strip() or "standard",
            "workflow_loop_max": _coerce_loop_max(workflow_loop_max, default=10),
            "enable_docker_runtime": bool(enable_docker_runtime),
            "runtime_command": str(runtime_command or ""),
            "operator_notes": str(operator_notes or ""),
            "operator_instructions": str(operator_instructions or ""),
            "discord_channel_id": str(discord_channel_id or "").strip(),
            "discord_verbose_threads": bool(discord_verbose_threads),
        },
    )
    if not campaign:
        return "Error: Failed to create emmuOEC campaign."

    if normalized_bridges:
        manager.update_campaign_settings(
            campaign["id"],
            allowed_agent_ids=normalized_agents,
            config_patch={"allowed_bridge_ids": normalized_bridges},
        )

    added = 0
    if clean_repo_url and manager.add_repo_artifact(campaign["id"], clean_repo_url):
        added += 1

    if start:
        pipeline.start_campaign(campaign["id"])

    return (
        f"Created emmuOEC campaign '{campaign.get('name')}' (ID: {campaign.get('id')}). "
        f"Artifacts queued: {added}. Started: {'yes' if start else 'no'}."
    )


@function_tool
def add_emmuoec_repo_artifact(campaign_id: str, repo_url: str, start_if_idle: bool = False) -> str:
    """
    Attach a repository URL as a new intake artifact to an existing emmuOEC campaign.

    Args:
        campaign_id: The campaign ID.
        repo_url: The repository URL to attach.
        start_if_idle: Start the campaign immediately if it is currently idle.
    """
    manager = _get_analysis_manager()
    pipeline = _get_analysis_pipeline()
    campaign = manager.get_campaign(campaign_id)
    if not campaign:
        return f"Error: emmuOEC campaign {campaign_id} not found."
    artifact = manager.add_repo_artifact(campaign_id, str(repo_url or "").strip())
    if not artifact:
        return f"Error: Failed to attach repository to emmuOEC campaign {campaign_id}."
    if start_if_idle and str(campaign.get("status") or "").lower() in {"idle", "paused"}:
        pipeline.start_campaign(campaign_id)
    return (
        f"Attached repository artifact to emmuOEC campaign {campaign_id}: "
        f"{artifact.get('source_ref')} ({artifact.get('id')})."
    )


@function_tool
def start_emmuoec_campaign(campaign_id: str) -> str:
    """
    Start an emmuOEC campaign.
    """
    manager = _get_analysis_manager()
    campaign = manager.get_campaign(campaign_id)
    if not campaign:
        return f"Error: emmuOEC campaign {campaign_id} not found."
    _get_analysis_pipeline().start_campaign(campaign_id)
    return f"emmuOEC campaign {campaign_id} start requested."


@function_tool
def pause_emmuoec_campaign(campaign_id: str) -> str:
    """
    Pause an emmuOEC campaign.
    """
    manager = _get_analysis_manager()
    campaign = manager.get_campaign(campaign_id)
    if not campaign:
        return f"Error: emmuOEC campaign {campaign_id} not found."
    _get_analysis_pipeline().pause_campaign(campaign_id)
    return f"emmuOEC campaign {campaign_id} paused."


@function_tool
def resume_emmuoec_campaign(campaign_id: str) -> str:
    """
    Resume an emmuOEC campaign.
    """
    manager = _get_analysis_manager()
    campaign = manager.get_campaign(campaign_id)
    if not campaign:
        return f"Error: emmuOEC campaign {campaign_id} not found."
    _get_analysis_pipeline().resume_campaign(campaign_id)
    return f"emmuOEC campaign {campaign_id} resume requested."


@function_tool
def relaunch_emmuoec_campaign(campaign_id: str, full_relaunch: bool = False) -> str:
    """
    Reset and relaunch an emmuOEC campaign.

    Args:
        campaign_id: The campaign ID.
        full_relaunch: Also clear generated runtime/expanded/report workspace outputs.
    """
    manager = _get_analysis_manager()
    ok = manager.relaunch_campaign(campaign_id, full_relaunch=bool(full_relaunch))
    if not ok:
        return f"Error: emmuOEC campaign {campaign_id} not found."
    _get_analysis_pipeline().start_campaign(campaign_id)
    return f"emmuOEC campaign {campaign_id} relaunched. full_relaunch={bool(full_relaunch)}."


@function_tool
def delete_emmuoec_campaign(campaign_id: str, confirm: bool = False) -> str:
    """
    Permanently delete an emmuOEC campaign and its workspace.

    Args:
        campaign_id: The campaign ID.
        confirm: Must be true to actually delete the campaign.
    """
    if not confirm:
        return "Error: Set confirm=true to permanently delete an emmuOEC campaign."
    ok = _get_analysis_manager().delete_campaign(campaign_id)
    if not ok:
        return f"Error: emmuOEC campaign {campaign_id} not found."
    return f"emmuOEC campaign {campaign_id} deleted permanently."


@function_tool
def update_emmuoec_campaign_settings(
    campaign_id: str,
    name: str = "",
    workflow_mode: str = "",
    workflow_loop_max: Optional[int] = None,
    allowed_agent_ids: Optional[List[str]] = None,
    allowed_bridge_ids: Optional[List[str]] = None,
    operator_notes: str = "",
    operator_instructions: str = "",
    enable_docker_runtime: Optional[bool] = None,
    runtime_command: str = "",
    discord_channel_id: str = "",
    discord_verbose_threads: Optional[bool] = None,
) -> str:
    """
    Update emmuOEC campaign settings such as routing, loop cap, operator guidance, runtime policy, and Discord routing.
    Only provided fields are patched.
    """
    manager = _get_analysis_manager()
    campaign = manager.get_campaign(campaign_id)
    if not campaign:
        return f"Error: emmuOEC campaign {campaign_id} not found."

    config_patch: Dict[str, Any] = {}
    if workflow_mode:
        config_patch["workflow_mode"] = str(workflow_mode).strip()
    if workflow_loop_max is not None:
        config_patch["workflow_loop_max"] = _coerce_loop_max(workflow_loop_max, default=10)
    if operator_notes:
        config_patch["operator_notes"] = str(operator_notes)
    if operator_instructions:
        config_patch["operator_instructions"] = str(operator_instructions)
    if enable_docker_runtime is not None:
        config_patch["enable_docker_runtime"] = bool(enable_docker_runtime)
    if runtime_command:
        config_patch["runtime_command"] = str(runtime_command)
    if discord_channel_id:
        config_patch["discord_channel_id"] = str(discord_channel_id).strip()
    if discord_verbose_threads is not None:
        config_patch["discord_verbose_threads"] = bool(discord_verbose_threads)
    if allowed_bridge_ids is not None:
        config_patch["allowed_bridge_ids"] = _normalize_string_list(allowed_bridge_ids)

    updated = manager.update_campaign_settings(
        campaign_id,
        name=(name or None),
        allowed_agent_ids=(_normalize_string_list(allowed_agent_ids) if allowed_agent_ids is not None else None),
        config_patch=config_patch or None,
    )
    if not updated:
        return f"Error: Failed to update emmuOEC campaign {campaign_id}."
    return (
        f"Updated emmuOEC campaign {campaign_id}. "
        f"Status={updated.get('status')} Phase={updated.get('current_phase') or 'n/a'} "
        f"LoopMax={(updated.get('config') or {}).get('workflow_loop_max', 10)}."
    )


@function_tool
def get_emmuoec_campaign_logs(campaign_id: str, tail_lines: int = 120) -> str:
    """
    Get the recent execution log tail for an emmuOEC campaign.

    Args:
        campaign_id: The campaign ID.
        tail_lines: Number of trailing log lines to return.
    """
    campaign = _get_analysis_manager().get_campaign(campaign_id)
    if not campaign:
        return f"Error: emmuOEC campaign {campaign_id} not found."
    logs = str(campaign.get("logs") or "").splitlines()
    if not logs:
        return f"emmuOEC campaign {campaign_id} has no logs yet."
    return "\n".join(logs[-max(1, int(tail_lines or 120)):])


@function_tool
def get_emmuoec_workspace_context(campaign_id: str) -> str:
    """
    Retrieve the synthesized workspace/context summary for an emmuOEC campaign.
    """
    context = _get_analysis_manager().get_workspace_context(campaign_id)
    if not context.strip():
        return f"No emmuOEC workspace context available for campaign {campaign_id}."
    return context


@function_tool
def get_emmuoec_campaign_tasks(campaign_id: str, include_todos_only: bool = False, limit: int = 80) -> str:
    """
    Retrieve workflow tasks for an emmuOEC campaign, including planner todos and lifecycle tasks.

    Args:
        campaign_id: The campaign ID.
        include_todos_only: If true, return only todo tasks.
        limit: Maximum number of tasks to return.
    """
    manager = _get_analysis_manager()
    campaign = manager.get_campaign(campaign_id)
    if not campaign:
        return f"Error: emmuOEC campaign {campaign_id} not found."
    tasks = manager.list_agent_tasks(campaign_id, limit=max(1, int(limit or 80)))
    if include_todos_only:
        tasks = [item for item in tasks if str(item.get("task_type") or "") == "todo"]
    return json.dumps(tasks, indent=2, default=str)


@function_tool
def get_emmuoec_finding_details(campaign_id: str, finding_id: int) -> str:
    """
    Retrieve the full structured details for a single emmuOEC finding, including writeup and exploit state.
    """
    finding = _get_analysis_manager().get_finding(campaign_id, int(finding_id))
    if not finding:
        return f"Error: emmuOEC finding {finding_id} not found in campaign {campaign_id}."
    return json.dumps(finding, indent=2, default=str)


@function_tool
def update_emmuoec_finding(
    campaign_id: str,
    finding_id: int,
    title: str = "",
    severity: str = "",
    category: str = "",
    description: str = "",
    evidence: str = "",
    file_ref: str = "",
    writeup: str = "",
    affected_components: str = "",
    poc: str = "",
    impact: str = "",
    recommendation: str = "",
    status: str = "",
) -> str:
    """
    Update a persisted emmuOEC finding with richer writeup sections or corrected fields.
    """
    patch: Dict[str, Any] = {}
    for key, value in {
        "title": title,
        "severity": severity,
        "category": category,
        "description": description,
        "evidence": evidence,
        "file_ref": file_ref,
        "writeup": writeup,
        "affected_components": affected_components,
        "poc": poc,
        "impact": impact,
        "recommendation": recommendation,
        "status": status,
    }.items():
        if str(value or "").strip():
            patch[key] = str(value)
    if not patch:
        return "Error: No finding fields provided for update."
    finding = _get_analysis_manager().update_finding(campaign_id, int(finding_id), **patch)
    if not finding:
        return f"Error: emmuOEC finding {finding_id} not found in campaign {campaign_id}."
    return f"Updated emmuOEC finding {finding_id} in campaign {campaign_id}."


@function_tool
def delete_emmuoec_finding(campaign_id: str, finding_id: int, confirm: bool = False) -> str:
    """
    Delete an emmuOEC finding. Use this to remove false positives discovered in later review rounds.
    """
    if not confirm:
        return "Error: Set confirm=true to delete an emmuOEC finding."
    ok = _get_analysis_manager().delete_finding(campaign_id, int(finding_id))
    if not ok:
        return f"Error: emmuOEC finding {finding_id} not found in campaign {campaign_id}."
    return f"Deleted emmuOEC finding {finding_id} from campaign {campaign_id}."


@function_tool
def list_emmuoec_workspace_files(campaign_id: str, path: str = "") -> str:
    """
    List files and directories inside an emmuOEC campaign workspace.
    """
    try:
        items = _get_analysis_manager().list_workspace_entries(campaign_id, path)
    except ValueError:
        return "Error: Invalid workspace path."
    return json.dumps(items, indent=2, default=str)


@function_tool
def read_emmuoec_workspace_file(campaign_id: str, path: str) -> str:
    """
    Read a text file from an emmuOEC campaign workspace.
    """
    if not str(path or "").strip():
        return "Error: Workspace file path is required."
    try:
        payload = _get_analysis_manager().get_workspace_file_content(campaign_id, path)
    except ValueError:
        return "Error: Invalid workspace path."
    except FileNotFoundError:
        return f"Error: Workspace file not found: {path}"
    return json.dumps(payload, indent=2, default=str)


@function_tool
def save_emmuoec_finding_exploit(
    campaign_id: str,
    finding_id: int,
    filename: str,
    content: str,
    command: str = "",
) -> str:
    """
    Save or replace the exploit script associated with an emmuOEC finding.
    """
    finding = _get_analysis_manager().save_finding_exploit(
        campaign_id,
        int(finding_id),
        filename=filename,
        content=content,
        command=command,
    )
    if not finding:
        return f"Error: emmuOEC finding {finding_id} not found in campaign {campaign_id}."
    return (
        f"Saved exploit for emmuOEC finding {finding_id}. "
        f"path={finding.get('exploit_path') or 'n/a'} command={finding.get('exploit_command') or 'n/a'}"
    )


@function_tool
def run_emmuoec_finding_exploit(
    campaign_id: str,
    finding_id: int,
    command: str = "",
    rel_cwd: str = "",
    timeout_s: int = 120,
) -> str:
    """
    Execute the exploit associated with an emmuOEC finding and persist the latest output for review/debugging.
    """
    finding = _get_analysis_manager().execute_finding_exploit(
        campaign_id,
        int(finding_id),
        command=command,
        rel_cwd=rel_cwd,
        timeout_s=timeout_s,
    )
    if not finding:
        return (
            f"Error: emmuOEC finding {finding_id} not found or no exploit command/path is configured "
            f"for campaign {campaign_id}."
        )
    return json.dumps(
        {
            "finding_id": finding.get("id"),
            "exploit_status": finding.get("exploit_status"),
            "exploit_command": finding.get("exploit_command"),
            "exploit_path": finding.get("exploit_path"),
            "exploit_output_path": finding.get("exploit_output_path"),
            "exploit_output": finding.get("exploit_output"),
            "metadata": finding.get("metadata") or {},
        },
        indent=2,
        default=str,
    )


@function_tool
def append_emmuoec_campaign_note(campaign_id: str, text: str, role: str = "user") -> str:
    """
    Add an operator-style note/message to an emmuOEC campaign chat trail and append a matching log line.

    Args:
        campaign_id: The campaign ID.
        text: The note text to append.
        role: The chat role to record, typically user or agent.
    """
    manager = _get_analysis_manager()
    campaign = manager.get_campaign(campaign_id)
    if not campaign:
        return f"Error: emmuOEC campaign {campaign_id} not found."
    clean_text = str(text or "").strip()
    if not clean_text:
        return "Error: Note text is required."
    manager.add_message(campaign_id, str(role or "user"), clean_text, files=[])
    manager.append_log(campaign_id, f"[note] {role}: {clean_text}")
    manager.flush_logs()
    return f"Appended note to emmuOEC campaign {campaign_id}."


# --- CTF Management Tools ---

@function_tool
def list_ctf_events() -> str:
    """
    List all registered CTF competitions and their current status.
    """
    events = CTF_MANAGER.get_all_events()
    return json.dumps(events, indent=2)

@function_tool
async def get_ctf_event_details(event_id: str) -> str:
    """
    Get full details of a specific CTF event including challenges, leaderboard, and notifications.
    """
    with SessionLocal() as db_session:
        event = db_session.query(CTFEvent).filter_by(id=event_id).first()
        if not event:
            return f"Event {event_id} not found."
        
        challenges = [{
            "id": c.id,
            "name": c.name,
            "category": c.category,
            "status": c.status,
            "points": c.points
        } for c in event.challenges]
        
        leaderboard_snapshot = await CTF_MANAGER.get_event_leaderboard_snapshot(event_id)
        leaderboard = leaderboard_snapshot.get("entries", [])
        notifications = await CTF_MANAGER.get_event_notifications(event_id)
        config = CTF_MANAGER.normalize_event_config(event.config)
        
        details = {
            "id": event.id,
            "name": event.name,
            "platform": event.platform,
            "api_endpoint": event.api_endpoint,
            "team_name": config.get("team_name") or "",
            "current_rank": leaderboard_snapshot.get("current_rank"),
            "challenges": challenges,
            "leaderboard": leaderboard,
            "notifications": notifications
        }
        return json.dumps(details, indent=2)

@function_tool
def solve_ctf_challenge(challenge_id: str) -> str:
    """
    Launch the EMMU AI solver for a specific CTF challenge.
    """
    import asyncio
    # Fire and forget in the current loop if possible, or new loop
    try:
        loop = asyncio.get_event_loop()
        loop.create_task(CTF_MANAGER.launch_solver(challenge_id))
    except RuntimeError:
        # Fallback for thread environments
        asyncio.run(CTF_MANAGER.launch_solver(challenge_id))
        
    return f"Solver task initiated for challenge {challenge_id}. Check logs for progress."

@function_tool
async def start_ctf_event_autosolve(
    event_id: str,
    max_concurrent_challenges: int = 3,
    refresh_interval_s: int = 30,
    retry_failed_after_s: int = 900,
    solver_workflow: str = "collaborative_swarm",
) -> str:
    """
    Start the persistent autosolve campaign for a CTF event.
    The campaign keeps refreshing the board and fills solver slots automatically.
    """
    started = await CTF_MANAGER.launch_event_campaign(
        event_id,
        max_concurrent_challenges=max_concurrent_challenges,
        refresh_interval_s=refresh_interval_s,
        retry_failed_after_s=retry_failed_after_s,
        solver_workflow=solver_workflow,
    )
    if started:
        return (
            f"Autosolve campaign started for event {event_id} with "
            f"max_concurrent_challenges={max_concurrent_challenges}, "
            f"refresh_interval_s={refresh_interval_s}, "
            f"retry_failed_after_s={retry_failed_after_s}, "
            f"solver_workflow={solver_workflow}."
        )
    return f"Autosolve campaign is already running for event {event_id}."

@function_tool
async def stop_ctf_event_autosolve(event_id: str) -> str:
    """
    Stop the persistent autosolve campaign for a CTF event.
    Running challenge solvers are left alone unless you stop them separately.
    """
    stopped = await CTF_MANAGER.stop_event_campaign(event_id)
    if stopped:
        return f"Autosolve campaign stop requested for event {event_id}."
    return f"No running autosolve campaign was found for event {event_id}."

@function_tool
def get_ctf_event_runtime(event_id: str) -> str:
    """
    Inspect the current autosolve runtime state for a CTF event.
    Returns coordinator status, last refresh times, and active challenges.
    """
    return json.dumps(CTF_MANAGER.get_event_runtime_status(event_id), indent=2)

@function_tool
def get_ctf_challenge_logs(challenge_id: str) -> str:
    """
    Fetch the solver logs for a specific challenge to review AI progress.
    """
    with SessionLocal() as db_session:
        chall = db_session.query(CTFChallenge).filter_by(id=challenge_id).first()
        if not chall:
            return "Challenge not found."
        
        return f"Status: {chall.status}\nLogs:\n{chall.solver_logs}"

@function_tool
def get_ctf_solver_playbook(challenge_id: str = "", category: str = "") -> str:
    """
    Retrieve emmu's category-specific CTF solving playbook.
    Provide either a challenge_id or a category name.
    """
    resolved_category = (category or "").strip()
    if challenge_id and not resolved_category:
        with SessionLocal() as db_session:
            chall = db_session.query(CTFChallenge).filter_by(id=challenge_id).first()
            if not chall:
                return "Challenge not found."
            resolved_category = chall.category or "misc"

    return get_category_playbook(resolved_category or "misc")


@function_tool
def get_ctf_solver_playbook_by_category(category: str) -> str:
    """Alias tool for LLMs to request a playbook by category only.

    Some LLM tool schemas require explicit parameter names; provide a category-only wrapper
    to avoid tool-call validation errors when the model lacks challenge_id.
    """
    return get_ctf_solver_playbook("", category)

@function_tool
def get_ctf_challenge_snapshot(challenge_id: str) -> str:
    """
    Inspect artifact readiness for a challenge: workspace health, downloaded files, and recent solved history.
    """
    with SessionLocal() as db_session:
        chall = db_session.query(CTFChallenge).filter_by(id=challenge_id).first()
        if not chall:
            return "Challenge not found."

        workspace_path = os.path.join(
            CTF_MANAGER.workspace_root,
            chall.event.name,
            chall.name.replace(" ", "_").replace("/", "_"),
        )
        snapshot = CTF_MANAGER._build_workspace_snapshot(chall, workspace_path)
        history = CTF_MANAGER._summarize_similar_solves(chall)
        challenge_meta = dict(getattr(chall, "challenge_meta", None) or {})
        return (
            f"Category: {chall.category or 'Unknown'}\n"
            f"Connection Info: {challenge_meta.get('connection_info') or 'none'}\n"
            f"Tags: {', '.join(challenge_meta.get('tags') or []) or 'none'}\n"
            f"Visible Hints: {len([h for h in (challenge_meta.get('hints') or []) if isinstance(h, dict) and h.get('content')])}\n"
            f"Platform Solves: {challenge_meta.get('solves', 'unknown')}\n"
            f"Playbook:\n{get_category_playbook(chall.category)}\n\n"
            f"Workspace Snapshot:\n{snapshot}\n\n"
            f"Recent Solved History:\n{history}"
        )

@function_tool
async def run_ctf_solver_command(challenge_id: str, command: str, timeout_s: int = 75) -> str:
    """
    Run a solver-built script or command from the current challenge directory on the host side.
    Use this after you write or patch exploit.py / solve.py and want to test it against the real target.
    The command must stay inside the current challenge workspace and cannot use shell metacharacters.
    This does not auto-submit flags; inspect the output and then call verify_flag yourself if a flag appears.
    """
    result = await CTF_MANAGER.run_ctf_solver_command(challenge_id, command, timeout_s=timeout_s)
    if not result.get("ok"):
        return f"Error: {result.get('error', 'command failed')}"

    script = result.get("script") or "solver"
    candidates = result.get("candidates") or []
    output = result.get("output") or "[no output]"
    summary = (
        f"Ran {script} with returncode={result.get('returncode')}.\n"
        f"Output:\n{output}"
    )
    if candidates:
        summary += "\n\nFlag candidate(s) detected:\n" + "\n".join(f"- {candidate}" for candidate in candidates)
    else:
        summary += (
            "\n\nNo verified flag candidate was detected in the output. "
            "Review the exploit, patch it, and run it again if needed."
        )
    return summary

@function_tool
def delete_ctf_event(event_id: str) -> str:
    """
    Permanently delete a CTF event, all its challenges, and all associated downloaded files.
    """
    CTF_MANAGER.delete_event(event_id)
    return f"Event {event_id} and all associated data have been permanently deleted."

@function_tool
async def verify_flag(challenge_id: str, flag: str, agent_id: str = "solver") -> str:
    """
    Submits a flag to the CTF platform to check if it is correct.
    This allows you to verify flags mid-run, without waiting to finish your turn.
    Provide your swarm agent_id when available so cooldowns are tracked correctly.
    Returns: 'Correct', 'Incorrect', or an error message.
    """
    with SessionLocal() as db_session:
        chall = db_session.query(CTFChallenge).filter_by(id=challenge_id).first()
        if not chall:
            return f"Error: Challenge ID '{challenge_id}' not found in database."

        event = chall.event
        challenge_external_id = chall.external_id
        client = CTF_MANAGER._get_client(event)
        if not client:
            return "Error: Could not initialize API client for this event."
            
        normalized_flag = CTF_MANAGER._sanitize_flag_candidate(flag)
        if not normalized_flag:
            return "Error: Empty flag."

        lowered_flag = normalized_flag.lower()
        if "..." in normalized_flag or "<flag" in lowered_flag or "flag_value" in lowered_flag:
            return "Error: Placeholder flags are not allowed."

        if event.flag_format:
            import re

            try:
                if not re.fullmatch(event.flag_format, normalized_flag):
                    return f"Error: Flag does not match the required format: {event.flag_format}"
            except re.error:
                pass

        try:
            allowed, status = CTF_MANAGER.prepare_flag_submission(challenge_id, normalized_flag, agent_id)
            if not allowed:
                chall.solver_logs += f"\n[AUTO-VERIFY] {status}"
                db_session.commit()
                return status

            submission = await client.submit_flag(challenge_external_id, normalized_flag)
            if submission.is_error:
                CTF_MANAGER.abort_flag_submission(challenge_id, normalized_flag)
                chall.solver_logs += f"\n[AUTO-VERIFY] Submission error: {submission.display or submission.message}"
                db_session.commit()
                return f"Error submitting flag: {submission.display or submission.message}"

            CTF_MANAGER.complete_flag_submission(challenge_id, normalized_flag, agent_id, submission.is_correct)
            if submission.is_correct:
                chall.status = "Solved"
                chall.found_flag = normalized_flag
                chall.solver_logs += f"\n[AUTO-VERIFY] {submission.display or ('CORRECT - ' + normalized_flag)}"
                db_session.commit()
                return "Correct! The flag was verified successfully. Please end your turn by outputting FLAG: " + normalized_flag
            else:
                chall.solver_logs += f"\n[AUTO-VERIFY] {submission.display or ('INCORRECT - ' + normalized_flag)}"
                db_session.commit()
                return "Incorrect. The flag was rejected by the platform."
        except Exception as e:
            CTF_MANAGER.abort_flag_submission(challenge_id, normalized_flag)
            logger.error(f"Error submitting flag: {e}")
            return f"Error submitting flag: {str(e)}"

@function_tool
def get_swarm_findings(task_id: str, agent_id: str) -> str:
    """
    Retrieve unread findings shared by other agents working on the same CTF task.

    Args:
        task_id: The challenge/task ID.
        agent_id: Your unique swarm identifier (e.g. 'agent_1').
    """
    return CTF_MANAGER.get_swarm_findings(task_id, agent_id)

@function_tool
def broadcast_finding(task_id: str, agent_id: str, finding: str) -> str:
    """
    Share a critical breakthrough or finding with other agents in your Swarm.
    Use this when you find passwords, vulnerabilities, or pathways that could help others.
    
    Args:
        task_id: The ID of the task or challenge you are working on.
        agent_id: Your unique swarm identifier (e.g. 'agent_1').
        finding: A concise description of your discovery.
    """
    try:
        posted = CTF_MANAGER.record_swarm_finding(task_id, agent_id, finding)
        if not posted:
            return "Finding was ignored because it was empty or already shared."
        logger.info(f"[{agent_id}] Broadcasted finding: {finding}")
        return "Finding broadcasted successfully to the swarm."
    except Exception as e:
        return f"Error broadcasting finding: {str(e)}"


# =============================================================================
# Bug Bounty Report Tools
# =============================================================================


@function_tool
def generate_report(
    title: str,
    platform: str,
    program_handle: str,
    vulnerability_information: str,
    severity_rating: str = "medium",
    impact: str = "",
    source_type: str = "web",
    source_target_id: str = "",
    finding_id: str = "",
    weakness_id: int = None,
    structured_scope_id: int = None,
) -> str:
    """
    Generate a structured vulnerability report and save it as a DRAFT.

    The report is stored locally and NOT sent to any platform. Use stage_report()
    to promote it, then submit_report_to_platform() (with operator confirmation) to submit.

    Args:
        title: Report title (e.g. "Reflected XSS on /search endpoint").
        platform: Target bug bounty platform — "hackerone" or "intigriti".
        program_handle: The program handle/ID on the platform.
        vulnerability_information: Full vulnerability description in Markdown.
        severity_rating: One of: none, low, medium, high, critical.
        impact: Description of the security impact.
        source_type: Origin of the finding — "web", "mobile", or "oec".
        source_target_id: EMMU target ID this report originates from.
        finding_id: Specific finding ID from the EMMU scan.
        weakness_id: Optional CWE/weakness ID for HackerOne.
        structured_scope_id: Optional scope ID for HackerOne.
    """
    try:
        report = REPORT_STORE.create_report(
            title=title,
            platform=platform,
            program_handle=program_handle,
            severity_rating=severity_rating,
            vulnerability_information=vulnerability_information,
            impact=impact,
            weakness_id=weakness_id,
            structured_scope_id=structured_scope_id,
            source_type=source_type,
            source_target_id=source_target_id,
            finding_id=finding_id,
        )
        return json.dumps({
            "status": "success",
            "message": f"Draft report created: {report['id']}",
            "report_id": report["id"],
            "title": report["title"],
            "platform": report["platform"],
            "severity": report["severity_rating"],
            "report_status": report["status"],
            "next_step": "Use stage_report() to validate and promote to 'staged' status for review.",
        }, indent=2)
    except Exception as e:
        logger.error(f"Error generating report: {e}")
        return f"Error generating report: {str(e)}"


@function_tool
def stage_report(report_id: str) -> str:
    """
    Promote a draft report to STAGED status after field validation.

    A staged report is ready for operator review before platform submission.
    Required fields: title, program_handle, vulnerability_information.

    Args:
        report_id: The report ID (e.g. "RPT-XXXXXXXXXXXX").
    """
    try:
        report = REPORT_STORE.stage_report(report_id)
        if not report:
            existing = REPORT_STORE.get_report(report_id)
            if not existing:
                return f"Report {report_id} not found."
            if existing["status"] == "submitted":
                return f"Report {report_id} has already been submitted."
            missing = []
            if not existing.get("title"): missing.append("title")
            if not existing.get("program_handle"): missing.append("program_handle")
            if not existing.get("vulnerability_information"): missing.append("vulnerability_information")
            if missing:
                return f"Report {report_id} cannot be staged. Missing required fields: {', '.join(missing)}"
            return f"Report {report_id} could not be staged. Current status: {existing['status']}"

        return json.dumps({
            "status": "success",
            "message": f"Report {report_id} is now STAGED and ready for operator review.",
            "report_id": report["id"],
            "title": report["title"],
            "platform": report["platform"],
            "program_handle": report["program_handle"],
            "severity": report["severity_rating"],
            "report_status": report["status"],
            "next_step": "Operator must review and use submit_report_to_platform(report_id, confirm_send=True) to submit.",
        }, indent=2)
    except Exception as e:
        logger.error(f"Error staging report: {e}")
        return f"Error staging report: {str(e)}"


@function_tool
def list_reports(
    status: str = "",
    platform: str = "",
    source_type: str = "",
    limit: int = 20,
) -> str:
    """
    List all bug bounty reports with optional filtering.

    Args:
        status: Filter by status — "draft", "staged", "submitted", "failed", or "" for all.
        platform: Filter by platform — "hackerone", "intigriti", or "" for all.
        source_type: Filter by origin — "web", "mobile", "oec", or "" for all.
        limit: Maximum number of results (default 20).
    """
    try:
        reports = REPORT_STORE.list_reports(
            status=status.strip() or None,
            platform=platform.strip() or None,
            source_type=source_type.strip() or None,
            limit=max(1, min(int(limit or 20), 100)),
        )
        if not reports:
            return "No reports found matching the specified filters."

        summaries = []
        for r in reports:
            summaries.append({
                "id": r["id"],
                "title": r["title"],
                "platform": r["platform"],
                "program": r["program_handle"],
                "severity": r["severity_rating"],
                "status": r["status"],
                "source": r["source_type"],
                "created": r["created_at"],
            })
        return json.dumps({"count": len(summaries), "reports": summaries}, indent=2)
    except Exception as e:
        logger.error(f"Error listing reports: {e}")
        return f"Error listing reports: {str(e)}"


@function_tool
def get_report_detail(report_id: str) -> str:
    """
    Get full details of a specific bug bounty report.

    Args:
        report_id: The report ID (e.g. "RPT-XXXXXXXXXXXX").
    """
    try:
        report = REPORT_STORE.get_report(report_id)
        if not report:
            return f"Report {report_id} not found."
        return json.dumps(report, indent=2)
    except Exception as e:
        logger.error(f"Error getting report: {e}")
        return f"Error getting report: {str(e)}"


@function_tool
def update_report(
    report_id: str,
    title: str = "",
    vulnerability_information: str = "",
    impact: str = "",
    severity_rating: str = "",
    program_handle: str = "",
    platform: str = "",
) -> str:
    """
    Update fields on a draft or staged report. Cannot edit submitted reports.

    Only non-empty arguments will be updated.

    Args:
        report_id: The report ID to update.
        title: New title (leave empty to keep current).
        vulnerability_information: New vulnerability description in Markdown.
        impact: New impact description.
        severity_rating: New severity — none, low, medium, high, critical.
        program_handle: New program handle.
        platform: New platform — hackerone or intigriti.
    """
    try:
        fields = {}
        if title.strip(): fields["title"] = title.strip()
        if vulnerability_information.strip(): fields["vulnerability_information"] = vulnerability_information.strip()
        if impact.strip(): fields["impact"] = impact.strip()
        if severity_rating.strip(): fields["severity_rating"] = severity_rating.strip()
        if program_handle.strip(): fields["program_handle"] = program_handle.strip()
        if platform.strip(): fields["platform"] = platform.strip()

        if not fields:
            return "No fields to update. Provide at least one non-empty field."

        report = REPORT_STORE.update_report(report_id, **fields)
        if not report:
            existing = REPORT_STORE.get_report(report_id)
            if not existing:
                return f"Report {report_id} not found."
            return f"Cannot edit report {report_id} — status is '{existing['status']}'."

        return json.dumps({
            "status": "success",
            "message": f"Report {report_id} updated.",
            "updated_fields": list(fields.keys()),
            "report_status": report["status"],
        }, indent=2)
    except Exception as e:
        logger.error(f"Error updating report: {e}")
        return f"Error updating report: {str(e)}"


@function_tool
def delete_report(report_id: str) -> str:
    """
    Delete a draft or staged report. Submitted reports cannot be deleted.

    Args:
        report_id: The report ID to delete.
    """
    try:
        success = REPORT_STORE.delete_report(report_id)
        if not success:
            existing = REPORT_STORE.get_report(report_id)
            if not existing:
                return f"Report {report_id} not found."
            return f"Cannot delete report {report_id} — status is '{existing['status']}'."
        return f"Report {report_id} has been deleted."
    except Exception as e:
        logger.error(f"Error deleting report: {e}")
        return f"Error deleting report: {str(e)}"


@function_tool
def submit_report_to_platform(report_id: str, confirm_send: bool = False) -> str:
    """
    Submit a STAGED report to the bug bounty platform.

    ⚠️ HUMAN GATE: This tool REQUIRES explicit operator confirmation.
    The parameter confirm_send MUST be set to True by the operator.
    The AI agent MUST NOT set confirm_send=True autonomously.

    For HackerOne: Submits via the API to POST /hackers/reports.
    For Intigriti: Returns the formatted report content for manual submission
                   (Intigriti researcher API does not support report creation).

    Args:
        report_id: The staged report ID to submit.
        confirm_send: MUST be True to proceed. Safety gate to prevent autonomous submissions.
    """
    # --- HUMAN GATE ---
    if not confirm_send:
        return json.dumps({
            "status": "blocked",
            "message": "⚠️ SUBMISSION BLOCKED: Operator confirmation required.",
            "detail": "The AI agent cannot submit reports autonomously. "
                       "The operator must explicitly set confirm_send=True to authorize submission.",
            "report_id": report_id,
            "action_required": "Operator must call submit_report_to_platform(report_id, confirm_send=True)",
        }, indent=2)

    try:
        report = REPORT_STORE.get_report(report_id)
        if not report:
            return f"Report {report_id} not found."

        if report["status"] not in ("staged", "failed"):
            return f"Report {report_id} must be in 'staged' or 'failed' status to submit. Current: {report['status']}"

        platform = report["platform"]

        # --- INTIGRITI ---
        if platform == "intigriti":
            # Intigriti researcher API does not support report creation.
            # Return formatted content for manual submission.
            md_content = f"# {report['title']}\n\n"
            md_content += f"**Program:** {report['program_handle']}\n"
            md_content += f"**Severity:** {report['severity_rating'].upper()}\n\n"
            md_content += f"## Vulnerability Description\n\n{report['vulnerability_information']}\n\n"
            if report.get("impact"):
                md_content += f"## Impact\n\n{report['impact']}\n"

            REPORT_STORE.mark_submitted(report_id, platform_report_id="manual", platform_url="")
            return json.dumps({
                "status": "success",
                "platform": "intigriti",
                "message": "Report marked as submitted. Intigriti does not support API submission — use the content below to submit manually.",
                "report_id": report_id,
                "markdown_content": md_content,
                "manual_url": f"https://app.intigriti.com/researcher/programs/{report['program_handle']}/report",
            }, indent=2)

        # --- HACKERONE ---
        if platform == "hackerone":
            try:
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

                # Extract platform report ID from JSONAPI response
                platform_id = result.get("data", {}).get("id", "")
                platform_url = f"https://hackerone.com/reports/{platform_id}" if platform_id else ""

                REPORT_STORE.mark_submitted(report_id, platform_report_id=str(platform_id), platform_url=platform_url)

                return json.dumps({
                    "status": "success",
                    "platform": "hackerone",
                    "message": f"Report successfully submitted to HackerOne!",
                    "report_id": report_id,
                    "platform_report_id": platform_id,
                    "platform_url": platform_url,
                }, indent=2)
            except requests.HTTPError as http_err:
                error_msg = str(http_err)
                try:
                    error_body = http_err.response.json()
                    error_msg = json.dumps(error_body, indent=2)
                except Exception:
                    pass
                REPORT_STORE.mark_failed(report_id, error_msg)
                return json.dumps({
                    "status": "failed",
                    "message": f"HackerOne API rejected the report.",
                    "report_id": report_id,
                    "error": error_msg,
                }, indent=2)
            except ValueError as val_err:
                # Missing API credentials
                REPORT_STORE.mark_failed(report_id, str(val_err))
                return json.dumps({
                    "status": "failed",
                    "message": "HackerOne API credentials not configured.",
                    "report_id": report_id,
                    "error": str(val_err),
                    "action_required": "Set HACKERONE_API_KEY and HACKERONE_USERNAME in Config.",
                }, indent=2)

        return f"Unsupported platform: {platform}"
    except Exception as e:
        logger.error(f"Error submitting report: {e}")
        return f"Error submitting report: {str(e)}"
