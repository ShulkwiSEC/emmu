import json
import logging
import os
import pprint
import requests
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional

from cai.sdk.agents import function_tool
from core.bugbounty.mobile.patterns import CATEGORIES
from core.bugbounty.targets import TARGET_MANAGER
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
        summary += f"- ID: {t['id']} | Domain: {t['domain']} | Status: {t['status']}{phase_info} | Findings: {len(t['findings'])}\n"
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
        summary += f"- ID: {t['id']} | Package: {t['package_name']} | Status: {t['status']}{phase_info} | Findings: {len(t['findings'])}\n"
    return summary


@function_tool
def start_target_scan(domain: str) -> str:
    """
    Add a new Web Bug Bounty target and immediately start a full automated scan.
    The scan runs a 3-phase pipeline: Passive Recon → Active Discovery → Deep Analysis.

    Args:
        domain: The target domain (e.g., example.com).
    """
    # Normalize domain: strip protocol, whitespace, and trailing slashes
    domain = domain.lower().strip()
    if "://" in domain:
        from urllib.parse import urlparse
        domain = urlparse(domain).netloc
    domain = domain.rstrip('/')
    if not domain:
        return "Error: Invalid domain provided."

    # Prevent duplicates
    existing = TARGET_MANAGER.get_target_by_domain(domain, target_type="web")
    if existing:
        if existing["status"] == "Scanning":
            return f"Target {domain} is already being scanned (ID: {existing['id']})."
        # If it exists but isn't scanning, we might want to restart it
        target_id = existing["id"]
        TARGET_MANAGER.reset_target(target_id)
        TARGET_MANAGER.update_target_status(target_id, "Scanning")
    else:
        target = TARGET_MANAGER.add_target(domain, target_type="web")
        target_id = target["id"]

    _get_web_pipeline().start_scan(target_id, domain)
    logger.info(f"🎯 Agent started scan for {domain}")
    return f"Successfully added/reset target {domain} (ID: {target_id}) and started full automated scan."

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
        "domain": target["domain"],
        "status": target["status"],
        "current_phase": target.get("current_phase", ""),
        "current_step": target.get("current_step", ""),
        "scan_progress": target.get("scan_progress", 0),
        "subdomain_count": len(target["subdomains"]),
        "endpoint_count": len(target["endpoints"]),
        "ip_count": len(target.get("ips", [])),
        "param_count": len(target.get("parameters", [])),
        "findings": target["findings"],
    }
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

