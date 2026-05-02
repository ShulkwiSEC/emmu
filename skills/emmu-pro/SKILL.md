---
name: emmu-pro
description: Use when working inside the EMMU repository or operating EMMU agents, scanners, targets, campaigns, dashboards, MCP tools, missions, notifications, or Kali-assisted bug bounty workflows. This skill provides the repo-specific operating model, tool routing rules, storage rules, and complete file map needed to work correctly in EMMU.
---

# EMMU Pro — Operating Model

Use this skill for any task that is primarily about operating, extending, debugging, or guiding EMMU itself.

## Trigger Conditions

- Any task inside the `emmu` repo directory.
- Changing or debugging EMMU agents, tools, prompts, dashboards, or pipelines.
- Web bug bounty targets, mobile pentest targets, `emmuOEC`, CTF automation, missions, or notifications.
- MCP tool registration, schema debugging, or agent prompt/tool awareness.

---

## Step 1 — Identify the Subsystem

Choose ONE primary subsystem before acting:

| Subsystem | Entry Signal |
|-----------|-------------|
| **Web Bug Bounty** | target domain, scan, web finding, recon, subdomain |
| **Mobile Bug Bounty** | package name, APK, Android, decompile |
| **Bug Bounty Reporting** | report, submit to platform, HackerOne, Intigriti, stage, draft |
| **emmuOEC** | campaign, white-box, code audit, repo analysis |
| **CTF** | challenge, flag, solver, CTF event |
| **MCP / Tools** | tool registration, schema error, proxy wrapper |
| **Missions** | background task, scheduled, fire-and-forget |
| **Notifications** | Discord, Telegram, alert, notify |
| **UI / Dashboard** | Flask route, HTML template, editor |

---

## Step 2 — Route to the Right Tools

### Web Bug Bounty

```
get_active_targets()
  → list all web targets with ID, domain, phase, progress, finding count

start_target_scan(domain)
  → normalizes URL, prevents duplicates, starts 3-phase pipeline
  → phases: Passive Recon → Active Discovery → Deep Analysis

get_target_details(target_id)
  → canonical state: subdomains, endpoints, ips, parameters, findings

add_target_finding(target_id, severity, name, description)
  → severity: Critical | High | Medium | Low | Info
  → has built-in scope check — URLs in name/description are validated
  → routes to save_mobile_target_finding() if target_type=="mobile"

add_target_subdomain(target_id, subdomain, is_live, source)
add_target_endpoint(target_id, endpoint)
add_target_secret(target_id, secret)
update_target_status(target_id, phase, step, progress)
  → use to keep dashboard in sync during manual/agentic workflows
```

### Mobile Bug Bounty

```
get_mobile_targets()
  → list all mobile targets

start_mobile_scan(package_name, apk_path=None)
  → downloads APK if no path, decompiles, static analysis

get_target_details(target_id)
  → for mobile: also returns mobile_finding_count, mobile_vulnerabilities,
    mobile_vulnerabilities_flat, mobile_recon_findings,
    mobile_ai_runtime, mobile_ai_events

save_mobile_target_finding(
  target_id, category, title, markdown,
  severity="Info", summary="", status="CONFIRMED",
  file="", line=0, finding_id=""
)
  → PRIMARY path for AI-confirmed mobile vulnerabilities
  → supports markdown, file/line references, stable finding_id
  → do NOT use add_target_finding() for mobile AI findings

get_mobile_lab_status(target_id)
start_mobile_lab(target_id)
stop_mobile_lab(target_id)
  → target-scoped mobile runtime lifecycle helpers
  → profile may be `redroid`, `usb_device`, or legacy `android-emulator-frida`

mobile_adb_command(target_id, command, capture_output=True)
  → execute ADB commands against the runtime emulator

mobile_list_elements_on_screen(target_id)
  → returns a structured JSON list of UI elements with coordinates, text, and labels
  → PREFER this over raw uiautomator artifact for interaction planning

mobile_click_by_selector(target_id, text=None, resource_id=None, class_name=None, description=None, index=0, timeout=10.0)
  → clicks an element matching the provided selector. More robust than coordinates.

mobile_wait_for_element(target_id, text=None, resource_id=None, class_name=None, description=None, timeout=15.0)
  → waits for an element to appear and returns its info.

mobile_drag(target_id, x1, y1, x2, y2, duration_ms=500)
  → performs a drag-and-drop action.

mobile_click_on_screen_at_coordinates(target_id, x, y)
mobile_double_tap_on_screen(target_id, x, y)
mobile_long_press_on_screen_at_coordinates(target_id, x, y, duration_ms=1000)
mobile_swipe_on_screen(target_id, direction, x=None, y=None, distance=400)
  → direction: up | down | left | right
  → if x/y are None, swipes from center

mobile_type_keys(target_id, text, submit=False)
  → types text into focused element, optionally sends ENTER

mobile_open_url(target_id, url)
  → opens URL in the device browser (Android VIEW intent)

mobile_get_screen_size(target_id)
mobile_get_orientation(target_id)
mobile_set_orientation(target_id, orientation)
  → orientation: portrait | landscape

mobile_start_screen_recording(target_id, output="", time_limit=180)
mobile_stop_screen_recording(target_id)
  → captures .mp4 video of the session into the lab artifacts

mobile_app_action(target_id, action, value="", extra="")
  → high-level app lifecycle and interaction actions
  → use for install, uninstall, launch, force-stop, clear-data, taps, text, keyevents, screenshots

mobile_frida_command(target_id, action, script_path="", package_name="")
  → manage Frida status, ps, spawn, attach, or load custom scripts

mobile_collect_artifact(target_id, artifact_type)
  → store runtime screenshots, UI dumps, logcat, or package metadata under the target workspace

get_mobile_ai_informations(target_id)
save_mobile_ai_information(target_id, ...)
  → structured holding area for exploit drafts, Frida notes, runtime validation records, and unconfirmed high-signal work
  → use this before escalating something into a confirmed finding

get_mobile_patterns()
  → view all category IDs and detection regexes

add_mobile_pattern(category_id, pattern_id, regex, description)
  → persists to patterns.py immediately, available next scan
```

**CRITICAL mobile storage rule:**
- `mobile_findings` = scanner/recon buckets (automated)
- `mobile_vulnerabilities` = AI-added findings via `save_mobile_target_finding()`
- Never collapse or mix these two buckets.

**CRITICAL mobile AI runtime rules:**
- The autonomous mobile AI workflow starts only after static scan completes.
- Keep all runtime evidence, scripts, dumps, and reports inside the target workspace.
- `mobile_ai_events` and dashboard logs must stay operator-facing. Do not treat them as raw chain-of-thought storage.
- Prefer the granular interaction tools (`mobile_click_on_screen_at_coordinates`, etc.) over raw `mobile_app_action` for readability.
- If the APK exists but the package is not installed, install it yourself before declaring the app unavailable.
- Runtime validation should include exploit debugging, not just static reasoning. Save Frida hooks and exploit helpers as real files under the target workspace.
- Do not save a confirmed mobile finding unless exploit evidence is written and saved, or a confirmed `AI Informations` record already contains that exploit evidence.
- `AI Informations` is the correct place for promising but not yet fully proven work.

### emmuOEC (White-Box Code Analysis Campaigns)

```
list_emmuoec_campaigns(status="", limit=20)
  → status filter: Running | Completed | Paused | Error | Idle

get_emmuoec_campaign_details(
  campaign_id,
  include_logs=False,
  include_workspace_context=True,
  log_tail_lines=120
)

create_emmuoec_campaign(
  name, repo_url="",
  workflow_mode="standard",   # standard | collaborative_swarm | single_bridge | emmuaterasu
  workflow_loop_max=10,       # 0 = unbounded
  allowed_agent_ids=[],
  allowed_bridge_ids=[],
  operator_notes="",
  operator_instructions="",
  enable_docker_runtime=True,
  runtime_command="",
  discord_channel_id="",
  discord_verbose_threads=True,
  start=True
)

add_emmuoec_repo_artifact(campaign_id, repo_url, start_if_idle=False)
start_emmuoec_campaign(campaign_id)
pause_emmuoec_campaign(campaign_id)
resume_emmuoec_campaign(campaign_id)
relaunch_emmuoec_campaign(campaign_id, full_relaunch=False)
  → full_relaunch=True also clears workspace outputs
delete_emmuoec_campaign(campaign_id, confirm=False)
  → confirm must be True to actually delete

update_emmuoec_campaign_settings(campaign_id, ...)
  → patch-style: only provided fields are updated

get_emmuoec_campaign_logs(campaign_id, tail_lines=120)
get_emmuoec_workspace_context(campaign_id)
get_emmuoec_campaign_tasks(campaign_id, include_todos_only=False, limit=80)

get_emmuoec_finding_details(campaign_id, finding_id)
update_emmuoec_finding(
  campaign_id, finding_id,
  title, severity, category, description, evidence,
  file_ref, writeup, affected_components, poc, impact,
  recommendation, status
)
delete_emmuoec_finding(campaign_id, finding_id, confirm=False)
append_emmuoec_campaign_note(campaign_id, text, role="user")

list_emmuoec_workspace_files(campaign_id, path="")
read_emmuoec_workspace_file(campaign_id, path)

save_emmuoec_finding_exploit(campaign_id, finding_id, filename, content, command="")
run_emmuoec_finding_exploit(campaign_id, finding_id, command="", rel_cwd="", timeout_s=120)
```

### CTF

```
list_ctf_events()
get_ctf_event_details(event_id)       # challenges, leaderboard, notifications
get_ctf_event_runtime(event_id)       # coordinator status, active challenges
get_ctf_challenge_logs(challenge_id)  # solver logs + status
get_ctf_challenge_snapshot(challenge_id)
  → workspace health, files, playbook, history, hints, tags, connection info

get_ctf_solver_playbook(challenge_id="", category="")
  → category-specific solving strategy
get_ctf_solver_playbook_by_category(category)
  → alias for schema-constrained callers

solve_ctf_challenge(challenge_id)
  → fire-and-forget launcher

start_ctf_event_autosolve(
  event_id,
  max_concurrent_challenges=3,
  refresh_interval_s=30,
  retry_failed_after_s=900,
  solver_workflow="collaborative_swarm"
)
stop_ctf_event_autosolve(event_id)

run_ctf_solver_command(challenge_id, command, timeout_s=75)
  → runs script in challenge workspace, detects flag candidates
  → does NOT auto-submit — call verify_flag() yourself

verify_flag(challenge_id, flag, agent_id="solver")
  → validates format, checks for placeholders, tracks cooldowns
  → on correct: marks challenge Solved, returns FLAG: <value>

get_swarm_findings(task_id, agent_id)
broadcast_finding(task_id, agent_id, finding)

delete_ctf_event(event_id)
```

**CTF safety rules:**
- Always call `get_ctf_challenge_snapshot()` before starting to solve.
- Never submit placeholder flags: `...`, `<flag>`, `flag_value`.
- `verify_flag()` enforces cooldowns per agent_id.
- After correct verification, output `FLAG: <value>` and end turn.

### Bug Bounty Reporting (Platform Submission Pipeline)

```
generate_report(
  title, platform, program_handle, vulnerability_information,
  severity_rating="medium", impact="",
  source_type="web", source_target_id="", finding_id="",
  weakness_id=None, structured_scope_id=None
)
  → creates a DRAFT report stored locally in workspace/reports/
  → platform: "hackerone" or "intigriti"
  → severity_rating: none | low | medium | high | critical
  → source_type: web | mobile | oec
  → does NOT submit anything — only creates a local draft

stage_report(report_id)
  → validates required fields (title, program_handle, vulnerability_information)
  → promotes draft → staged for operator review

list_reports(status="", platform="", source_type="", limit=20)
  → lists reports with optional filters

get_report_detail(report_id)
  → returns full report JSON including vulnerability_information, impact, status

update_report(report_id, title="", vulnerability_information="", impact="",
              severity_rating="", program_handle="", platform="")
  → patch-style: only non-empty fields are updated
  → cannot edit submitted reports

delete_report(report_id)
  → deletes draft or staged reports only

submit_report_to_platform(report_id, confirm_send=False)
  → ⚠️ HUMAN GATE: confirm_send MUST be True (set by operator only)
  → AI agent MUST NEVER set confirm_send=True autonomously
  → HackerOne: submits via API to POST /hackers/reports
  → Intigriti: returns formatted Markdown for manual submission (no API)
```

**CRITICAL: Report lifecycle rules:**
- Reports follow: `draft` → `staged` → `submitted` (or `failed`)
- The agent CAN create, stage, list, update, and delete reports freely
- The agent MUST NOT call `submit_report_to_platform(confirm_send=True)` — this is operator-only
- Always stage before submission; always include vulnerability_information in Markdown
- Reports are stored as JSON files in `workspace/reports/`

**CRITICAL: Post-confirmation enforcement**
- A confirmed vulnerability is incomplete unless ALL are done in the same run:
  1) finding saved in EMMU
  2) report generated
  3) report staged
  4) operator notified with staged report ID
- If PoC includes command execution/command injection, evidence MUST include a terminal screenshot that shows exploit command + output.

**Report input schema (agent contract):**
```
{
  "title": "string (specific vuln title)",
  "platform": "hackerone | intigriti",
  "program_handle": "string (program slug/handle)",
  "vulnerability_information": "markdown (required)",
  "severity_rating": "none | low | medium | high | critical",
  "impact": "string (required for quality)",
  "source_type": "web | mobile | oec",
  "source_target_id": "string",
  "finding_id": "string (optional but recommended)",
  "weakness_id": "int (optional, HackerOne)",
  "structured_scope_id": "int (optional, HackerOne)"
}
```

**Required `vulnerability_information` structure (Markdown):**
- `## Summary`
- `## Preconditions`
- `## Steps to Reproduce`
- `## PoC` (requests/responses/commands/scripts)
- `## Evidence` (screenshots + what each proves)
- `## Artifacts` (workspace file paths)
- `## Impact`
- `## Mitigation`

**Report templates (must use):**
- Canonical template: `templates/system_propmts/REPORT_TEMPLATE.md`
- Example quality bar: `templates/system_propmts/REPORT_TEMPLATE_EXAMPLE.md`

### Platform Intelligence

```
get_hackerone_programs()
  → full JSON: metadata, stats, scopes, bounty info, participation

get_hackerone_program_details(handle)
  → handle = program slug, e.g. "yahoo", "shopify"

get_latest_bug_bounty_report(program_name, platform="hackerone")
  → prefers HackerOne Hacker API; falls back to GraphQL scrape
  → requires HACKERONE_USERNAME + HACKERONE_API_KEY

get_intigriti_programs()
  → use program['id'] (GUID) for subsequent calls

get_intigriti_program_details(program_id)
  → includes version_id needed for scope

get_intigriti_program_scope(program_id, version_id)
```

### Missions (Background Tasks)

```
schedule_background_mission(prompt, delay_minutes, interval_hours=0)
  → delay_minutes=0 = execute immediately
  → interval_hours>0 = recurring mission
  → write extremely detailed prompts — the agent has no other context

get_active_missions()
  → shows pending/running/failed missions with next run time
```

### Knowledge / Workspace

```
search_skills_knowledge(query)
  → searches internal cybersecurity playbooks

init_mission_workspace(mission_name)
  → idempotent: safe to call even if workspace already exists
  → returns path for file storage

record_achievement(category, title, description)
  → category: Solved | Found | Did

record_writeup(title, subtitle, content, image_url)
  → publishes to the portal
```

### Notifications

```
notify_user(message, severity="info")
  → Telegram/registered channel; fallback when Discord unavailable

notify_discord(
  message,
  channel_id="",
  thread_id="",
  thread_name="",
  create_thread=False,
  severity="info"
)
  → thread_id takes priority over channel_id
  → create_thread=True creates a new thread on the sent message
  → requires Discord bot token configured
```

**When to notify:**
- Confirmed vulnerability found (Critical/High → Discord)
- CTF flag captured (notify_user + record_achievement)
- Long scan completed with findings
- Significant campaign milestone

---

## Step 3 — Core Operating Rules

1. **Identify the subsystem first** before touching any tool or file.

2. **Use the right persistence path.**
   - Web findings → `add_target_finding()`
   - Mobile AI vulnerabilities → `save_mobile_target_finding()` only
   - Never mix mobile scanner recon with AI finding buckets.

3. **Prefer tool/manager APIs over direct file edits.**
   All target, campaign, mission, and CTF state is managed through Python managers — do not edit DB-backed files directly.

4. **For live recon and exploitation, use Kali WSL.**
   ```
   kali run "nmap -sV -p- target.com"
   kali run "feroxbuster -u https://target.com -w /usr/share/wordlists/dirb/common.txt"
   kali run "sqlmap -u 'https://target.com/search?q=test' --batch"
   ```
   Use EMMU tools for persistence and orchestration around Kali output.

5. **Keep the EMMU dashboard in sync.**
   During manual workflows, call `update_target_status()` regularly so the UI reflects real progress.

6. Notify intentionally.
   Discord for confirmed vulns and milestones. notify_user as fallback.

7. The "Mobile Interaction Loop" for Agents:
   - Call `mobile_get_screen_size()` to understand the canvas.
   - Call `mobile_list_elements_on_screen()` to find interactive components.
   - Call `mobile_collect_artifact(artifact_type="screenshot")` or `mobile_app_action(action="screenshot")` to see the current state visually.
   - Use `mobile_click_on_screen_at_coordinates()` or `mobile_type_keys()` to interact.
   - Repeat.

8. MCP registration failures are a schema problem, not a tool body problem.

   Inspect `scripts/mcp_emmu_server.py` — check proxy `__signature__`, `__annotations__`, and Pydantic schema generation first.

---

## Decision Trees

### "I found a vulnerability — where do I record it?"

```
Is the target mobile (Android)?
  YES → save_mobile_target_finding(target_id, category, title, markdown, severity, ...)
  NO  → add_target_finding(target_id, severity, name, description)
        Does the finding belong to an emmuOEC campaign?
          YES → also update_emmuoec_finding(campaign_id, finding_id, ...)
```

### "I want to create a bug bounty report for a confirmed finding"

```
1. generate_report(title, platform, program_handle, vulnerability_information, severity_rating, impact, source_type, source_target_id)
   → creates a DRAFT report
2. stage_report(report_id)
   → validates fields and promotes to STAGED
3. STOP — notify the operator that the report is ready for review
4. Operator reviews via dashboard Reports tab
5. Operator calls submit_report_to_platform(report_id, confirm_send=True)
   → AI must NEVER do this step autonomously
```

### "I want to run a CTF solver"

```
1. get_ctf_challenge_snapshot(challenge_id)   ← always first
2. get_ctf_solver_playbook_by_category(cat)
3. solve_ctf_challenge(challenge_id)
   OR run_ctf_solver_command(challenge_id, "python3 exploit.py")
4. verify_flag(challenge_id, "flag{...}", agent_id="solver")
5. On correct: record_achievement("Solved", challenge_name, ...)
              broadcast_finding(task_id, agent_id, "FLAG: ...")
```

### "I want to analyze a repo with emmuOEC"

```
1. create_emmuoec_campaign(name, repo_url, workflow_mode="standard", start=True)
2. get_emmuoec_campaign_details(campaign_id, include_logs=True)
3. get_emmuoec_campaign_tasks(campaign_id, include_todos_only=True)
4. get_emmuoec_workspace_context(campaign_id)
5. update_emmuoec_finding(campaign_id, finding_id, writeup=..., poc=..., impact=...)
6. save_emmuoec_finding_exploit(campaign_id, finding_id, "exploit.py", content)
7. run_emmuoec_finding_exploit(campaign_id, finding_id, timeout_s=120)
```

### "A tool is missing from MCP"

```
1. Check scripts/mcp_emmu_server.py — is the tool imported and registered?
2. Does the proxy wrapper preserve __signature__ and __annotations__?
3. Does Pydantic/FastMCP generate a valid JSON schema from the parameters?
4. Check for Optional[List[str]] parameters — these sometimes cause schema issues.
5. Only then look at the tool body in core/emmu/tools.py.
```

---

## Fast File Routing

### Web Bug Bounty
- Scanner pipeline: `core/bugbounty/web/scanner/`
- Target state: `core/bugbounty/targets.py`
- UI: `templates/ui/targets.html`, `templates/ui/target_dashboard.html`

### Mobile Bug Bounty
- Pipeline: `core/bugbounty/mobile/`
- AI workflow: `core/bugbounty/mobile/ai_workflow.py`
- Lab runtime: `core/bugbounty/mobile/lab_runtime.py` (`redroid`, physical ADB devices, and legacy docker-android)
- Shared config normalization: `core/bugbounty/target_config.py`
- Patterns: `core/bugbounty/mobile/patterns.py` (auto-edited by add_mobile_pattern)
- UI: `templates/ui/mobile.html`, `templates/ui/target_dashboard_mobile.html`
- Prompt: `templates/system_propmts/MOBILE_BUG_BOUNTY_INSTRUCTIONS.md`

### Bug Bounty Reporting
- Report store: `core/bugbounty/report_store.py` (REPORT_STORE singleton)
- Report persistence: `workspace/reports/` (JSON files per report)
- HackerOne client: `integrations/bugbounty/hackerone.py`
- Intigriti client: `integrations/bugbounty/Intigriti.py`
- Tools: `core/emmu/tools.py` (generate_report, stage_report, list_reports, etc.)
- API routes: `core/ui.py` (`/api/reports/...`)
- Dashboard: `templates/ui/dashboard.html` (main reports section)
- Target dashboards: Reports tab in `target_dashboard_web.html` and `target_dashboard_mobile.html`
- Docs: `docs/platform/bug-bounty-reporting.md`

### emmuOEC
- Manager: `core/emmuOEC/manager.py`
- Pipeline: `core/emmuOEC/pipeline.py`
- Tools: `core/emmu/tools.py`

### CTF
- Manager: `core/ctf/manager.py`
- Prompt engine: `core/ctf/prompt_engine.py`
- Playbooks: `core/ctf/playbooks.py`

### MCP / Tool Exposure
- MCP server: `scripts/mcp_emmu_server.py`
- Tool bodies: `core/emmu/tools.py`

### Notifications / Config
- `core/core/notifications.py`
- `core/core/config.py`
- `core/core/missions.py`
- `core/core/workspace.py`

### UI
- Routes + API: `core/ui.py`
- Templates: `templates/ui/`

---

## References

- [references/emmu-tools.md](references/emmu-tools.md) — complete tool signatures and parameter notes
- [references/operator-patterns.md](references/operator-patterns.md) — practical multi-step patterns
- [references/repo-map.md](references/repo-map.md) — subsystem map and state owners
